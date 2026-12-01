package directfp

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

const (
	fixedMultiplierBits  = 128
	fixedMultiplierLimbs = (fixedMultiplierBits + limbBits - 1) / limbBits
	fixedQuotientBits    = 132
	fixedQuotientLimbs   = (fixedQuotientBits + limbBits - 1) / limbBits
	fixedCarryBits      = limbBits + 6
)

// FixedMultiplier represents a verifying-key coefficient by a signed
// numerator and positive denominator, both shorter than 2^128. These
// limbs are public constants bound by the caller to the verifying key.
// The numerator limbs are biased by the radix to allow a lossless lift
// to either supported scalar field.
type FixedMultiplier struct {
	Numerator, Denominator [fixedMultiplierLimbs]frontend.Variable
}

var fixedQuotientBias = new(big.Int).Lsh(big.NewInt(1), fixedQuotientBits-1)

func init() { solver.RegisterHint(fixedMultiplierWitness) }

// ValueOfFixedMultiplier derives a/b = coefficient (mod p) via Euclid.
// At the first remainder below 2^128, p bounds its denominator by
// p divided by the previous remainder, so it also fits 128 bits.
func ValueOfFixedMultiplier(coefficient fp.Element) (ratio FixedMultiplier) {
	previousA, a := fp.Modulus(), coefficient.BigInt(new(big.Int))
	previousB, b := new(big.Int), big.NewInt(1)
	for a.BitLen() > fixedMultiplierBits {
		var q, r big.Int
		q.QuoRem(previousA, a, &r)
		previousA, a = a, &r
		nextB := new(big.Int).Mul(&q, b)
		nextB.Sub(previousB, nextB)
		previousB, b = b, nextB
	}
	if b.Sign() < 0 {
		b.Neg(b)
		a.Neg(a)
	}
	if b.Sign() == 0 || b.BitLen() > fixedMultiplierBits {
		panic("invalid fixed multiplier denominator")
	}
	var magnitude big.Int
	magnitude.Abs(a)
	for i := range ratio.Numerator {
		ratio.Numerator[i] = 1<<limbBits + int64(limbAt(&magnitude, i))*int64(a.Sign())
		ratio.Denominator[i] = limbAt(b, i)
	}
	return ratio
}

func (f field) mulFixed(value Limbs, ratio FixedMultiplier, addOne, boundedOutput bool) Limbs {
	add := 0
	if addOne {
		add = 1
	}
	inputs := make([]frontend.Variable, 0, limbCount+2*fixedMultiplierLimbs+1)
	inputs = append(inputs, add)
	inputs = append(inputs, value[:]...)
	inputs = append(inputs, ratio.Numerator[:]...)
	inputs = append(inputs, ratio.Denominator[:]...)
	w := f.hint(fixedMultiplierWitness, limbCount+fixedQuotientLimbs, inputs...)
	result, quotient := Limbs(w[:limbCount]), w[limbCount:]
	if boundedOutput {
		rangeLimbs(f.api, result)
	} else {
		assertCanonical(f.api, result)
	}
	for i, limb := range quotient {
		f.api.ToBinary(limb, min(limbBits, fixedQuotientBits-i*limbBits))
	}

	// The signed difference a*x - b*z + b*add has magnitude below
	// 2^384. Bias the quotient to a nonnegative 132-bit interval.
	a := ratio.Numerator
	for i := range a {
		a[i] = f.api.Sub(a[i], 1<<limbBits)
	}
	b := ratio.Denominator[:]
	p := fp.Modulus()
	bias := new(big.Int).Mul(p, fixedQuotientBias)
	left := f.api.Add(bias, f.api.Mul(combineLimbs(f.api, a[:]), combineLimbs(f.api, value[:])))
	if addOne {
		left = f.api.Add(left, combineLimbs(f.api, b))
	}
	right := f.api.Add(f.api.Mul(p, combineLimbs(f.api, quotient)), f.api.Mul(combineLimbs(f.api, b), combineLimbs(f.api, result[:])))
	f.api.AssertIsEqual(left, right)

	// A 216-bit carry block suffices on both scalar fields. Its
	// signed integer equation stays below 2^246 in magnitude, and
	// the two coprime moduli have a product above the discrepancy.
	modulus, lowBias := ValueOfFp(p), ValueOfFp(bias)
	low := f.api.Add(combineLimbs(f.api, lowBias[:carryBlockColumns]),
		productBlock(f.api, a[:], value[:], 0, carryBlockColumns))
	if addOne {
		low = f.api.Add(low, combineLimbs(f.api, b))
	}
	low = f.api.Sub(low, productBlock(f.api, b, result[:], 0, carryBlockColumns),
		productBlock(f.api, quotient, modulus[:], 0, carryBlockColumns))
	checkSingleLowBlock(f.api, low, fixedCarryBits)
	return result
}

func fixedMultiplierWitness(_ *big.Int, in, out []*big.Int) error {
	const start = 1 + limbCount
	if len(in) != start+2*fixedMultiplierLimbs || len(out) != limbCount+fixedQuotientLimbs || in[0].BitLen() > 1 {
		return errors.New("unexpected fixed multiplier hint shape")
	}
	var numerator, digit big.Int
	radix := big.NewInt(1 << limbBits)
	for i := fixedMultiplierLimbs - 1; i >= 0; i-- {
		digit.Sub(in[start+i], radix)
		numerator.Lsh(&numerator, limbBits).Add(&numerator, &digit)
	}
	denominator := fromWords(in[start+fixedMultiplierLimbs:])
	p := fp.Modulus()
	inverse := new(big.Int).ModInverse(denominator, p)
	if inverse == nil {
		return errors.New("invalid fixed multiplier denominator")
	}
	var delta, result, quotient big.Int
	delta.Mul(&numerator, fromWords(in[1:start]))
	result.Mul(&delta, inverse).Add(&result, in[0]).Mod(&result, p)
	delta.Add(&delta, digit.Mul(denominator, in[0]))
	delta.Sub(&delta, digit.Mul(denominator, &result))
	quotient.Quo(&delta, p).Add(&quotient, fixedQuotientBias)
	for i := range limbCount {
		out[i].SetUint64(limbAt(&result, i))
	}
	for i := range fixedQuotientLimbs {
		out[limbCount+i].SetUint64(limbAt(&quotient, i))
	}
	return nil
}
