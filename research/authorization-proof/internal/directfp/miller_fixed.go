package directfp

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

const (
	millerChunkBits      = limbBits
	millerChunkCount     = limbCount
	millerShiftWords     = millerChunkCount - 1
	millerShiftBits      = millerShiftWords * limbBits
	millerShiftCarryBits = limbBits + 5
	millerQuotientBits   = 21
	millerCarryBits      = 41
	millerCheckLimbs     = (28 + limbBits - 1) / limbBits
)

// MillerCoefficient is a fixed verifying-key coefficient in the limb radix.
// The release relation binds its digits as constants from the key's lines.
type MillerCoefficient [millerChunkCount]frontend.Variable

// MillerShiftedScale records q and r for x*B^L = p*q+r, together with
// the low-column carries, where B is the limb radix and L is the number
// of shifts. Each intermediate shifted representative is a linear form
// in these words.
type MillerShiftedScale struct {
	Remainder Limbs
	Quotient  [millerShiftWords]frontend.Variable
	Carries   [millerShiftWords + 1]frontend.Variable
}

func init() { solver.RegisterHint(millerLinearWitness) }

func ValueOfMillerCoefficient(value fp.Element) (out MillerCoefficient) {
	digits := value.BigInt(new(big.Int))
	mask := big.NewInt(1<<millerChunkBits - 1)
	var low big.Int
	for i := range out {
		out[i] = low.And(digits, mask).Uint64()
		digits.Rsh(digits, millerChunkBits)
	}
	return out
}

func ValueOfMillerShiftedScale(value fp.Element) (out MillerShiftedScale) {
	x, p := value.BigInt(new(big.Int)), fp.Modulus()
	var numerator, quotient, remainder big.Int
	numerator.Lsh(x, millerShiftBits)
	quotient.QuoRem(&numerator, p, &remainder)
	out.Remainder = ValueOfFp(&remainder)
	for i := range out.Quotient {
		out.Quotient[i] = limbAt(&quotient, i)
	}
	var carry uint64
	for column := range out.Carries {
		carry += limbAt(&remainder, column)
		for i := 0; i < min(millerShiftWords, column+1); i++ {
			carry += limbAt(&quotient, i) * limbAt(p, column-i)
		}
		if column == millerShiftWords {
			carry -= limbAt(x, 0)
		}
		carry >>= limbBits
		out.Carries[column] = carry
	}
	return out
}

// AssertMillerShiftedScales binds the linear bases to the checked scales
// in the order x, y, x^2, y^2, xy. The caller bounds the starting scales.
// A single line uses the first two.
func AssertMillerShiftedScales(api frontend.API, scale MillerScale, powers MillerScalePowers, shifts []MillerShiftedScale) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	if len(shifts) != 2 && len(shifts) != 5 {
		return errors.New("expected two or five bases for the fixed Miller scales")
	}
	f := field{api}
	bases := [5]Limbs{scale.NegXOverY, scale.YInverse, powers.XSquared, powers.YSquared, powers.XY}
	for i, basis := range shifts {
		f.assertMillerShiftedScale(bases[i], basis)
	}
	return nil
}
func (f field) assertMillerShiftedScale(base Limbs, shift MillerShiftedScale) {
	for _, digit := range shift.Quotient {
		f.api.ToBinary(digit, limbBits)
	}
	rangeLimbs(f.api, shift.Remainder)
	p := fp.Modulus()
	modulus := ValueOfFp(p)
	radix := new(big.Int).Lsh(big.NewInt(1), millerShiftBits)
	f.api.AssertIsEqual(f.api.Mul(radix, combineLimbs(f.api, base[:])),
		f.api.Add(f.api.Mul(p, combineLimbs(f.api, shift.Quotient[:])), combineLimbs(f.api, shift.Remainder[:])))

	// Check one more column than the quotient width. Both integer sides
	// of the full equality are below 2^254*B^L. The scalar modulus times
	// B^(L+1) exceeds this bound. The individual carry equations are
	// small enough to lift directly on both scalar fields.
	var carry frontend.Variable = 0
	for column, next := range shift.Carries {
		f.api.ToBinary(next, millerShiftCarryBits)
		sum := f.api.Add(carry, f.millerShiftColumn(shift, modulus, column, millerShiftWords))
		if column == millerShiftWords {
			sum = f.api.Sub(sum, base[0])
		}
		f.api.AssertIsEqual(sum, f.api.Mul(next, 1<<limbBits))
		carry = next
	}
}

// millerShiftColumn returns one unreduced column of p*(q mod B^words)+r.
func (f field) millerShiftColumn(shift MillerShiftedScale, modulus Limbs, column, words int) frontend.Variable {
	var sum frontend.Variable = 0
	if column < limbCount {
		sum = shift.Remainder[column]
	}
	for i := max(0, column-limbCount+1); i < min(words, column+1); i++ {
		sum = f.api.Add(sum, f.api.Mul(shift.Quotient[i], modulus[column-i]))
	}
	return sum
}

func (f field) millerFixedMul(value Limbs, shifted MillerShiftedScale, coefficient MillerCoefficient, addOne, linked bool) Limbs {
	return f.reduceMillerLinear(f.millerFixedWide(value, shifted, coefficient, addOne, linked))
}

func (f field) checkMillerCoefficient(coefficient MillerCoefficient, linked bool) {
	if !linked {
		for _, digit := range coefficient {
			f.api.ToBinary(digit, millerChunkBits)
		}
	}
}

// millerFixedWide keeps the limbs as linear combinations of shifted
// scales. Its result is used only by the wide product equality.
func (f field) millerFixedWide(value Limbs, shifted MillerShiftedScale, coefficient MillerCoefficient, addOne, linked bool) Limbs {
	f.checkMillerCoefficient(coefficient, linked)
	modulus := ValueOfFp(fp.Modulus())
	result := zero
	if addOne {
		result[0] = 1
	}
	for j := range result {
		result[j] = f.api.Add(result[j], f.api.Mul(coefficient[0], value[j]))
		for i := 1; i < millerChunkCount; i++ {
			// Shift i uses (p*(q mod B^k)+r)/B^k for k=L-i.
			// Its discarded columns and incoming carry are already
			// checked by the common quotient and remainder equation.
			k := millerShiftWords - i
			word := f.millerShiftColumn(shifted, modulus, j+k, k)
			if j == 0 && k != 0 {
				word = f.api.Add(word, shifted.Carries[k-1])
			}
			result[j] = f.api.Add(result[j], f.api.Mul(coefficient[i], word))
		}
	}
	return result
}

// reduceMillerLinear reduces the weighted sum of shifted values. The
// full integer is below 2^274 and its individual columns below 2^52.
// BN254 checks the scalar difference and at least 28 low bits.
func (f field) reduceMillerLinear(value Limbs) Limbs {
	w := f.hint(millerLinearWitness, limbCount+1, value[:]...)
	result, quotient := Limbs(w[:limbCount]), w[limbCount]
	rangeLimbs(f.api, result)
	f.api.ToBinary(quotient, millerQuotientBits)
	p := fp.Modulus()
	f.api.AssertIsEqual(combineLimbs(f.api, value[:]), f.api.Add(f.api.Mul(p, quotient), combineLimbs(f.api, result[:])))
	if !widerScalarField(f.api.Compiler().Field()) {
		radix := new(big.Int).Lsh(big.NewInt(1), millerCheckLimbs*limbBits)
		pLow := new(big.Int).Mod(p, radix)
		low := combineLimbs(f.api, value[:millerCheckLimbs])
		difference := f.api.Sub(low, f.api.Mul(pLow, quotient), combineLimbs(f.api, result[:millerCheckLimbs]))
		inverse := new(big.Int).ModInverse(radix, f.api.Compiler().Field())
		f.api.ToBinary(f.api.Add(f.api.Mul(inverse, difference), 1<<(millerCarryBits-1)), millerCarryBits)
	}
	return result
}

func millerLinearWitness(_ *big.Int, in, out []*big.Int) error {
	if len(in) != limbCount || len(out) != limbCount+1 {
		return errors.New("unexpected fixed Miller reduction shape")
	}
	var result big.Int
	out[limbCount].QuoRem(fromWords(in), fp.Modulus(), &result)
	for i := range limbCount {
		out[i].SetUint64(limbAt(&result, i))
	}
	return nil
}
