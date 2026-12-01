package directfp

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

// Fp2 holds the coefficients of a0 + a1*u, where u^2 = -1.
type Fp2 struct{ A0, A1 Limbs }

func init() {
	solver.RegisterHint(g2DoubleSlopeWitness, g2AddSlopeWitness, g2DoubleAddSecondSlopeWitness)
}

func ValueOfFp2(value bn254.E2) Fp2 {
	real := words(value.A0.BigInt(new(big.Int)))
	imag := words(value.A1.BigInt(new(big.Int)))
	return Fp2{Limbs{real[0], real[1], real[2], real[3]}, Limbs{imag[0], imag[1], imag[2], imag[3]}}
}

func (f field) add2(a, b Fp2) Fp2 {
	return Fp2{f.add(a.A0, b.A0), f.add(a.A1, b.A1)}
}

func (f field) sub2(a, b Fp2) Fp2 {
	return Fp2{f.sub(a.A0, b.A0), f.sub(a.A1, b.A1)}
}

func (f field) mul2(a, b Fp2) Fp2 {
	return Fp2{
		f.productSum([]weightedProduct{{a.A0, b.A0, 1}, {a.A1, b.A1, -1}}),
		f.productSum([]weightedProduct{{a.A0, b.A1, 1}, {a.A1, b.A0, 1}}),
	}
}

func (f field) square2(a Fp2) Fp2 {
	return Fp2{
		f.productSum([]weightedProduct{{a.A0, a.A0, 1}, {a.A1, a.A1, -1}}),
		f.productSum([]weightedProduct{{a.A0, a.A1, 2}}),
	}
}

func (f field) assertEqual2(a, b Fp2) {
	for i := range limbCount {
		f.api.AssertIsEqual(a.A0[i], b.A0[i])
		f.api.AssertIsEqual(a.A1[i], b.A1[i])
	}
}

// assertNonzero2 is valid after the input's limbs have been bounded.
// Their sum is nonnegative and less than 2^67.
func (f field) assertNonzero2(value Fp2) {
	f.api.AssertIsDifferent(f.api.Add(value.A0[0], value.A0[1], value.A0[2], value.A0[3],
		value.A1[0], value.A1[1], value.A1[2], value.A1[3]), 0)
}

func (f field) slopeHint(h solver.Hint, elements ...Fp2) Fp2 {
	inputs := make([]frontend.Variable, 0, 2*limbCount*len(elements))
	for _, element := range elements {
		inputs = append(inputs, element.A0[:]...)
		inputs = append(inputs, element.A1[:]...)
	}
	w := f.hint(h, 2*limbCount, inputs...)
	result := Fp2{Limbs(w[:limbCount]), Limbs(w[limbCount:])}
	assertCanonical(f.api, result.A0, result.A1)
	return result
}

func fp2Words(in []*big.Int) (value bn254.E2) {
	value.A0.SetBigInt(fromWords(in[:limbCount]))
	value.A1.SetBigInt(fromWords(in[limbCount:]))
	return value
}

func assignFp2Words(out []*big.Int, value bn254.E2) {
	for i, limb := range words(value.A0.BigInt(new(big.Int))) {
		out[i].Set(limb)
	}
	for i, limb := range words(value.A1.BigInt(new(big.Int))) {
		out[limbCount+i].Set(limb)
	}
}

func fp2Quotient(num, den bn254.E2) (result bn254.E2) {
	if !den.IsZero() {
		result.Inverse(&den).Mul(&result, &num)
	}
	return result
}

func g2AddSlopeWitness(_ *big.Int, in, out []*big.Int) error {
	const width = 2 * limbCount
	if len(in) != 3*width || len(out) != width {
		return errors.New("unexpected BN254 addition slope hint shape")
	}
	leftY, rightY, den := fp2Words(in[:width]), fp2Words(in[width:2*width]), fp2Words(in[2*width:])
	rightY.Sub(&rightY, &leftY)
	assignFp2Words(out, fp2Quotient(rightY, den))
	return nil
}

func g2DoubleAddSecondSlopeWitness(_ *big.Int, in, out []*big.Int) error {
	const width = 2 * limbCount
	if len(in) != 3*width || len(out) != width {
		return errors.New("unexpected BN254 double-add slope hint shape")
	}
	first, y, den := fp2Words(in[:width]), fp2Words(in[width:2*width]), fp2Words(in[2*width:])
	y.Add(&y, &y)
	second := fp2Quotient(y, den)
	second.Add(&second, &first).Neg(&second)
	assignFp2Words(out, second)
	return nil
}

func g2DoubleSlopeWitness(_ *big.Int, in, out []*big.Int) error {
	if len(in) != 4*limbCount || len(out) != 2*limbCount {
		return errors.New("unexpected BN254 doubling slope hint shape")
	}
	x, y := fp2Words(in[:2*limbCount]), fp2Words(in[2*limbCount:])
	var num, den bn254.E2
	var three fp.Element
	three.SetUint64(3)
	num.Square(&x).MulByElement(&num, &three)
	den.Add(&y, &y)
	assignFp2Words(out, fp2Quotient(num, den))
	return nil
}
