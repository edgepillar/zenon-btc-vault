package directfp

import (
	"errors"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

// Fp2 holds the coefficients of a0 + a1*u, where u^2 = -1.
type Fp2 struct{ A0, A1 Limbs }

func init() {
	solver.RegisterHint(g2DoubleSlopeWitness, g2AddSlopeWitness, selectDifferentLimb)
}

func ValueOfFp2(value bn254.E2) Fp2 {
	return Fp2{ValueOfFp(value.A0.BigInt(new(big.Int))), ValueOfFp(value.A1.BigInt(new(big.Int)))}
}

func (f field) add2(a, b Fp2) Fp2 {
	return Fp2{f.add(a.A0, b.A0), f.add(a.A1, b.A1)}
}

func (f field) sub2(a, b Fp2) Fp2 {
	return Fp2{f.sub(a.A0, b.A0), f.sub(a.A1, b.A1)}
}

func (f field) mul2(a, b Fp2) Fp2 {
	return Fp2{
		f.productSum([]weightedProduct{{a.A0, b.A0, 1, nil}, {a.A1, b.A1, -1, nil}}),
		f.productSum([]weightedProduct{{a.A0, b.A1, 1, nil}, {a.A1, b.A0, 1, nil}}),
	}
}

// frobeniusCoefficient applies a fixed tower coefficient after the
// optional Fp2 conjugation. Fold the sign into the same reductions.
func (f field) frobeniusCoefficient(value Fp2, coefficient bn254.E2, conjugate bool) Fp2 {
	if coefficient.A1.IsZero() {
		if coefficient.A0.IsOne() {
			if conjugate {
				value.A1 = f.sub(zero, value.A1)
			}
			return value
		}
		real := ValueOfFixedMultiplier(coefficient.A0)
		imaginary := real
		if conjugate {
			coefficient.A0.Neg(&coefficient.A0)
			imaginary = ValueOfFixedMultiplier(coefficient.A0)
		}
		return Fp2{f.mulFixed(value.A0, real, false, false), f.mulFixed(value.A1, imaginary, false, false)}
	}
	b := ValueOfFp2(coefficient)
	if !conjugate {
		return f.mul2(value, b)
	}
	return Fp2{
		f.productSum([]weightedProduct{{value.A0, b.A0, 1, nil}, {value.A1, b.A1, 1, nil}}),
		f.productSum([]weightedProduct{{value.A0, b.A1, 1, nil}, {value.A1, b.A0, -1, nil}}),
	}
}

func (f field) square2(a Fp2) Fp2 {
	return Fp2{
		f.productSum([]weightedProduct{{a.A0, a.A0, 1, nil}, {a.A1, a.A1, -1, nil}}),
		f.productSum([]weightedProduct{{a.A0, a.A1, 2, nil}}),
	}
}

func (f field) assertEqual2(a, b Fp2) {
	for i := range limbCount {
		f.api.AssertIsEqual(a.A0[i], b.A0[i])
		f.api.AssertIsEqual(a.A1[i], b.A1[i])
	}
}

// assertNonzero2 is valid after the input's limbs have been bounded.
// Their sum is nonnegative and below the scalar field modulus.
func (f field) assertNonzero2(value Fp2) {
	f.assertNonzeroLimbSum(f.api.Add(f.sumLimbs(value.A0), f.sumLimbs(value.A1)), 2*limbCount)
}

// assertDistinct2 selects one limb of two canonical Fp2 values. Adding
// 2^limbBits to the selected difference puts it in [1, 2^(limbBits+1)-1].
// Its low bits are all zero exactly when the selected difference is zero.
func (f field) assertDistinct2(a, b Fp2) {
	const width = 2 * limbCount
	inputs := fp2Inputs(a, b)
	choices := f.hint(selectDifferentLimb, width, inputs...)
	var count frontend.Variable = 0
	var gap frontend.Variable = 1 << limbBits
	for i, selected := range choices {
		f.api.AssertIsBoolean(selected)
		count = f.api.Add(count, selected)
		difference := f.api.Sub(inputs[i], inputs[i+width])
		gap = f.api.Add(gap, f.api.Mul(selected, difference))
	}
	f.api.AssertIsEqual(count, 1)
	digits := f.api.ToBinary(gap, limbBits+1)
	var lowWeight frontend.Variable = 0
	for _, digit := range digits[:limbBits] {
		lowWeight = f.api.Add(lowWeight, digit)
	}
	f.api.ToBinary(f.api.Sub(lowWeight, 1), bits.Len(uint(limbBits-1)))
}

func selectDifferentLimb(_ *big.Int, in, out []*big.Int) error {
	const width = 2 * limbCount
	if len(in) != 2*width || len(out) != width {
		return errors.New("unexpected Fp2 limb selection hint shape")
	}
	for _, digit := range out {
		digit.SetUint64(0)
	}
	for i := range width {
		if in[i].Cmp(in[i+width]) != 0 {
			out[i].SetUint64(1)
			return nil
		}
	}
	return nil
}

func fp2Inputs(elements ...Fp2) []frontend.Variable {
	inputs := make([]frontend.Variable, 0, 2*limbCount*len(elements))
	for _, element := range elements {
		inputs = append(inputs, element.A0[:]...)
		inputs = append(inputs, element.A1[:]...)
	}
	return inputs
}

func (f field) slopeHint(h solver.Hint, elements ...Fp2) Fp2 {
	w := f.hint(h, 2*limbCount, fp2Inputs(elements...)...)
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
	if len(in) != 4*width || len(out) != width {
		return errors.New("unexpected BN254 addition slope hint shape")
	}
	leftX, rightX := fp2Words(in[:width]), fp2Words(in[width:2*width])
	leftY, rightY := fp2Words(in[2*width:3*width]), fp2Words(in[3*width:])
	rightX.Sub(&rightX, &leftX)
	rightY.Sub(&rightY, &leftY)
	assignFp2Words(out, fp2Quotient(rightY, rightX))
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
