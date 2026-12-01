package directfp

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

// MillerClass represents a nonzero BN254 Fp12 value modulo scaling by
// Fp6*. It denotes 1+Ratio*w in the finite chart and w in the other chart.
type MillerClass struct {
	Ratio    Fp6
	Infinity frontend.Variable
}

var fp2Zero = Fp2{zero, zero}

func init() { solver.RegisterHint(millerClassProductWitness) }

func ValueOfMillerClass(value bn254.E12) (MillerClass, error) {
	if value.IsZero() {
		return MillerClass{}, errors.New("zero has no Miller class")
	}
	if value.C0.IsZero() {
		return MillerClass{Ratio: Fp6{fp2Zero, fp2Zero, fp2Zero}, Infinity: 1}, nil
	}
	var ratio bn254.E12
	ratio.C1.Inverse(&value.C0).Mul(&ratio.C1, &value.C1)
	return MillerClass{Ratio: ValueOfFp12(ratio).C1, Infinity: 0}, nil
}

func (a Fp6) coefficients() [3]Fp2 { return [3]Fp2{a.B0, a.B1, a.B2} }

func (a Fp6) powers(shift int) []towerTerm {
	return []towerTerm{{shift, a.B0}, {shift + 1, a.B1}, {shift + 2, a.B2}}
}

func (f field) assertMillerClass(a MillerClass) {
	f.api.AssertIsBoolean(a.Infinity)
	var sum frontend.Variable = 0
	for _, coefficient := range a.Ratio.coefficients() {
		assertCanonical(f.api, coefficient.A0, coefficient.A1)
		for i := range limbCount {
			sum = f.api.Add(sum, coefficient.A0[i], coefficient.A1[i])
		}
	}
	// The nonnegative limbs sum to less than 2^69. An infinite class has
	// a unique encoding with an all-zero ratio.
	f.api.AssertIsEqual(f.api.Mul(a.Infinity, sum), 0)
}

func (f field) classNumerator(a MillerClass) Fp6 {
	numerator := a.Ratio
	numerator.B0.A0[0] = f.api.Add(numerator.B0.A0[0], a.Infinity)
	return numerator
}

func (f field) classDenominator(a MillerClass) Limbs {
	return Limbs{f.api.Sub(1, a.Infinity), 0, 0, 0}
}

// AssertMillerClassOf binds a class to a nonzero full-field representative.
func AssertMillerClassOf(api frontend.API, value Fp12, class MillerClass) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	f.assertCanonical12(value)
	f.assertNonzero12(value)
	f.assertMillerClass(class)
	coefficients := towerProducts(f.classNumerator(class).powers(0), value.C0.powers(0), 3, false)
	denominator := f.classDenominator(class)
	for i, coefficient := range value.C1.coefficients() {
		f.assertProductSum(append(coefficients[i].real, weightedProduct{denominator, coefficient.A0, -1}), zero)
		f.assertProductSum(append(coefficients[i].imaginary, weightedProduct{denominator, coefficient.A1, -1}), zero)
	}
	return nil
}

// assertMillerClassProduct checks projective equality with the product of
// (a0,b0) and (a1,b1). The denominator is a0*a1+v*b0*b1 and the
// numerator a0*b1+a1*b0. The field product is nonzero, so there is
// exactly one result chart satisfying the cross multiplication.
func (f field) assertMillerClassProduct(a, b, result MillerClass, square bool) {
	a0, a1 := f.classDenominator(a), f.classNumerator(a)
	b0, b1 := f.classDenominator(b), f.classNumerator(b)
	denTerms := towerProducts(a1.powers(1), b1.powers(0), 3, square)
	denTerms[0].real = append(denTerms[0].real, weightedProduct{a0, b0, 1})
	var coefficients [3]Fp2
	for i, terms := range denTerms {
		coefficients[i] = Fp2{f.productSum(terms.real), f.productSum(terms.imaginary)}
	}
	denominator := Fp6{coefficients[0], coefficients[1], coefficients[2]}
	r0, r1 := f.classDenominator(result), f.classNumerator(result)
	cross := towerProducts(r1.powers(0), denominator.powers(0), 3, false)
	leftScale := Limbs{f.api.Mul(r0[0], b0[0]), 0, 0, 0}
	rightScale := Limbs{f.api.Mul(r0[0], a0[0]), 0, 0, 0}
	left, right := a1.coefficients(), b1.coefficients()
	for i, terms := range cross {
		f.assertProductSum(append(terms.real, weightedProduct{left[i].A0, leftScale, -1}, weightedProduct{right[i].A0, rightScale, -1}), zero)
		f.assertProductSum(append(terms.imaginary, weightedProduct{left[i].A1, leftScale, -1}, weightedProduct{right[i].A1, rightScale, -1}), zero)
	}
}

const millerClassWidth = 1 + 6*limbCount

func millerClassInputs(a MillerClass) []frontend.Variable {
	inputs := make([]frontend.Variable, 0, millerClassWidth)
	inputs = append(inputs, a.Infinity)
	for _, coefficient := range a.Ratio.coefficients() {
		inputs = append(inputs, coefficient.A0[:]...)
		inputs = append(inputs, coefficient.A1[:]...)
	}
	return inputs
}

func (f field) millerClassProduct(a, b MillerClass, square bool) MillerClass {
	inputs := append(millerClassInputs(a), millerClassInputs(b)...)
	result := f.hint(millerClassProductWitness, millerClassWidth, inputs...)
	var coefficients [3]Fp2
	for i := range coefficients {
		start := 1 + 2*i*limbCount
		coefficients[i] = Fp2{Limbs(result[start : start+limbCount]), Limbs(result[start+limbCount : start+2*limbCount])}
	}
	c := MillerClass{Ratio: Fp6{coefficients[0], coefficients[1], coefficients[2]}, Infinity: result[0]}
	f.assertMillerClass(c)
	f.assertMillerClassProduct(a, b, c, square)
	return c
}

func millerClassProductWitness(_ *big.Int, input, output []*big.Int) error {
	if len(input) != 2*millerClassWidth || len(output) != millerClassWidth {
		return errors.New("unexpected Miller class product hint shape")
	}
	representative := func(in []*big.Int) bn254.E12 {
		var value bn254.E12
		if in[0].Sign() != 0 {
			value.C1.SetOne()
			return value
		}
		value.C0.SetOne()
		for i, coefficient := range []*bn254.E2{&value.C1.B0, &value.C1.B1, &value.C1.B2} {
			start := 1 + 2*i*limbCount
			coefficient.A0.SetBigInt(fromWords(in[start : start+limbCount]))
			coefficient.A1.SetBigInt(fromWords(in[start+limbCount : start+2*limbCount]))
		}
		return value
	}
	left, right := representative(input[:millerClassWidth]), representative(input[millerClassWidth:])
	product, err := ValueOfMillerClass(*left.Mul(&left, &right))
	if err != nil {
		return err
	}
	for i, value := range millerClassInputs(product) {
		switch limb := value.(type) {
		case int:
			output[i].SetInt64(int64(limb))
		case *big.Int:
			output[i].Set(limb)
		default:
			return errors.New("unexpected native Miller class limb")
		}
	}
	return nil
}

// AssertMillerClassStep checks the same signed Miller transition in
// Fp12*/Fp6*. The caller links residue and intermediate classes across
// stages. Linked inputs reuse the canonical constraints of their producers,
// with explicit widths retained for the Boolean witness.
func AssertMillerClassStep(api frontend.API, before, after MillerClass, square bool, scales []MillerScale,
	lines []MillerLine, residue *MillerClass, linkedInputs bool) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	if len(scales) == 0 || (len(lines) != len(scales) && len(lines) != 2*len(scales)) {
		return errors.New("Miller class transition requires one or two lines per scale")
	}
	linesPerPair := len(lines) / len(scales)
	f := field{api}
	checkInput := func(elements ...Limbs) {
		if !linkedInputs {
			assertCanonical(api, elements...)
			return
		}
		for _, element := range elements {
			rangeLimbs(api, element)
		}
	}
	checkClass := func(class MillerClass) {
		if !linkedInputs {
			f.assertMillerClass(class)
			return
		}
		api.AssertIsBoolean(class.Infinity)
		for _, coefficient := range class.Ratio.coefficients() {
			checkInput(coefficient.A0, coefficient.A1)
		}
	}
	checkClass(before)
	f.assertMillerClass(after)
	work := before
	if square {
		work = f.millerClassProduct(work, work, true)
	}
	if residue != nil {
		checkClass(*residue)
		work = f.millerClassProduct(work, *residue, false)
	}
	for i, scale := range scales {
		checkInput(scale.NegXOverY, scale.YInverse)
		for j, line := range lines[i*linesPerPair : (i+1)*linesPerPair] {
			checkInput(line.R0.A0, line.R0.A1, line.R1.A0, line.R1.A1)
			lineClass := MillerClass{Ratio: Fp6{
				f.mul2ByBase(line.R0, scale.NegXOverY),
				f.mul2ByBase(line.R1, scale.YInverse),
				fp2Zero,
			}, Infinity: 0}
			if i == len(scales)-1 && j == linesPerPair-1 {
				f.assertMillerClassProduct(work, lineClass, after, false)
			} else {
				work = f.millerClassProduct(work, lineClass, false)
			}
		}
	}
	return nil
}
