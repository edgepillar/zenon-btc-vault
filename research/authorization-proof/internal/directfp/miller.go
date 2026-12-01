package directfp

import (
	"errors"

	"github.com/consensys/gnark/frontend"
)

// MillerScale is the pair (-X/Y, 1/Y) used to evaluate a fixed G2 line
// at a finite G1 point.
type MillerScale struct{ NegXOverY, YInverse Limbs }

// MillerLine holds the two precomputed coefficients of a normalized line.
type MillerLine struct{ R0, R1 Fp2 }

// AssertMillerNormalization links the scale to X and Y. The inverse
// constraint also requires a nonzero Y.
func AssertMillerNormalization(api frontend.API, x, y Limbs, scale MillerScale) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	assertCanonical(api, x, y, scale.NegXOverY, scale.YInverse)
	if err := assertMulCanonical(api, y, scale.YInverse, Limbs{1, 0, 0, 0}); err != nil {
		return err
	}
	f := field{api}
	return assertMulCanonical(api, y, scale.NegXOverY, f.sub(zero, x))
}

// AssertMillerStep checks one accumulator transition for a pairing product.
// The caller supplies the lines from the fixed key or a constrained G2
// trajectory, shares the scales, and links the accumulator across steps.
// The fixed loop schedule selects squaring and one or two lines per pair.
// Linked inputs must be constrained as canonical at their producer or
// supplied as canonical constants from the verifier key.
func AssertMillerStep(api frontend.API, before, after Fp12, square bool, scales []MillerScale, lines []MillerLine,
	residue *Fp12, linkedInputs bool) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	if len(scales) == 0 || (len(lines) != len(scales) && len(lines) != 2*len(scales)) {
		return errors.New("Miller transition requires one or two lines per scale")
	}
	linesPerPair := len(lines) / len(scales)
	f := field{api}
	checkInput := func(elements ...Limbs) {
		if !linkedInputs {
			assertCanonical(api, elements...)
			return
		}
		// Keep explicit limb widths for packing the shared coordinates.
		for _, element := range elements {
			rangeLimbs(api, element)
		}
	}
	for _, coefficient := range before.components() {
		checkInput(coefficient.A0, coefficient.A1)
	}
	work := before
	if square {
		work = f.square12(before)
	}
	if residue != nil {
		for _, coefficient := range residue.components() {
			checkInput(coefficient.A0, coefficient.A1)
		}
		work = fp12FromPowers(f.convolveTower(work.powers(), residue.powers(), 6, false, nil, true))
	}
	evaluated := make([]evaluatedMillerLine, 0, len(lines))
	for i, scale := range scales {
		checkInput(scale.NegXOverY, scale.YInverse)
		for _, line := range lines[i*linesPerPair : (i+1)*linesPerPair] {
			checkInput(line.R0.A0, line.R0.A1, line.R1.A0, line.R1.A1)
			evaluated = append(evaluated, evaluatedMillerLine{
				c3: f.mul2ByBase(line.R0, scale.NegXOverY),
				c4: f.mul2ByBase(line.R1, scale.YInverse),
			})
		}
	}
	for i := 0; i < len(evaluated); i += 2 {
		var factors []towerTerm
		if i+1 < len(evaluated) {
			factors = f.pairLinePowers(evaluated[i], evaluated[i+1])
		} else {
			factors = evaluated[i].powers()
		}
		if i+2 >= len(evaluated) {
			f.convolveTower(work.powers(), factors, 6, false, after.powers(), true)
		} else {
			work = fp12FromPowers(f.convolveTower(work.powers(), factors, 6, false, nil, true))
		}
	}
	return nil
}

func (f field) square12(a Fp12) Fp12 {
	terms := a.powers()
	return fp12FromPowers(f.convolveTower(terms, terms, 6, true, nil, true))
}

type evaluatedMillerLine struct{ c3, c4 Fp2 }

func (line evaluatedMillerLine) powers() []towerTerm {
	one := Fp2{Limbs{1, 0, 0, 0}, zero}
	return []towerTerm{{0, one}, {1, line.c3}, {3, line.c4}}
}

// A pair of lines has support {0,1,2,3,4} modulo w^6 = 9+u.
// Reducing the short product first avoids two dense accumulator updates.
func (f field) pairLinePowers(a, b evaluatedMillerLine) []towerTerm {
	terms := towerProducts(a.powers(), b.powers(), 6, false)
	product := func(i int) Fp2 {
		return Fp2{f.productSum(terms[i].real), f.productSum(terms[i].imaginary)}
	}
	return []towerTerm{
		{0, product(0)},
		{1, f.add2(a.c3, b.c3)},
		{2, product(2)},
		{3, f.add2(a.c4, b.c4)},
		{4, product(4)},
	}
}

func (f field) mul2ByBase(a Fp2, b Limbs) Fp2 {
	return Fp2{f.mul(a.A0, b), f.mul(a.A1, b)}
}
