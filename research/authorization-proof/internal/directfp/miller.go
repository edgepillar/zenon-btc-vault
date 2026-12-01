package directfp

import (
	"errors"

	"github.com/consensys/gnark/frontend"
)

// MillerScale is the pair (-X/Y, 1/Y) used to evaluate a fixed G2 line
// at a finite G1 point.
type MillerScale struct{ NegXOverY, YInverse Limbs }

// MillerScalePowers holds the products of the two normalized line scales.
type MillerScalePowers struct{ XSquared, YSquared, XY Limbs }

// MillerLine holds the two precomputed coefficients of a normalized line.
type MillerLine struct{ R0, R1 Fp2 }

// FixedMillerLine holds short ratios for the verifying key's line coefficients.
type FixedMillerLine struct{ R0, R1 [2]FixedMultiplier }

// FixedMillerLinePair is the product of two normalized lines with fixed
// coefficients. The powers of the G1 scales are supplied separately.
type FixedMillerLinePair struct {
	Coefficients [5][2]FixedMultiplier
	Powers       MillerScalePowers
}

// AssertMillerNormalization links the scale to X and Y. The inverse
// constraint also requires a nonzero Y.
func AssertMillerNormalization(api frontend.API, x, y Limbs, scale MillerScale) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	assertCanonical(api, x, y, scale.NegXOverY, scale.YInverse)
	if err := assertMulCanonical(api, y, scale.YInverse, singleLimb(1)); err != nil {
		return err
	}
	f := field{api}
	return assertMulCanonical(api, y, scale.NegXOverY, f.sub(zero, x))
}

// AssertMillerScalePowers binds the reusable powers to the checked scales.
func AssertMillerScalePowers(api frontend.API, scale MillerScale, powers MillerScalePowers) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	x, y := scale.NegXOverY, scale.YInverse
	assertCanonical(api, x, y, powers.XSquared, powers.YSquared, powers.XY)
	for _, equation := range [3][3]Limbs{{x, x, powers.XSquared}, {y, y, powers.YSquared}, {x, y, powers.XY}} {
		if err := assertMulCanonical(api, equation[0], equation[1], equation[2]); err != nil {
			return err
		}
	}
	return nil
}

// AssertMillerStep checks one accumulator transition for a pairing product.
// The caller supplies the lines from the fixed key or a constrained G2
// trajectory, shares the scales, and links the accumulator across steps.
// Accumulators represent the Miller product modulo Fp6*. Multiplying by
// a nonzero factor and dividing by its conjugate give the same class.
// The fixed coefficients are derived from nonzero normalized lines.
// The caller links a residue factor to the checked inverse/root pair.
// A linked accumulator is a bounded representative. The terminal checks
// require canonical representatives for the externally compared values.
func AssertMillerStep(api frontend.API, before, after Fp12, square bool, scales []MillerScale, lines []MillerLine,
	fixedLines []FixedMillerLine, fixedPairs []FixedMillerLinePair, residue *Fp12, middle []Fp12, linkedInputs bool) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	if len(scales) == 0 || len(fixedLines)+len(fixedPairs) > len(scales) {
		return errors.New("Miller transition requires a scale per pairing")
	}
	if !square && (residue != nil || len(middle) != 0) {
		return errors.New("Miller transition without squaring cannot consume a square quotient or residue factor")
	}
	ordinary := len(scales) - len(fixedLines) - len(fixedPairs)
	if (len(fixedPairs) > 0 && (len(fixedLines) > 0 || len(lines) != 2*ordinary)) ||
		(len(fixedPairs) == 0 && len(lines) != ordinary && (len(fixedLines) > 0 || len(lines) != 2*ordinary)) {
		return errors.New("Miller transition requires one or two lines per scale")
	}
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
	checkAccumulator := func(value Fp12) {
		for _, coefficient := range value.components() {
			checkInput(coefficient.A0, coefficient.A1)
		}
	}
	checkAccumulator(before)
	if residue != nil {
		checkAccumulator(*residue)
		if !linkedInputs {
			f.assertNonzero12(*residue)
		}
	}
	for _, scale := range scales {
		checkInput(scale.NegXOverY, scale.YInverse)
	}
	evaluated := make([]evaluatedMillerLine, 0, len(lines)+len(fixedLines))
	for i, scale := range scales[:ordinary] {
		linesPerPair := len(lines) / ordinary
		for _, line := range lines[i*linesPerPair : (i+1)*linesPerPair] {
			checkInput(line.R0.A0, line.R0.A1, line.R1.A0, line.R1.A1)
			evaluated = append(evaluated, evaluatedMillerLine{
				c3: f.mul2ByBase(line.R0, scale.NegXOverY),
				c4: f.mul2ByBase(line.R1, scale.YInverse),
			})
		}
	}
	for i, line := range fixedLines {
		scale := scales[ordinary+i]
		evaluated = append(evaluated, evaluatedMillerLine{
			c3: Fp2{f.mulFixed(scale.NegXOverY, line.R0[0], false), f.mulFixed(scale.NegXOverY, line.R0[1], false)},
			c4: Fp2{f.mulFixed(scale.YInverse, line.R1[0], false), f.mulFixed(scale.YInverse, line.R1[1], false)},
		})
	}
	factors := make([][]towerTerm, 0, (len(evaluated)+1)/2+len(fixedPairs))
	for i := 0; i < len(evaluated); i += 2 {
		if i+1 < len(evaluated) {
			factors = append(factors, f.pairLinePowers(evaluated[i], evaluated[i+1]))
		} else {
			factors = append(factors, evaluated[i].powers())
		}
	}
	for i, pair := range fixedPairs {
		scale := scales[ordinary+i]
		if !linkedInputs {
			if err := AssertMillerScalePowers(api, scale, pair.Powers); err != nil {
				return err
			}
		}
		x, y, xy := pair.Powers.XSquared, pair.Powers.YSquared, pair.Powers.XY
		checkInput(x, y, xy)
		weights := [5]Limbs{y, scale.NegXOverY, x, scale.YInverse, xy}
		terms := make([]towerTerm, len(weights))
		for power, coefficient := range pair.Coefficients {
			terms[power] = towerTerm{power, Fp2{
				f.mulFixed(weights[power], coefficient[0], power == 0),
				f.mulFixed(weights[power], coefficient[1], false),
			}}
		}
		factors = append(factors, terms)
	}
	work := before
	if square {
		var divisor []towerTerm
		if residue != nil {
			divisor = residue.powers()
		} else {
			divisor, factors = factors[0], factors[1:]
		}
		if len(factors) == 0 {
			if len(middle) != 0 {
				return errors.New("Miller transition already binds the square quotient to its output")
			}
			checkAccumulator(after)
			f.assertTowerProductEquality(before.powers(), before.powers(), after.powers(), divisor, true, true)
			return nil
		}
		if len(middle) != 1 {
			return errors.New("Miller transition requires the intermediate square quotient")
		}
		work = middle[0]
		for _, coefficient := range work.components() {
			rangeLimbs(api, coefficient.A0)
			rangeLimbs(api, coefficient.A1)
		}
		f.assertTowerProductEquality(before.powers(), before.powers(), work.powers(), divisor, true, true)
	}
	if len(factors) == 1 {
		f.convolveTower(work.powers(), factors[0], 6, false, after.powers(), true)
		return nil
	}
	for _, factor := range factors[:len(factors)-2] {
		work = fp12FromPowers(f.convolveTower(work.powers(), factor, 6, false, nil, true))
	}
	checkAccumulator(after)
	f.assertTowerProductEquality(work.powers(), factors[len(factors)-2], after.powers(), factors[len(factors)-1], false, true)
	return nil
}

type evaluatedMillerLine struct{ c3, c4 Fp2 }

func (line evaluatedMillerLine) powers() []towerTerm {
	one := Fp2{singleLimb(1), zero}
	return []towerTerm{{0, one}, {1, line.c3}, {3, line.c4}}
}

// A pair of lines has support {0,1,2,3,4} modulo w^6 = 9+u.
// Reducing the short product first avoids two dense accumulator updates.
func (f field) pairLinePowers(a, b evaluatedMillerLine) []towerTerm {
	terms := towerProducts(a.powers(), b.powers(), 6, false, false)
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
