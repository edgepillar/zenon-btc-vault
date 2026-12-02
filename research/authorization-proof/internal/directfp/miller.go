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

// MillerLine holds the two coefficients after evaluation at the G1 point.
type MillerLine struct{ C3, C4 Fp2 }

// FixedMillerLine holds the verifying key's line coefficients.
type FixedMillerLine struct{ R0, R1 [2]MillerCoefficient }

// FixedMillerLinePair is the product of two normalized lines with fixed
// coefficients. The powers of the G1 scales are supplied separately.
type FixedMillerLinePair struct {
	Coefficients [5][2]MillerCoefficient `gnark:"-"`
	Powers       MillerScalePowers
}

// MillerDigits selects the digit strategy for folded Miller reductions.
type MillerDigits uint8

const (
	MillerDefaultDigits MillerDigits = iota
	MillerSplitDigits
	MillerAdaptiveDigits
	MillerGroupedPairBounds
	MillerGroupedStepBounds
	MillerPackedNarrowDigits
	MillerPackedFiveByOneDigits
)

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
	f := field{api: api}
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

// checkMillerInputs retains explicit packing widths for linked inputs.
// Their producers constrain any required canonical representation.
func (f field) checkMillerInputs(linked bool, elements ...Limbs) {
	if !linked {
		assertCanonical(f.api, elements...)
		return
	}
	for _, element := range elements {
		f.rangeFoldedLimbs(element)
	}
}

// AssertMillerStep checks one accumulator transition for a pairing product.
// The caller supplies the lines from the fixed key or a constrained G2
// trajectory, shares the scales, and links the accumulator across steps.
// Accumulators represent the Miller product modulo Fp6*. Multiplying by
// a nonzero factor and dividing by its conjugate give the same class.
// The fixed coefficients are derived from nonzero normalized lines.
// A negative residue digit in the compact trace divides by the same
// nonzero residue input used at positive digits, up to Fp6 scaling.
// A linked accumulator is a bounded representative. The terminal checks
// require canonical representatives for the externally compared values.
func AssertMillerStep(api frontend.API, before, after Fp12, square bool, scales []MillerScale, lines []MillerLine,
	fixedLines []FixedMillerLine, fixedPairs []FixedMillerLinePair, shifted [][]MillerShiftedScale,
	residue *Fp12, middle []Fp12, lead []Fp2, axisScales []Fp2, linkedInputs, foldFixed, negativeResidue bool, digits MillerDigits) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	if len(scales) != len(fixedLines)+len(fixedPairs) || len(lines)+len(scales) == 0 ||
		(!foldFixed && len(scales) != len(shifted)) || (foldFixed && len(shifted) != 0) {
		return errors.New("Miller transition requires a scale per fixed pairing and at least one line")
	}
	if !square && (residue != nil || len(middle) != 0) {
		return errors.New("Miller transition without squaring cannot consume a square quotient or residue factor")
	}
	if negativeResidue && (!foldFixed || residue == nil) {
		return errors.New("a negative residue digit requires the folded residue input")
	}
	if len(fixedPairs) > 0 && len(fixedLines) > 0 {
		return errors.New("Miller transition requires a single fixed line shape")
	}
	if len(lead) > 1 || (len(lead) != 0 && (!foldFixed || !square)) ||
		(len(axisScales) != 0 && (len(lead) == 0 || len(fixedLines) != 1 || len(axisScales) != 2)) ||
		(len(lead) != 0 && len(fixedLines) != 0 && len(axisScales) != 2) {
		return errors.New("unsupported rescaled Miller transition")
	}
	if foldFixed {
		doubling := square && residue == nil && len(lines) == 1 && len(fixedLines) == 1
		paired := len(lines) == 2 && len(fixedPairs) == 1 && (residue != nil || !square)
		if !linkedInputs || widerScalarField(api.Compiler().Field()) || (!doubling && !paired) {
			return errors.New("unsupported folded fixed Miller line shape")
		}
	}
	f := field{api: api}
	if foldFixed {
		format := &millerFoldedFormat
		groupedSteps := digits == MillerGroupedStepBounds || digits == MillerPackedNarrowDigits || digits == MillerPackedFiveByOneDigits
		adaptive := digits == MillerAdaptiveDigits || digits == MillerGroupedPairBounds || groupedSteps
		if digits == MillerSplitDigits || adaptive {
			format = &millerSplitFormat
		}
		if digits == MillerPackedFiveByOneDigits {
			format = &millerFiveByOneFormat
		}
		f.compactFold = &foldedOperandCache{format: format, preferNarrow: adaptive}
		f.groupFoldedBounds = groupedSteps
		if digits == MillerPackedNarrowDigits {
			builder, ok := api.(*foldedLowBuilder)
			if !ok || builder.narrowOperands == 0 {
				return errors.New("packed Miller digits require a low-row builder with a quadratic product budget")
			}
			f.compactFold.narrowLimit = builder.narrowOperands
		}
	}
	for _, coefficient := range lead {
		f.checkMillerInputs(linkedInputs, coefficient.A0, coefficient.A1)
	}
	checkAccumulator := func(value Fp12) {
		for _, coefficient := range value.components() {
			f.checkMillerInputs(linkedInputs, coefficient.A0, coefficient.A1)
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
		f.checkMillerInputs(linkedInputs, scale.NegXOverY, scale.YInverse)
	}
	evaluated := make([]MillerLine, 0, len(lines)+len(fixedLines))
	for _, line := range lines {
		f.checkMillerInputs(linkedInputs, line.C3.A0, line.C3.A1, line.C4.A0, line.C4.A1)
		evaluated = append(evaluated, line)
	}
	mixedSquare := square && residue == nil && len(lines) == 1 && len(fixedLines) == 1
	if mixedSquare && foldFixed {
		if len(middle) != 0 {
			return errors.New("mixed Miller square directly binds its output")
		}
		checkAccumulator(after)
		pairField := f
		pairField.groupFoldedBounds = f.groupFoldedBounds || digits == MillerGroupedPairBounds
		factors := pairField.foldedMixedMillerFactors(scales[0], lines[0], fixedLines[0], lead, axisScales)
		f.assertTowerProductEquality(before.powers(), before.powers(), after.powers(), factors, true, true, false)
		return nil
	}
	evaluateLine := f.millerFixedMul
	if mixedSquare {
		evaluateLine = f.millerFixedWide
	}
	for i, line := range fixedLines {
		scale := scales[i]
		basis := shifted[i]
		if len(basis) != 2 {
			return errors.New("fixed Miller lines require two shifted scales")
		}
		if !linkedInputs {
			if err := AssertMillerShiftedScales(api, scale, MillerScalePowers{}, basis); err != nil {
				return err
			}
		}
		evaluated = append(evaluated, MillerLine{
			C3: Fp2{
				evaluateLine(scale.NegXOverY, basis[0], line.R0[0], false, linkedInputs),
				evaluateLine(scale.NegXOverY, basis[0], line.R0[1], false, linkedInputs),
			},
			C4: Fp2{
				evaluateLine(scale.YInverse, basis[1], line.R1[0], false, linkedInputs),
				evaluateLine(scale.YInverse, basis[1], line.R1[1], false, linkedInputs),
			},
		})
	}
	if mixedSquare {
		if len(middle) != 0 {
			return errors.New("mixed Miller square directly binds its output")
		}
		checkAccumulator(after)
		bounded, wide := f.pairLinePowers(evaluated[0], evaluated[1], true)
		f.assertMixedMillerSquare(before, after, bounded, wide)
		return nil
	}
	factors := make([][]towerTerm, 0, (len(evaluated)+1)/2+len(fixedPairs))
	for i := 0; i < len(evaluated); i += 2 {
		if len(lead) != 0 {
			factors = append(factors, f.rescaledMillerPair(lead[0], evaluated[i], evaluated[i+1]))
		} else if i+1 < len(evaluated) {
			bounded, last := f.pairLinePowers(evaluated[i], evaluated[i+1], false)
			factors = append(factors, append(bounded, last...))
		} else {
			factors = append(factors, evaluated[i].powers())
		}
	}
	wideFinal := false
	for i, pair := range fixedPairs {
		scale := scales[i]
		if foldFixed {
			x, y, xy := pair.Powers.XSquared, pair.Powers.YSquared, pair.Powers.XY
			f.checkMillerInputs(linkedInputs, x, y, xy)
			weights := [5]Limbs{y, scale.NegXOverY, x, scale.YInverse, xy}
			terms := make([]towerTerm, 0, 6)
			terms = append(terms, towerTerm{power: 0, value: Fp2{singleLimb(1), zero}})
			for power, coefficient := range pair.Coefficients {
				terms = append(terms, f.foldedMillerTerm(power, weights[power], coefficient))
			}
			factors = append(factors, terms)
			continue
		}
		basis := shifted[i]
		if len(basis) != 5 {
			return errors.New("fixed Miller line pairs require five shifted scales")
		}
		if !linkedInputs {
			if err := AssertMillerScalePowers(api, scale, pair.Powers); err != nil {
				return err
			}
			if err := AssertMillerShiftedScales(api, scale, pair.Powers, basis); err != nil {
				return err
			}
		}
		x, y, xy := pair.Powers.XSquared, pair.Powers.YSquared, pair.Powers.XY
		f.checkMillerInputs(linkedInputs, x, y, xy)
		weights := [5]Limbs{y, scale.NegXOverY, x, scale.YInverse, xy}
		order := [5]int{3, 0, 2, 1, 4}
		terms := make([]towerTerm, len(weights))
		evaluate := f.millerFixedMul
		// The last factor can stay wide when the transition compares
		// two products. Other factors can be used as divisors or inputs
		// to the ordinary bounded tower reductions.
		if i == len(fixedPairs)-1 && len(factors) > 0 && (!square || residue != nil || len(factors) > 1) {
			wideFinal = true
			evaluate = f.millerFixedWide
		}
		for power, coefficient := range pair.Coefficients {
			shifts := basis[order[power]]
			terms[power] = towerTerm{power: power, value: Fp2{
				evaluate(weights[power], shifts, coefficient[0], power == 0, linkedInputs),
				evaluate(weights[power], shifts, coefficient[1], false, linkedInputs),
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
			f.assertTowerProductEquality(before.powers(), before.powers(), after.powers(), divisor, true, !negativeResidue, false)
			return nil
		}
		if len(middle) != 1 {
			return errors.New("Miller transition requires the intermediate square quotient")
		}
		work = middle[0]
		for _, coefficient := range work.components() {
			f.rangeFoldedLimbs(coefficient.A0)
			f.rangeFoldedLimbs(coefficient.A1)
		}
		f.assertTowerProductEquality(before.powers(), before.powers(), work.powers(), divisor, true, !negativeResidue, false)
	}
	if len(factors) == 1 {
		f.convolveTower(work.powers(), factors[0], 6, false, after.powers(), true)
		return nil
	}
	for _, factor := range factors[:len(factors)-2] {
		work = fp12FromPowers(f.convolveTower(work.powers(), factor, 6, false, nil, true))
	}
	checkAccumulator(after)
	f.assertTowerProductEquality(work.powers(), factors[len(factors)-2], after.powers(), factors[len(factors)-1], false, true, wideFinal)
	return nil
}

// AssertMillerWindowProduct checks the multiplication of two already
// linked accumulators with one line from each pairing. The output is the
// product divided by the conjugate of the mixed line factor.
func AssertMillerWindowProduct(api frontend.API, left, right, after Fp12, scale MillerScale,
	line MillerLine, fixed FixedMillerLine, lead Fp2, axisScales [2]Fp2) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	if widerScalarField(api.Compiler().Field()) {
		return errors.New("Miller windows require the BN254 scalar field")
	}
	// The table multiplies distinct accumulator inputs. Eight-bit digits
	// keep the larger coefficient sums within the quadratic product budget.
	f := field{api: api, compactFold: &foldedOperandCache{format: &millerWindowFormat}}
	f.checkMillerInputs(true, lead.A0, lead.A1, scale.NegXOverY, scale.YInverse,
		line.C3.A0, line.C3.A1, line.C4.A0, line.C4.A1)
	for _, accumulator := range [...]Fp12{left, right, after} {
		for _, coefficient := range accumulator.components() {
			f.checkMillerInputs(true, coefficient.A0, coefficient.A1)
		}
	}
	factors := f.foldedMixedMillerFactors(scale, line, fixed, []Fp2{lead}, axisScales[:])
	f.assertTowerProductEquality(left.powers(), right.powers(), after.powers(), factors, false, true, false)
	return nil
}

func (f field) foldedMixedMillerFactors(scale MillerScale, line MillerLine, coefficients FixedMillerLine,
	lead, axisScales []Fp2) []towerTerm {
	fixed := []towerTerm{
		{power: 0, value: Fp2{singleLimb(1), zero}},
		f.foldedMillerTerm(1, scale.NegXOverY, coefficients.R0),
		f.foldedMillerTerm(3, scale.YInverse, coefficients.R1),
	}
	variable := line.powers()
	if len(lead) != 0 {
		variable[0].value = lead[0]
	}
	products := towerProducts(variable, fixed, 6, false, false)
	factors := append(f.reducePairedLineProducts(products, false), variable[1:]...)
	if len(lead) == 0 {
		return append(factors, fixed[1:]...)
	}
	for i, component := range [2][2]MillerCoefficient{coefficients.R0, coefficients.R1} {
		weight := axisScales[i]
		f.checkMillerInputs(true, weight.A0, weight.A1)
		factors = append(factors, f.foldedMillerAxisTerms(2*i+1, weight, component)...)
	}
	return factors
}

func (line MillerLine) powers() []towerTerm {
	one := Fp2{singleLimb(1), zero}
	return []towerTerm{{power: 0, value: one}, {power: 1, value: line.C3}, {power: 3, value: line.C4}}
}

// A pair of lines has support {0,1,2,3,4} modulo w^6 = 9+u.
// The coefficients at powers 1 and 3 are sums of two inputs. Keep
// those summands separate so the following equality can use them
// directly without allocating additional reduced residues. The factors
// stay internal to the Miller stages, which use 254-bit representatives.
func (f field) pairLinePowers(a, b MillerLine, wide bool) ([]towerTerm, []towerTerm) {
	coefficients := towerProducts(a.powers(), b.powers(), 6, false, false)
	products := f.reducePairedLineProducts(coefficients, wide)
	return []towerTerm{products[0], {power: 1, value: a.C3}, products[1], {power: 3, value: a.C4}, products[2]}, b.powers()[1:]
}

func (f field) reducePairedLineProducts(terms []towerCoefficient, wide bool) []towerTerm {
	reduce := func(terms []weightedProduct) Limbs {
		if wide {
			return f.reduceMillerWideProductSum(terms, 0, true)
		}
		return f.reduceProductSum(terms, nil, true)
	}
	product := func(i int) Fp2 {
		return Fp2{reduce(terms[i].real), reduce(terms[i].imaginary)}
	}
	return []towerTerm{{power: 0, value: product(0)}, {power: 2, value: product(2)}, {power: 4, value: product(4)}}
}
