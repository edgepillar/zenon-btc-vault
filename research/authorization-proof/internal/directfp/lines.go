package directfp

import "github.com/consensys/gnark/frontend"

// AssertG2DoubleLine checks one doubling and its normalized Miller line.
func AssertG2DoubleLine(api frontend.API, before, after G2Point, line MillerLine, evaluation MillerEvaluation) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	assertCanonical(api, evaluation.NegXOverY, evaluation.Y)
	f.assertCanonicalG2(before)
	slope := f.doubleSlopeG2(before)
	f.assertG2LineStep(before, before.X, slope, after, line, evaluation)
	return nil
}

// AssertG2DoubleAddLines checks P+(P+Q) and the two normalized lines.
// The caller selects Q or -Q according to the fixed Miller loop digit.
func AssertG2DoubleAddLines(api frontend.API, before, addend, after G2Point, lines [2]MillerLine, evaluation MillerEvaluation) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	assertCanonical(api, evaluation.NegXOverY, evaluation.Y)
	f.assertCanonicalG2(before)
	f.assertCanonicalG2(addend)
	first := f.addSlopeG2(before, addend)
	xTerms := g2SlopeX(before.X, addend.X, first)
	x3 := Fp2{f.productSum(xTerms[0]), f.productSum(xTerms[1])}
	second := f.doubleAddSecondSlope(before, x3, first)
	f.assertMillerLine(before, first, lines[0], evaluation)
	f.assertG2LineStep(before, x3, second, after, lines[1], evaluation)
	return nil
}

// The second slope satisfies (first + second)*(x3 - x1) = -2*y1.
func (f field) doubleAddSecondSlope(before G2Point, x3, first Fp2) Fp2 {
	den := f.sub2(x3, before.X)
	f.assertNonzero2(den)
	second := f.slopeHint(g2DoubleAddSecondSlopeWitness, first, before.Y, den)
	one := singleLimb(1)
	f.assertProductSum([]weightedProduct{
		{first.A0, den.A0, 1}, {first.A1, den.A1, -1},
		{second.A0, den.A0, 1}, {second.A1, den.A1, -1},
		{before.Y.A0, one, 2},
	}, zero)
	f.assertProductSum([]weightedProduct{
		{first.A0, den.A1, 1}, {first.A1, den.A0, 1},
		{second.A0, den.A1, 1}, {second.A1, den.A0, 1},
		{before.Y.A1, one, 2},
	}, zero)
	return second
}

// AssertG2FrobeniusLines checks the last two additions in the BN254 loop.
// Lines follow the native table convention: the second addition is at 0.
func AssertG2FrobeniusLines(api frontend.API, base, before, after G2Point, lines [2]MillerLine, evaluation MillerEvaluation) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	assertCanonical(api, evaluation.NegXOverY, evaluation.Y)
	f.assertCanonicalG2(base)
	f.assertCanonicalG2(before)
	psi := f.frobeniusG2()
	firstAddend := psi(base)
	secondAddend := f.negG2(psi(firstAddend))
	first := f.addSlopeG2(before, firstAddend)
	middle := f.applyG2Slope(before, firstAddend.X, first)
	second := f.addSlopeG2(middle, secondAddend)
	f.assertMillerLine(before, first, lines[1], evaluation)
	f.assertG2LineStep(middle, secondAddend.X, second, after, lines[0], evaluation)
	return nil
}

func (f field) assertG2LineStep(before G2Point, otherX, slope Fp2, after G2Point, line MillerLine, evaluation MillerEvaluation) {
	f.assertMillerLine(before, slope, line, evaluation)
	xTerms := g2SlopeX(before.X, otherX, slope)
	f.assertProductSum(xTerms[0], after.X.A0)
	f.assertProductSum(xTerms[1], after.X.A1)
	// The checked line intercept is Y*C4. Reuse it in
	// y' = Y*C4 - slope*x' to avoid repeating slope*x - y.
	f.assertProductSum([]weightedProduct{
		{line.C4.A0, evaluation.Y, 1}, {slope.A0, after.X.A0, -1}, {slope.A1, after.X.A1, 1},
	}, after.Y.A0)
	f.assertProductSum([]weightedProduct{
		{line.C4.A1, evaluation.Y, 1}, {slope.A0, after.X.A1, -1}, {slope.A1, after.X.A0, -1},
	}, after.Y.A1)
}

func (f field) assertMillerLine(point G2Point, slope Fp2, want MillerLine, evaluation MillerEvaluation) {
	f.assertProductSum([]weightedProduct{{slope.A0, evaluation.NegXOverY, 1}}, want.C3.A0)
	f.assertProductSum([]weightedProduct{{slope.A1, evaluation.NegXOverY, 1}}, want.C3.A1)
	assertCanonical(f.api, want.C4.A0, want.C4.A1)
	// Bind Y*C4 directly to the G2 line intercept. This leaves one
	// reduction per coefficient and avoids representing the intercept.
	one := singleLimb(1)
	f.reduceProductSum([]weightedProduct{
		{slope.A0, point.X.A0, 1}, {slope.A1, point.X.A1, -1}, {point.Y.A0, one, -1}, {want.C4.A0, evaluation.Y, -1},
	}, &zero, false)
	f.reduceProductSum([]weightedProduct{
		{slope.A0, point.X.A1, 1}, {slope.A1, point.X.A0, 1}, {point.Y.A1, one, -1}, {want.C4.A1, evaluation.Y, -1},
	}, &zero, false)
}
