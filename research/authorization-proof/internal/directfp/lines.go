package directfp

import "github.com/consensys/gnark/frontend"

// AssertMillerG2Scaling binds both ends of the Miller trajectory to the
// original twist. With s = -X_G1/Y_G1, the isomorphism (x,y) ->
// (s^2*x, s^3*y) scales every slope by s. The same scale binds C4
// to the intercept on the image curve through s^3*Y_G1.
func AssertMillerG2Scaling(api frontend.API, s, y, interceptScale Limbs, points, scaled [2]G2Point) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	assertCanonical(api, s, y, interceptScale)
	f.assertNonzeroLimbSum(f.sumLimbs(s), limbCount)
	f.assertNonzeroLimbSum(f.sumLimbs(y), limbCount)
	xScale := f.mul(s, s)
	yScale := f.mul(xScale, s)
	if err := assertMulCanonical(api, yScale, y, interceptScale); err != nil {
		return err
	}
	for i, point := range points {
		f.assertCanonicalG2(point)
		for _, multiplication := range [4]struct{ value, scale, result Limbs }{
			{point.X.A0, xScale, scaled[i].X.A0}, {point.X.A1, xScale, scaled[i].X.A1},
			{point.Y.A0, yScale, scaled[i].Y.A0}, {point.Y.A1, yScale, scaled[i].Y.A1},
		} {
			f.assertProductSum([]weightedProduct{{multiplication.value, multiplication.scale, 1}}, multiplication.result)
		}
	}
	return nil
}

// AssertG2DoubleLine checks a doubling on the scaled twist. The evaluated
// C3 coefficient is the slope on that curve. In a linked step, the
// scaling stage or the preceding line step constrains the inputs.
func AssertG2DoubleLine(api frontend.API, before, after G2Point, line MillerLine, interceptScale Limbs, linked bool) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	f.checkMillerInputs(linked, interceptScale, before.X.A0, before.X.A1, before.Y.A0, before.Y.A1)
	assertCanonical(api, line.C3.A0, line.C3.A1)
	f.assertDoubleSlopeG2(before, line.C3)
	f.assertG2LineStep(before, before.X, after, line, interceptScale)
	return nil
}

// AssertG2DoubleAddLines checks P+(P+Q) and the two slopes on the scaled twist.
// The caller selects Q or -Q according to the fixed Miller loop digit.
func AssertG2DoubleAddLines(api frontend.API, before, addend, after G2Point, lines [2]MillerLine, interceptScale Limbs, linked bool) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	first, second := lines[0].C3, lines[1].C3
	f.checkMillerInputs(linked, interceptScale, before.X.A0, before.X.A1, before.Y.A0, before.Y.A1,
		addend.X.A0, addend.X.A1, addend.Y.A0, addend.Y.A1)
	assertCanonical(api, first.A0, first.A1, second.A0, second.A1)
	f.assertAddSlopeG2(before, addend, first)
	xTerms := g2SlopeX(before.X, addend.X, first)
	x3 := Fp2{f.productSum(xTerms[0]), f.productSum(xTerms[1])}
	f.assertDoubleAddSecondSlope(before, x3, first, second)
	f.assertMillerIntercept(before, lines[0], interceptScale)
	f.assertG2LineStep(before, x3, after, lines[1], interceptScale)
	return nil
}

// The second slope satisfies (first + second)*(x3 - x1) = -2*y1.
func (f field) assertDoubleAddSecondSlope(before G2Point, x3, first, second Fp2) {
	f.assertDistinct2(before.X, x3)
	firstTerms := g2SlopeTimesXDifference(first, before.X, x3)
	secondTerms := g2SlopeTimesXDifference(second, before.X, x3)
	one := singleLimb(1)
	for i, y := range [2]Limbs{before.Y.A0, before.Y.A1} {
		terms := append(firstTerms[i], secondTerms[i]...)
		f.assertProductSum(append(terms, weightedProduct{y, one, 2}), zero)
	}
}

// AssertG2FrobeniusLines checks the last two additions on the scaled twist.
// The rescaling is over Fp, so it commutes with the Frobenius maps.
// Lines follow the native table convention: the second addition is at 0.
func AssertG2FrobeniusLines(api frontend.API, base, before, after G2Point, lines [2]MillerLine, interceptScale Limbs, linked bool) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	first, second := lines[1].C3, lines[0].C3
	f.checkMillerInputs(linked, interceptScale, base.X.A0, base.X.A1, base.Y.A0, base.Y.A1,
		before.X.A0, before.X.A1, before.Y.A0, before.Y.A1)
	assertCanonical(api, first.A0, first.A1, second.A0, second.A1)
	psi := f.frobeniusG2()
	firstAddend := psi(base)
	secondAddend := f.negG2(psi(firstAddend))
	f.assertAddSlopeG2(before, firstAddend, first)
	middle := f.applyG2Slope(before, firstAddend.X, first)
	f.assertAddSlopeG2(middle, secondAddend, second)
	f.assertMillerIntercept(before, lines[1], interceptScale)
	f.assertG2LineStep(middle, secondAddend.X, after, lines[0], interceptScale)
	return nil
}

func (f field) assertG2LineStep(before G2Point, otherX Fp2, after G2Point, line MillerLine, interceptScale Limbs) {
	slope := line.C3
	f.assertMillerIntercept(before, line, interceptScale)
	xTerms := g2SlopeX(before.X, otherX, slope)
	f.assertProductSum(xTerms[0], after.X.A0)
	f.assertProductSum(xTerms[1], after.X.A1)
	// Use y' = interceptScale*C4 - slope*x' on the image curve.
	f.assertProductSum([]weightedProduct{
		{line.C4.A0, interceptScale, 1}, {slope.A0, after.X.A0, -1}, {slope.A1, after.X.A1, 1},
	}, after.Y.A0)
	f.assertProductSum([]weightedProduct{
		{line.C4.A1, interceptScale, 1}, {slope.A0, after.X.A1, -1}, {slope.A1, after.X.A0, -1},
	}, after.Y.A1)
}

func (f field) assertMillerIntercept(point G2Point, line MillerLine, interceptScale Limbs) {
	slope := line.C3
	assertCanonical(f.api, line.C4.A0, line.C4.A1)
	one := singleLimb(1)
	f.reduceProductSum([]weightedProduct{
		{slope.A0, point.X.A0, 1}, {slope.A1, point.X.A1, -1}, {point.Y.A0, one, -1}, {line.C4.A0, interceptScale, -1},
	}, &zero, false)
	f.reduceProductSum([]weightedProduct{
		{slope.A0, point.X.A1, 1}, {slope.A1, point.X.A0, 1}, {point.Y.A1, one, -1}, {line.C4.A1, interceptScale, -1},
	}, &zero, false)
}
