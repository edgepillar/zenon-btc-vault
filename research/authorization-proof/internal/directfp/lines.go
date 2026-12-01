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
	f := field{api: api}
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
			f.assertProductSum([]weightedProduct{{multiplication.value, multiplication.scale, 1, nil}}, multiplication.result)
		}
	}
	return nil
}

// AssertG2DoubleLine checks a doubling on the scaled twist. The evaluated
// C3 coefficient is the slope on that curve. Linked loop steps also
// require a finite twist anchor and the validated Miller trajectory.
func AssertG2DoubleLine(api frontend.API, before, after G2Point, line MillerLine, interceptScale Limbs, linked bool) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api: api}
	f.checkMillerInputs(linked, interceptScale, before.X.A0, before.X.A1, before.Y.A0, before.Y.A1)
	f.checkMillerInputs(linked, line.C3.A0, line.C3.A1)
	f.assertDoubleSlopeG2(before, line.C3, !linked)
	f.assertG2LineStep(before, before.X, after, line, interceptScale)
	return nil
}

// AssertG2DoubleAddLines checks P+(P+Q) and the two slopes on the scaled twist.
// The caller selects Q or -Q according to the fixed Miller loop digit.
func AssertG2DoubleAddLines(api frontend.API, before, addend, after G2Point, lines [2]MillerLine, interceptScale Limbs, linked bool) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api: api}
	first, second := lines[0].C3, lines[1].C3
	f.checkMillerInputs(linked, interceptScale, before.X.A0, before.X.A1, before.Y.A0, before.Y.A1,
		addend.X.A0, addend.X.A1, addend.Y.A0, addend.Y.A1)
	f.checkMillerInputs(linked, first.A0, first.A1, second.A0, second.A1)
	f.assertAddSlopeG2(before, addend, first, !linked)
	xTerms := g2SlopeX(before.X, addend.X, first)
	x3 := Fp2{f.reduceProductSum(xTerms[0], nil, linked), f.reduceProductSum(xTerms[1], nil, linked)}
	f.assertDoubleAddSecondSlope(before, x3, first, second, !linked)
	f.assertMillerIntercept(before, lines[0], interceptScale)
	f.assertG2LineStep(before, x3, after, lines[1], interceptScale)
	return nil
}

// AssertG2DoubleThenAddLines checks a doubling followed by a double-add.
// The double-add uses the intermediate Y only linearly. Substitute
// interceptScale*C4 - slope*X for Y in those equations so that the
// intermediate Y and its modular reduction need no witness coordinates.
func AssertG2DoubleThenAddLines(api frontend.API, before, addend, after G2Point, lines [3]MillerLine, interceptScale Limbs, linked bool) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api: api}
	f.checkMillerInputs(linked, interceptScale, before.X.A0, before.X.A1, before.Y.A0, before.Y.A1,
		addend.X.A0, addend.X.A1, addend.Y.A0, addend.Y.A1)
	doubling, first, second := lines[0].C3, lines[1].C3, lines[2].C3
	f.checkMillerInputs(linked, doubling.A0, doubling.A1, first.A0, first.A1, second.A0, second.A1)
	f.assertDoubleSlopeG2(before, doubling, !linked)
	f.assertMillerIntercept(before, lines[0], interceptScale)
	xTerms := g2SlopeX(before.X, before.X, doubling)
	middleX := Fp2{f.reduceProductSum(xTerms[0], nil, linked), f.reduceProductSum(xTerms[1], nil, linked)}
	middleY := g2LineY(middleX, lines[0], interceptScale)

	if !linked {
		f.assertDistinct2(middleX, addend.X)
	}
	slopeTerms := g2SlopeTimesXDifference(first, middleX, addend.X)
	one := singleLimb(1)
	for i, y := range [2]Limbs{addend.Y.A0, addend.Y.A1} {
		terms := append(slopeTerms[i], middleY[i]...)
		f.reduceProductSum(append(terms, weightedProduct{y, one, -1, nil}), &zero, true)
	}
	xTerms = g2SlopeX(middleX, addend.X, first)
	x3 := Fp2{f.reduceProductSum(xTerms[0], nil, linked), f.reduceProductSum(xTerms[1], nil, linked)}
	if !linked {
		f.assertDistinct2(middleX, x3)
	}
	firstTerms := g2SlopeTimesXDifference(first, middleX, x3)
	secondTerms := g2SlopeTimesXDifference(second, middleX, x3)
	for i := range middleY {
		terms := append(firstTerms[i], secondTerms[i]...)
		for _, term := range middleY[i] {
			term.weight *= 2
			terms = append(terms, term)
		}
		f.reduceProductSum(terms, &zero, true)
	}
	for _, line := range lines[1:] {
		rangeLimbs(api, line.C4.A0)
		rangeLimbs(api, line.C4.A1)
		// X*slope - interceptScale*C4 must agree with the Y from
		// the doubling. g2LineY uses the opposite sign.
		terms := g2LineY(middleX, line, interceptScale)
		for i := range terms {
			f.reduceProductSum(append(terms[i], middleY[i]...), &zero, true)
		}
	}
	f.assertG2LineOutput(middleX, x3, after, lines[2], interceptScale)
	return nil
}

// The second slope satisfies (first + second)*(x3 - x1) = -2*y1.
func (f field) assertDoubleAddSecondSlope(before G2Point, x3, first, second Fp2, checkDenominator bool) {
	if checkDenominator {
		f.assertDistinct2(before.X, x3)
	}
	firstTerms := g2SlopeTimesXDifference(first, before.X, x3)
	secondTerms := g2SlopeTimesXDifference(second, before.X, x3)
	one := singleLimb(1)
	for i, y := range [2]Limbs{before.Y.A0, before.Y.A1} {
		terms := append(firstTerms[i], secondTerms[i]...)
		f.assertProductSum(append(terms, weightedProduct{y, one, 2, nil}), zero)
	}
}

// AssertG2FrobeniusLines checks the lines through the last two additions.
// The rescaling is over Fp, so it commutes with the Frobenius maps.
// Lines follow the native table convention: the second addition is at 0.
func AssertG2FrobeniusLines(api frontend.API, base, before G2Point, lines [2]MillerLine, interceptScale Limbs, linked bool) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api: api}
	first, second := lines[1].C3, lines[0].C3
	f.checkMillerInputs(linked, interceptScale, base.X.A0, base.X.A1, base.Y.A0, base.Y.A1,
		before.X.A0, before.X.A1, before.Y.A0, before.Y.A1)
	f.checkMillerInputs(linked, first.A0, first.A1, second.A0, second.A1)
	psi := f.frobeniusG2()
	firstAddend := psi(base)
	secondAddend := f.negG2(psi(firstAddend))
	f.assertAddSlopeG2(before, firstAddend, first, true)
	f.assertMillerIntercept(before, lines[1], interceptScale)
	xTerms := g2SlopeX(before.X, firstAddend.X, first)
	middleX := Fp2{f.productSum(xTerms[0]), f.productSum(xTerms[1])}
	f.assertDistinct2(middleX, secondAddend.X)
	// The second line is uniquely determined by its incidence at the
	// addend and at the point reached by the first addition. Express the
	// latter point's Y through the first line. The Miller loop consumes
	// only these two lines, so its terminal point needs no output wires.
	f.assertMillerIntercept(secondAddend, lines[0], interceptScale)
	middleY := g2LineY(middleX, lines[1], interceptScale)
	// For the second line, g2LineY gives the negative of the incident Y.
	negativeY := g2LineY(middleX, lines[0], interceptScale)
	for i := range middleY {
		f.reduceProductSum(append(middleY[i], negativeY[i]...), &zero, true)
	}
	return nil
}

func (f field) assertG2LineStep(before G2Point, otherX Fp2, after G2Point, line MillerLine, interceptScale Limbs) {
	f.assertMillerIntercept(before, line, interceptScale)
	f.assertG2LineOutput(before.X, otherX, after, line, interceptScale)
}

func (f field) assertG2LineOutput(beforeX, otherX Fp2, after G2Point, line MillerLine, interceptScale Limbs) {
	xTerms := g2SlopeX(beforeX, otherX, line.C3)
	f.assertProductSum(xTerms[0], after.X.A0)
	f.assertProductSum(xTerms[1], after.X.A1)
	yTerms := g2LineY(after.X, line, interceptScale)
	f.reduceProductSum(yTerms[0], &after.Y.A0, true)
	f.reduceProductSum(yTerms[1], &after.Y.A1, true)
}

// g2LineY returns the product terms of interceptScale*C4 - slope*X.
func g2LineY(x Fp2, line MillerLine, interceptScale Limbs) [2][]weightedProduct {
	slope := line.C3
	return [2][]weightedProduct{
		{{line.C4.A0, interceptScale, 1, nil}, {slope.A0, x.A0, -1, nil}, {slope.A1, x.A1, 1, nil}},
		{{line.C4.A1, interceptScale, 1, nil}, {slope.A0, x.A1, -1, nil}, {slope.A1, x.A0, -1, nil}},
	}
}

func (f field) assertMillerIntercept(point G2Point, line MillerLine, interceptScale Limbs) {
	slope := line.C3
	// The intercept is consumed only modulo p. Its limb representation
	// still has the same 254-bit bound as a canonical field element.
	rangeLimbs(f.api, line.C4.A0)
	rangeLimbs(f.api, line.C4.A1)
	one := singleLimb(1)
	f.reduceProductSum([]weightedProduct{
		{slope.A0, point.X.A0, 1, nil}, {slope.A1, point.X.A1, -1, nil}, {point.Y.A0, one, -1, nil}, {line.C4.A0, interceptScale, -1, nil},
	}, &zero, true)
	f.reduceProductSum([]weightedProduct{
		{slope.A0, point.X.A1, 1, nil}, {slope.A1, point.X.A0, 1, nil}, {point.Y.A1, one, -1, nil}, {line.C4.A1, interceptScale, -1, nil},
	}, &zero, true)
}
