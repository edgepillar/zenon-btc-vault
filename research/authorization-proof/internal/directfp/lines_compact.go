package directfp

import "github.com/consensys/gnark/frontend"

// AssertMillerG2Axis binds the rescaled trace to the original scaled twist
// at both ends. The Miller factors use the lead e with e²*K=1, where K
// is the original intercept scale. Then (X,Y) -> (e²*X,e³*Y) makes the
// new intercept the actual C4 coefficient of the scaled factor.
func AssertMillerG2Axis(api frontend.API, scale Limbs, lead Fp2, base, end, scaledBase G2Point, endX Fp2, last MillerLine) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api: api, compactFold: &foldedOperandCache{format: &g2FoldedFormat}}
	f.checkMillerInputs(true, scale, lead.A0, lead.A1, base.X.A0, base.X.A1, base.Y.A0, base.Y.A1,
		end.X.A0, end.X.A1, end.Y.A0, end.Y.A1, endX.A0, endX.A1, last.C3.A0, last.C3.A1, last.C4.A0, last.C4.A1)
	xScale := f.square2(lead)
	f.api.AssertIsEqual(f.sumLimbs(xScale.A1), 0)
	f.assertProductSum([]weightedProduct{{xScale.A0, scale, 1, nil}}, singleLimb(1))
	yScale := f.mul2(xScale, lead)
	for _, equation := range [2][3]Fp2{{base.X, xScale, scaledBase.X}, {end.X, xScale, endX}} {
		f.assertProductSum([]weightedProduct{{equation[0].A0, equation[1].A0, 1, nil}}, equation[2].A0)
		f.assertProductSum([]weightedProduct{{equation[0].A1, equation[1].A0, 1, nil}}, equation[2].A1)
	}
	f.assertFp2Product(base.Y, yScale, scaledBase.Y)
	lastY := g2LineY(endX, last, singleLimb(1))
	for i, terms := range fp2ProductTerms(end.Y, yScale, -1) {
		f.reduceProductSum(append(lastY[i], terms...), &zero, true)
	}
	return nil
}

// AssertCompactG2DoubleLine checks the tangent using the previous line
// instead of the current point's Y. The linked schedule establishes
// that Y is nonzero. With Y=dPrev-mPrev*X, the line has d=m*X-Y.
// Substituting m²=Xnext+2*X into 2*m*Y=3*X² gives the last equation.
func AssertCompactG2DoubleLine(api frontend.API, beforeX, afterX Fp2, previous, line MillerLine) error {
	return assertCompactG2DoubleLine(api, beforeX, afterX, previous, line, nil)
}

// AssertCompactG2DoublePoint also materializes Y for a reused doubling
// output in the odd-multiple table.
func AssertCompactG2DoublePoint(api frontend.API, beforeX Fp2, after G2Point, previous, line MillerLine) error {
	return assertCompactG2DoubleLine(api, beforeX, after.X, previous, line, &after.Y)
}

func assertCompactG2DoubleLine(api frontend.API, beforeX, afterX Fp2, previous, line MillerLine, afterY *Fp2) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api: api, compactFold: &foldedOperandCache{format: &g2FoldedFormat}}
	f.checkCompactG2Line(beforeX, previous)
	f.checkCompactG2Line(afterX, line)
	f.assertCompactG2Incidence(beforeX, previous, line, 1)
	f.assertG2NextX(beforeX, beforeX, line.C3, afterX)
	intercept := fp2ProductTerms(line.C3, line.C4, 2)
	square := fp2ProductTerms(beforeX, beforeX, -1)
	next := fp2ProductTerms(beforeX, afterX, -2)
	for i := range intercept {
		f.reduceProductSum(append(append(intercept[i], square[i]...), next[i]...), &zero, true)
	}
	if afterY != nil {
		f.assertCompactG2LineOutput(afterX, *afterY, line)
	}
	return nil
}

// AssertCompactG2WindowAddition checks an affine addition and the evaluated
// line. The validated window ensures distinct input X coordinates.
func AssertCompactG2WindowAddition(api frontend.API, left, right, after G2Point, line MillerLine) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api: api, compactFold: &foldedOperandCache{format: &g2FoldedFormat}}
	f.checkCompactG2Line(left.X, line)
	f.checkMillerInputs(true, right.X.A0, right.X.A1, after.X.A0, after.X.A1)
	for _, point := range [...]G2Point{left, right} {
		f.checkMillerInputs(true, point.Y.A0, point.Y.A1)
		f.assertMillerIntercept(point, line, singleLimb(1))
	}
	f.assertG2NextX(left.X, right.X, line.C3, after.X)
	f.assertCompactG2LineOutput(after.X, after.Y, line)
	return nil
}

func (f field) assertCompactG2LineOutput(x, y Fp2, line MillerLine) {
	f.checkMillerInputs(true, y.A0, y.A1)
	for i, terms := range g2LineY(x, line, singleLimb(1)) {
		f.assertProductSum(terms, [...]Limbs{y.A0, y.A1}[i])
	}
}

// AssertCompactG2DoubleAddLines checks P+(P+d*Q). Both slopes are
// determined by their two incidence points, with distinct X established
// by the signed schedule on the anchored twist.
func AssertCompactG2DoubleAddLines(api frontend.API, beforeX, afterX Fp2, addend G2Point, digit int8, previous MillerLine, lines [2]MillerLine) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api: api, compactFold: &foldedOperandCache{format: &g2FoldedFormat}}
	first, second := lines[0], lines[1]
	f.checkCompactG2Line(beforeX, previous)
	f.checkCompactG2Line(afterX, first)
	f.checkCompactG2Line(addend.X, second)
	f.checkMillerInputs(true, addend.Y.A0, addend.Y.A1)
	f.assertCompactG2Incidence(beforeX, previous, first, 1)
	addendY := g2LineY(addend.X, first, singleLimb(1))
	for i, y := range [2]Limbs{addend.Y.A0, addend.Y.A1} {
		f.reduceProductSum(append(addendY[i], weightedProduct{y, singleLimb(1), int64(digit), nil}), &zero, true)
	}
	xTerms := g2SlopeX(beforeX, addend.X, first.C3)
	middleX := Fp2{f.reduceProductSum(xTerms[0], nil, true), f.reduceProductSum(xTerms[1], nil, true)}
	f.assertCompactG2Incidence(beforeX, first, second, -1)
	f.assertCompactG2Incidence(middleX, first, second, 1)
	f.assertG2NextX(beforeX, middleX, second.C3, afterX)
	return nil
}

func (f field) checkCompactG2Line(x Fp2, line MillerLine) {
	f.checkMillerInputs(true, x.A0, x.A1, line.C3.A0, line.C3.A1, line.C4.A0, line.C4.A1)
}

func (f field) assertCompactG2Incidence(x Fp2, a, b MillerLine, sign int64) {
	first, second := g2LineY(x, a, singleLimb(1)), g2LineY(x, b, singleLimb(1))
	for i := range first {
		for j := range first[i] {
			first[i][j].weight *= sign
		}
		f.reduceProductSum(append(first[i], second[i]...), &zero, true)
	}
}

func (f field) assertG2NextX(x, otherX, slope, nextX Fp2) {
	terms := g2SlopeX(x, otherX, slope)
	f.assertProductSum(terms[0], nextX.A0)
	f.assertProductSum(terms[1], nextX.A1)
}

func fp2ProductTerms(a, b Fp2, weight int64) [2][]weightedProduct {
	return [2][]weightedProduct{
		{{a.A0, b.A0, weight, nil}, {a.A1, b.A1, -weight, nil}},
		{{a.A0, b.A1, weight, nil}, {a.A1, b.A0, weight, nil}},
	}
}

func (f field) assertFp2Product(a, b, result Fp2) {
	terms := fp2ProductTerms(a, b, 1)
	f.assertProductSum(terms[0], result.A0)
	f.assertProductSum(terms[1], result.A1)
}
