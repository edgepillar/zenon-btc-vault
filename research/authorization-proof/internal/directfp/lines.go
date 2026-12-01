package directfp

import "github.com/consensys/gnark/frontend"

// AssertG2DoubleLine checks one doubling and its normalized Miller line.
func AssertG2DoubleLine(api frontend.API, before, after G2Point, line MillerLine) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	f.assertCanonicalG2(before)
	slope := f.doubleSlopeG2(before)
	f.assertEqualG2(f.applyG2Slope(before, before.X, slope), after)
	f.assertMillerLine(before, slope, line)
	return nil
}

// AssertG2DoubleAddLines checks P+(P+Q) and the two normalized lines.
// The caller selects Q or -Q according to the fixed Miller loop digit.
func AssertG2DoubleAddLines(api frontend.API, before, addend, after G2Point, lines [2]MillerLine) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	f.assertCanonicalG2(before)
	f.assertCanonicalG2(addend)
	first := f.addSlopeG2(before, addend)
	x3 := f.sub2(f.square2(first), f.add2(before.X, addend.X))
	difference := f.div2(f.add2(before.Y, before.Y), f.sub2(x3, before.X))
	second := f.sub2(Fp2{zero, zero}, f.add2(first, difference))
	f.assertEqualG2(f.applyG2Slope(before, x3, second), after)
	f.assertMillerLine(before, first, lines[0])
	f.assertMillerLine(before, second, lines[1])
	return nil
}

// AssertG2FrobeniusLines checks the last two additions in the BN254 loop.
// Lines follow the native table convention: the second addition is at 0.
func AssertG2FrobeniusLines(api frontend.API, base, before, after G2Point, lines [2]MillerLine) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	f.assertCanonicalG2(base)
	f.assertCanonicalG2(before)
	psi := f.frobeniusG2()
	firstAddend := psi(base)
	secondAddend := f.negG2(psi(firstAddend))
	first := f.addSlopeG2(before, firstAddend)
	middle := f.applyG2Slope(before, firstAddend.X, first)
	second := f.addSlopeG2(middle, secondAddend)
	f.assertEqualG2(f.applyG2Slope(middle, secondAddend.X, second), after)
	f.assertMillerLine(before, first, lines[1])
	f.assertMillerLine(middle, second, lines[0])
	return nil
}

func (f field) assertMillerLine(point G2Point, slope Fp2, want MillerLine) {
	f.assertEqual2(slope, want.R0)
	one := Limbs{1, 0, 0, 0}
	f.assertProductSum([]weightedProduct{
		{slope.A0, point.X.A0, 1}, {slope.A1, point.X.A1, -1}, {point.Y.A0, one, -1},
	}, want.R1.A0)
	f.assertProductSum([]weightedProduct{
		{slope.A0, point.X.A1, 1}, {slope.A1, point.X.A0, 1}, {point.Y.A1, one, -1},
	}, want.R1.A1)
}
