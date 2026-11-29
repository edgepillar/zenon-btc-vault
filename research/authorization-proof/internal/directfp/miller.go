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
// A zero line contributes the multiplicative identity.
func AssertMillerStep(api frontend.API, before, after Fp12, square frontend.Variable,
	scales []MillerScale, lines [][2]MillerLine) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	if len(scales) == 0 || len(scales) != len(lines) {
		return errors.New("Miller transition needs one scale per pair of line slots")
	}
	f := field{api}
	f.assertCanonical12(before)
	api.AssertIsBoolean(square)
	work := f.select12(square, f.square12(before), before)
	for i, pair := range lines {
		scale := scales[i]
		assertCanonical(api, scale.NegXOverY, scale.YInverse)
		for _, line := range pair {
			assertCanonical(api, line.R0.A0, line.R0.A1, line.R1.A0, line.R1.A1)
			c3 := f.mul2ByBase(line.R0, scale.NegXOverY)
			c4 := f.mul2ByBase(line.R1, scale.YInverse)
			work = f.mul12ByLine(work, c3, c4)
		}
	}
	f.assertEqual12(work, after)
	return nil
}

func (f field) select12(bit frontend.Variable, a, b Fp12) Fp12 {
	choose := func(a, b Fp2) (selected Fp2) {
		for i := range limbCount {
			selected.A0[i] = f.api.Select(bit, a.A0[i], b.A0[i])
			selected.A1[i] = f.api.Select(bit, a.A1[i], b.A1[i])
		}
		return selected
	}
	return Fp12{
		Fp6{choose(a.C0.B0, b.C0.B0), choose(a.C0.B1, b.C0.B1), choose(a.C0.B2, b.C0.B2)},
		Fp6{choose(a.C1.B0, b.C1.B0), choose(a.C1.B1, b.C1.B1), choose(a.C1.B2, b.C1.B2)},
	}
}

func (f field) square12(a Fp12) Fp12 {
	cross := f.mul6(a.C0, a.C1)
	shifted := f.mul6ByV(a.C1)
	low := f.mul6(f.add6(a.C0, a.C1), f.add6(a.C0, shifted))
	low = f.sub6(f.sub6(low, cross), f.mul6ByV(cross))
	return Fp12{low, f.add6(cross, cross)}
}

func (f field) mul12ByLine(a Fp12, c3, c4 Fp2) Fp12 {
	high := f.mul6By01(a.C1, c3, c4)
	one := Fp2{Limbs{1, 0, 0, 0}, zero}
	mixed := f.mul6By01(f.add6(a.C0, a.C1), f.add2(one, c3), c4)
	return Fp12{f.add6(a.C0, f.mul6ByV(high)), f.sub6(f.sub6(mixed, a.C0), high)}
}

func (f field) mul6By01(a Fp6, c0, c1 Fp2) Fp6 {
	p0 := f.mul2(a.B0, c0)
	p1 := f.mul2(a.B1, c1)
	cross01 := f.sub2(f.sub2(f.mul2(f.add2(a.B0, a.B1), f.add2(c0, c1)), p0), p1)
	return Fp6{
		f.add2(p0, f.mulByTowerCoefficient(f.mul2(a.B2, c1))),
		cross01,
		f.add2(p1, f.mul2(a.B2, c0)),
	}
}

func (f field) mul6ByV(a Fp6) Fp6 {
	return Fp6{f.mulByTowerCoefficient(a.B2), a.B0, a.B1}
}

func (f field) mul2ByBase(a Fp2, b Limbs) Fp2 {
	return Fp2{f.mul(a.A0, b), f.mul(a.A1, b)}
}
