package directfp

import (
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark/frontend"
)

// Fp6 holds the coefficients in the cubic extension v^3 = 9+u.
type Fp6 struct{ B0, B1, B2 Fp2 }

// Fp12 holds the coefficients in the quadratic extension w^2 = v.
type Fp12 struct{ C0, C1 Fp6 }

func ValueOfFp12(value bn254.E12) Fp12 {
	return Fp12{
		Fp6{ValueOfFp2(value.C0.B0), ValueOfFp2(value.C0.B1), ValueOfFp2(value.C0.B2)},
		Fp6{ValueOfFp2(value.C1.B0), ValueOfFp2(value.C1.B1), ValueOfFp2(value.C1.B2)},
	}
}

// AssertTargetMul checks multiplication in the BN254 pairing extension field.
func AssertTargetMul(api frontend.API, a, b, result Fp12) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	f.assertCanonical12(a)
	f.assertCanonical12(b)
	f.assertEqual12(f.mul12(a, b), result)
	return nil
}

func (f field) assertCanonical12(a Fp12) {
	for _, element := range [...]Fp6{a.C0, a.C1} {
		assertCanonical(f.api, element.B0.A0, element.B0.A1,
			element.B1.A0, element.B1.A1, element.B2.A0, element.B2.A1)
	}
}

func (f field) assertEqual12(a, b Fp12) {
	for i, actual := range [...]Fp6{a.C0, a.C1} {
		want := [...]Fp6{b.C0, b.C1}[i]
		f.assertEqual2(actual.B0, want.B0)
		f.assertEqual2(actual.B1, want.B1)
		f.assertEqual2(actual.B2, want.B2)
	}
}

func (f field) mul12(a, b Fp12) Fp12 {
	low := f.mul6(a.C0, b.C0)
	high := f.mul6(a.C1, b.C1)
	mixed := f.mul6(f.add6(a.C0, a.C1), f.add6(b.C0, b.C1))
	shifted := Fp6{f.mulByTowerCoefficient(high.B2), high.B0, high.B1}
	return Fp12{f.add6(low, shifted), f.sub6(f.sub6(mixed, low), high)}
}

func (f field) mul6(a, b Fp6) Fp6 {
	t0, t1, t2 := f.mul2(a.B0, b.B0), f.mul2(a.B1, b.B1), f.mul2(a.B2, b.B2)
	cross12 := f.sub2(f.sub2(f.mul2(f.add2(a.B1, a.B2), f.add2(b.B1, b.B2)), t1), t2)
	cross01 := f.sub2(f.sub2(f.mul2(f.add2(a.B0, a.B1), f.add2(b.B0, b.B1)), t0), t1)
	cross02 := f.sub2(f.sub2(f.mul2(f.add2(a.B0, a.B2), f.add2(b.B0, b.B2)), t0), t2)
	return Fp6{
		f.add2(t0, f.mulByTowerCoefficient(cross12)),
		f.add2(cross01, f.mulByTowerCoefficient(t2)),
		f.add2(cross02, t1),
	}
}

func (f field) add6(a, b Fp6) Fp6 {
	return Fp6{f.add2(a.B0, b.B0), f.add2(a.B1, b.B1), f.add2(a.B2, b.B2)}
}

func (f field) sub6(a, b Fp6) Fp6 {
	return Fp6{f.sub2(a.B0, b.B0), f.sub2(a.B1, b.B1), f.sub2(a.B2, b.B2)}
}

func (f field) mulByTowerCoefficient(a Fp2) Fp2 {
	nine := a
	for range 3 {
		nine = f.add2(nine, nine)
	}
	nine = f.add2(nine, a)
	return Fp2{f.sub(nine.A0, a.A1), f.add(nine.A1, a.A0)}
}
