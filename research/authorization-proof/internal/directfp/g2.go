package directfp

import (
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/frontend"
)

const bn254Seed uint64 = 4965661367192848881

// G2Point holds the two affine coordinates on the BN254 twist.
type G2Point struct{ X, Y Fp2 }

// AssertG2Negation binds two canonical affine encodings by (x,y) -> (x,-y).
func AssertG2Negation(api frontend.API, point, negative G2Point) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	f.assertCanonicalG2(point)
	f.assertCanonicalG2(negative)
	f.assertEqualG2(f.negG2(point), negative)
	return nil
}

// AssertFiniteG2 checks both the twist equation and prime-order subgroup
// membership. Every division in the affine formulas constrains a nonzero
// denominator. The affine twist equation excludes the infinity encoding.
func AssertFiniteG2(api frontend.API, q G2Point) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	f.assertCanonicalG2(q)

	// The D-twist uses b = 3/(9+u).
	twist := g2Twist()
	var coefficient bn254.E2
	var three fp.Element
	three.SetUint64(3)
	coefficient.Inverse(&twist).MulByElement(&coefficient, &three)
	f.assertEqual2(f.square2(q.Y), f.add2(f.mul2(f.square2(q.X), q.X), ValueOfFp2(coefficient)))
	psi := f.frobeniusG2()

	// Example 1 of https://eprint.iacr.org/2022/348 gives the short-vector
	// test Q = psi^3(2[s]Q) - psi^2([s]Q) - psi([s]Q) - [s]Q for this seed.
	s := q
	for i := bits.Len64(bn254Seed) - 2; i >= 0; i-- {
		s = f.doubleG2(s)
		if (bn254Seed>>i)&1 != 0 {
			s = f.addG2(s, q)
		}
	}
	psiS := psi(s)
	psi2S := psi(psiS)
	result := psi(f.doubleG2(psi2S))
	for _, p := range []G2Point{psi2S, psiS, s} {
		result = f.addG2(result, f.negG2(p))
	}
	f.assertEqualG2(result, q)
	return nil
}

func g2Twist() (twist bn254.E2) {
	twist.A0.SetUint64(9)
	twist.A1.SetOne()
	return twist
}

func (f field) frobeniusG2() func(G2Point) G2Point {
	// Twist back from the base curve after Frobenius, using X and Y
	// weights two and three in the twist isomorphism.
	orderMinusOne := new(big.Int).Sub(fp.Modulus(), big.NewInt(1))
	var xFactor, yFactor bn254.E2
	twist := g2Twist()
	xFactor.Exp(twist, new(big.Int).Quo(orderMinusOne, big.NewInt(3)))
	yFactor.Exp(twist, new(big.Int).Quo(orderMinusOne, big.NewInt(2)))
	psiX, psiY := ValueOfFp2(xFactor), ValueOfFp2(yFactor)
	return func(p G2Point) G2Point {
		return G2Point{
			X: f.mul2(Fp2{p.X.A0, f.sub(zero, p.X.A1)}, psiX),
			Y: f.mul2(Fp2{p.Y.A0, f.sub(zero, p.Y.A1)}, psiY),
		}
	}
}

func (f field) assertCanonicalG2(q G2Point) {
	assertCanonical(f.api, q.X.A0, q.X.A1, q.Y.A0, q.Y.A1)
}

func (f field) assertEqualG2(a, b G2Point) {
	f.assertEqual2(a.X, b.X)
	f.assertEqual2(a.Y, b.Y)
}

func (f field) negG2(a G2Point) G2Point {
	return G2Point{X: a.X, Y: f.sub2(Fp2{zero, zero}, a.Y)}
}

func (f field) doubleG2(q G2Point) G2Point {
	return f.applyG2Slope(q, q.X, f.doubleSlopeG2(q))
}

func (f field) addG2(a, b G2Point) G2Point {
	return f.applyG2Slope(a, b.X, f.addSlopeG2(a, b))
}

func (f field) doubleSlopeG2(q G2Point) Fp2 {
	xSquared := f.square2(q.X)
	numerator := f.add2(f.add2(xSquared, xSquared), xSquared)
	return f.div2(numerator, f.add2(q.Y, q.Y))
}

func (f field) addSlopeG2(a, b G2Point) Fp2 {
	return f.div2(f.sub2(b.Y, a.Y), f.sub2(b.X, a.X))
}

func (f field) applyG2Slope(a G2Point, otherX, slope Fp2) G2Point {
	x := f.sub2(f.square2(slope), f.add2(a.X, otherX))
	y := f.sub2(f.mul2(slope, f.sub2(a.X, x)), a.Y)
	return G2Point{x, y}
}
