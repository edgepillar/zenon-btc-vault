package directfp

import (
	"errors"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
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
	f := field{api: api}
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
	f := field{api: api}
	f.assertFiniteG2Curve(q)
	// Example 1 of https://eprint.iacr.org/2022/348 gives the short-vector
	// test Q = psi^3(2[s]Q) - psi^2([s]Q) - psi([s]Q) - [s]Q for this seed.
	s := q
	for i := bits.Len64(bn254Seed) - 2; i >= 0; i-- {
		s = f.doubleG2(s)
		if (bn254Seed>>i)&1 != 0 {
			s = f.addG2(s, q)
		}
	}
	f.assertEqualG2(f.subgroupEndomorphism(s), q)
	return nil
}

// AssertG2SubgroupFromMillerLoop checks membership using a linked point
// [6*s+2]Q established by the signed Miller trajectory.
func AssertG2SubgroupFromMillerLoop(api frontend.API, q, loop G2Point) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	var scalar big.Int
	for i := len(bn254.LoopCounter) - 1; i >= 0; i-- {
		scalar.Lsh(&scalar, 1).Add(&scalar, big.NewInt(int64(bn254.LoopCounter[i])))
	}
	seed := new(big.Int).SetUint64(bn254Seed)
	expected := new(big.Int).Mul(seed, big.NewInt(6))
	expected.Add(expected, big.NewInt(2))
	if scalar.Cmp(expected) != 0 || bn254Seed%21961 == 5422 {
		return errors.New("unexpected BN254 Miller scalar or subgroup test seed")
	}
	// The sextic twist has order r*(2*p-r) (eprint 2022/352, Ex. 1).
	// Because multiplication by six is injective on that group,
	// F([6*s]Q)=[6]Q is equivalent to F([s]Q)=Q.
	order := g2TwistOrder()
	if new(big.Int).GCD(nil, nil, order, big.NewInt(6)).Cmp(big.NewInt(1)) != 0 {
		return errors.New("six must be coprime to the BN254 twist order")
	}
	f := field{api: api}
	f.assertFiniteG2Curve(q)
	f.assertCanonicalG2(loop)
	doubled := f.doubleG2(q)
	scaledSeed := f.addG2(loop, f.negG2(doubled))
	six := f.doubleG2(f.addG2(doubled, q))
	f.assertEqualG2(f.subgroupEndomorphism(scaledSeed), six)
	return nil
}

func g2TwistOrder() *big.Int {
	r := fr.Modulus()
	order := new(big.Int).Lsh(fp.Modulus(), 1)
	return order.Sub(order, r).Mul(order, r)
}

// ValidateMillerG2Trajectory checks the affine denominators for the signed
// loop on the entire BN254 twist. The linked verifier anchors the trace to
// a finite point on that twist, then checks subgroup membership from its end.
// The Frobenius additions use their own distinctness checks.
func ValidateMillerG2Trajectory(digits [len(bn254.LoopCounter)]int8) error {
	return validateMillerG2Schedule(digits[:], nil)
}

// ValidateMillerG2Window checks the ordered table additions on the full
// twist. The signed digits must reconstruct the native scalar so the
// original Frobenius tail and subgroup test apply.
func ValidateMillerG2Window(digits []int8, additions [][2]int8) error {
	if len(digits) < 3 || digits[len(digits)-2] != 0 || digits[len(digits)-3] != 0 {
		return errors.New("the G2 window needs two initial doubles")
	}
	order, one := g2TwistOrder(), big.NewInt(1)
	points := map[int8]bool{1: true, 2: true, 4: true}
	windowDigits := make(map[int8]bool)
	for _, operands := range additions {
		left, right := operands[0], operands[1]
		sum := int64(left) + int64(right)
		if !points[left] || !points[right] || left == right || sum > 127 || points[int8(sum)] {
			return errors.New("invalid G2 Miller table addition")
		}
		for _, multiple := range [...]int64{int64(left) - int64(right), sum} {
			if new(big.Int).GCD(nil, nil, order, big.NewInt(multiple)).Cmp(one) != 0 {
				return errors.New("the G2 Miller window may encounter an exceptional table addition")
			}
		}
		multiple := int8(sum)
		points[multiple] = true
		if multiple%2 != 0 {
			windowDigits[multiple], windowDigits[-multiple] = true, true
		}
	}
	return validateMillerG2Schedule(digits, windowDigits)
}

func validateMillerG2Schedule(digits []int8, windowDigits map[int8]bool) error {
	order := g2TwistOrder()
	last := len(digits) - 1
	if order.Bit(0) != 1 || digits[last] != 1 {
		return errors.New("unexpected G2 twist order or Miller leading digit")
	}
	state, one := big.NewInt(1), big.NewInt(1)
	for i := last - 1; i >= 0; i-- {
		digit := digits[i]
		if (digit < -1 || digit > 1) && !windowDigits[digit] {
			return errors.New("invalid signed G2 Miller digit")
		}
		d := big.NewInt(int64(digit))
		next := new(big.Int).Lsh(state, 1)
		next.Add(next, d)
		if digit != 0 {
			// P and dQ have distinct X unless (n ± d)Q is zero.
			// P and P+dQ are distinct up to sign unless dQ or
			// (2n+d)Q is zero. A unit modulo the twist order
			// cannot send a finite point to infinity.
			for _, multiple := range [3]*big.Int{new(big.Int).Sub(state, d), new(big.Int).Add(state, d), next} {
				if new(big.Int).GCD(nil, nil, order, multiple).Cmp(one) != 0 {
					return errors.New("the G2 Miller loop may encounter an exceptional affine addition")
				}
			}
		}
		// In an odd-order group a finite point doubles to another
		// finite point and has nonzero Y.
		state = next
	}
	if windowDigits != nil {
		expected := new(big.Int).Mul(new(big.Int).SetUint64(bn254Seed), big.NewInt(6))
		expected.Add(expected, big.NewInt(2))
		if state.Cmp(expected) != 0 {
			return errors.New("the G2 Miller window changes the native loop scalar")
		}
	}
	return nil
}

func (f field) assertFiniteG2Curve(q G2Point) {
	f.assertCanonicalG2(q)

	// The D-twist uses b = 3/(9+u).
	twist := g2Twist()
	var coefficient bn254.E2
	var three fp.Element
	three.SetUint64(3)
	coefficient.Inverse(&twist).MulByElement(&coefficient, &three)
	f.assertEqual2(f.square2(q.Y), f.add2(f.mul2(f.square2(q.X), q.X), ValueOfFp2(coefficient)))

}

func (f field) subgroupEndomorphism(s G2Point) G2Point {
	psi := f.frobeniusG2()
	psiS := psi(s)
	psi2S := psi(psiS)
	result := psi(f.doubleG2(psi2S))
	for _, p := range []G2Point{psi2S, psiS, s} {
		result = f.addG2(result, f.negG2(p))
	}
	return result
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
	return func(p G2Point) G2Point {
		return G2Point{
			X: f.frobeniusCoefficient(p.X, xFactor, true),
			Y: f.frobeniusCoefficient(p.Y, yFactor, true),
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
	slope := f.slopeHint(g2DoubleSlopeWitness, q.X, q.Y)
	f.assertDoubleSlopeG2(q, slope, true)
	return slope
}

func (f field) assertDoubleSlopeG2(q G2Point, slope Fp2, checkDenominator bool) {
	// Over the odd prime field, Y != 0 also implies 2Y != 0.
	if checkDenominator {
		f.assertNonzero2(q.Y)
	}
	f.assertProductSum([]weightedProduct{
		{slope.A0, q.Y.A0, 2, nil}, {slope.A1, q.Y.A1, -2, nil},
		{q.X.A0, q.X.A0, -3, nil}, {q.X.A1, q.X.A1, 3, nil},
	}, zero)
	f.assertProductSum([]weightedProduct{
		{slope.A0, q.Y.A1, 2, nil}, {slope.A1, q.Y.A0, 2, nil}, {q.X.A0, q.X.A1, -6, nil},
	}, zero)
}

func (f field) addSlopeG2(a, b G2Point) Fp2 {
	slope := f.slopeHint(g2AddSlopeWitness, a.X, b.X, a.Y, b.Y)
	f.assertAddSlopeG2(a, b, slope, true)
	return slope
}

func (f field) assertAddSlopeG2(a, b G2Point, slope Fp2, checkDenominator bool) {
	if checkDenominator {
		f.assertDistinct2(a.X, b.X)
	}
	terms := g2SlopeTimesXDifference(slope, a.X, b.X)
	one := singleLimb(1)
	f.assertProductSum(append(terms[0], weightedProduct{a.Y.A0, one, 1, nil}, weightedProduct{b.Y.A0, one, -1, nil}), zero)
	f.assertProductSum(append(terms[1], weightedProduct{a.Y.A1, one, 1, nil}, weightedProduct{b.Y.A1, one, -1, nil}), zero)
}

// g2SlopeTimesXDifference expands slope*(right-left) into products of
// canonical limbs. The slope equations can reduce these terms together.
func g2SlopeTimesXDifference(slope, left, right Fp2) [2][]weightedProduct {
	return [2][]weightedProduct{
		{{slope.A0, right.A0, 1, nil}, {slope.A0, left.A0, -1, nil}, {slope.A1, right.A1, -1, nil}, {slope.A1, left.A1, 1, nil}},
		{{slope.A0, right.A1, 1, nil}, {slope.A0, left.A1, -1, nil}, {slope.A1, right.A0, 1, nil}, {slope.A1, left.A0, -1, nil}},
	}
}

// g2SlopeX encodes x' = slope² - x1 - x2 in one reduction per
// coefficient. The signed products avoid intermediate field reductions.
func g2SlopeX(x1, x2, slope Fp2) [2][]weightedProduct {
	one := singleLimb(1)
	return [2][]weightedProduct{
		{{slope.A0, slope.A0, 1, nil}, {slope.A1, slope.A1, -1, nil}, {x1.A0, one, -1, nil}, {x2.A0, one, -1, nil}},
		{{slope.A0, slope.A1, 2, nil}, {x1.A1, one, -1, nil}, {x2.A1, one, -1, nil}},
	}
}

// g2SlopeY expands y' = slope*(x1 - x') - y1 coefficient by
// coefficient so that each output uses only one modular reduction.
func g2SlopeY(before G2Point, x, slope Fp2) [2][]weightedProduct {
	one := singleLimb(1)
	return [2][]weightedProduct{
		{
			{slope.A0, before.X.A0, 1, nil}, {slope.A1, before.X.A1, -1, nil},
			{slope.A0, x.A0, -1, nil}, {slope.A1, x.A1, 1, nil}, {before.Y.A0, one, -1, nil},
		},
		{
			{slope.A0, before.X.A1, 1, nil}, {slope.A1, before.X.A0, 1, nil},
			{slope.A0, x.A1, -1, nil}, {slope.A1, x.A0, -1, nil}, {before.Y.A1, one, -1, nil},
		},
	}
}

func (f field) applyG2Slope(a G2Point, otherX, slope Fp2) G2Point {
	xTerms := g2SlopeX(a.X, otherX, slope)
	x := Fp2{f.productSum(xTerms[0]), f.productSum(xTerms[1])}
	yTerms := g2SlopeY(a, x, slope)
	return G2Point{x, Fp2{f.productSum(yTerms[0]), f.productSum(yTerms[1])}}
}
