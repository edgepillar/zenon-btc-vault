package praxis

import (
	"errors"
	"fmt"
	"math/big"

	bnfr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bnfft "github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr/fft"
)

// Weights holds the two products in the extension field and the three
// corresponding quotients from division of the ties by T^n-c0.
type Weights = curveWeights[fr.Element]

type curveWeights[E any] struct {
	U, V []E
	Ties [3][]E
	CrossPlus [3][]E
	CrossMinus [2][]E
}

// BuildWeights constructs the weights of Praxis Section 5.1. The exact
// tie quotients are needed for the cancellation pairings in Dec.
func BuildWeights(form fr.Vector, c0 fr.Element, leftLegs int) (Weights, error) {
	return buildCurveWeights[fr.Element, *fr.Element](form, c0, leftLegs, extensionRoot, multiply)
}

func buildBN254Weights(form []bnfr.Element, c0 bnfr.Element, leftLegs int) (curveWeights[bnfr.Element], error) {
	return buildCurveWeights[bnfr.Element, *bnfr.Element](form, c0, leftLegs, bn254ExtensionRoot, multiplyBN254)
}

func buildCurveWeights[E any, P encryptionScalar[E]](form []E, c0 E, leftLegs int,
	extension func(E, int) (E, error), multiply func([]E, []E) []E) (curveWeights[E], error) {
	n := len(form)
	if leftLegs <= 0 || n/2%leftLegs != 0 {
		return curveWeights[E]{}, errors.New("the Praxis grid must partition the weight exponents")
	}
	omega, err := extension(c0, n)
	if err != nil {
		return curveWeights[E]{}, err
	}
	var one E
	P(&one).SetOne()
	points := tieEvaluationPoints[E, P](omega, one)
	zMinus := substitute[E, P](form, points[0])
	zCirc := substitute[E, P](form, points[1])
	zPlus := substitute[E, P](form, points[2])
	result := curveWeights[E]{
		U: reduceExtension[E, P](multiply(form, zMinus), n, c0),
		V: reduceExtension[E, P](multiply(form, zCirc), n, c0),
	}
	for i := 1; i < n; i += 2 {
		if !P(&result.V[i]).IsZero() {
			return curveWeights[E]{}, errors.New("the Praxis V weights must have even degree")
		}
	}
	uRotated := substitute[E, P](result.U, points[2])
	for i, tie := range [...][4][]E{
		{result.U, zCirc, result.V, zMinus},
		{result.U, zPlus, uRotated, zMinus},
		{result.V, zPlus, uRotated, zCirc},
	} {
		positive, negative := multiply(tie[0], tie[1]), multiply(tie[2], tie[3])
		for j := range positive {
			P(&positive[j]).Sub(&positive[j], &negative[j])
		}
		low := reduceExtension[E, P](positive, n, c0)
		for j := range low {
			if !P(&low[j]).IsZero() {
				return curveWeights[E]{}, fmt.Errorf("Praxis tie %d has a nonzero remainder", i+1)
			}
		}
		result.Ties[i] = positive[n:]
	}
	buildCrossTerms[E, P](&result, omega, leftLegs, zMinus, zCirc, zPlus, multiply)
	return result, nil
}

// buildCrossTerms follows equation (6) for the optimized factor grid.
func buildCrossTerms[E any, P encryptionScalar[E]](w *curveWeights[E], omega E, leftLegs int,
	zMinus, zCirc, zPlus []E, multiply func([]E, []E) []E) {
	leftPowers := make([]E, leftLegs)
	P(&leftPowers[0]).SetOne()
	var omegaSquared, minusOmega E
	P(&omegaSquared).Square(&omega)
	P(&minusOmega).Neg(&omega)
	for i := 1; i < leftLegs; i++ {
		P(&leftPowers[i]).Mul(&leftPowers[i-1], &omegaSquared)
	}
	n := len(w.U)
	uLeft, vLeft, uRight := make([]E, n), make([]E, n), make([]E, n)
	for k := range n {
		i := (k / 2) % leftLegs
		var rightPower E
		P(&rightPower).Exp(minusOmega, big.NewInt(int64(k-2*i)))
		P(&uLeft[k]).Mul(&w.U[k], &leftPowers[i])
		P(&vLeft[k]).Mul(&w.V[k], &leftPowers[i])
		P(&uRight[k]).Mul(&w.U[k], &rightPower)
	}
	w.CrossPlus[0] = multiply(uLeft, zCirc)
	vMinus := multiply(vLeft, zMinus)
	for i := range vMinus {
		P(&w.CrossPlus[0][i]).Sub(&w.CrossPlus[0][i], &vMinus[i])
	}
	w.CrossPlus[1] = multiply(uLeft, zPlus)
	w.CrossPlus[2] = multiply(vLeft, zPlus)
	w.CrossMinus[0] = multiply(uRight, zMinus)
	w.CrossMinus[1] = multiply(uRight, zCirc)
	for _, polynomial := range w.CrossMinus {
		for i := range polynomial {
			P(&polynomial[i]).Neg(&polynomial[i])
		}
	}
}

// extensionRoot checks that the Frobenius orbit of a root of T^n-c0
// has length n. This also establishes that the binomial is irreducible.
func extensionRoot(c0 fr.Element, n int) (fr.Element, error) {
	return curveExtensionRoot[fr.Element, *fr.Element](c0, n, fr.Modulus())
}

func bn254ExtensionRoot(c0 bnfr.Element, n int) (bnfr.Element, error) {
	return curveExtensionRoot[bnfr.Element, *bnfr.Element](c0, n, bnfr.Modulus())
}

func curveExtensionRoot[E any, P encryptionScalar[E]](c0 E, n int, order *big.Int) (E, error) {
	var zero E
	if n < 2 || n%2 != 0 || P(&c0).IsZero() {
		return zero, errors.New("invalid Praxis extension field")
	}
	order.Sub(order, big.NewInt(1))
	var quotient, remainder big.Int
	quotient.QuoRem(order, big.NewInt(int64(n)), &remainder)
	if remainder.Sign() != 0 {
		return zero, errors.New("Praxis extension degree does not divide the field order minus one")
	}
	var omega, power E
	P(&omega).Exp(c0, &quotient)
	P(&power).Exp(omega, big.NewInt(int64(n)))
	if !P(&power).IsOne() {
		return zero, errors.New("Praxis extension root is outside the expected subgroup")
	}
	left := n
	for p := 2; p <= left/p; p++ {
		if left%p != 0 {
			continue
		}
		P(&power).Exp(omega, big.NewInt(int64(n/p)))
		if P(&power).IsOne() {
			return zero, errors.New("Praxis extension root has smaller order")
		}
		for left%p == 0 {
			left /= p
		}
	}
	if left > 1 {
		P(&power).Exp(omega, big.NewInt(int64(n/left)))
		if P(&power).IsOne() {
			return zero, errors.New("Praxis extension root has smaller order")
		}
	}
	return omega, nil
}

func substitute[E any, P encryptionScalar[E]](coefficients []E, scale E) []E {
	result := make([]E, len(coefficients))
	var power E
	P(&power).SetOne()
	for i := range result {
		P(&result[i]).Mul(&coefficients[i], &power)
		P(&power).Mul(&power, &scale)
	}
	return result
}

func multiply(left, right []fr.Element) []fr.Element {
	domain := fft.NewDomain(uint64(len(left) + len(right) - 1))
	return multiplyOnDomain[fr.Element, *fr.Element](left, right, int(domain.Cardinality),
		func(a []fr.Element) { domain.FFT(a, fft.DIF) },
		func(a []fr.Element) { domain.FFTInverse(a, fft.DIT) })
}

func multiplyBN254(left, right []bnfr.Element) []bnfr.Element {
	domain := bnfft.NewDomain(uint64(len(left) + len(right) - 1))
	return multiplyOnDomain[bnfr.Element, *bnfr.Element](left, right, int(domain.Cardinality),
		func(a []bnfr.Element) { domain.FFT(a, bnfft.DIF) },
		func(a []bnfr.Element) { domain.FFTInverse(a, bnfft.DIT) })
}

func multiplyOnDomain[E any, P encryptionScalar[E]](left, right []E, size int, forward, inverse func([]E)) []E {
	a, b := make([]E, size), make([]E, size)
	copy(a, left)
	copy(b, right)
	forward(a)
	forward(b)
	for i := range a {
		P(&a[i]).Mul(&a[i], &b[i])
	}
	inverse(a)
	return a[:len(left)+len(right)-1]
}

// reduceExtension folds each high coefficient down once. The inputs
// have degree below 2n, and the high coefficients are the quotient.
func reduceExtension[E any, P encryptionScalar[E]](coefficients []E, n int, c0 E) []E {
	for i := n; i < len(coefficients); i++ {
		var term E
		P(&coefficients[i-n]).Add(&coefficients[i-n], P(&term).Mul(&coefficients[i], &c0))
	}
	return coefficients[:n]
}
