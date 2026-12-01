package praxis

import (
	"errors"
	"fmt"
	"math/big"

	bnfr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr/fft"
)

// Weights holds the two products in the extension field and the three
// corresponding quotients from division of the ties by T^n-c0.
type Weights struct {
	U, V fr.Vector
	Ties [3]fr.Vector
	// CrossPlus holds the epsilon terms for ties 1, 2 and 3.
	// CrossMinus holds the inverse-epsilon terms for ties 2 and 3.
	CrossPlus  [3]fr.Vector
	CrossMinus [2]fr.Vector
}

// BuildWeights constructs the weights of Praxis Section 5.1. The exact
// tie quotients are needed for the cancellation pairings in Dec.
func BuildWeights(form fr.Vector, c0 fr.Element, leftLegs int) (Weights, error) {
	n := len(form)
	if leftLegs <= 0 || n/2%leftLegs != 0 {
		return Weights{}, errors.New("the Praxis grid must partition the weight exponents")
	}
	omega, err := extensionRoot(c0, n)
	if err != nil {
		return Weights{}, err
	}
	minus := fr.One()
	minus.Neg(&minus)
	var minusOverOmega, minusOmega fr.Element
	minusOverOmega.Div(&minus, &omega)
	minusOmega.Neg(&omega)
	zMinus := substitute(form, minusOverOmega)
	zCirc := substitute(form, minus)
	zPlus := substitute(form, minusOmega)
	result := Weights{
		U: reduceExtension(multiply(form, zMinus), n, c0),
		V: reduceExtension(multiply(form, zCirc), n, c0),
	}
	for i := 1; i < n; i += 2 {
		if !result.V[i].IsZero() {
			return Weights{}, errors.New("the Praxis V weights must have even degree")
		}
	}
	uRotated := substitute(result.U, minusOmega)
	for i, tie := range [...][4]fr.Vector{
		{result.U, zCirc, result.V, zMinus},
		{result.U, zPlus, uRotated, zMinus},
		{result.V, zPlus, uRotated, zCirc},
	} {
		positive, negative := multiply(tie[0], tie[1]), multiply(tie[2], tie[3])
		for j := range positive {
			positive[j].Sub(&positive[j], &negative[j])
		}
		low := reduceExtension(positive, n, c0)
		for j := range low {
			if !low[j].IsZero() {
				return Weights{}, fmt.Errorf("Praxis tie %d has a nonzero remainder", i+1)
			}
		}
		result.Ties[i] = positive[n:]
	}
	result.buildCrossTerms(omega, leftLegs, zMinus, zCirc, zPlus)
	return result, nil
}

// buildCrossTerms follows equation (6) for the optimized factor grid.
func (w *Weights) buildCrossTerms(omega fr.Element, leftLegs int, zMinus, zCirc, zPlus fr.Vector) {
	leftPowers := make(fr.Vector, leftLegs)
	leftPowers[0].SetOne()
	var omegaSquared, minusOmega fr.Element
	omegaSquared.Square(&omega)
	minusOmega.Neg(&omega)
	for i := 1; i < leftLegs; i++ {
		leftPowers[i].Mul(&leftPowers[i-1], &omegaSquared)
	}
	n := len(w.U)
	uLeft, vLeft, uRight := make(fr.Vector, n), make(fr.Vector, n), make(fr.Vector, n)
	for k := range n {
		i := (k / 2) % leftLegs
		var rightPower fr.Element
		rightPower.Exp(minusOmega, big.NewInt(int64(k-2*i)))
		uLeft[k].Mul(&w.U[k], &leftPowers[i])
		vLeft[k].Mul(&w.V[k], &leftPowers[i])
		uRight[k].Mul(&w.U[k], &rightPower)
	}
	w.CrossPlus[0] = multiply(uLeft, zCirc)
	vMinus := multiply(vLeft, zMinus)
	for i := range vMinus {
		w.CrossPlus[0][i].Sub(&w.CrossPlus[0][i], &vMinus[i])
	}
	w.CrossPlus[1] = multiply(uLeft, zPlus)
	w.CrossPlus[2] = multiply(vLeft, zPlus)
	w.CrossMinus[0] = multiply(uRight, zMinus)
	w.CrossMinus[1] = multiply(uRight, zCirc)
	for _, polynomial := range w.CrossMinus {
		for i := range polynomial {
			polynomial[i].Neg(&polynomial[i])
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

func substitute(coefficients fr.Vector, scale fr.Element) fr.Vector {
	result := make(fr.Vector, len(coefficients))
	power := fr.One()
	for i := range result {
		result[i].Mul(&coefficients[i], &power)
		power.Mul(&power, &scale)
	}
	return result
}

func multiply(left, right fr.Vector) fr.Vector {
	length := len(left) + len(right) - 1
	domain := fft.NewDomain(uint64(length))
	a, b := make(fr.Vector, domain.Cardinality), make(fr.Vector, domain.Cardinality)
	copy(a, left)
	copy(b, right)
	domain.FFT(a, fft.DIF)
	domain.FFT(b, fft.DIF)
	for i := range a {
		a[i].Mul(&a[i], &b[i])
	}
	domain.FFTInverse(a, fft.DIT)
	return a[:length]
}

// reduceExtension folds each high coefficient down once. The inputs
// have degree below 2n, and the high coefficients are the quotient.
func reduceExtension(coefficients fr.Vector, n int, c0 fr.Element) fr.Vector {
	for i := n; i < len(coefficients); i++ {
		var term fr.Element
		coefficients[i-n].Add(&coefficients[i-n], term.Mul(&coefficients[i], &c0))
	}
	return coefficients[:n]
}
