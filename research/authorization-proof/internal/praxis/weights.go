package praxis

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr/fft"
)

// Weights holds the two products in the extension field and the three
// corresponding quotients from division of the ties by T^n-c0.
type Weights struct {
	U, V fr.Vector
	Ties [3]fr.Vector
}

// BuildWeights constructs the weights of Praxis Section 5.1. The exact
// tie quotients are needed for the cancellation pairings in Dec.
func BuildWeights(form fr.Vector, c0 fr.Element) (Weights, error) {
	n := len(form)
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
	return result, nil
}

// extensionRoot checks that the Frobenius orbit of a root of T^n-c0
// has length n. This also establishes that the binomial is irreducible.
func extensionRoot(c0 fr.Element, n int) (fr.Element, error) {
	if n < 2 || n%2 != 0 || c0.IsZero() {
		return fr.Element{}, errors.New("invalid Praxis extension field")
	}
	order := fr.Modulus()
	order.Sub(order, big.NewInt(1))
	var quotient, remainder big.Int
	quotient.QuoRem(order, big.NewInt(int64(n)), &remainder)
	if remainder.Sign() != 0 {
		return fr.Element{}, errors.New("Praxis extension degree does not divide the field order minus one")
	}
	var omega, power fr.Element
	omega.Exp(c0, &quotient)
	if !power.Exp(omega, big.NewInt(int64(n))).IsOne() {
		return fr.Element{}, errors.New("Praxis extension root is outside the expected subgroup")
	}
	left := n
	for p := 2; p <= left/p; p++ {
		if left%p != 0 {
			continue
		}
		if power.Exp(omega, big.NewInt(int64(n/p))).IsOne() {
			return fr.Element{}, errors.New("Praxis extension root has smaller order")
		}
		for left%p == 0 {
			left /= p
		}
	}
	if left > 1 && power.Exp(omega, big.NewInt(int64(n/left))).IsOne() {
		return fr.Element{}, errors.New("Praxis extension root has smaller order")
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
