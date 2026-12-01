package directfp

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark/frontend"
)

// Fp6 holds the coefficients in the cubic extension v^3 = 9+u.
type Fp6 struct{ B0, B1, B2 Fp2 }

// Fp12 holds the coefficients in the quadratic extension w^2 = v.
type Fp12 struct{ C0, C1 Fp6 }

func (a Fp12) components() [6]Fp2 {
	return [6]Fp2{a.C0.B0, a.C0.B1, a.C0.B2, a.C1.B0, a.C1.B1, a.C1.B2}
}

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
	f := field{api: api}
	f.assertCanonical12(a)
	f.assertCanonical12(b)
	f.convolveTower(a.powers(), b.powers(), 6, false, result.powers(), false)
	return nil
}

func (f field) assertCanonical12(a Fp12) {
	for _, coefficient := range a.components() {
		assertCanonical(f.api, coefficient.A0, coefficient.A1)
	}
}

func (f field) mul12(a, b Fp12) Fp12 {
	return f.mul12Sparse(a, b.powers())
}

func (a Fp12) powers() []towerTerm {
	return []towerTerm{
		{power: 0, value: a.C0.B0}, {power: 1, value: a.C1.B0}, {power: 2, value: a.C0.B1},
		{power: 3, value: a.C1.B1}, {power: 4, value: a.C0.B2}, {power: 5, value: a.C1.B2},
	}
}

func (f field) mul12Sparse(a Fp12, b []towerTerm) Fp12 {
	return fp12FromPowers(f.convolveTower(a.powers(), b, 6, false, nil, false))
}

func fp12FromPowers(product []Fp2) Fp12 {
	return Fp12{Fp6{product[0], product[2], product[4]}, Fp6{product[1], product[3], product[5]}}
}

type towerTerm struct {
	power       int
	value       Fp2
	multipliers [2]*big.Int
}

type towerCoefficient struct{ real, imaginary []weightedProduct }

func towerProducts(a, b []towerTerm, degree int, square, conjugateB bool) []towerCoefficient {
	coefficients := make([]towerCoefficient, degree)
	for i, left := range a {
		for j, right := range b {
			if square && j < i {
				continue
			}
			multiple := int64(1)
			if square && j > i {
				multiple = 2
			}
			if conjugateB && right.power%2 == 1 {
				multiple = -multiple
			}
			power := left.power + right.power
			out := &coefficients[power%degree]
			x, y := left.value, right.value
			weight := multiple
			if power >= degree {
				// Multiplication by 9+u sends (real, imaginary) to
				// (9*real-imaginary, real+9*imaginary).
				weight *= 9
				out.real = append(out.real,
					weightedProduct{x.A0, y.A1, -multiple, right.multipliers[1]}, weightedProduct{x.A0, y.A0, weight, right.multipliers[0]},
					weightedProduct{x.A1, y.A0, -multiple, right.multipliers[0]}, weightedProduct{x.A1, y.A1, -weight, right.multipliers[1]})
				out.imaginary = append(out.imaginary,
					weightedProduct{x.A0, y.A0, multiple, right.multipliers[0]}, weightedProduct{x.A0, y.A1, weight, right.multipliers[1]},
					weightedProduct{x.A1, y.A1, -multiple, right.multipliers[1]}, weightedProduct{x.A1, y.A0, weight, right.multipliers[0]})
				continue
			}
			out.real = append(out.real, weightedProduct{x.A0, y.A0, weight, right.multipliers[0]}, weightedProduct{x.A1, y.A1, -weight, right.multipliers[1]})
			out.imaginary = append(out.imaginary, weightedProduct{x.A0, y.A1, weight, right.multipliers[1]}, weightedProduct{x.A1, y.A0, weight, right.multipliers[0]})
		}
	}
	return coefficients
}

// convolveTower reduces the polynomial product modulo X^degree-(9+u).
// Each base-field coefficient has one quotient and one set of carries.
// When a target is supplied, the reductions bind directly to its coefficients.
func (f field) convolveTower(a, b []towerTerm, degree int, square bool, target []towerTerm, bounded bool) []Fp2 {
	coefficients := towerProducts(a, b, degree, square, false)
	if target != nil {
		for _, term := range target {
			coefficient := coefficients[term.power]
			f.reduceProductSum(coefficient.real, &term.value.A0, bounded)
			f.reduceProductSum(coefficient.imaginary, &term.value.A1, bounded)
		}
		return nil
	}
	product := make([]Fp2, degree)
	for i, coefficient := range coefficients {
		if len(coefficient.real) == 0 {
			product[i] = Fp2{zero, zero}
			continue
		}
		product[i] = Fp2{f.reduceProductSum(coefficient.real, nil, bounded), f.reduceProductSum(coefficient.imaginary, nil, bounded)}
	}
	return product
}

// assertTowerProductEquality compares two products directly. An optional
// conjugation changes the signs at odd powers in the last factor. That
// factor can use the wider fixed-coefficient bounds.
func (f field) assertTowerProductEquality(a, b, c, d []towerTerm, square, conjugateD, wideD bool) {
	left := towerProducts(a, b, 6, square, false)
	right := towerProducts(c, d, 6, false, conjugateD)
	check := func(positive, negative []weightedProduct) {
		for i := range negative {
			negative[i].weight = -negative[i].weight
		}
		terms := append(positive, negative...)
		if wideD {
			f.reduceMillerWideProductSum(terms, len(positive), false)
			return
		}
		f.reduceProductSum(terms, &zero, true)
	}
	for i, coefficient := range left {
		check(coefficient.real, right[i].real)
		check(coefficient.imaginary, right[i].imaginary)
	}
}

// assertMixedMillerSquare checks the square quotient with the four
// wide fixed-line coordinates still present. Bounded terms use their
// original operand bounds when sizing the exact reductions.
func (f field) assertMixedMillerSquare(before, after Fp12, bounded, wide []towerTerm) {
	left := towerProducts(before.powers(), before.powers(), 6, true, false)
	right := towerProducts(after.powers(), bounded, 6, false, true)
	wideRight := towerProducts(after.powers(), wide, 6, false, true)
	check := func(positive, negative, wideNegative []weightedProduct) {
		for i := range negative {
			negative[i].weight = -negative[i].weight
		}
		for i := range wideNegative {
			wideNegative[i].weight = -wideNegative[i].weight
		}
		terms := append(append(positive, negative...), wideNegative...)
		f.reduceMillerWideProductSum(terms, len(positive)+len(negative), false)
	}
	for i, coefficient := range left {
		check(coefficient.real, right[i].real, wideRight[i].real)
		check(coefficient.imaginary, right[i].imaginary, wideRight[i].imaginary)
	}
}
