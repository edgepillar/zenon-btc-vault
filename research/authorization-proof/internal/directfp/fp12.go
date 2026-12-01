package directfp

import (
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
	f := field{api}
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

func (f field) assertEqual12(a, b Fp12) {
	want := b.components()
	for i, actual := range a.components() {
		f.assertEqual2(actual, want[i])
	}
}

func (f field) mul12(a, b Fp12) Fp12 {
	return f.mul12Sparse(a, b.powers())
}

func (a Fp12) powers() []towerTerm {
	return []towerTerm{
		{0, a.C0.B0}, {1, a.C1.B0}, {2, a.C0.B1},
		{3, a.C1.B1}, {4, a.C0.B2}, {5, a.C1.B2},
	}
}

func (f field) mul12Sparse(a Fp12, b []towerTerm) Fp12 {
	return fp12FromPowers(f.convolveTower(a.powers(), b, 6, false, nil, false))
}

func fp12FromPowers(product []Fp2) Fp12 {
	return Fp12{Fp6{product[0], product[2], product[4]}, Fp6{product[1], product[3], product[5]}}
}

func (f field) mul6(a, b Fp6) Fp6 {
	product := f.convolveTower(
		[]towerTerm{{0, a.B0}, {1, a.B1}, {2, a.B2}},
		[]towerTerm{{0, b.B0}, {1, b.B1}, {2, b.B2}}, 3, false, nil, false,
	)
	return Fp6{product[0], product[1], product[2]}
}

type towerTerm struct {
	power int
	value Fp2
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
				out.real = append(out.real, weightedProduct{x.A0, y.A1, -multiple}, weightedProduct{x.A1, y.A0, -multiple})
				out.imaginary = append(out.imaginary, weightedProduct{x.A0, y.A0, multiple}, weightedProduct{x.A1, y.A1, -multiple})
			}
			out.real = append(out.real, weightedProduct{x.A0, y.A0, weight}, weightedProduct{x.A1, y.A1, -weight})
			out.imaginary = append(out.imaginary, weightedProduct{x.A0, y.A1, weight}, weightedProduct{x.A1, y.A0, weight})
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

// assertTowerProductEquality compares two products directly. Conjugating
// the last factor changes only the signs of coefficients at odd powers.
func (f field) assertTowerProductEquality(a, b, c, d []towerTerm, square bool) {
	left := towerProducts(a, b, 6, square, false)
	right := towerProducts(c, d, 6, false, true)
	check := func(positive, negative []weightedProduct) {
		for i := range negative {
			negative[i].weight = -negative[i].weight
		}
		f.reduceProductSum(append(positive, negative...), &zero, true)
	}
	for i, coefficient := range left {
		check(coefficient.real, right[i].real)
		check(coefficient.imaginary, right[i].imaginary)
	}
}
