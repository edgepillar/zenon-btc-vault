package directfp

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/frontend"
)

// AssertMillerResidue checks accumulator * inverse^(p^3+p) =
// correction * inverse^(p^2). The linked Miller loop starts with inverse
// to include its (6u+2)-th power in accumulator. The equation proves the
// Miller value times inverse^(6u+2+p^3-p^2+p) lies in Fp6*.
func AssertMillerResidue(api frontend.API, accumulator, inverse Fp12, correction Fp6) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api: api}
	f.assertCanonical12(accumulator)
	f.assertCanonical12(inverse)
	for _, coefficient := range [...]Fp2{correction.B0, correction.B1, correction.B2} {
		assertCanonical(api, coefficient.A0, coefficient.A1)
	}
	f.assertNonzero12(accumulator)
	f.assertNonzero12(inverse)
	squared := f.frobenius12(inverse, 2)
	// (inverse * inverse^(p^2))^p = inverse^(p^3+p).
	factor := f.frobenius12(f.mul12(inverse, squared), 1)
	even := []towerTerm{{power: 0, value: correction.B0}, {power: 2, value: correction.B1}, {power: 4, value: correction.B2}}
	f.assertTowerProductEquality(accumulator.powers(), factor.powers(), squared.powers(), even, false, false, false)
	return nil
}

// AssertFoldedMillerResidue moves the fixed Miller value to the correction
// side and folds the Frobenius maps into the adjoining products. Only
// inverse * inverse^(p^2) requires a materialized field element. A nil
// correction fixes the right-hand multiplier to the Fp6 unit.
func AssertFoldedMillerResidue(api frontend.API, accumulator, inverse Fp12, correction *Fp6, fixedInverse bn254.E12) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	if widerScalarField(api.Compiler().Field()) || fixedInverse.IsZero() {
		return errors.New("folded Miller residue requires BN254 and an invertible fixed factor")
	}
	f := field{api: api, compactFold: &foldedOperandCache{format: &millerFoldedFormat}}
	f.assertCanonical12(accumulator)
	f.assertCanonical12(inverse)
	f.assertNonzero12(accumulator)
	f.assertNonzero12(inverse)
	even := []towerTerm{{power: 0, value: Fp2{ValueOfFp(big.NewInt(1)), zero}}}
	if correction != nil {
		for _, coefficient := range [...]Fp2{correction.B0, correction.B1, correction.B2} {
			assertCanonical(api, coefficient.A0, coefficient.A1)
		}
		even = []towerTerm{{power: 0, value: correction.B0}, {power: 2, value: correction.B1}, {power: 4, value: correction.B2}}
	}
	squared := foldedTowerMap(inverse, func(a *bn254.E12) { a.FrobeniusSquare(a) })
	product := fp12FromPowers(f.convolveTower(inverse.powers(), squared, 6, false, nil, true))
	factor := foldedTowerMap(product, func(a *bn254.E12) { a.Frobenius(a) })
	base := foldedTowerMap(inverse, func(a *bn254.E12) { a.FrobeniusSquare(a).Mul(a, &fixedInverse) })
	f.assertTowerProductEquality(accumulator.powers(), factor, even, base, false, false, false)
	return nil
}

// foldedTowerMap compiles an Fp-linear map by evaluating it on the
// twelve base-field unit vectors. Each output coefficient stays a sum
// of literal multiples so the next product can reduce it in one step.
func foldedTowerMap(value Fp12, transform func(*bn254.E12)) []towerTerm {
	components := func(a *bn254.E12) [6]*bn254.E2 {
		return [6]*bn254.E2{&a.C0.B0, &a.C1.B0, &a.C0.B1, &a.C1.B1, &a.C0.B2, &a.C1.B2}
	}
	var terms []towerTerm
	for _, term := range value.powers() {
		for i, limb := range [2]Limbs{term.value.A0, term.value.A1} {
			var basis bn254.E12
			unit := components(&basis)[term.power]
			if i == 0 {
				unit.A0.SetOne()
			} else {
				unit.A1.SetOne()
			}
			transform(&basis)
			for power, coefficient := range components(&basis) {
				if !coefficient.IsZero() {
					terms = append(terms, towerTerm{power: power, value: Fp2{limb, limb},
						multipliers: [2]*big.Int{coefficient.A0.BigInt(new(big.Int)), coefficient.A1.BigInt(new(big.Int))}})
				}
			}
		}
	}
	return terms
}

func (f field) assertNonzero12(root Fp12) {
	var sum frontend.Variable = 0
	for _, coefficient := range root.components() {
		for i := range limbCount {
			sum = f.api.Add(sum, coefficient.A0[i], coefficient.A1[i])
		}
	}
	f.assertNonzeroLimbSum(sum, 12*limbCount)
}

func (f field) frobenius12(a Fp12, power int64) Fp12 {
	// w^6=9+u and p is one modulo six. The coefficient of w^i is
	// conjugated over Fp2 for odd powers and scaled by (9+u)^(i*(p^power-1)/6).
	exponent := new(big.Int).Exp(fp.Modulus(), big.NewInt(power), nil)
	exponent.Sub(exponent, big.NewInt(1))
	exponent.Quo(exponent, big.NewInt(6))
	var factor [6]bn254.E2
	factor[0].SetOne()
	factor[1].Exp(g2Twist(), exponent)
	for i := 2; i < len(factor); i++ {
		factor[i].Mul(&factor[i-1], &factor[1])
	}
	coefficients := a.components()
	for i, degree := range [...]int{0, 2, 4, 1, 3, 5} {
		coefficients[i] = f.frobeniusCoefficient(coefficients[i], factor[degree], power%2 != 0)
	}
	return Fp12{
		Fp6{coefficients[0], coefficients[1], coefficients[2]},
		Fp6{coefficients[3], coefficients[4], coefficients[5]},
	}
}
