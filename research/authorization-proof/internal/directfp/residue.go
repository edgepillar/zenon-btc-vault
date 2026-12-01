package directfp

import (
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
	f := field{api}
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
	even := []towerTerm{{0, correction.B0}, {2, correction.B1}, {4, correction.B2}}
	f.assertTowerProductEquality(accumulator.powers(), factor.powers(), squared.powers(), even, false, false)
	return nil
}

func (f field) assertNonzero12(root Fp12) {
	var sum frontend.Variable = 0
	for _, coefficient := range root.components() {
		for i := range limbCount {
			sum = f.api.Add(sum, coefficient.A0[i], coefficient.A1[i])
		}
	}
	// The 180 nonnegative canonical limbs sum to less than 2^26.
	f.api.AssertIsDifferent(sum, 0)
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
		if power%2 != 0 {
			coefficients[i].A1 = f.sub(zero, coefficients[i].A1)
		}
		if degree != 0 {
			if factor[degree].A1.IsZero() {
				ratio := ValueOfFixedMultiplier(factor[degree].A0)
				coefficients[i] = Fp2{f.mulFixed(coefficients[i].A0, ratio, false), f.mulFixed(coefficients[i].A1, ratio, false)}
			} else {
				coefficients[i] = f.mul2(coefficients[i], ValueOfFp2(factor[degree]))
			}
		}
	}
	return Fp12{
		Fp6{coefficients[0], coefficients[1], coefficients[2]},
		Fp6{coefficients[3], coefficients[4], coefficients[5]},
	}
}
