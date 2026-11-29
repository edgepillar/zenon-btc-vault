package directfp

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/frontend"
)

// AssertResidueSquare checks the transition for a zero exponent bit.
func AssertResidueSquare(api frontend.API, before, after Fp12) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	f.assertCanonical12(before)
	f.assertEqual12(f.square12(before), after)
	return nil
}

// AssertResidueSquareMultiply checks the transition for a one exponent bit.
// The caller links the accumulator and shares the root with the other steps.
func AssertResidueSquareMultiply(api frontend.API, before, after, root Fp12) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	f.assertCanonical12(before)
	f.assertCanonical12(root)
	f.assertNonzero12(root)
	f.assertEqual12(f.mul12(f.square12(before), root), after)
	return nil
}

// AssertResidueTerminal checks miller^3 * root^(p^2) =
// power * root^(p^3) * root^p. The linked power is root^(6u+2).
// For BN254, gcd(6u+2+p^3-p^2+p, p^12-1) is 3r. For a nonzero
// root, this equality therefore shows the Miller value is an r-th power.
func AssertResidueTerminal(api frontend.API, miller, root, power Fp12) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	f.assertCanonical12(miller)
	f.assertCanonical12(root)
	f.assertCanonical12(power)
	f.assertNonzero12(root)
	cube := f.mul12(f.square12(miller), miller)
	left := f.mul12(cube, f.frobenius12(root, 2))
	right := f.mul12(power, f.mul12(f.frobenius12(root, 3), f.frobenius12(root, 1)))
	f.assertEqual12(left, right)
	return nil
}

func (f field) assertNonzero12(root Fp12) {
	var sum frontend.Variable = 0
	for _, coefficient := range root.components() {
		for i := range limbCount {
			sum = f.api.Add(sum, coefficient.A0[i], coefficient.A1[i])
		}
	}
	// The 48 nonnegative canonical limbs sum to less than 2^70.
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
			coefficients[i] = f.mul2(coefficients[i], ValueOfFp2(factor[degree]))
		}
	}
	return Fp12{
		Fp6{coefficients[0], coefficients[1], coefficients[2]},
		Fp6{coefficients[3], coefficients[4], coefficients[5]},
	}
}
