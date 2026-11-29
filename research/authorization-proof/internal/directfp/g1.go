package directfp

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/frontend"
)

// G1Witness supplies the intermediate residues for a finite affine point.
// Wrap is one exactly when adding three to XCube crosses the base modulus.
type G1Witness struct {
	XSquare, XCube, YSquare Limbs
	Wrap                    frontend.Variable
}

// AssertFiniteG1 constrains canonical coordinates on y^2 = x^3 + 3 over Fp.
// BN254 G1 has cofactor one. The finite affine equation excludes infinity.
func AssertFiniteG1(api frontend.API, x, y Limbs, w G1Witness) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	assertCanonical(api, x, y, w.XSquare, w.XCube, w.YSquare)
	if err := assertMulCanonical(api, x, x, w.XSquare); err != nil {
		return err
	}
	if err := assertMulCanonical(api, w.XSquare, x, w.XCube); err != nil {
		return err
	}
	if err := assertMulCanonical(api, y, y, w.YSquare); err != nil {
		return err
	}
	assertAddThree(api, w.XCube, w.YSquare, w.Wrap)
	return nil
}

// assertAddThree takes canonical residues. Each column checks
// x_i + carry_i - wrap*p_i - y_i = 2^64 * carry_(i+1).
func assertAddThree(api frontend.API, x, y Limbs, wrap frontend.Variable) {
	api.AssertIsBoolean(wrap)
	radix := new(big.Int).Lsh(big.NewInt(1), limbBits)
	inverse := new(big.Int).ModInverse(radix, fr.Modulus())
	modulus := words(fp.Modulus())
	var carry frontend.Variable = 3
	for i := range limbCount {
		difference := api.Sub(api.Add(x[i], carry), api.Mul(wrap, modulus[i]), y[i])
		if i == limbCount-1 {
			api.AssertIsEqual(difference, 0)
			break
		}
		carry = api.Mul(difference, inverse)
		// The shifted range bounds the carry in [-1, 2]. With the limb
		// bounds this makes the equation exact over the integers.
		api.ToBinary(api.Add(carry, 1), 2)
	}
}
