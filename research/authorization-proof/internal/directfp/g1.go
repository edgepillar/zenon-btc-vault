package directfp

import "github.com/consensys/gnark/frontend"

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
	assertSumCanonical(api, w.XCube, Limbs{3, 0, 0, 0, 0, 0}, w.YSquare, w.Wrap)
	return nil
}
