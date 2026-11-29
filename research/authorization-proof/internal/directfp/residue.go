package directfp

import "github.com/consensys/gnark/frontend"

// AssertResidueStep checks a square-and-multiply step with a nonzero root.
// The caller fixes each bit of the scalar order, shares the same root, and
// links the accumulator from one to the final Miller-loop value.
func AssertResidueStep(api frontend.API, before, after, root Fp12, multiply frontend.Variable) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api}
	f.assertCanonical12(before)
	f.assertCanonical12(root)
	var rootSum frontend.Variable = 0
	for _, coefficient := range root.components() {
		for i := range limbCount {
			rootSum = api.Add(rootSum, coefficient.A0[i], coefficient.A1[i])
		}
	}
	// The 48 nonnegative canonical limbs sum to less than 2^70.
	api.AssertIsDifferent(rootSum, 0)
	api.AssertIsBoolean(multiply)
	squared := f.square12(before)
	f.assertEqual12(f.select12(multiply, f.mul12(squared, root), squared), after)
	return nil
}
