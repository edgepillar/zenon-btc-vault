package directfp

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type boundedProductSumCircuit struct {
	Left, Right, Result Limbs
}

func (c *boundedProductSumCircuit) Define(api frontend.API) error {
	rangeLimbs(api, c.Left)
	rangeLimbs(api, c.Right)
	one := Limbs{1, 0, 0, 0}
	f := field{api}
	f.reduceProductSum([]weightedProduct{
		{c.Left, c.Right, -1}, {c.Left, one, 1}, {c.Right, one, 1},
	}, &c.Result, true)
	return nil
}

func TestBoundedProductSum(t *testing.T) {
	one := big.NewInt(1)
	maximum := new(big.Int).Lsh(one, fp.Bits)
	maximum.Sub(maximum, one)
	result := new(big.Int).Mul(maximum, maximum)
	result.Neg(result).Add(result, maximum).Add(result, maximum).Mod(result, fp.Modulus())
	assignmentLimbs := func(value *big.Int) Limbs {
		w := words(value)
		return Limbs{w[0], w[1], w[2], w[3]}
	}

	for _, curve := range []ecc.ID{ecc.BN254, ecc.BW6_761} {
		t.Run(curve.String(), func(t *testing.T) {
			cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &boundedProductSumCircuit{})
			if err != nil {
				t.Fatal(err)
			}
			solve := func(assignment *boundedProductSumCircuit) error {
				t.Helper()
				witness, err := frontend.NewWitness(assignment, curve.ScalarField())
				if err != nil {
					t.Fatal(err)
				}
				return cs.IsSolved(witness)
			}
			valid := boundedProductSumCircuit{
				Left: assignmentLimbs(maximum), Right: assignmentLimbs(maximum), Result: assignmentLimbs(result),
			}
			if err := solve(&valid); err != nil {
				t.Fatalf("the maximum bounded representative failed: %v", err)
			}
			changed := valid
			changed.Result = assignmentLimbs(new(big.Int).Mod(new(big.Int).Add(result, one), fp.Modulus()))
			if err := solve(&changed); err == nil {
				t.Fatal("an incorrect canonical remainder was accepted")
			}
			changed = valid
			changed.Left = assignmentLimbs(new(big.Int).Add(maximum, one))
			if err := solve(&changed); err == nil {
				t.Fatal("a representative outside the 254-bit bound was accepted")
			}
		})
	}
}
