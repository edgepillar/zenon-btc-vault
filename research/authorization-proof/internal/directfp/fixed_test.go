package directfp

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type fixedMultiplierCircuit struct {
	Value, Result Limbs
	Ratio         FixedMultiplier `gnark:",public"`
	AddOne        bool             `gnark:"-"`
	BoundedOutput bool             `gnark:"-"`
}

func (c *fixedMultiplierCircuit) Define(api frontend.API) error {
	rangeLimbs(api, c.Value)
	result := (field{api}).mulFixed(c.Value, c.Ratio, c.AddOne, c.BoundedOutput)
	for i := range result {
		api.AssertIsEqual(result[i], c.Result[i])
	}
	return nil
}

func TestFixedMultiplier(t *testing.T) {
	one, p := big.NewInt(1), fp.Modulus()
	value := new(big.Int).Sub(new(big.Int).Lsh(one, fp.Bits), one)
	cases := []*big.Int{
		new(big.Int), one, new(big.Int).Sub(p, one),
		new(big.Int).Rsh(p, 1), new(big.Int).Quo(p, big.NewInt(751)),
	}
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BW6_761} {
		t.Run(curve.String(), func(t *testing.T) {
			for _, bounded := range []bool{false, true} {
				cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &fixedMultiplierCircuit{AddOne: true, BoundedOutput: bounded})
				if err != nil {
					t.Fatal(err)
				}
				solve := func(assignment *fixedMultiplierCircuit) error {
					w, err := frontend.NewWitness(assignment, curve.ScalarField())
					if err != nil {
						return err
					}
					return cs.IsSolved(w)
				}
				for _, coefficient := range cases {
					result := new(big.Int).Mul(value, coefficient)
					result.Add(result, one).Mod(result, p)
					assignment := fixedMultiplierCircuit{
						Value: ValueOfFp(value), Result: ValueOfFp(result),
						Ratio: ValueOfFixedMultiplier(*new(fp.Element).SetBigInt(coefficient)),
					}
					if err := solve(&assignment); err != nil {
						t.Fatalf("fixed multiplier %s rejected its expected result (bounded=%t): %v", coefficient, bounded, err)
					}
					result.Add(result, one).Mod(result, p)
					assignment.Result = ValueOfFp(result)
					if err := solve(&assignment); err == nil {
						t.Fatalf("fixed multiplier %s accepted a changed result (bounded=%t)", coefficient, bounded)
					}
				}
			}
		})
	}
}
