package directfp

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type nonzeroFp2Circuit struct{ Value Fp2 }

func (c *nonzeroFp2Circuit) Define(api frontend.API) error {
	assertCanonical(api, c.Value.A0, c.Value.A1)
	(field{api: api}).assertNonzero2(c.Value)
	return nil
}

func TestNonzeroHighLimbs(t *testing.T) {
	high := ValueOfFp(new(big.Int).Lsh(big.NewInt(1), (limbCount-1)*limbBits))
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BW6_761} {
		t.Run(curve.String(), func(t *testing.T) {
			cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &nonzeroFp2Circuit{})
			if err != nil {
				t.Fatal(err)
			}
			for _, test := range []struct {
				value Fp2
				valid bool
			}{{Fp2{high, zero}, true}, {Fp2{zero, high}, true}, {Fp2{zero, zero}, false}} {
				w, err := frontend.NewWitness(&nonzeroFp2Circuit{Value: test.value}, curve.ScalarField())
				if err != nil {
					t.Fatal(err)
				}
				if err := cs.IsSolved(w); (err == nil) != test.valid {
					t.Fatalf("nonzero check disagrees with the high-limb control: %v", err)
				}
			}
		})
	}
}

type distinctFp2Circuit struct{ Left, Right Fp2 }

func (c *distinctFp2Circuit) Define(api frontend.API) error {
	assertCanonical(api, c.Left.A0, c.Left.A1, c.Right.A0, c.Right.A1)
	(field{api: api}).assertDistinct2(c.Left, c.Right)
	return nil
}

func TestFp2DistinctLimbs(t *testing.T) {
	high := ValueOfFp(new(big.Int).Lsh(big.NewInt(1), (limbCount-1)*limbBits))
	maxLow := singleLimb(1<<limbBits - 1)
	zeroFp2 := Fp2{zero, zero}
	// Selecting one limb on identical inputs must still fail the gap check.
	forceFirst := solver.OverrideHint(solver.GetHintID(selectDifferentLimb), func(_ *big.Int, _ []*big.Int, outputs []*big.Int) error {
		for _, digit := range outputs {
			digit.SetUint64(0)
		}
		outputs[0].SetUint64(1)
		return nil
	})
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BW6_761} {
		t.Run(curve.String(), func(t *testing.T) {
			cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &distinctFp2Circuit{})
			if err != nil {
				t.Fatal(err)
			}
			for _, valid := range []distinctFp2Circuit{
				{Fp2{high, zero}, zeroFp2}, {zeroFp2, Fp2{zero, high}},
				{Fp2{maxLow, zero}, zeroFp2}, {zeroFp2, Fp2{maxLow, zero}},
				{Fp2{ValueOfFp(ecc.BN254.ScalarField()), zero}, zeroFp2},
			} {
				w, err := frontend.NewWitness(&valid, curve.ScalarField())
				if err != nil {
					t.Fatal(err)
				}
				if err := cs.IsSolved(w); err != nil {
					t.Fatalf("the distinct-limb control was rejected: %v", err)
				}
			}
			equal := Fp2{high, maxLow}
			w, err := frontend.NewWitness(&distinctFp2Circuit{equal, equal}, curve.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if err := cs.IsSolved(w, forceFirst); err == nil {
				t.Fatal("equal coordinates passed with a selected zero difference")
			}
		})
	}
}
