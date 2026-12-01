package directfp

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type nonzeroFp2Circuit struct{ Value Fp2 }

func (c *nonzeroFp2Circuit) Define(api frontend.API) error {
	assertCanonical(api, c.Value.A0, c.Value.A1)
	(field{api}).assertNonzero2(c.Value)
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
