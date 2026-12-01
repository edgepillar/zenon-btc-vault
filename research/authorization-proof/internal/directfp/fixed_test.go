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
	result := (field{api: api}).mulFixed(c.Value, c.Ratio, c.AddOne, c.BoundedOutput)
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

type fixedMillerLinearCircuit struct {
	Value, Result Limbs
	Shifted       MillerShiftedScale
	Coefficient   MillerCoefficient
}

func (c *fixedMillerLinearCircuit) Define(api frontend.API) error {
	rangeLimbs(api, c.Value)
	f := field{api: api}
	f.assertMillerShiftedScale(c.Value, c.Shifted)
	result := f.millerFixedMul(c.Value, c.Shifted, c.Coefficient, true, false)
	for i := range result {
		api.AssertIsEqual(result[i], c.Result[i])
	}
	return nil
}

func TestFixedMillerLinear(t *testing.T) {
	const maxDigit = 1<<millerChunkBits - 1
	one, p := big.NewInt(1), fp.Modulus()
	maximum := new(big.Int).Sub(p, one)
	coefficient := new(big.Int).Sub(new(big.Int).Lsh(one, millerChunkCount*millerChunkBits), one)
	want := new(big.Int).Mul(maximum, coefficient)
	want.Add(want, one).Mod(want, p)
	valid := fixedMillerLinearCircuit{Value: ValueOfFp(maximum), Result: ValueOfFp(want)}
	var scale fp.Element
	scale.SetBigInt(maximum)
	valid.Shifted = ValueOfMillerShiftedScale(scale)
	for i := range valid.Coefficient {
		valid.Coefficient[i] = uint64(maxDigit)
	}
	changed := valid
	changed.Result = ValueOfFp(new(big.Int).Mod(new(big.Int).Add(want, one), p))
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BW6_761} {
		t.Run(curve.String(), func(t *testing.T) {
			cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &fixedMillerLinearCircuit{})
			if err != nil {
				t.Fatal(err)
			}
			w, err := frontend.NewWitness(&valid, curve.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if err := cs.IsSolved(w); err != nil {
				t.Fatalf("maximum fixed Miller inputs failed: %v", err)
			}
			w, err = frontend.NewWitness(&changed, curve.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if err := cs.IsSolved(w); err == nil {
				t.Fatal("fixed Miller reduction accepted a changed remainder")
			}
			changedCarry := valid
			changedCarry.Shifted.Carries[0] = valid.Shifted.Carries[0].(uint64) ^ 1
			w, err = frontend.NewWitness(&changedCarry, curve.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if err := cs.IsSolved(w); err == nil {
				t.Fatal("fixed Miller reduction accepted a changed shift carry")
			}
		})
	}
}
