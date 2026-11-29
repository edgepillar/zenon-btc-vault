package main

import (
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

type directResidueStep struct {
	Before, After, Root directfp.Fp12
	Multiply            frontend.Variable `gnark:",public"`
}

func (c *directResidueStep) Define(api frontend.API) error {
	return directfp.AssertResidueStep(api, c.Before, c.After, c.Root, c.Multiply)
}

// In the cyclic group Fp12*, the image of taking an r-th power is the
// kernel of exponentiation by (p^12-1)/r. Check the former using a root
// witness and every step of exponentiation by the fixed prime r.
func checkRetainedPairingResidue(t *testing.T, kind string, miller bn254.E12) {
	t.Helper()
	r := fr.Modulus()
	groupOrder := new(big.Int).Exp(fp.Modulus(), big.NewInt(12), nil)
	groupOrder.Sub(groupOrder, big.NewInt(1))
	var exponent, remainder big.Int
	exponent.QuoRem(groupOrder, r, &remainder)
	if remainder.Sign() != 0 || miller.IsZero() {
		t.Fatal("the residue check requires a nonzero Miller value and the BN254 subgroup order")
	}
	rootExponent := new(big.Int).ModInverse(r, &exponent)
	if rootExponent == nil {
		t.Fatal("BN254 target-field cofactor has no inverse for root selection")
	}
	var root bn254.E12
	root.Exp(miller, rootExponent)
	cs, err := compilePath(ecc.BN254, "release-"+kind+"-residue-step", &directResidueStep{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cs.GetCommitments().CommitmentIndexes()) != 0 {
		t.Fatal("the retained residue step introduced a backend commitment")
	}
	solve := func(step *directResidueStep) error {
		t.Helper()
		w, err := frontend.NewWitness(step, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		_, err = cs.Solve(w)
		return err
	}
	var accumulator bn254.E12
	accumulator.SetOne()
	step := directResidueStep{Root: directfp.ValueOfFp12(root)}
	for i := r.BitLen() - 1; i >= 0; i-- {
		step.Before = directfp.ValueOfFp12(accumulator)
		step.Multiply = r.Bit(i)
		accumulator.Square(&accumulator)
		if r.Bit(i) != 0 {
			accumulator.Mul(&accumulator, &root)
		}
		step.After = directfp.ValueOfFp12(accumulator)
		if err := solve(&step); err != nil {
			t.Fatalf("residue step %d: %v", i, err)
		}
	}
	if !accumulator.Equal(&miller) {
		t.Fatal("the constrained residue trace did not recover the Miller-loop value")
	}
	var one fp.Element
	one.SetOne()
	accumulator.C0.B0.A0.Add(&accumulator.C0.B0.A0, &one)
	step.After = directfp.ValueOfFp12(accumulator)
	err = solve(&step)
	var failure *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &failure) || failure.CID < cs.GetNbConstraints()-48 {
		t.Fatalf("the residue step must reject a changed terminal value: %v", err)
	}
	var unit bn254.E12
	unit.SetOne()
	zero := directfp.ValueOfFp12(bn254.E12{})
	if err := solve(&directResidueStep{Before: directfp.ValueOfFp12(unit), After: zero, Root: zero, Multiply: 1}); err == nil {
		t.Fatal("the residue step accepted a zero root")
	}
	t.Logf("DIRECT_%s_RESIDUE transitions=%d constraints_per_transition=%d external_commitments=0 zero_root=rejected changed_terminal=rejected",
		strings.ToUpper(kind), r.BitLen(), cs.GetNbConstraints())
}
