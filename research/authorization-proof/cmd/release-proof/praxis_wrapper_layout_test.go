package main

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bw6fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth377 "github.com/consensys/gnark/backend/groth16/bls12-377"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

// This small circuit has the two public scalars and one commitment of
// the release wrapper. It isolates outer verifier layout measurements.
type wrapperLayoutFixture struct {
	Instance [2]frontend.Variable `gnark:",public"`
	Root     frontend.Variable
}

func (c *wrapperLayoutFixture) Define(api frontend.API) error {
	commitment, err := api.(frontend.Committer).Commit(c.Root, c.Instance[0])
	if err != nil {
		return err
	}
	api.AssertIsDifferent(commitment, 0)
	api.AssertIsEqual(api.Mul(c.Root, c.Root), api.Add(c.Instance[0], c.Instance[1]))
	return nil
}

func TestPraxisWrapperLinearCompression(t *testing.T) {
	inner, err := compilePath(ecc.BLS12_377, "praxis-wrapper-layout-fixture", &wrapperLayoutFixture{})
	if err != nil {
		t.Fatal(err)
	}
	pk, vk, err := groth16.Setup(inner)
	if err != nil {
		t.Fatal(err)
	}
	var instance digest
	instance[15], instance[31] = 4, 5
	assignment := &wrapperLayoutFixture{Instance: digestLimbs(instance), Root: 3}
	proof, err := proveAndVerify(ecc.BLS12_377, ecc.BW6_761, "praxis-wrapper-layout-fixture", inner, pk, vk, assignment)
	if err != nil {
		t.Fatal(err)
	}
	witness, err := wrappedPraxisWitness(proof)
	if err != nil {
		t.Fatal(err)
	}
	values := witness.Vector().(bw6fr.Vector)
	key := vk.(*groth377.VerifyingKey)
	var bestThreshold int
	var bestSize int64
	for _, threshold := range []int{300, 2, 3, 4, 6, 8, 12, 16, 32} {
		verifier, err := compileWrappedRelease(instance, key, frontend.WithCompressThreshold(threshold))
		if err != nil {
			t.Fatal(err)
		}
		base, err := wrappedPraxisBase(verifier)
		if err != nil {
			t.Fatal(err)
		}
		statement, err := base.SubstituteProducts(wideReleaseProductBudget)
		if err != nil {
			t.Fatal(err)
		}
		packed, err := statement.Pack(values)
		if err != nil {
			t.Fatal(err)
		}
		if err := statement.CheckRows(packed); err != nil {
			t.Fatal(err)
		}
		size, err := praxis.CiphertextSize(releasePraxisParameters(), statement, 35)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("PRAXIS_WRAPPER_LINEAR_COMPRESSION threshold=%d raw_rows=%d retained_rows=%d witness_bits=%d ciphertext_bytes=%d",
			threshold, verifier.GetNbConstraints(), statement.Constraints(), statement.WitnessBits(), size)
		if bestSize == 0 || size < bestSize {
			bestThreshold, bestSize = threshold, size
		}
	}
	changed := instance
	changed[31] ^= 1
	wrong, err := compileWrappedRelease(changed, key, frontend.WithCompressThreshold(bestThreshold))
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong.IsSolved(witness); err == nil {
		t.Fatal("the selected layout accepted the proof for a different instance")
	}
	t.Logf("PRAXIS_WRAPPER_LINEAR_COMPRESSION_BEST threshold=%d ciphertext_bytes=%d changed_instance=rejected",
		bestThreshold, bestSize)
}
