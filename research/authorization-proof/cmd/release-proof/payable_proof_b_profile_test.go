package main

import (
	"fmt"
	"io"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
)

type bw6GroupFormatFixture struct {
	Digest [2]frontend.Variable `gnark:",public"`
	Secret frontend.Variable
}

func (c *bw6GroupFormatFixture) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Secret, c.Secret), c.Digest[0])
	api.AssertIsEqual(api.Add(c.Secret, 1), c.Digest[1])
	return nil
}

func TestPayableProofBOuterCommitmentProfile(t *testing.T) {
	selection, err := payableProofBInputs(archivedPayableWitness(t))
	if err != nil {
		t.Fatal(err)
	}
	roster, err := testAuthorityRoster()
	if err != nil {
		t.Fatal(err)
	}
	// The archived BW6 group used a 876-byte key with two public inputs.
	// The fixture supplies fixed verifier
	// points of that encoding while the real recursive proofs are generated.
	const fixtureLabel = "payable-bw6-verifier-format"
	groupCircuit, err := compilePath(ecc.BW6_761, fixtureLabel, &bw6GroupFormatFixture{})
	if err != nil {
		t.Fatal(err)
	}
	_, groupVK, err := setupPath(fixtureLabel, groupCircuit)
	if err != nil {
		t.Fatal(err)
	}
	size, err := groupVK.WriteTo(io.Discard)
	if err != nil || size != 876 {
		t.Fatalf("expected the archived BW6 verifying key format, got %d bytes: %v", size, err)
	}
	group, err := pathVerifierMaterial(groupCircuit, groupVK)
	if err != nil {
		t.Fatal(err)
	}
	groups := make([]provenPaths, payableGroupCount)
	for i := range groups {
		groups[i] = group
	}
	entryBytes := len(selection.settlement.paths[0].value)
	cs, err := compilePath(ecc.BN254, "payable-proof-b-outer-format", payableProofBShape(entryBytes, groups, roster))
	if err != nil {
		t.Fatal(err)
	}
	public := cs.GetNbPublicVariables() - 1
	commitments, ok := cs.GetCommitments().(constraint.Groth16Commitments)
	if !ok || len(commitments) != 1 || public != 2 {
		t.Fatalf("the SP1 guest expects two public inputs and one commitment, got %d and %d", public, len(commitments))
	}
	externalWires := len(commitments[0].PublicAndCommitmentCommitted)
	if externalWires != 0 {
		t.Fatalf("the SP1 guest expects only private committed wires, got %d external wires", externalWires)
	}
	fmt.Printf("PAYABLE_PROOF_B_OUTER_PROFILE paths=%d groups=%d entry_bytes=%d constraints=%d public=%d commitments=%d external_committed_wires=%d\n",
		payableProofBPaths, payableGroupCount, entryBytes, cs.GetNbConstraints(), public, len(commitments), externalWires)
}
