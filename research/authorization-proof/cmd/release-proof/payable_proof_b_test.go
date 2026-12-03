package main

import (
	"crypto/sha3"
	"fmt"
	"os"
	"testing"
)

func payableArchiveProofBCase(t *testing.T) payableProofBCase {
	t.Helper()
	selection, err := payableProofBInputs(archivedPayableWitness(t))
	if err != nil {
		t.Fatal(err)
	}
	// This archive supplies authentic Phase 2 state. The Bitcoin package
	// digests below are fixture values for the proof qualification run.
	selection.registration = payableReleaseRegistration{
		contract:      selection.authorization.contract,
		fundingBlock:  sha3.Sum256([]byte("synthetic payable funding block")),
		fundingHeight: 107,
		refundHeight:  113,
	}
	for i, claim := range selection.authorization.claims {
		selection.registration.claims[i] = payableRegisteredClaim{
			asset: claim.asset, owner: claim.owner, target: claim.target,
			parent: sha3.Sum256([]byte{byte(i), 0, 1}), child: sha3.Sum256([]byte{byte(i), 1, 1}),
		}
	}
	return selection
}

func TestPayableProofBArchiveInputs(t *testing.T) {
	selection := payableArchiveProofBCase(t)
	paths := append(selection.settlement.paths[:], selection.authorization.paths[:]...)
	for i, size := range payableGroupSizes {
		group := paths[:size]
		segments := 0
		for _, path := range group {
			segments += treeDepth/payableSegmentDepth - leadingEmptySegments(path, payableSegmentDepth)
		}
		fmt.Printf("PAYABLE_PROOF_B_GROUP_SETUP group=%d paths=%d segments=%d digest=%x\n",
			i, len(group), segments, pathSetInstance(payableGroupDomain, group))
		paths = paths[size:]
	}
	if len(paths) != 0 {
		t.Fatal("not every authenticated path belongs to a proof group")
	}
}

func TestPayableProofBArchiveFull(t *testing.T) {
	output := os.Getenv("PAYABLE_PROOF_B_OUTPUT")
	if output == "" {
		t.Skip("full proof qualification is selected separately")
	}
	selection := payableArchiveProofBCase(t)
	roster, err := testAuthorityRoster()
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := createPayableProofB(selection, roster, setupPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeReleaseBundle(bundle, output); err != nil {
		t.Fatal(err)
	}
	raw, err := readInput(output, 8192)
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify-payable-devnet", output, shaHex(raw), shaHex(bundle.VerifyingKey), bundle.Instance}); err != nil {
		t.Fatal(err)
	}
	if err := verifyReleaseBundle(bundle, bundle.Instance, shaHex(bundle.VerifyingKey)); err == nil {
		t.Fatal("the legacy verifier accepted the payable proof schema")
	}
}
