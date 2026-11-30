package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPraxisCompletionRecord(t *testing.T) {
	directory := t.TempDir()
	proposal := []byte("original proposal")
	proposalPath := filepath.Join(directory, "proposal.json")
	if err := os.WriteFile(proposalPath, proposal, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(proposal)
	completion := praxisCiphertextCompletion{
		Schema: praxisCompletionSchema, ProposalSHA256: hex.EncodeToString(digest[:]),
		PayloadBytes: 35, CiphertextBytes: 285993340779,
	}
	path := filepath.Join(directory, praxisCompletionFile)
	changed := completion
	changed.ProposalSHA256 = hex.EncodeToString(make([]byte, 32))
	if err := writePraxisCompletion(directory, changed); err == nil {
		t.Fatal("a changed proposal was recorded")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("unexpected completion path after rejection: %v", err)
	}
	if err := writePraxisCompletion(directory, completion); err != nil {
		t.Fatal(err)
	}
	if err := writePraxisCompletion(directory, completion); err == nil {
		t.Fatal("an existing completion record was replaced")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got praxisCiphertextCompletion
	if err := json.Unmarshal(raw, &got); err != nil || got != completion {
		t.Fatalf("completion record differs: %+v (%v)", got, err)
	}
	if err := os.WriteFile(filepath.Join(directory, "acceptance.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkPendingPraxisProposal(directory, completion.ProposalSHA256); err == nil {
		t.Fatal("a completed Settlement proposal was treated as pending")
	}
}
