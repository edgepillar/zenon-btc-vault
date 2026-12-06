//go:build devnet

package implementation

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/zenon-network/go-zenon/chain/nom"
	"github.com/zenon-network/go-zenon/common"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/vm/embedded/definition"
)

func TestVaultPayableRequiresProofAtCapturedBatch(t *testing.T) {
	method := NewPayableSettlementSubmitBatchMethod(definition.SettlementSubmitBatchMethodName)
	for _, batch := range []uint64{payableStartBatch - 1, payableStartBatch, payableStartBatch + 1} {
		entry := &definition.BatchEntry{BatchEntryKey: definition.BatchEntryKey{DomainId: validityDomainID, BatchId: batch}}
		if method.protected(entry) != (batch >= payableStartBatch) {
			t.Fatalf("unexpected proof requirement at batch %d", batch)
		}
	}
	var witness struct {
		Commitment []byte `json:"commitment"`
	}
	raw, err := os.ReadFile(os.Getenv("VAULT_PAYABLE_WITNESS"))
	common.FailIfErr(t, err)
	common.FailIfErr(t, json.Unmarshal(raw, &witness))
	entry, executor, _, err := decodeBatchCommitment(witness.Commitment)
	common.FailIfErr(t, err)
	if entry.BatchId != payableStartBatch || entry.DomainId != validityDomainID {
		t.Fatal("expected the captured payable proposal")
	}
	data, err := definition.ABISettlement.PackMethod(method.MethodName, witness.Commitment)
	common.FailIfErr(t, err)
	block := &nom.AccountBlock{
		ChainIdentifier: validityChainID, BlockType: nom.BlockTypeUserSend, Address: executor,
		ToAddress: types.SettlementContract, Amount: new(big.Int), Data: data,
	}
	common.FailIfErr(t, method.ValidateSendBlock(block))
	_, err = method.ReceiveBlock(nil, block)
	if err == nil || err.Error() != "batch validity proof required" {
		t.Fatalf("proofless payable proposal did not reach the proof gate: %v", err)
	}
}

type payableGroth16TestFixture struct {
	GuestKey string     `json:"guestKey"`
	Journal  types.Hash `json:"journal"`
	Proof    string     `json:"proof"`
}

func readPayableProof(t *testing.T, path string) (payableGroth16TestFixture, []byte) {
	t.Helper()
	raw, err := os.ReadFile(path)
	common.FailIfErr(t, err)
	var fixture payableGroth16TestFixture
	common.FailIfErr(t, json.Unmarshal(raw, &fixture))
	proof, err := hex.DecodeString(fixture.Proof)
	common.FailIfErr(t, err)
	return fixture, proof
}

func TestVaultPayableRefusesRecordedProof(t *testing.T) {
	path := os.Getenv("VAULT_RECORDED_FIXTURE")
	if path == "" {
		t.Skip("supply the checked historical fixture and current payable journal")
	}
	fixture, proof := readPayableProof(t, path)
	if fixture.Journal != recordedJournal {
		t.Fatal("expected the checked historical proof")
	}
	common.FailIfErr(t, verifyZirenProof(proof, recordedInputs))
	journal, err := types.HexToHash(os.Getenv("VAULT_PAYABLE_JOURNAL"))
	common.FailIfErr(t, err)
	inputs, err := zirenPublicInputs(validityGuestKey, journal)
	common.FailIfErr(t, err)
	if err := verifyZirenProof(proof, inputs); err == nil {
		t.Fatal("the recorded proof verified under the current payable statement")
	}
}

func TestVaultPayableGroth16BindsJournal(t *testing.T) {
	path := os.Getenv("VAULT_PAYABLE_FIXTURE")
	if path == "" {
		t.Skip("the selected payable Groth16 fixture has not been supplied")
	}
	fixture, proof := readPayableProof(t, path)
	if fixture.GuestKey != strings.TrimSpace(proposedBatchGuestKey) || fixture.Journal.IsZero() {
		t.Fatal("the selected fixture does not use the configured payable guest and journal")
	}
	inputs, err := zirenPublicInputs(validityGuestKey, fixture.Journal)
	common.FailIfErr(t, err)
	common.FailIfErr(t, verifyZirenProof(proof, inputs))

	changed := fixture.Journal
	changed[len(changed)-1] ^= 1
	inputs, err = zirenPublicInputs(validityGuestKey, changed)
	common.FailIfErr(t, err)
	if err := verifyZirenProof(proof, inputs); err == nil {
		t.Fatal("the payable proof verified against a different journal")
	}
}
