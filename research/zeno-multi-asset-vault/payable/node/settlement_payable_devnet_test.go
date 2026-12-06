//go:build devnet

package implementation

import (
	"encoding/json"
	"math/big"
	"os"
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
