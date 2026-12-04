//go:build devnet

package implementation

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/zenon-network/go-zenon/chain/nom"
	"github.com/zenon-network/go-zenon/common"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/common/vaultvalidity"
	"github.com/zenon-network/go-zenon/common/vaultvalidity/fixture"
	"github.com/zenon-network/go-zenon/vm/constants"
	"github.com/zenon-network/go-zenon/vm/embedded/definition"
)

func TestPayableSettlement(t *testing.T) {
	if statement.MaxPayableCalls != constants.MaxBatchInputs {
		t.Fatal("payable profile must use Settlement's batch limit")
	}
	raw, err := os.ReadFile(os.Getenv("VAULT_PAYABLE_VECTORS"))
	common.FailIfErr(t, err)
	var vectors []fixture.Vector
	common.FailIfErr(t, json.Unmarshal(raw, &vectors))
	if len(vectors) != 4 {
		t.Fatal("expected four executor conformance vectors")
	}
	for _, vector := range vectors {
		storage := batchStorage(t)
		common.FailIfErr(t, (&definition.InputSequenceCursor{
			DomainId: fixture.Domain, NextBatchId: fixture.Batch, ConsumedInputCount: fixture.Ordinal,
		}).Save(storage))
		common.FailIfErr(t, (&definition.BatchEntry{
			BatchEntryKey: definition.BatchEntryKey{DomainId: fixture.Domain, BatchId: fixture.Batch - 1},
			PostStateRoot: fixture.Parent, AssetFlowSummary: make([]byte, 4),
		}).Save(storage))
		common.FailIfErr(t, (&definition.DomainInputCounter{
			DomainId: fixture.Domain, Count: fixture.Ordinal + uint64(vector.Count),
		}).Save(storage))
		source := &validityTestLedger{
			sends: make(map[types.Hash]*nom.AccountBlock), heights: make(map[types.Hash]uint64),
			headers: make(map[uint64]*nom.Momentum),
		}
		calls := fixture.Calls(t, vector.Count)
		for i, input := range calls {
			send := input.AccountBlocks[0]
			source.sends[send.Hash] = send
			source.heights[send.Hash] = input.Momentum.Height
			source.headers[input.Momentum.Height] = input.Momentum
			index := fixture.Index(i)
			var asset types.Hash
			if send.Amount.Sign() != 0 {
				asset = definition.AssetIdFromZTS(send.TokenStandard)
			}
			common.FailIfErr(t, (&definition.DomainInputOrdinal{
				DomainId: fixture.Domain, Ordinal: fixture.Ordinal + uint64(i), GlobalInputIndex: index, SourceAccountBlockHash: send.Hash,
			}).Save(storage))
			common.FailIfErr(t, (&definition.AssignedIndexRecord{
				AssignedIndexRecordKey: definition.AssignedIndexRecordKey{DomainId: fixture.Domain, GlobalInputIndex: index},
				AssetId: asset, Amount: send.Amount,
			}).Save(storage))
		}
		_, executor, _, err := decodeBatchCommitment(vector.Commitment)
		common.FailIfErr(t, err)
		method := NewPayableSettlementSubmitBatchMethod(definition.SettlementSubmitBatchMethodName)
		data, err := definition.ABISettlement.PackMethod(method.MethodName, vector.Commitment)
		common.FailIfErr(t, err)
		block := &nom.AccountBlock{
			ChainIdentifier: fixture.Chain, Address: executor, Amount: new(big.Int), Data: data,
			BlockType: nom.BlockTypeUserSend, ToAddress: types.SettlementContract,
		}
		proposed, err := method.decode(block)
		common.FailIfErr(t, err)
		derive := func() (types.Hash, []byte, error) {
			return method.profile.deriveJournal(storage, source, proposed)
		}
		journal, anchor, err := derive()
		expectedAnchor := encodeValidityAnchor(fixture.Batch+1, fixture.Ordinal+uint64(vector.Count), vector.End)
		if err != nil || journal != vector.Journal || !bytes.Equal(anchor, expectedAnchor) {
			t.Fatalf("Settlement disagreed with the executor for %d calls: %v", vector.Count, err)
		}
		t.Logf("Settlement journal for %d calls: %x", vector.Count, journal[:])
		if vector.Count == 7 {
			checkPayableProofRefusals(t, method, validityTestContext{storage: storage, ledger: source}, block, proposed, journal)
		}

		send := calls[0].AccountBlocks[0]
		amount := send.Amount
		send.Amount = new(big.Int).Add(amount, big.NewInt(1))
		if _, _, err := derive(); err == nil {
			t.Fatal("Settlement accepted a source amount different from its admission record")
		}
		send.Amount = amount
		send.TokenStandard = types.QsrTokenStandard
		if _, _, err := derive(); err == nil {
			t.Fatal("Settlement accepted a source asset different from its admission record")
		}
		send.TokenStandard = types.ZnnTokenStandard
		if vector.Count > 2 {
			common.FailIfErr(t, (&definition.DomainInputOrdinal{
				DomainId: fixture.Domain, Ordinal: fixture.Ordinal + 1,
			}).Delete(storage))
			if _, _, err := derive(); err == nil {
				t.Fatal("Settlement accepted a missing admitted ordinal")
			}
		}
	}
}

func checkPayableProofRefusals(t *testing.T, method *SettlementValiditySubmitBatchMethod, ctx validityTestContext,
	block *nom.AccountBlock, proposed validityBatch, journal types.Hash) {
	t.Helper()
	domain := proposed.entry.DomainId
	before := cursorOf(t, ctx.storage, domain)
	if _, err := method.ReceiveBlock(ctx, block); err == nil || err.Error() != "batch validity proof required" {
		t.Fatalf("unexpected proofless SubmitBatch result: %v", err)
	}

	raw, err := os.ReadFile(os.Getenv("VAULT_RECORDED_GROTH16"))
	common.FailIfErr(t, err)
	var historical struct{ Proof string }
	common.FailIfErr(t, json.Unmarshal(raw, &historical))
	proof, err := hex.DecodeString(historical.Proof)
	common.FailIfErr(t, err)
	common.FailIfErr(t, verifyZirenProof(proof, recordedInputs))
	inputs, err := zirenPublicInputs(validityGuestKey, journal)
	common.FailIfErr(t, err)
	want := verifyZirenProof(proof, inputs)
	if want == nil {
		t.Fatal("the historical proof verified under the payable statement")
	}

	commitment := binary.BigEndian.AppendUint32(bytes.Clone(proposed.commitment[:len(proposed.commitment)-4]), uint32(len(proof)))
	block.Data, err = definition.ABISettlement.PackMethod(method.MethodName, append(commitment, proof...))
	common.FailIfErr(t, err)
	common.FailIfErr(t, method.ValidateSendBlock(block))
	if _, err := method.ReceiveBlock(ctx, block); err == nil || err.Error() != want.Error() {
		t.Fatalf("expected the verifier to refuse the historical proof: %v", err)
	}
	if cursorOf(t, ctx.storage, domain) != before {
		t.Fatal("the refused proposal advanced the cursor")
	}
	if _, err := definition.GetBatchEntry(ctx.storage, domain, proposed.entry.BatchId); err != constants.ErrDataNonExistent {
		t.Fatalf("expected the refused batch to remain absent: %v", err)
	}
	for _, key := range [][]byte{validityAnchorKey(domain), payableAnchorKey(domain)} {
		anchor, err := ctx.storage.Get(key)
		common.FailIfErr(t, err)
		if len(anchor) != 0 {
			t.Fatal("the refused proposal wrote a validity anchor")
		}
	}
	t.Log("Payable Settlement refused a proofless proposal and a valid historical proof without changing state")
}
