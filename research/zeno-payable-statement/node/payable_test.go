package implementation

import (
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

type payableTestSource map[types.Hash]*nom.DetailedMomentum

func (s payableTestSource) GetAccountBlockByHash(hash types.Hash) (*nom.AccountBlock, error) {
	return s[hash].AccountBlocks[0], nil
}

func (s payableTestSource) GetBlockConfirmationHeight(hash types.Hash) (uint64, error) {
	return s[hash].Momentum.Height, nil
}

func (s payableTestSource) GetMomentumByHeight(height uint64) (*nom.Momentum, error) {
	for _, record := range s {
		if record.Momentum.Height == height {
			return record.Momentum, nil
		}
	}
	return nil, nil
}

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
		source := make(payableTestSource)
		calls := fixture.Calls(t, vector.Count)
		for i, input := range calls {
			send := input.AccountBlocks[0]
			source[send.Hash] = input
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
		journal, end, err := derivePayableJournal(storage, source, fixture.Chain, fixture.Anchor(), vector.Commitment)
		if err != nil || journal != vector.Journal || end != vector.End {
			t.Fatalf("Settlement disagreed with the executor for %d calls: %v", vector.Count, err)
		}
		t.Logf("Settlement journal for %d calls: %x", vector.Count, journal)

		send := calls[0].AccountBlocks[0]
		amount := send.Amount
		send.Amount = new(big.Int).Add(amount, big.NewInt(1))
		if _, _, err := derivePayableJournal(storage, source, fixture.Chain, fixture.Anchor(), vector.Commitment); err == nil {
			t.Fatal("Settlement accepted a source amount different from its admission record")
		}
		send.Amount = amount
		send.TokenStandard = types.QsrTokenStandard
		if _, _, err := derivePayableJournal(storage, source, fixture.Chain, fixture.Anchor(), vector.Commitment); err == nil {
			t.Fatal("Settlement accepted a source asset different from its admission record")
		}
		send.TokenStandard = types.ZnnTokenStandard
		if vector.Count > 2 {
			common.FailIfErr(t, (&definition.DomainInputOrdinal{
				DomainId: fixture.Domain, Ordinal: fixture.Ordinal + 1,
			}).Delete(storage))
			if _, _, err := derivePayableJournal(storage, source, fixture.Chain, fixture.Anchor(), vector.Commitment); err == nil {
				t.Fatal("Settlement accepted a missing admitted ordinal")
			}
		}
	}
}
