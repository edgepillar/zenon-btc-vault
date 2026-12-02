package main

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/Zeno-L2/zeno-executor/internal/codec"
	"github.com/Zeno-L2/zeno-executor/internal/ledger"
	"github.com/zenon-network/go-zenon/common/vaultvalidity"
	"github.com/zenon-network/go-zenon/common/vaultvalidity/fixture"
)

func TestPayableExecutor(t *testing.T) {
	if statement.MaxPayableCalls != codec.MaxBatchInputs {
		t.Fatal("payable profile must use the executor's batch limit")
	}
	var vectors []fixture.Vector
	for _, count := range []int{1, 2, 7, codec.MaxBatchInputs} {
		var inputs []ledger.Input
		for i, momentum := range fixture.Calls(t, count) {
			input, err := ledger.DecodeAssignedInput(fixture.Domain, momentum, fixture.Index(i), momentum.AccountBlocks[0].Hash)
			if err != nil {
				t.Fatal(err)
			}
			inputs = append(inputs, input)
		}
		commitment, err := (codec.BatchCommitment{
			Versions: codec.Versions{
				ProtocolVersion: codec.ProtocolVersion, RuntimeProfileVersion: codec.RuntimeProfileVersion,
				MeteringVersion: codec.MeteringVersion, SerializationVersion: codec.SerializationVersion,
				StateDiffVersion: codec.StateDiffVersion, ExecutionResultVersion: codec.ExecutionResultVersion,
				ReceiptVersion: codec.ReceiptVersion, OutboxVersion: codec.OutboxVersion, DAModeVersion: codec.DAModeVersion,
			},
			DomainID: fixture.Domain, BatchID: fixture.Batch, PreStateRoot: fixture.Parent,
			FirstInputSeq: fixture.Index(0), LastInputSeq: fixture.Index(count - 1),
		}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		journal, end, err := payableExecutorJournal(fixture.Chain, fixture.Ordinal, fixture.Anchor(), inputs, commitment)
		if err != nil {
			t.Fatal(err)
		}
		vectors = append(vectors, fixture.Vector{Count: count, Commitment: commitment, Journal: journal, End: end})
		t.Logf("executor journal for %d calls: %x", count, journal)

		alterPayableValue(t, inputs, commitment, journal)
		if _, _, err := payableExecutorJournal(fixture.Chain, fixture.Ordinal, fixture.Anchor(), inputs[:count-1], commitment); err == nil {
			t.Fatal("executor accepted a truncated range")
		}
		if count > 2 {
			incomplete := slices.Delete(slices.Clone(inputs), 1, 2)
			shortJournal, shortEnd, err := payableExecutorJournal(fixture.Chain, fixture.Ordinal, fixture.Anchor(), incomplete, commitment)
			if err != nil || shortJournal == journal || shortEnd == end {
				t.Fatal("omitting an interior call must change the bound journal and input chain even with the same endpoints")
			}
			shuffled := slices.Clone(inputs)
			shuffled[1], shuffled[2] = shuffled[2], shuffled[1]
			if _, _, err := payableExecutorJournal(fixture.Chain, fixture.Ordinal, fixture.Anchor(), shuffled, commitment); err == nil {
				t.Fatal("executor accepted shuffled global indices")
			}
		}
	}
	raw, err := json.Marshal(vectors)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("VAULT_PAYABLE_VECTORS"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func alterPayableValue(t *testing.T, inputs []ledger.Input, commitment []byte, expected statement.Digest) {
	t.Helper()
	decoded, err := codec.DecodeInput(inputs[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	original := decoded.Args.(codec.CallL2Args)
	first := original
	second := original
	first.DepositAmount[31] ^= 1
	second.DepositAsset[31] ^= 1
	for _, value := range []codec.CallL2Args{first, second} {
		decoded.Args = value
		changed := slices.Clone(inputs)
		changed[0].Payload, err = decoded.Encode()
		if err != nil {
			t.Fatal(err)
		}
		journal, _, err := payableExecutorJournal(fixture.Chain, fixture.Ordinal, fixture.Anchor(), changed, commitment)
		if err != nil || journal == expected {
			t.Fatal("journal failed to bind the deposit asset and amount")
		}
	}
}
