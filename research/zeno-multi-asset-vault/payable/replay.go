package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Zeno-L2/zeno-executor/domain"
	"github.com/Zeno-L2/zeno-executor/internal/batch"
	"github.com/Zeno-L2/zeno-executor/internal/codec"
	"github.com/Zeno-L2/zeno-executor/internal/ledger"
	"github.com/Zeno-L2/zeno-executor/internal/state"
	"github.com/Zeno-L2/zeno-executor/plugins/wasm"
	"github.com/zenon-network/go-zenon/common/trie"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/common/vaultvalidity"
)

const maxPayableWitnessSize = 128 * 1024

type payableWitness struct {
	Schema     int            `json:"schema"`
	Commitment []byte         `json:"commitment"`
	Ordinal    uint64         `json:"firstOrdinal"`
	Start      types.Hash     `json:"inputChainStart"`
	Contract   types.Hash     `json:"contract"`
	Module     []byte         `json:"module"`
	Leaves     []batchLeaf    `json:"leaves"`
	Inputs     []ledger.Input `json:"inputs"`
}

func verifyPayableWitness(raw []byte, expectedModule types.Hash) (statement.Digest, error) {
	var witness payableWitness
	if len(raw) > maxPayableWitnessSize || json.Unmarshal(raw, &witness) != nil {
		return statement.Digest{}, errors.New("invalid payable witness bytes")
	}
	return verifyPayableReplay(witness, expectedModule)
}

func payableContractPath(contract types.Hash, key []byte) types.Hash {
	return types.NewHash(append(bytes.Clone(contract[:]), key...))
}

func executePayableBatch(w payableWitness, proposed codec.BatchCommitment, expectedModule types.Hash) (batch.Batch, error) {
	var empty batch.Batch
	module := types.NewHash(w.Module)
	if expectedModule.IsZero() || module != expectedModule || w.Contract.IsZero() || len(w.Leaves) == 0 ||
		len(w.Leaves) > 64 || len(w.Inputs) == 0 || len(w.Inputs) > codec.MaxBatchInputs {
		return empty, errors.New("unexpected payable module, pre-state or input count")
	}
	changes := make([]domain.StateDiffEntry, len(w.Leaves))
	codePath := payableContractPath(w.Contract, []byte{0, 1})
	sourcePath := payableContractPath(w.Contract, []byte{0, 2})
	policyPath := payableContractPath(w.Contract, []byte{0, 3})
	var metered types.Hash
	var pinnedSource, immutable bool
	for i, leaf := range w.Leaves {
		if leaf.Value == nil || (i > 0 && bytes.Compare(w.Leaves[i-1].Path[:], leaf.Path[:]) >= 0) {
			return empty, errors.New("expected ordered distinct payable pre-state leaves")
		}
		changes[i] = domain.StateDiffEntry{Path: trie.Path(leaf.Path), Value: leaf.Value}
		switch leaf.Path {
		case codePath:
			if len(leaf.Value) == len(metered) {
				metered = types.Hash(leaf.Value)
			}
		case sourcePath:
			pinnedSource = bytes.Equal(leaf.Value, module[:])
		case policyPath:
			immutable = bytes.Equal(leaf.Value, []byte{0})
		}
	}
	if metered.IsZero() || !pinnedSource || !immutable {
		return empty, errors.New("pre-state does not identify the immutable payable module")
	}
	store := state.OpenEmpty()
	root, err := store.Apply(changes)
	if err != nil || root != proposed.PreStateRoot {
		return empty, errors.New("payable pre-state root differs")
	}
	plugin, err := wasm.New(wasm.Config{NetworkName: "devnet", FetchModule: func(hash types.Hash) ([]byte, bool, error) {
		return w.Module, hash == module, nil
	}})
	if err != nil {
		return empty, err
	}
	defer plugin.Close()
	stream := &proposalInputs{inputs: w.Inputs}
	driver, err := batch.New(batch.Config{
		DomainID: proposed.DomainID, ExecutorID: proposed.ExecutorID, FirstBatchID: proposed.BatchID,
		Domain: plugin, Store: store, Inputs: stream, Bundles: &proposalBundle{}, Receipts: proposalReceipts{},
	})
	if err != nil {
		return empty, err
	}
	result, ok, err := driver.NextBatchTo(proposed.LastInputSeq)
	if err != nil || !ok || stream.next != len(w.Inputs) || len(result.Receipts) != len(w.Inputs) {
		return empty, fmt.Errorf("payable proposal did not replay its complete input range: %v", err)
	}
	for _, receipt := range result.Receipts {
		if receipt.ContractID != w.Contract || receipt.CodeHash != metered || receipt.OutboxCount != 0 {
			return empty, fmt.Errorf("receipt %d for %s has unexpected status %s/%d, code hash %s or outbox count %d",
				receipt.InputIndex, receipt.ContractID, receipt.Status, receipt.AbortCode, receipt.CodeHash, receipt.OutboxCount)
		}
	}
	return result, nil
}

func verifyPayableReplay(w payableWitness, expectedModule types.Hash) (statement.Digest, error) {
	var zero statement.Digest
	if w.Schema != 2 {
		return zero, errors.New("unexpected payable witness schema")
	}
	proposed, err := codec.DecodeBatchCommitment(w.Commitment)
	if err != nil || proposed.DomainID != domainID {
		return zero, errors.New("unexpected payable batch commitment")
	}
	journal, _, err := payableExecutorJournal(chainID, w.Ordinal, w.Start, w.Inputs, w.Commitment)
	if err != nil {
		return zero, err
	}
	result, err := executePayableBatch(w, proposed, expectedModule)
	if err != nil {
		return zero, err
	}
	commitment, err := result.Commitment.Encode()
	if err != nil || !bytes.Equal(commitment, w.Commitment) {
		return zero, errors.New("payable commitment differs from full WASM replay")
	}
	return journal, nil
}
