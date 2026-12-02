package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Zeno-L2/zeno-executor/internal/codec"
	"github.com/Zeno-L2/zeno-executor/internal/ledger"
	"github.com/Zeno-L2/zeno-executor/internal/settlement"
	"github.com/Zeno-L2/zeno-executor/internal/znnd"
	"github.com/zenon-network/go-zenon/common/db"
	"github.com/zenon-network/go-zenon/common/trie"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/common/vaultvalidity"
	"github.com/zenon-network/go-zenon/vm/embedded/definition"
)

const payableCalls = 7
const payableGenesis = "fab7609bae7fd78eb7d2b0d4a5023832f1a6730921b862f2415da25524698dc9"

type assignedProof struct {
	Index uint64     `json:"index"`
	Proof znnd.Proof `json:"proof"`
}

func admittedDeposits(client *znnd.Client, pending pendingCapture, inputs []ledger.Input) ([]assignedProof, error) {
	store := db.NewMemDB()
	proofs := make([]assignedProof, 0, len(inputs))
	for _, input := range inputs {
		index := input.Ctx.GlobalInputIndex
		key := (&definition.AssignedIndexRecordKey{DomainId: domainID, GlobalInputIndex: index}).Key()
		rawKey := append(append(append([]byte{3}, types.SettlementContract.Bytes()...), 4), key...)
		proof, err := client.Proof(pending.Height, rawKey)
		if err != nil || proof.Root != pending.Root || len(proof.Value) == 0 {
			return nil, fmt.Errorf("missing assigned record at input %d", index)
		}
		path := trie.Path(types.NewHash(rawKey))
		if ok, err := trie.VerifyProofByPath(pending.Root, path, proof.Value, proof.Proof); err != nil || !ok {
			return nil, fmt.Errorf("assignment state proof differs at input %d", index)
		}
		if err := store.Put(key, proof.Value); err != nil {
			return nil, err
		}
		record, err := definition.GetAssignedIndexRecord(store, domainID, index)
		if err != nil {
			return nil, err
		}
		decoded, err := codec.DecodeInput(input.Payload)
		if err != nil {
			return nil, err
		}
		call, ok := decoded.Args.(codec.CallL2Args)
		amount, err := codec.U256FromBig(record.Amount)
		if err != nil || !ok || call.DepositAsset != codec.AssetID(record.AssetId) ||
			call.DepositAmount != amount || record.Fee == nil || record.Fee.Sign() != 0 {
			return nil, fmt.Errorf("payable value differs from admission at input %d", index)
		}
		proofs = append(proofs, assignedProof{Index: index, Proof: proof})
	}
	return proofs, nil
}

func capturePayable(work string) error {
	file, err := os.Open(filepath.Join(work, "pending.json"))
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(file, 8193))
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	var pending pendingCapture
	if len(raw) > 8192 || json.Unmarshal(raw, &pending) != nil || pending.Schema != 2 ||
		pending.ChainID != chainID || pending.Domain != domainID || pending.Batch != setupBatches ||
		pending.Genesis.String() != payableGenesis || pending.ModuleHash.String() != multiAssetModule ||
		len(pending.Sends) != payableCalls || pending.Authorization != nil {
		return errors.New("unexpected payable pending capture")
	}
	client := znnd.NewClient("http://127.0.0.1:35997")
	for _, node := range []*znnd.Client{client, znnd.NewClient("http://127.0.0.1:35991")} {
		if err := checkCheckpoint(node, pending); err != nil {
			return err
		}
	}
	reader := settlement.NewReader(client)
	view, err := reader.At(pending.Height)
	if err != nil {
		return err
	}
	_, _, hash := view.Momentum()
	cursor, err := view.InputSequenceCursor(domainID)
	if err != nil || cursor.NextBatchId != pending.Batch || cursor.ConsumedInputCount != setupBatches || hash != pending.Hash {
		return errors.New("payable capture does not extend the selected cursor")
	}
	if _, present, err := view.BatchEntry(domainID, pending.Batch); err != nil || present {
		return errors.New("payable batch is not absent at its checkpoint")
	}
	if count, err := view.DomainInputCounter(domainID); err != nil || count != setupBatches+payableCalls {
		return errors.New("expected exactly seven unconsumed payable inputs")
	}
	inputs, err := readInputs(pending, client, reader, view)
	if err != nil {
		return err
	}
	proposed := inputs[setupBatches:]
	proofs, err := admittedDeposits(client, pending, proposed)
	if err != nil {
		return err
	}
	leaves, parent, err := replaySetup(work, view, inputs, pending)
	if err != nil {
		return err
	}
	var module []byte
	for _, input := range inputs[:setupBatches] {
		if data := input.Ctx.SourceData; len(data) != 0 && types.NewHash(data) == pending.ModuleHash {
			module = data
		}
	}
	witness := payableWitness{
		Schema: 2, Ordinal: cursor.ConsumedInputCount, Contract: pending.Contract, Module: module, Leaves: leaves, Inputs: proposed,
		Start: statement.Seed(chainID, domainID, pending.Batch, cursor.ConsumedInputCount, parent),
	}
	batch, err := executePayableBatch(witness, codec.BatchCommitment{
		DomainID: domainID, BatchID: pending.Batch, PreStateRoot: parent, ExecutorID: pending.Submitter,
		LastInputSeq: proposed[len(proposed)-1].Ctx.GlobalInputIndex,
	})
	if err != nil {
		return err
	}
	for i, want := range []int32{0, 0, 5, 6, 0, 0, 7} {
		status := codec.StatusSuccess
		if want != 0 {
			status = codec.StatusRevert
		}
		receipt := batch.Receipts[i]
		if receipt.Status != status || receipt.AbortCode != want {
			return fmt.Errorf("unexpected payable receipt %d: %s/%d", i, receipt.Status, receipt.AbortCode)
		}
	}
	witness.Commitment, err = batch.Commitment.Encode()
	if err != nil {
		return err
	}
	journal, err := verifyPayableReplay(witness)
	if err != nil {
		return err
	}
	if err := writeOutput(work, "proposal.json", witness); err != nil {
		return err
	}
	if err := writeOutput(work, "assigned-inputs.json", proofs); err != nil {
		return err
	}
	fmt.Printf("PAYABLE_DEVNET_PROPOSAL batch=%d height=%d calls=%d pre=%s post=%s journal=%x\n",
		pending.Batch, pending.Height, len(proposed), parent, batch.Commitment.PostStateRoot, journal)
	return writeOutput(work, "statement.json", struct {
		Journal string     `json:"journal"`
		Pre     types.Hash `json:"preStateRoot"`
		Post    types.Hash `json:"postStateRoot"`
	}{hex.EncodeToString(journal[:]), parent, batch.Commitment.PostStateRoot})
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--authorizations" {
		if err := extractPayableAuthorizations(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "expected the owned devnet work directory")
		os.Exit(2)
	}
	if err := capturePayable(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
