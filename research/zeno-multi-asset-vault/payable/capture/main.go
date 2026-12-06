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
	"github.com/Zeno-L2/zeno-executor/plugins/wasm"
	"github.com/zenon-network/go-zenon/common/db"
	"github.com/zenon-network/go-zenon/common/trie"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/common/vaultvalidity"
	"github.com/zenon-network/go-zenon/vm/embedded/definition"
)

const payableCalls = 9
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

func capturePayable(work, modulePath string) error {
	info, err := os.Stat(modulePath)
	if err != nil || info.Size() == 0 || info.Size() > wasm.MaxCodeSize {
		return fmt.Errorf("unexpected compiled Vault module size: %v", err)
	}
	module, err := os.ReadFile(modulePath)
	if err != nil || int64(len(module)) != info.Size() {
		return fmt.Errorf("invalid compiled Vault module: %v", err)
	}
	moduleHash := types.NewHash(module)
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
		pending.ChainID != chainID || pending.Domain != domainID || pending.Batch == 0 ||
		pending.Genesis.String() != payableGenesis || pending.ModuleHash != moduleHash ||
		len(pending.Sends) != payableCalls || pending.Authorization != nil {
		return errors.New("unexpected payable pending capture")
	}
	for _, send := range pending.Sends {
		if send.Hash.IsZero() || send.ReceiveHeight == 0 || send.ReceiveHeight > pending.Height ||
			pending.Height-send.ReceiveHeight < 3 {
			return errors.New("the selected checkpoint does not confirm each captured receive")
		}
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
	if err != nil || cursor.NextBatchId != pending.Batch || cursor.ConsumedInputCount < pending.Batch ||
		cursor.ConsumedInputCount > 64-payableCalls || hash != pending.Hash {
		return errors.New("payable capture does not extend the selected cursor")
	}
	setupCount := int(cursor.ConsumedInputCount)
	if _, present, err := view.BatchEntry(domainID, pending.Batch); err != nil || present {
		return errors.New("payable batch is not absent at its checkpoint")
	}
	if count, err := view.DomainInputCounter(domainID); err != nil || count != cursor.ConsumedInputCount+payableCalls {
		return errors.New("expected exactly nine unconsumed payable inputs")
	}
	inputs, err := readInputs(pending, client, reader, view, setupCount)
	if err != nil {
		return err
	}
	proposed := inputs[setupCount:]
	proofs, err := admittedDeposits(client, pending, proposed)
	if err != nil {
		return err
	}
	leaves, parent, err := replaySetup(work, view, inputs, pending, setupCount)
	if err != nil {
		return err
	}
	witness := payableWitness{
		Schema: 2, Ordinal: cursor.ConsumedInputCount, Contract: pending.Contract, Module: module, Leaves: leaves, Inputs: proposed,
		Start: statement.Seed(chainID, domainID, pending.Batch, cursor.ConsumedInputCount, parent),
	}
	batch, err := executePayableBatch(witness, codec.BatchCommitment{
		DomainID: domainID, BatchID: pending.Batch, PreStateRoot: parent, ExecutorID: pending.Submitter,
		LastInputSeq: proposed[len(proposed)-1].Ctx.GlobalInputIndex,
	}, moduleHash)
	if err != nil {
		return err
	}
	for i, want := range []int32{0, 0, 0, 0, 5, 6, 0, 0, 7} {
		status := codec.StatusSuccess
		if want != 0 {
			status = codec.StatusRevert
		}
		receipt := batch.Receipts[i]
		if receipt.Status != status || receipt.AbortCode != want {
			return fmt.Errorf("unexpected payable receipt %d: %s/%d", i, receipt.Status, receipt.AbortCode)
		}
	}
	credits := make(map[codec.AssetID]codec.U256, 2)
	for i, asset := range []codec.AssetID{codec.AssetIDFromZTS(types.ZnnTokenStandard), codec.AssetIDFromZTS(types.QsrTokenStandard)} {
		decoded, err := codec.DecodeInput(proposed[i+2].Payload)
		if err != nil {
			return err
		}
		call, ok := decoded.Args.(codec.CallL2Args)
		if !ok || call.DepositAsset != asset || call.DepositAmount == (codec.U256{}) {
			return errors.New("the two admitted registrations must carry ZNN and QSR")
		}
		credits[asset] = call.DepositAmount
	}
	for _, entry := range batch.Commitment.AssetFlowSummary {
		if amount, ok := credits[entry.Asset]; !ok || amount != entry.DepositCredit || entry.WithdrawalDebit != (codec.U256{}) {
			return errors.New("the payable batch credits differ from the admitted deposits")
		}
		delete(credits, entry.Asset)
	}
	if len(credits) != 0 {
		return errors.New("the payable batch is missing an admitted deposit credit")
	}
	witness.Commitment, err = batch.Commitment.Encode()
	if err != nil {
		return err
	}
	journal, err := verifyPayableReplay(witness, moduleHash)
	if err != nil {
		return err
	}
	_, end, err := payableExecutorJournal(chainID, witness.Ordinal, witness.Start, witness.Inputs, witness.Commitment)
	if err != nil {
		return err
	}
	if err := writeBoundedOutput(work, "proposal.json", witness, maxPayableWitnessSize); err != nil {
		return err
	}
	if err := writeBoundedOutput(work, "assigned-inputs.json", proofs, 256*1024); err != nil {
		return err
	}
	fmt.Printf("VAULT_PAYABLE_DEVNET_PROPOSAL batch=%d height=%d ordinal=%d calls=%d module=%s journal=%x\n",
		pending.Batch, pending.Height, witness.Ordinal, len(proposed), moduleHash, journal)
	return writeOutput(work, "statement.json", struct {
		Journal  string     `json:"journal"`
		ChainEnd string     `json:"chainEnd"`
		Pre      types.Hash `json:"preStateRoot"`
		Post     types.Hash `json:"postStateRoot"`
	}{hex.EncodeToString(journal[:]), hex.EncodeToString(end[:]), parent, batch.Commitment.PostStateRoot})
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "expected the owned devnet work directory and compiled Vault module")
		os.Exit(2)
	}
	if err := capturePayable(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
