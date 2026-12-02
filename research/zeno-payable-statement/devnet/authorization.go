package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Zeno-L2/zeno-executor/domain"
	"github.com/Zeno-L2/zeno-executor/internal/codec"
	"github.com/Zeno-L2/zeno-executor/internal/state"
	"github.com/zenon-network/go-zenon/common/trie"
	"github.com/zenon-network/go-zenon/common/types"
)

type payableTarget struct {
	TxID      types.Hash `json:"txid"`
	Vout      uint32     `json:"vout"`
	Sats      uint64     `json:"sats"`
	Recipient types.Hash `json:"recipient"`
}

type authorizationLeaf struct {
	Path  types.Hash `json:"path"`
	Value []byte     `json:"value"`
	Proof []byte     `json:"proof"`
}

type payableClaim struct {
	Target         payableTarget       `json:"target"`
	Owner          types.Hash          `json:"owner"`
	Asset          types.Hash          `json:"asset"`
	Input          uint64              `json:"input"`
	Source         types.Hash          `json:"source"`
	PriorAbsence   authorizationLeaf   `json:"priorAbsence"`
	Registration   []authorizationLeaf `json:"registration"`
	Authorization  authorizationLeaf   `json:"authorization"`
}

func readAuthorizationJSON(work, name string, limit int64, output any) error {
	file, err := os.Open(filepath.Join(work, name))
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	if len(raw) == 0 || int64(len(raw)) > limit {
		return fmt.Errorf("unexpected length for %s", name)
	}
	return json.Unmarshal(raw, output)
}

func readPayableClaim(w payableWitness, target payableTarget, index int, token types.ZenonTokenStandard) (payableClaim, error) {
	var claim payableClaim
	registration, err := codec.DecodeInput(w.Inputs[index].Payload)
	if err != nil {
		return claim, err
	}
	input := w.Inputs[index+4]
	authorization, err := codec.DecodeInput(input.Payload)
	if err != nil {
		return claim, err
	}
	reg, registered := registration.Args.(codec.CallL2Args)
	call, authorized := authorization.Args.(codec.CallL2Args)
	asset := codec.AssetIDFromZTS(token)
	var amount codec.U256
	binary.BigEndian.PutUint64(amount[24:], target.Sats)
	if !registered || !authorized || reg.TargetContract != w.Contract || call.TargetContract != w.Contract ||
		reg.DepositAsset != asset || reg.DepositAmount != amount || call.DepositAmount != (codec.U256{}) ||
		w.Inputs[index].Ctx.L1Sender != input.Ctx.L1Sender || len(reg.Payload) != 80 || len(call.Payload) != 112 {
		return claim, errors.New("unexpected payable register or authorize call")
	}
	sender := input.Ctx.L1Sender
	data := call.Payload
	if types.Hash(data[4:36]) != target.TxID || binary.BigEndian.Uint32(data[36:40]) != target.Vout ||
		codec.AssetID(data[40:72]) != asset || binary.BigEndian.Uint64(data[72:80]) != target.Sats ||
		types.Hash(data[80:112]) != target.Recipient || !bytes.Equal(reg.Payload[4:40], data[4:40]) ||
		!bytes.Equal(reg.Payload[40:], data[72:]) {
		return claim, errors.New("payable terms differ from the retained regtest target")
	}
	return payableClaim{Target: target, Owner: types.NewHash(append([]byte("L1_CALLER:"), sender[:]...)),
		Asset: types.Hash(asset), Input: input.Ctx.GlobalInputIndex, Source: authorization.SourceAccountBlockHash}, nil
}

func claimLeaf(store *state.Store, root, contract types.Hash, claim payableClaim, tag byte, expected []byte) (authorizationLeaf, error) {
	terms := append([]byte{tag}, claim.Owner[:]...)
	terms = append(terms, claim.Target.TxID[:]...)
	terms = binary.BigEndian.AppendUint32(terms, claim.Target.Vout)
	path := trie.Path(payableContractPath(contract, types.NewHash(terms).Bytes()))
	present, value, proof, err := store.Prove(path)
	if err != nil || present != (expected != nil) || !bytes.Equal(value, expected) {
		return authorizationLeaf{}, fmt.Errorf("payable state leaf %d differs", tag)
	}
	var valid bool
	if present {
		valid, err = trie.VerifyProofByPath(root, path, value, proof)
	} else {
		valid, err = trie.VerifyAbsenceByPath(root, path, proof)
	}
	if err != nil || !valid {
		return authorizationLeaf{}, fmt.Errorf("payable state proof %d differs from its root", tag)
	}
	return authorizationLeaf{Path: types.Hash(path), Value: value, Proof: proof}, nil
}

func extractPayableAuthorizations(work string) error {
	var witness payableWitness
	var targets []payableTarget
	var statement struct {
		Journal string     `json:"journal"`
		Pre     types.Hash `json:"preStateRoot"`
		Post    types.Hash `json:"postStateRoot"`
	}
	if err := readAuthorizationJSON(work, "proposal.json", maxWitnessSize, &witness); err != nil {
		return err
	}
	if err := readAuthorizationJSON(work, "targets.json", 2048, &targets); err != nil {
		return err
	}
	if err := readAuthorizationJSON(work, "statement.json", 2048, &statement); err != nil {
		return err
	}
	if witness.Ordinal != setupBatches || len(witness.Inputs) != payableCalls || len(targets) != 2 ||
		targets[0].Sats != 1_000_000 || targets[1].Sats != 1_250_000 ||
		(targets[0].TxID == targets[1].TxID && targets[0].Vout == targets[1].Vout) {
		return errors.New("unexpected payable batch or targets")
	}
	journal, err := verifyPayableReplay(witness)
	if err != nil || hex.EncodeToString(journal[:]) != statement.Journal {
		return errors.New("payable replay differs from the retained journal")
	}
	proposal, err := codec.DecodeBatchCommitment(witness.Commitment)
	if err != nil || proposal.BatchID != setupBatches || proposal.PreStateRoot != statement.Pre || proposal.PostStateRoot != statement.Post {
		return errors.New("payable commitment differs from the retained statement")
	}
	batch, err := executePayableBatch(witness, proposal)
	if err != nil {
		return err
	}
	store := state.OpenEmpty()
	changes := make([]domain.StateDiffEntry, 0, len(witness.Leaves))
	for _, item := range witness.Leaves {
		changes = append(changes, domain.StateDiffEntry{Path: trie.Path(item.Path), Value: item.Value})
	}
	root, err := store.Apply(changes)
	if err != nil || root != statement.Pre {
		return errors.New("payable authorization replay pre-state differs")
	}
	claims := make([]payableClaim, len(targets))
	for i, token := range []types.ZenonTokenStandard{types.ZnnTokenStandard, types.QsrTokenStandard} {
		claim, err := readPayableClaim(witness, targets[i], i, token)
		if err != nil {
			return err
		}
		receipt := batch.Receipts[i+4]
		if receipt.Status != codec.StatusSuccess || receipt.AbortCode != 0 {
			return errors.New("the intended payable authorization did not succeed")
		}
		claim.PriorAbsence, err = claimLeaf(store, root, witness.Contract, claim, 4, nil)
		if err != nil {
			return err
		}
		claims[i] = claim
	}
	if claims[0].Owner == claims[1].Owner || claims[0].Input == claims[1].Input {
		return errors.New("expected two distinct payable owners and authorizing inputs")
	}
	records, err := codec.DecodeBundle(batch.Bundle)
	if err != nil || len(records) != payableCalls {
		return errors.New("unexpected payable execution bundle")
	}
	for _, record := range records {
		effects, err := codec.DecodeExecutionResult(record.ExecutionResult)
		if err != nil {
			return err
		}
		changes = changes[:0]
		for _, change := range effects.StateDiff {
			changes = append(changes, domain.StateDiffEntry{Path: change.Key, Value: change.Value})
		}
		root, err = store.Apply(changes)
		if err != nil {
			return err
		}
	}
	if root != statement.Post {
		return errors.New("payable authorization replay post-state differs")
	}
	for i := range claims {
		claim := &claims[i]
		for field, value := range [][]byte{claim.Asset[:], binary.BigEndian.AppendUint64(nil, claim.Target.Sats), claim.Target.Recipient[:]} {
			leaf, err := claimLeaf(store, root, witness.Contract, *claim, byte(field+1), value)
			if err != nil {
				return err
			}
			claim.Registration = append(claim.Registration, leaf)
		}
		claim.Authorization, err = claimLeaf(store, root, witness.Contract, *claim, 4, binary.BigEndian.AppendUint64(nil, claim.Input))
		if err != nil {
			return err
		}
	}
	if err := writeOutput(work, "payable-authorizations.json", struct {
		Schema   int            `json:"schema"`
		Chain    uint64         `json:"chainId"`
		Domain   uint32         `json:"domain"`
		Batch    uint64         `json:"batch"`
		Contract types.Hash     `json:"contract"`
		Module   string         `json:"module"`
		Journal  string         `json:"journal"`
		Pre      types.Hash     `json:"preStateRoot"`
		Post     types.Hash     `json:"postStateRoot"`
		Claims   []payableClaim `json:"claims"`
	}{1, chainID, domainID, proposal.BatchID, witness.Contract, multiAssetModule, statement.Journal, statement.Pre, root, claims}); err != nil {
		return err
	}
	fmt.Printf("PAYABLE_AUTHORIZATION_PATHS batch=%d claims=%d post=%s journal=%s\n", proposal.BatchID, len(claims), root, statement.Journal)
	return nil
}
