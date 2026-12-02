package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/Zeno-L2/zeno-executor/domain"
	"github.com/Zeno-L2/zeno-executor/internal/batch"
	"github.com/Zeno-L2/zeno-executor/internal/codec"
	"github.com/Zeno-L2/zeno-executor/internal/ledger"
	"github.com/Zeno-L2/zeno-executor/internal/state"
	"github.com/Zeno-L2/zeno-executor/plugins/wasm"
	"github.com/zenon-network/go-zenon/common/types"
	"github.com/zenon-network/go-zenon/common/vaultvalidity"
)

type vaultTerms struct {
	outpoint  types.Hash
	vout      uint32
	recipient types.Hash
	asset     codec.AssetID
	amount    uint64
}

func (v vaultTerms) calldata(selector []byte, authorize bool) []byte {
	data := append(bytes.Clone(selector), v.outpoint[:]...)
	data = binary.BigEndian.AppendUint32(data, v.vout)
	if authorize {
		data = append(data, v.asset[:]...)
	}
	data = binary.BigEndian.AppendUint64(data, v.amount)
	return append(data, v.recipient[:]...)
}

func replayInput(t *testing.T, index uint64, sender types.Address, args codec.InputArgs, sourceData []byte) ledger.Input {
	t.Helper()
	source := types.NewHash(binary.BigEndian.AppendUint64([]byte("synthetic payable send"), index))
	payload, err := (codec.Input{SourceAccountBlockHash: source, Args: args}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return ledger.Input{Payload: payload, Ctx: domain.InputContext{
		GlobalInputIndex: index, MomentumHeight: 91 + index, MomentumTime: 1_790_000_000 + 10*index,
		MomentumHash: types.NewHash(source[:]), L1Sender: sender, SourceData: sourceData,
	}}
}

func deployment(t *testing.T, module []byte, owner types.Address) (types.Hash, types.Hash, []batchLeaf) {
	t.Helper()
	codeHash := types.NewHash(module)
	meta := (codec.ContractMetadata{Version: codec.ContractMetadataVersion, UpgradePolicy: codec.PolicyImmutable}).Encode()
	stream := &proposalInputs{inputs: []ledger.Input{
		replayInput(t, 0, owner, codec.DeployStartArgs{
			CodeHash: codeHash, MetadataHash: types.NewHash(meta), TotalSize: uint64(len(module)), ChunkCount: 1, Metadata: meta,
		}, nil),
		replayInput(t, 1, owner, codec.DeployChunkArgs{CodeHash: codeHash, ChunkIndex: 0, ChunkHash: codeHash}, module),
		replayInput(t, 2, owner, codec.DeployFinalizeArgs{CodeHash: codeHash}, nil),
	}}
	plugin, err := wasm.New(wasm.Config{NetworkName: "devnet", CodeStorePath: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer plugin.Close()
	driver, err := batch.New(batch.Config{
		DomainID: domainID, ExecutorID: owner, Domain: plugin, Store: state.OpenEmpty(),
		Inputs: stream, Bundles: &proposalBundle{}, Receipts: proposalReceipts{},
	})
	if err != nil {
		t.Fatal(err)
	}
	deployed, ok, err := driver.NextBatchTo(2)
	if err != nil || !ok || len(deployed.Receipts) != 3 {
		t.Fatalf("deployment batch failed: %v", err)
	}
	for _, receipt := range deployed.Receipts {
		if receipt.Status != codec.StatusSuccess {
			t.Fatalf("deployment returned %s at input %d", receipt.Status, receipt.InputIndex)
		}
	}
	contract := deployed.Receipts[2].ContractID
	stream.inputs = append(stream.inputs, replayInput(t, 3, owner, codec.BuyStorageArgs{ContractID: contract, Bytes: 2048}, nil))
	funded, ok, err := driver.NextBatchTo(3)
	if err != nil || !ok || len(funded.Receipts) != 1 || funded.Receipts[0].Status != codec.StatusSuccess {
		t.Fatalf("storage batch failed: %v", err)
	}
	leaves := make(map[types.Hash][]byte)
	for _, staged := range []batch.Batch{deployed, funded} {
		bundle, err := codec.DecodeBundle(staged.Bundle)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range bundle {
			effects, err := codec.DecodeExecutionResult(record.ExecutionResult)
			if err != nil {
				t.Fatal(err)
			}
			for _, diff := range effects.StateDiff {
				if diff.Value == nil {
					delete(leaves, types.Hash(diff.Key))
				} else {
					leaves[types.Hash(diff.Key)] = bytes.Clone(diff.Value)
				}
			}
		}
	}
	ordered := make([]batchLeaf, 0, len(leaves))
	for path, value := range leaves {
		ordered = append(ordered, batchLeaf{Path: path, Value: value})
	}
	slices.SortFunc(ordered, func(a, b batchLeaf) int { return bytes.Compare(a.Path[:], b.Path[:]) })
	return contract, funded.Commitment.PostStateRoot, ordered
}

func TestTwoVaultWasmReplay(t *testing.T) {
	prefix := os.Getenv("VAULT_PAYABLE_WASM")
	module, err := os.ReadFile(prefix + ".wasm")
	if err != nil || types.NewHash(module).String() != multiAssetModule {
		t.Fatalf("the compiled module differs from the qualified PR #19 module: %v", err)
	}
	flags, err := os.ReadFile(prefix + ".interface.json")
	if err != nil {
		t.Fatal(err)
	}
	var iface struct {
		Encoding string `json:"encoding"`
		CodeHash string `json:"code_hash"`
		Methods  []struct{ Name, Selector string } `json:"methods"`
	}
	if err := json.Unmarshal(flags, &iface); err != nil || iface.Encoding != "zeno-selector-v1" || iface.CodeHash != multiAssetModule {
		t.Fatalf("unexpected interface: %v", err)
	}
	selectors := make(map[string][]byte)
	for _, method := range iface.Methods {
		sel, err := hex.DecodeString(method.Selector)
		if err != nil || len(sel) != 4 {
			t.Fatal("expected a four-byte selector")
		}
		selectors[method.Name] = sel
	}
	if len(selectors["register"]) != 4 || len(selectors["authorize"]) != 4 {
		t.Fatal("expected both vault selectors")
	}
	alice, bob := types.PubKeyToAddress([]byte{1}), types.PubKeyToAddress([]byte{2})
	contract, parent, leaves := deployment(t, module, alice)
	termsA := vaultTerms{types.NewHash([]byte("synthetic outpoint A")), 0, types.NewHash([]byte("recipient A")), codec.AssetIDFromZTS(types.ZnnTokenStandard), 1_000_000}
	termsB := vaultTerms{types.NewHash([]byte("synthetic outpoint B")), 1, types.NewHash([]byte("recipient B")), codec.AssetIDFromZTS(types.QsrTokenStandard), 1_250_000}
	altered := termsA
	altered.asset = termsB.asset
	calls := []struct {
		owner     types.Address
		terms     vaultTerms
		authorize bool
		abort     int32
	}{
		{alice, termsA, false, 0}, {bob, termsB, false, 0},
		{bob, termsA, true, 5}, {alice, altered, true, 6},
		{alice, termsA, true, 0}, {bob, termsB, true, 0}, {alice, termsA, true, 7},
	}
	w := payableWitness{
		Schema: 2, Ordinal: 4, Contract: contract, Module: module, Leaves: leaves,
		Start: statement.Seed(chainID, domainID, 2, 4, parent),
	}
	for i, call := range calls {
		method := "register"
		args := codec.CallL2Args{TargetContract: contract, PlasmaLimit: 20_000_000}
		if call.authorize {
			method = "authorize"
		} else {
			args.DepositAsset = call.terms.asset
			binary.BigEndian.PutUint64(args.DepositAmount[24:], call.terms.amount)
		}
		args.Payload = call.terms.calldata(selectors[method], call.authorize)
		w.Inputs = append(w.Inputs, replayInput(t, 11+3*uint64(i), call.owner, args, nil))
	}
	result, err := executePayableBatch(w, codec.BatchCommitment{
		DomainID: domainID, BatchID: 2, ExecutorID: alice, PreStateRoot: parent,
		LastInputSeq: w.Inputs[len(w.Inputs)-1].Ctx.GlobalInputIndex,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, receipt := range result.Receipts {
		want := codec.StatusSuccess
		if calls[i].abort != 0 {
			want = codec.StatusRevert
		}
		if receipt.Status != want || receipt.AbortCode != calls[i].abort {
			t.Fatalf("input %d returned %s/%d, expected %s/%d", i, receipt.Status, receipt.AbortCode, want, calls[i].abort)
		}
	}
	bundle, err := codec.DecodeBundle(result.Bundle)
	if err != nil || len(bundle) != len(calls) {
		t.Fatalf("unexpected payable bundle: %v", err)
	}
	for _, i := range []int{4, 5} {
		call := calls[i]
		owner := types.NewHash(append([]byte("L1_CALLER:"), call.owner[:]...))
		key := append([]byte{4}, owner[:]...)
		key = append(key, call.terms.outpoint[:]...)
		key = binary.BigEndian.AppendUint32(key, call.terms.vout)
		slot := payableContractPath(contract, types.NewHash(key).Bytes())
		value := binary.BigEndian.AppendUint64(nil, w.Inputs[i].Ctx.GlobalInputIndex)
		effects, err := codec.DecodeExecutionResult(bundle[i].ExecutionResult)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(effects.StateDiff, func(write codec.StateDiffEntry) bool {
			return types.Hash(write.Key) == slot && bytes.Equal(write.Value, value)
		}) {
			t.Fatalf("input %d did not write the authorization marker for its owner and outpoint", i)
		}
	}
	if len(result.Commitment.AssetFlowSummary) != 2 {
		t.Fatal("expected separate credits for ZNN and QSR")
	}
	credits := map[codec.AssetID]uint64{termsA.asset: termsA.amount, termsB.asset: termsB.amount}
	for _, entry := range result.Commitment.AssetFlowSummary {
		var expected codec.U256
		binary.BigEndian.PutUint64(expected[24:], credits[entry.Asset])
		if expected == (codec.U256{}) || entry.DepositCredit != expected || entry.WithdrawalDebit != (codec.U256{}) {
			t.Fatal("asset flow differs from the two executed registrations")
		}
	}
	w.Commitment, err = result.Commitment.Encode()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := verifyPayableWitness(raw)
	if err != nil {
		t.Fatal(err)
	}
	incomplete := w
	incomplete.Inputs = slices.Delete(slices.Clone(w.Inputs), 2, 3)
	if _, err := verifyPayableReplay(incomplete); err == nil {
		t.Fatal("a missing interior call passed full replay")
	}
	different := w
	different.Leaves = slices.Clone(w.Leaves)
	different.Leaves[0].Value = append(bytes.Clone(w.Leaves[0].Value), 0)
	if _, err := verifyPayableReplay(different); err == nil {
		t.Fatal("a changed pre-state leaf passed full replay")
	}
	if err := os.WriteFile(os.Getenv("VAULT_PAYABLE_WITNESS"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("PAYABLE_WASM_REPLAY calls=%d successes=4 reversions=3 pre=%s post=%s journal=%x",
		len(calls), result.Commitment.PreStateRoot, result.Commitment.PostStateRoot, journal)
}
