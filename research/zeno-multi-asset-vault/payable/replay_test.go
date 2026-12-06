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

func (v vaultTerms) calldata(selector, termsPrefix []byte) []byte {
	data := append(bytes.Clone(selector), v.outpoint[:]...)
	data = binary.BigEndian.AppendUint32(data, v.vout)
	data = append(data, termsPrefix...)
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

func deployment(t *testing.T, module []byte, owner types.Address) (types.Hash, types.Hash, []batchLeaf, uint64) {
	t.Helper()
	codeHash := types.NewHash(module)
	meta := (codec.ContractMetadata{Version: codec.ContractMetadataVersion, UpgradePolicy: codec.PolicyImmutable}).Encode()
	chunkCount := uint32((len(module) + wasm.MaxDeployChunkData - 1) / wasm.MaxDeployChunkData)
	stream := &proposalInputs{inputs: []ledger.Input{
		replayInput(t, 0, owner, codec.DeployStartArgs{
			CodeHash: codeHash, MetadataHash: types.NewHash(meta), TotalSize: uint64(len(module)), ChunkCount: chunkCount, Metadata: meta,
		}, nil),
	}}
	for chunk := range slices.Chunk(module, wasm.MaxDeployChunkData) {
		index := uint64(len(stream.inputs))
		args := codec.DeployChunkArgs{CodeHash: codeHash, ChunkIndex: uint32(index - 1), ChunkHash: types.NewHash(chunk)}
		stream.inputs = append(stream.inputs, replayInput(t, index, owner, args, chunk))
	}
	finalizeIndex := uint64(len(stream.inputs))
	stream.inputs = append(stream.inputs, replayInput(t, finalizeIndex, owner, codec.DeployFinalizeArgs{CodeHash: codeHash}, nil))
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
	deployed, ok, err := driver.NextBatchTo(finalizeIndex)
	if err != nil || !ok || len(deployed.Receipts) != len(stream.inputs) {
		t.Fatalf("deployment batch failed: %v", err)
	}
	for _, receipt := range deployed.Receipts {
		if receipt.Status != codec.StatusSuccess {
			t.Fatalf("deployment returned %s at input %d", receipt.Status, receipt.InputIndex)
		}
	}
	contract := deployed.Receipts[finalizeIndex].ContractID
	storageIndex := uint64(len(stream.inputs))
	stream.inputs = append(stream.inputs, replayInput(t, storageIndex, owner, codec.BuyStorageArgs{ContractID: contract, Bytes: 4096}, nil))
	funded, ok, err := driver.NextBatchTo(storageIndex)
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
	return contract, funded.Commitment.PostStateRoot, ordered, uint64(len(stream.inputs))
}

func TestCurrentVaultPayableReplay(t *testing.T) {
	prefix := os.Getenv("VAULT_PAYABLE_WASM")
	module, err := os.ReadFile(prefix + ".wasm")
	if err != nil || len(module) == 0 {
		t.Fatalf("could not load the current compiled Vault module: %v", err)
	}
	moduleHash := types.NewHash(module)
	flags, err := os.ReadFile(prefix + ".interface.json")
	if err != nil {
		t.Fatal(err)
	}
	var iface struct {
		Encoding string `json:"encoding"`
		CodeHash string `json:"code_hash"`
		Methods  []struct{ Name, Selector string } `json:"methods"`
	}
	if err := json.Unmarshal(flags, &iface); err != nil || iface.Encoding != "zeno-selector-v1" || iface.CodeHash != moduleHash.String() {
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
	for _, name := range []string{"admit_funding", "register", "authorize"} {
		if len(selectors[name]) != 4 {
			t.Fatalf("missing Vault selector %s", name)
		}
	}
	alice, bob := types.PubKeyToAddress([]byte{1}), types.PubKeyToAddress([]byte{2})
	registrar := types.ParseAddressPanic("z1qq6eg8n43g032hanpsfp02qcdmv7zfj3y2lt5d")
	contract, parent, leaves, ordinal := deployment(t, module, alice)
	termsA := vaultTerms{types.NewHash([]byte("synthetic outpoint A")), 0, types.NewHash([]byte("recipient A")), codec.AssetIDFromZTS(types.ZnnTokenStandard), 1_000_000}
	termsB := vaultTerms{types.NewHash([]byte("synthetic outpoint B")), 1, types.NewHash([]byte("recipient B")), codec.AssetIDFromZTS(types.QsrTokenStandard), 1_250_000}
	altered := termsA
	altered.asset = termsB.asset
	calls := []struct {
		method    string
		owner     types.Address
		terms     vaultTerms
		depositor types.Address
		abort     int32
	}{
		{method: "admit_funding", owner: registrar, terms: termsA, depositor: alice},
		{method: "admit_funding", owner: registrar, terms: termsB, depositor: bob},
		{method: "register", owner: alice, terms: termsA},
		{method: "register", owner: bob, terms: termsB},
		{method: "authorize", owner: bob, terms: termsA, abort: 5},
		{method: "authorize", owner: alice, terms: altered, abort: 6},
		{method: "authorize", owner: alice, terms: termsA},
		{method: "authorize", owner: bob, terms: termsB},
		{method: "authorize", owner: alice, terms: termsA, abort: 7},
	}
	w := payableWitness{
		Schema: 2, Ordinal: ordinal, Contract: contract, Module: module, Leaves: leaves,
		Start: statement.Seed(chainID, domainID, 2, ordinal, parent),
	}
	for i, call := range calls {
		args := codec.CallL2Args{TargetContract: contract, PlasmaLimit: 20_000_000}
		var termsPrefix []byte
		switch call.method {
		case "admit_funding":
			termsPrefix = append(bytes.Clone(call.depositor[:]), call.terms.asset[:]...)
		case "authorize":
			termsPrefix = call.terms.asset[:]
		case "register":
			args.DepositAsset = call.terms.asset
			binary.BigEndian.PutUint64(args.DepositAmount[24:], call.terms.amount)
		}
		args.Payload = call.terms.calldata(selectors[call.method], termsPrefix)
		w.Inputs = append(w.Inputs, replayInput(t, ordinal+7+3*uint64(i), call.owner, args, nil))
	}
	result, err := executePayableBatch(w, codec.BatchCommitment{
		DomainID: domainID, BatchID: 2, ExecutorID: alice, PreStateRoot: parent,
		LastInputSeq: w.Inputs[len(w.Inputs)-1].Ctx.GlobalInputIndex,
	}, moduleHash)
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
	for i, call := range calls {
		if call.method != "authorize" || call.abort != 0 {
			continue
		}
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
	journal, err := verifyPayableWitness(raw, moduleHash)
	if err != nil {
		t.Fatal(err)
	}
	incomplete := w
	incomplete.Inputs = slices.Delete(slices.Clone(w.Inputs), 1, 2)
	if _, err := verifyPayableReplay(incomplete, moduleHash); err == nil {
		t.Fatal("a missing interior call passed full replay")
	}
	different := w
	different.Leaves = slices.Clone(w.Leaves)
	different.Leaves[0].Value = append(bytes.Clone(w.Leaves[0].Value), 0)
	if _, err := verifyPayableReplay(different, moduleHash); err == nil {
		t.Fatal("a changed pre-state leaf passed full replay")
	}
	if _, err := verifyPayableWitness(raw, types.NewHash([]byte("another module"))); err == nil {
		t.Fatal("the witness passed under a different expected module")
	}
	for _, field := range []string{"asset", "amount"} {
		changed := w
		changed.Inputs = slices.Clone(w.Inputs)
		deposit := &changed.Inputs[2]
		decoded, err := codec.DecodeInput(deposit.Payload)
		if err != nil {
			t.Fatal(err)
		}
		args := decoded.Args.(codec.CallL2Args)
		if field == "asset" {
			args.DepositAsset = termsB.asset
		} else {
			binary.BigEndian.PutUint64(args.DepositAmount[24:], termsA.amount+1)
		}
		decoded.Args = args
		deposit.Payload, err = decoded.Encode()
		if err != nil {
			t.Fatal(err)
		}
		changedJournal, _, err := payableExecutorJournal(chainID, changed.Ordinal, changed.Start, changed.Inputs, changed.Commitment)
		if err != nil || changedJournal == journal {
			t.Fatalf("the payable journal did not bind the changed deposit %s: %v", field, err)
		}
		if _, err := verifyPayableReplay(changed, moduleHash); err == nil {
			t.Fatalf("a changed deposit %s passed full replay", field)
		}
	}
	if err := os.WriteFile(os.Getenv("VAULT_PAYABLE_WITNESS"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("VAULT_PAYABLE_WASM_REPLAY calls=%d successes=6 reversions=3 module=%s pre=%s post=%s journal=%x",
		len(calls), moduleHash, result.Commitment.PreStateRoot, result.Commitment.PostStateRoot, journal)
}
