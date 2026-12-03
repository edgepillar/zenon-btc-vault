// Lane A exercises the Zenon settlement leg on a single isolated node.
package node

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"

	"github.com/0x3639/go-zenon-v1/internal/common"
	"github.com/0x3639/go-zenon-v1/internal/crypto"
	"github.com/0x3639/go-zenon-v1/internal/nom"
	"github.com/0x3639/go-zenon-v1/internal/pow"
	"github.com/0x3639/go-zenon-v1/internal/types"
	"github.com/0x3639/go-zenon-v1/internal/vm/contracts/ptlc"
	"github.com/0x3639/go-zenon-v1/internal/wallet"
)

func TestVaultLaneAIsolatedNode(t *testing.T) {
	const (
		chainID   uint64 = 1777
		genesis   int64  = 1_700_000_000
		expiresAt int64  = genesis + 180
	)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	// These accounts and the BIP-340 key below are deterministic fixtures.
	producer := NewDeterministicKeyPair(0x71)
	sporkKey := NewDeterministicKeyPair(0x72)
	locker := NewDeterministicKeyPair(0x73)
	recipient := NewDeterministicKeyPair(0x74)
	cfg := common.AlphanetParams().Config()
	cfg.ChainIdentifier = chainID
	cfg.GenesisTimestampSec = genesis
	cfg.SporkEnforcementDelay = 2
	cfg.SporkAddress = sporkKey.Address
	params, err := common.NewProtocolParams(cfg)
	if err != nil {
		t.Fatal(err)
	}
	gen, err := BuildTestGenesis(chainID, genesis, []*wallet.KeyPair{producer}, sporkKey, []*wallet.KeyPair{locker, recipient}, params)
	if err != nil {
		t.Fatal(err)
	}
	clock := common.NewMockClock(time.Unix(genesis+10, 0).UTC())
	options := MockNodeOptions{
		Name:          "vault-lane-a",
		DataPath:      t.TempDir(),
		GenesisConfig: gen,
		Params:        params,
		ProducerKey:   producer,
		Clock:         clock,
		DisableP2P:    true,
		EnableRPC:     true,
	}
	var n *MockNode
	open := func() {
		t.Helper()
		started, err := NewMockNode(ctx, options)
		if err != nil {
			t.Fatal(err)
		}
		n = started
		host, _, err := net.SplitHostPort(n.HTTPAddr())
		if err != nil || !net.ParseIP(host).IsLoopback() || n.P2P() != nil {
			t.Fatal("node must have loopback HTTP and no P2P transport")
		}
	}
	defer func() {
		if n != nil {
			if err := n.Stop(); err != nil {
				t.Errorf("stop isolated node: %v", err)
			}
		}
	}()
	open()
	restart := func() {
		t.Helper()
		height, hash := n.MomentumPool().Height(), n.MomentumPool().Hash()
		if err := n.Stop(); err != nil {
			t.Fatalf("stop for restart: %v", err)
		}
		n = nil
		open()
		if n.MomentumPool().Height() != height || n.MomentumPool().Hash() != hash {
			t.Fatal("reopened node must retain the exact confirmed momentum tip")
		}
	}

	balance := func(addr types.Address) common.Uint256 {
		t.Helper()
		store, release := n.MomentumPool().GetFrontierMomentumStore()
		defer release()
		value, err := store.GetAccountStore(addr).GetBalance(types.ZnnTokenStandard)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	confirm := func(block *nom.AccountBlock) *nom.AccountBlock {
		t.Helper()
		store, release := n.MomentumPool().GetFrontierMomentumStore()
		defer release()
		height, ok, err := store.GetBlockConfirmationHeight(block.Hash)
		if err != nil || !ok || height == 0 {
			t.Fatalf("block type %d confirmation: height %d, present %t, error %v", block.BlockType, height, ok, err)
		}
		stored, err := store.GetAccountBlockByHash(block.Hash)
		if err != nil || stored == nil || stored.Hash != block.Hash || stored.BlockType != block.BlockType {
			t.Fatalf("confirmed account block lookup for type %d: %v", block.BlockType, err)
		}
		return stored
	}

	step := uint64(n.Consensus().EpochTicker().BlockTime)
	slot := uint64(genesis) + step
	produce := func() *nom.DetailedMomentum {
		t.Helper()
		clock.SetUnix(int64(slot))
		before := n.MomentumPool().Height()
		result, err := n.ProduceSlotAt(ctx, slot)
		if err != nil {
			t.Fatalf("produce slot %d: %v", slot, err)
		}
		if result.Detailed == nil || result.Detailed.Momentum.Height != before+1 ||
			n.MomentumPool().Height() != before+1 {
			t.Fatalf("slot %d did not commit one momentum: %s", slot, result.SkippedReason)
		}
		slot += step
		return result.Detailed
	}
	publish := func(block *nom.AccountBlock) {
		t.Helper()
		if _, err := n.HTTPCall("ledger.publishRawTransaction", []any{block}); err != nil {
			t.Fatalf("publish block type %d: %v", block.BlockType, err)
		}
		produce()
		confirm(block)
	}
	active := func() bool {
		store, release := n.MomentumPool().GetFrontierMomentumStore()
		defer release()
		return store.IsSporkActive(types.PtlcSpork)
	}
	if active() {
		t.Fatal("PTLC spork must be inactive at genesis")
	}
	activation, err := n.BuildActivateSporkSend(sporkKey, types.PtlcSpork, pow.EmbeddedSimplePlasma)
	if err != nil {
		t.Fatal(err)
	}
	publish(activation)
	for i := 0; i < 6 && !active(); i++ {
		produce()
	}
	if !active() {
		t.Fatal("PTLC spork did not become active on the confirmed chain")
	}
	t.Logf("PTLC spork active at momentum %d", n.MomentumPool().Height())

	pack := func(method string, args ...any) []byte {
		t.Helper()
		data, err := ptlc.ABI().PackMethod(method, args...)
		if err != nil {
			t.Fatalf("pack %s: %v", method, err)
		}
		return data
	}
	ptlcCall := func(signer *wallet.KeyPair, amount common.Uint256, plasma uint64, data []byte) (*nom.AccountBlock, *nom.AccountBlock) {
		t.Helper()
		send, err := n.BuildSignedUserSend(signer, types.PtlcContract, types.ZnnTokenStandard, amount, data, plasma)
		if err != nil {
			t.Fatal(err)
		}
		publish(send)
		for _, block := range produce().AccountBlocks {
			if block.Address == types.PtlcContract && block.BlockType == nom.BlockTypeContractReceive &&
				block.FromBlockHash == send.Hash {
				confirm(block)
				return send, block
			}
		}
		t.Fatal("signed PTLC call did not yield a confirmed contract receive")
		return nil, nil
	}
	entry := func(id types.Hash) []byte {
		t.Helper()
		store, release := n.MomentumPool().GetFrontierMomentumStore()
		defer release()
		key := ptlc.PtlcInfoKey(id)
		value, present, err := store.GetAccountStore(types.PtlcContract).GetStorage(key[:])
		if err != nil {
			t.Fatal(err)
		}
		if !present {
			return nil
		}
		return bytes.Clone(value)
	}
	type timingObservation struct {
		ChainID      uint64 `json:"chain_id"`
		MomentumHash string `json:"momentum_hash"`
		Height       uint64 `json:"height"`
		Timestamp    uint64 `json:"timestamp"`
		PtlcID       string `json:"ptlc_id"`
		Expiry       int64  `json:"expiry"`
	}
	observeTiming := func(frontier *nom.Momentum, id types.Hash) timingObservation {
		t.Helper()
		var stored ptlc.PtlcInfo
		if err := ptlc.ABI().UnpackVariable(&stored, "ptlcInfo", entry(id)); err != nil {
			t.Fatalf("decode the confirmed PTLC: %v", err)
		}
		if stored.ExpirationTime != expiresAt || stored.Destination != recipient.Address ||
			frontier.ChainIdentifier != chainID || frontier.TimestampUnix >= uint64(stored.ExpirationTime) {
			t.Fatal("timing observation must bind the active PTLC and its confirmed expiration")
		}
		return timingObservation{
			ChainID: frontier.ChainIdentifier, MomentumHash: frontier.Hash.String(),
			Height: frontier.Height, Timestamp: frontier.TimestampUnix,
			PtlcID: id.String(), Expiry: stored.ExpirationTime,
		}
	}
	hasReceived := func(payee types.Address, payout types.Hash) bool {
		t.Helper()
		store, release := n.MomentumPool().GetFrontierMomentumStore()
		defer release()
		received, err := store.GetAccountStore(payee).IsReceived(payout)
		if err != nil {
			t.Fatal(err)
		}
		return received
	}
	receivePayout := func(execution *nom.AccountBlock, payee *wallet.KeyPair, amount common.Uint256) {
		t.Helper()
		if len(execution.DescendantBlocks) != 1 {
			t.Fatalf("contract receive has %d descendants, want 1", len(execution.DescendantBlocks))
		}
		payout := execution.DescendantBlocks[0]
		if payout.BlockType != nom.BlockTypeContractSend || payout.Address != types.PtlcContract ||
			payout.ToAddress != payee.Address || payout.Amount != amount || payout.TokenStandard != types.ZnnTokenStandard {
			t.Fatal("confirmed PTLC payout must match the exact ZNN amount and destination")
		}
		confirm(payout)
		if hasReceived(payee.Address, payout.Hash) {
			t.Fatal("contract payout is already recorded as received")
		}

		account, release := n.AccountPool().GetFrontierAccountStore(payee.Address)
		previous, err := account.Identifier()
		release()
		if err != nil {
			t.Fatal(err)
		}
		frontier, err := n.MomentumPool().Frontier()
		if err != nil {
			t.Fatal(err)
		}
		receive := &nom.AccountBlock{
			Version:              cfg.AccountBlockVersion,
			ChainIdentifier:      chainID,
			BlockType:            nom.BlockTypeUserReceive,
			PreviousHash:         previous.Hash,
			Height:               previous.Height + 1,
			MomentumAcknowledged: frontier.Identifier(),
			Address:              payee.Address,
			FromBlockHash:        payout.Hash,
			FusedPlasma:          pow.AccountBlockBasePlasma,
			PublicKey:            payee.Public,
		}
		receive.Hash = receive.ComputeHash()
		signature, err := payee.Sign(receive.Hash[:])
		if err != nil {
			t.Fatal(err)
		}
		receive.Signature = signature[:]
		publish(receive)

		if !hasReceived(payee.Address, payout.Hash) {
			t.Fatal("confirmed payout was not recorded as received")
		}
	}

	lockerStart := balance(locker.Address)
	recipientStart := balance(recipient.Address)
	contractStart := balance(types.PtlcContract)
	var key, aux [32]byte
	key[31], aux[0] = 0x49, 0x70
	point, err := crypto.BIP340Pubkey(key[:])
	if err != nil {
		t.Fatal(err)
	}
	firstAmount, secondAmount := common.FromUint64(12_345), common.FromUint64(23_456)
	createData := pack("Create", expiresAt, ptlc.PointTypeBIP340, point[:], recipient.Address)
	lock, create := ptlcCall(locker, firstAmount, pow.EmbeddedSimplePlasma, createData)
	timeoutLock, timeoutCreate := ptlcCall(locker, secondAmount, pow.EmbeddedSimplePlasma, createData)
	lockBytes, timeoutBytes := entry(lock.Hash), entry(timeoutLock.Hash)
	if len(create.DescendantBlocks) != 0 || len(timeoutCreate.DescendantBlocks) != 0 ||
		len(lockBytes) == 0 || len(timeoutBytes) == 0 {
		t.Fatal("both confirmed Create calls must store the locks without paying either recipient")
	}
	restart()
	confirm(lock)
	confirm(timeoutLock)
	if !active() || !bytes.Equal(entry(lock.Hash), lockBytes) || !bytes.Equal(entry(timeoutLock.Hash), timeoutBytes) {
		t.Fatal("reopened node must retain activation and both exact PTLC entries")
	}
	t.Logf("reopened both confirmed PTLC entries at momentum %d", n.MomentumPool().Height())
	frontier, err := n.MomentumPool().Frontier()
	if err != nil {
		t.Fatal(err)
	}
	earlyTiming := observeTiming(frontier, timeoutLock.Hash)

	message := ptlc.UnlockMessageHash(chainID, ptlc.PointTypeBIP340, lock.Hash, recipient.Address)
	witness, err := crypto.SignBIP340(key[:], message[:], aux[:])
	if err != nil {
		t.Fatal(err)
	}
	unlockSend, unlock := ptlcCall(recipient, common.ZeroUint256(), pow.EmbeddedWResponsePlasma, pack("Unlock", lock.Hash, witness[:]))
	restart()
	execution := confirm(unlock)
	if execution.FromBlockHash != unlockSend.Hash || entry(lock.Hash) != nil ||
		!bytes.Equal(entry(timeoutLock.Hash), timeoutBytes) {
		t.Fatal("reopened node must retain the unlock and consume only its original lock")
	}
	t.Logf("reopened the confirmed unlock before the user receive at momentum %d", n.MomentumPool().Height())
	receivePayout(execution, recipient, firstAmount)
	t.Logf("fixed-recipient unlock and user receive confirmed at momentum %d", n.MomentumPool().Height())

	frontier, err = n.MomentumPool().Frontier()
	if err != nil {
		t.Fatal(err)
	}
	const budgetCutoff = uint64(expiresAt - 60)
	if frontier.TimestampUnix >= budgetCutoff {
		t.Fatal("fixture must finish the unlock before the disclosure budget cutoff")
	}
	for frontier.TimestampUnix < budgetCutoff {
		frontier = produce().Momentum
	}
	if frontier.TimestampUnix != budgetCutoff {
		t.Fatal("fixture must reach the exact disclosure budget cutoff")
	}
	cutoffTiming := observeTiming(frontier, timeoutLock.Hash)
	for frontier.TimestampUnix < uint64(expiresAt) {
		frontier = produce().Momentum
	}
	_, reclaim := ptlcCall(locker, common.ZeroUint256(), pow.EmbeddedWResponsePlasma, pack("Reclaim", timeoutLock.Hash))
	receivePayout(reclaim, locker, secondAmount)
	if entry(timeoutLock.Hash) != nil {
		t.Fatal("Reclaim must consume the expired lock")
	}
	wantLocker, underflow := lockerStart.Sub(firstAmount)
	wantRecipient, overflow := recipientStart.Add(firstAmount)
	if underflow || overflow {
		t.Fatal("fixture balances cannot represent the expected ZNN transfer")
	}
	if balance(locker.Address) != wantLocker || balance(recipient.Address) != wantRecipient ||
		balance(types.PtlcContract) != contractStart {
		t.Fatal("confirmed ZNN balances must reflect only the successful unlock")
	}
	t.Logf("expired lock reclaimed and final ZNN balances checked at momentum %d", n.MomentumPool().Height())
	if path := os.Getenv("LANE_A_TIMING_OBSERVATIONS"); path != "" {
		data, err := json.Marshal([2]timingObservation{earlyTiming, cutoffTiming})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
