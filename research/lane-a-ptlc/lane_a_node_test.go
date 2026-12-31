// Lane A exercises the Zenon settlement leg on a single isolated node.
package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/zenon-network/go-zenon-v1/internal/chain"
	"github.com/zenon-network/go-zenon-v1/internal/common"
	"github.com/zenon-network/go-zenon-v1/internal/consensus/engine"
	"github.com/zenon-network/go-zenon-v1/internal/crypto"
	"github.com/zenon-network/go-zenon-v1/internal/nom"
	"github.com/zenon-network/go-zenon-v1/internal/pow"
	"github.com/zenon-network/go-zenon-v1/internal/types"
	"github.com/zenon-network/go-zenon-v1/internal/vm/contracts/ptlc"
	"github.com/zenon-network/go-zenon-v1/internal/vm/vmerr"
	"github.com/zenon-network/go-zenon-v1/internal/wallet"
)

func TestVaultLaneAIsolatedNode(t *testing.T) {
	runLaneANode(t, t.TempDir(), nil, "", false, "")
}

func TestVaultLaneAUnlockReorg(t *testing.T) {
	runLaneANode(t, t.TempDir(), nil, "", true, "")
}

func TestVaultLaneAAdaptor(t *testing.T) {
	for _, scenario := range []string{"even", "odd", "refund", "late_completion", "lock_rollback", "reorg_after_disclosure"} {
		t.Run(scenario, func(t *testing.T) {
			runLaneANode(t, t.TempDir(), nil, "", false, scenario)
		})
	}
}

const crashAfterUnlockExitCode = 87

type laneARecovery struct {
	Height         uint64
	Tip            types.Hash
	TipTimestamp   int64
	NextSlot       uint64
	FirstLock      types.Hash
	TimeoutLock    types.Hash
	TimeoutEntry   []byte
	UnlockSend     types.Hash
	UnlockReceive  types.Hash
	Payout         types.Hash
	LockerStart    common.Uint256
	RecipientStart common.Uint256
	ContractStart  common.Uint256
}

func TestVaultLaneAAbruptRecovery(t *testing.T) {
	const crashDirEnv = "VAULT_LANE_A_CRASH_TEST_DIR"
	const receiptName = "confirmed-unlock.json"
	if dir := os.Getenv(crashDirEnv); dir != "" {
		runLaneANode(t, filepath.Join(dir, "ledger"), nil, filepath.Join(dir, receiptName), false, "")
		t.Fatal("child returned without exiting at the confirmed unlock")
	}

	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestVaultLaneAAbruptRecovery$", "-test.timeout=30s")
	child.Env = append(os.Environ(), crashDirEnv+"="+dir)
	output, err := child.CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != crashAfterUnlockExitCode {
		t.Fatalf("child did not exit at the confirmed unlock: %v\n%s", err, output)
	}
	data, err := os.ReadFile(filepath.Join(dir, receiptName))
	if err != nil {
		t.Fatal(err)
	}
	var recovery laneARecovery
	if err := json.Unmarshal(data, &recovery); err != nil {
		t.Fatal(err)
	}
	t.Logf("child exited without node shutdown after the confirmed unlock at momentum %d", recovery.Height)
	runLaneANode(t, filepath.Join(dir, "ledger"), &recovery, "", false, "")
}

func runLaneANode(t *testing.T, dataPath string, recovery *laneARecovery, crashReceipt string, rollbackAfterReceive bool, adaptorScenario string) {
	t.Helper()
	const (
		chainID uint64 = 1777
		genesis int64  = 1_700_000_000
	)
	expiresAt := genesis + 600
	if adaptorScenario != "" {
		// Long enough to bury the lock and then for the depositor's refund to
		// confirm first. The Bitcoin leg checks both before the depositor signs.
		expiresAt += 300
	}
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
	if recovery != nil {
		clock.SetUnix(recovery.TipTimestamp)
	}
	options := MockNodeOptions{
		Name:          "vault-lane-a",
		DataPath:      dataPath,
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
	readEntry := func(store *chain.MomentumStore, id types.Hash) []byte {
		t.Helper()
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
	entry := func(id types.Hash) []byte {
		store, release := n.MomentumPool().GetFrontierMomentumStore()
		defer release()
		return readEntry(store, id)
	}
	type timingObservation struct {
		ChainID      uint64 `json:"chain_id"`
		MomentumHash string `json:"momentum_hash"`
		Height       uint64 `json:"height"`
		Timestamp    uint64 `json:"timestamp"`
		PtlcID       string `json:"ptlc_id"`
		Expiry       int64  `json:"expiry,omitempty"`
		LockSHA256   string `json:"lock_sha256,omitempty"`
		Amount       string `json:"amount,omitempty"`
		Token        string `json:"token,omitempty"`
		Recipient    string `json:"recipient,omitempty"`
		PointType    uint8  `json:"point_type,omitempty"`
		Point        string `json:"point,omitempty"`
		LockHeight   uint64 `json:"lock_height,omitempty"`
	}
	// createdAt is the Momentum with the contract's receive of the lock's send
	// block. That receive created the lock.
	createdAt := func(store *chain.MomentumStore, id types.Hash) uint64 {
		t.Helper()
		contract := store.GetAccountStore(types.PtlcContract)
		tip, err := contract.Identifier()
		if err != nil {
			t.Fatal(err)
		}
		for height := tip.Height; height > 0; height-- {
			block, err := contract.ByHeight(height)
			if err != nil {
				t.Fatal(err)
			}
			if block != nil && block.FromBlockHash == id {
				created, confirmed, err := store.GetBlockConfirmationHeight(block.Hash)
				if err != nil || !confirmed {
					t.Fatalf("the contract's receive of the lock is not confirmed: %v", err)
				}
				return created
			}
		}
		t.Fatal("the contract has not received the lock's send block")
		return 0
	}
	observeTiming := func(id types.Hash) timingObservation {
		t.Helper()
		store, release := n.MomentumPool().GetFrontierMomentumStore()
		defer release()
		frontier, err := store.Frontier()
		if err != nil || frontier == nil || frontier.ChainIdentifier != chainID || !store.IsSporkActive(types.PtlcSpork) {
			t.Fatalf("expected a pinned frontier with PTLC active: %v", err)
		}
		observation := timingObservation{
			ChainID: frontier.ChainIdentifier, MomentumHash: frontier.Hash.String(),
			Height: frontier.Height, Timestamp: frontier.TimestampUnix, PtlcID: id.String(),
		}
		value := readEntry(store, id)
		if value == nil {
			return observation
		}
		var stored ptlc.PtlcInfo
		if err := ptlc.ABI().UnpackVariable(&stored, "ptlcInfo", value); err != nil {
			t.Fatalf("decode the confirmed PTLC: %v", err)
		}
		if stored.ExpirationTime != expiresAt || stored.Destination != recipient.Address {
			t.Fatal("timing observation must bind the fixed recipient and confirmed expiration")
		}
		observation.Expiry = stored.ExpirationTime
		digest := sha256.Sum256(value)
		observation.LockSHA256 = hex.EncodeToString(digest[:])
		observation.Amount = stored.Amount.String()
		observation.Token = stored.TokenStandard.String()
		observation.Recipient = stored.Destination.String()
		observation.PointType = stored.PointType
		observation.Point = hex.EncodeToString(stored.PointLock)
		observation.LockHeight = createdAt(store, id)
		return observation
	}
	writeTiming := func(name string, observations ...timingObservation) {
		t.Helper()
		if path := os.Getenv(name); path != "" {
			data, err := json.Marshal(observations)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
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
	receivePayout := func(execution *nom.AccountBlock, payee *wallet.KeyPair, amount common.Uint256) types.Hash {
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
		return receive.Hash
	}

	firstAmount, secondAmount := common.FromUint64(12_345), common.FromUint64(23_456)
	var earlyTiming timingObservation
	var firstEntry []byte
	if recovery == nil {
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

		if adaptorScenario != "" {
			fixtureRoot, cli, bitcoind := os.Getenv("LANE_A_REPO"), os.Getenv("LANE_A_ADAPTOR_CLI"), os.Getenv("LANE_A_BITCOIND")
			if fixtureRoot == "" || cli == "" || bitcoind == "" {
				t.Fatal("expected source-pinned Lane A fixture and test binaries")
			}
			worker := exec.CommandContext(ctx, "python3", "-B", "-m", "tests.regtest_lane_a_adaptor",
				cli, bitcoind, t.TempDir(), adaptorScenario)
			worker.Dir, worker.Stderr = fixtureRoot, os.Stderr
			request, err := worker.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			response, err := worker.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := worker.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = request.Close()
				if worker.ProcessState == nil {
					_ = worker.Process.Kill()
					_ = worker.Wait()
				}
			}()
			decoder := json.NewDecoder(response)
			decoder.DisallowUnknownFields()
			var offer struct {
				Point string `json:"point"`
			}
			if err := decoder.Decode(&offer); err != nil {
				t.Fatalf("read the adaptor point: %v", err)
			}
			point, err := hex.DecodeString(offer.Point)
			if err != nil || len(point) != 32 {
				t.Fatal("expected a 32-byte BIP-340 point lock")
			}
			lockerStart, recipientStart, contractStart := balance(locker.Address), balance(recipient.Address), balance(types.PtlcContract)
			lock, create := ptlcCall(locker, firstAmount, pow.EmbeddedSimplePlasma,
				pack("Create", expiresAt, ptlc.PointTypeBIP340, point, recipient.Address))
			storedBytes := entry(lock.Hash)
			var stored ptlc.PtlcInfo
			if len(create.DescendantBlocks) != 0 || len(storedBytes) == 0 ||
				ptlc.ABI().UnpackVariable(&stored, "ptlcInfo", storedBytes) != nil ||
				stored.Destination != recipient.Address || stored.TimeLocked != locker.Address ||
				stored.Amount != firstAmount || stored.PointType != ptlc.PointTypeBIP340 ||
				!bytes.Equal(stored.PointLock, point) {
				t.Fatal("the selected adaptor lock differs from the confirmed Zenon terms")
			}
			if adaptorScenario != "lock_rollback" {
				// A node that has this many Momentums after the lock keeps it.
				for range engine.LegacyMaxReorgDepth {
					produce()
				}
			}
			offered := observeTiming(lock.Hash)
			if err := json.NewEncoder(request).Encode(offered); err != nil {
				t.Fatal(err)
			}
			awaitSignature := func() {
				t.Helper()
				var presigned struct {
					Status string `json:"status"`
				}
				if err := decoder.Decode(&presigned); err != nil || presigned.Status != "presigned" {
					t.Fatalf("read the depositor's presignature: %q %v", presigned.Status, err)
				}
			}
			if adaptorScenario == "lock_rollback" {
				awaitSignature()
				// The other branch starts before the lock's send, and in it the
				// locker spends the same ZNN elsewhere. Both sends take one place
				// in the locker's chain, so the lock cannot return.
				if err := n.MomentumPool().RollbackTo(offered.LockHeight - 2); err != nil {
					t.Fatalf("drop the young lock: %v", err)
				}
				restart()
				spend, err := n.BuildSignedUserSend(locker, sporkKey.Address, types.ZnnTokenStandard, firstAmount, nil,
					pow.EmbeddedSimplePlasma)
				if err != nil || spend.Height != lock.Height || spend.PreviousHash != lock.PreviousHash {
					t.Fatalf("spend the locked ZNN on the other branch: %v", err)
				}
				publish(spend)
				for n.MomentumPool().Height() <= offered.Height {
					produce()
				}
				if err := json.NewEncoder(request).Encode(map[string]string{"rolled_back": spend.Hash.String()}); err != nil {
					t.Fatal(err)
				}
			}
			if adaptorScenario == "late_completion" {
				awaitSignature()
				for produce().Momentum.TimestampUnix < uint64(expiresAt) {
				}
				_, reclaim := ptlcCall(locker, common.ZeroUint256(), pow.EmbeddedWResponsePlasma, pack("Reclaim", lock.Hash))
				receivePayout(reclaim, locker, firstAmount)
				if err := json.NewEncoder(request).Encode(map[string]string{"reclaimed": reclaim.Hash.String()}); err != nil {
					t.Fatal(err)
				}
			}
			var result struct {
				Status   string `json:"status"`
				Height   uint64 `json:"height"`
				Block    string `json:"block"`
				Txid     string `json:"txid"`
				Wtxid    string `json:"wtxid"`
				Secret   string `json:"secret"`
				OddNonce bool   `json:"odd_nonce"`
			}
			if err := decoder.Decode(&result); err != nil {
				t.Fatalf("read Bitcoin confirmation: %v", err)
			}
			if adaptorScenario != "reorg_after_disclosure" {
				if err := worker.Wait(); err != nil {
					t.Fatalf("Bitcoin adaptor leg: %v", err)
				}
			}
			if adaptorScenario == "refund" {
				if result.Status != "refunded" || result.Height == 0 || result.Secret != "" || result.Txid != "" {
					t.Fatal("the expired Bitcoin leg did not produce only a refund")
				}
				frontier, err := n.MomentumPool().Frontier()
				if err != nil {
					t.Fatal(err)
				}
				for frontier.TimestampUnix < uint64(expiresAt) {
					frontier = produce().Momentum
				}
				_, reclaim := ptlcCall(locker, common.ZeroUint256(), pow.EmbeddedWResponsePlasma, pack("Reclaim", lock.Hash))
				receivePayout(reclaim, locker, firstAmount)
				if entry(lock.Hash) != nil || balance(locker.Address) != lockerStart ||
					balance(recipient.Address) != recipientStart || balance(types.PtlcContract) != contractStart {
					t.Fatal("timeout must return the original lock and preserve the recipient balance")
				}
				t.Logf("Bitcoin CSV refund confirmed at %d and the Zenon locker reclaimed its exact amount", result.Height)
				return
			}
			secret, err := hex.DecodeString(result.Secret)
			if err != nil || len(secret) != 32 || result.Status != "confirmed" || result.Height == 0 ||
				len(result.Txid) != 64 || len(result.Wtxid) != 64 || len(result.Block) != 64 ||
				result.OddNonce != (adaptorScenario == "odd") {
				t.Fatal("expected the selected parity and a 32-byte scalar from the confirmed Bitcoin witness")
			}
			defer clear(secret)
			extractedPoint, err := crypto.BIP340Pubkey(secret)
			if err != nil || !bytes.Equal(extractedPoint[:], stored.PointLock) {
				t.Fatal("the confirmed Bitcoin witness did not open the selected Zenon point")
			}
			if adaptorScenario == "lock_rollback" {
				wantLocker, underflow := lockerStart.Sub(firstAmount)
				if underflow || entry(lock.Hash) != nil || balance(locker.Address) != wantLocker ||
					balance(recipient.Address) != recipientStart || balance(types.PtlcContract) != contractStart {
					t.Fatal("the other branch must hold the locker's spend and no lock for the depositor")
				}
				t.Logf("the chain dropped the young lock: the counterparty spent the ZNN elsewhere and then took the BTC in %s", result.Txid)
				return
			}
			if adaptorScenario == "late_completion" {
				// The depositor learns the scalar, but the lock that it opens is gone.
				if entry(lock.Hash) != nil || balance(locker.Address) != lockerStart ||
					balance(recipient.Address) != recipientStart || balance(types.PtlcContract) != contractStart {
					t.Fatal("the locker must hold its ZNN again after the late Bitcoin payout")
				}
				t.Logf("the lock expired before the refund could confirm: the counterparty reclaimed the ZNN and then took the BTC in %s", result.Txid)
				return
			}
			message := ptlc.UnlockMessageHash(chainID, ptlc.PointTypeBIP340, lock.Hash, recipient.Address)
			var wrongKey, aux [32]byte
			wrongKey[31] = 0x29
			if _, err := rand.Read(aux[:]); err != nil {
				t.Fatal(err)
			}
			wrong, err := crypto.SignBIP340(wrongKey[:], message[:], aux[:])
			if err != nil || !errors.Is(ptlc.VerifyWitness(stored.PointType, stored.PointLock, message, wrong[:]), vmerr.ErrInvalidPointSignature) {
				t.Fatal("the wrong scalar must fail Zenon BIP-340 witness verification")
			}
			_, refused := ptlcCall(recipient, common.ZeroUint256(), pow.EmbeddedWResponsePlasma, pack("Unlock", lock.Hash, wrong[:]))
			if len(refused.DescendantBlocks) != 0 || !bytes.Equal(entry(lock.Hash), storedBytes) {
				t.Fatal("a wrong-point Unlock changed the confirmed Zenon lock")
			}
			if _, err := rand.Read(aux[:]); err != nil {
				t.Fatal(err)
			}
			witness, err := crypto.SignBIP340(secret, message[:], aux[:])
			if err != nil {
				t.Fatal(err)
			}
			_, unlock := ptlcCall(recipient, common.ZeroUint256(), pow.EmbeddedWResponsePlasma, pack("Unlock", lock.Hash, witness[:]))
			receivePayout(unlock, recipient, firstAmount)
			want, overflow := recipientStart.Add(firstAmount)
			if overflow || balance(recipient.Address) != want || entry(lock.Hash) != nil || balance(types.PtlcContract) != contractStart {
				t.Fatal("the confirmed Unlock must credit the original recipient and consume the lock")
			}
			t.Logf("Bitcoin tx %s wtxid %s confirmed in block %s at height %d before Zenon Unlock",
				result.Txid, result.Wtxid, result.Block, result.Height)
			if adaptorScenario == "reorg_after_disclosure" {
				ack := map[string]string{
					"block": result.Block, "txid": result.Txid, "zenon_unlock": unlock.Hash.String(),
				}
				if err := json.NewEncoder(request).Encode(ack); err != nil {
					t.Fatalf("acknowledge the confirmed Zenon Unlock: %v", err)
				}
				var recovered struct {
					Status       string `json:"status"`
					Height       uint64 `json:"height"`
					RefundHeight uint64 `json:"refund_height"`
					Block        string `json:"block"`
					Txid         string `json:"txid"`
					Wtxid        string `json:"wtxid"`
				}
				if err := decoder.Decode(&recovered); err != nil {
					t.Fatalf("read the replacement Bitcoin confirmation: %v", err)
				}
				if err := worker.Wait(); err != nil {
					t.Fatalf("reconfirm the disclosed Bitcoin spend: %v", err)
				}
				if recovered.Status != "reconfirmed" || recovered.Height != result.Height ||
					recovered.Height >= recovered.RefundHeight || recovered.Block == result.Block ||
					len(recovered.Block) != 64 || recovered.Txid != result.Txid || recovered.Wtxid != result.Wtxid ||
					balance(recipient.Address) != want || entry(lock.Hash) != nil {
					t.Fatal("the disclosed payment must reconfirm before CSV while the Zenon payout remains credited")
				}
				t.Logf("Disclosed Bitcoin tx %s reconfirmed on the replacement branch at height %d", recovered.Txid, recovered.Height)
			}
			return
		}

		recovery = &laneARecovery{
			LockerStart:    balance(locker.Address),
			RecipientStart: balance(recipient.Address),
			ContractStart:  balance(types.PtlcContract),
		}
		var key, aux [32]byte
		key[31], aux[0] = 0x49, 0x70
		point, err := crypto.BIP340Pubkey(key[:])
		if err != nil {
			t.Fatal(err)
		}
		createData := pack("Create", expiresAt, ptlc.PointTypeBIP340, point[:], recipient.Address)
		lock, create := ptlcCall(locker, firstAmount, pow.EmbeddedSimplePlasma, createData)
		timeoutLock, timeoutCreate := ptlcCall(locker, secondAmount, pow.EmbeddedSimplePlasma, createData)
		lockBytes, timeoutBytes := entry(lock.Hash), entry(timeoutLock.Hash)
		firstEntry = lockBytes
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
		earlyTiming = observeTiming(timeoutLock.Hash)

		message := ptlc.UnlockMessageHash(chainID, ptlc.PointTypeBIP340, lock.Hash, recipient.Address)
		witness, err := crypto.SignBIP340(key[:], message[:], aux[:])
		if err != nil {
			t.Fatal(err)
		}
		unlockSend, unlock := ptlcCall(recipient, common.ZeroUint256(), pow.EmbeddedWResponsePlasma, pack("Unlock", lock.Hash, witness[:]))
		if len(unlock.DescendantBlocks) != 1 {
			t.Fatal("confirmed unlock must emit exactly one payout before restart")
		}
		payout := confirm(unlock.DescendantBlocks[0])
		if hasReceived(recipient.Address, payout.Hash) {
			t.Fatal("recipient must still have an unreceived payout before restart")
		}
		recovery.Height, recovery.Tip = n.MomentumPool().Height(), n.MomentumPool().Hash()
		recovery.TipTimestamp, recovery.NextSlot = int64(slot-step), slot
		recovery.FirstLock, recovery.TimeoutLock, recovery.TimeoutEntry = lock.Hash, timeoutLock.Hash, timeoutBytes
		recovery.UnlockSend, recovery.UnlockReceive, recovery.Payout = unlockSend.Hash, unlock.Hash, payout.Hash
		if crashReceipt != "" {
			data, err := json.Marshal(recovery)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(crashReceipt, data, 0o600); err != nil {
				t.Fatal(err)
			}
			// Exercise process loss. This deliberately skips the node's Stop defer.
			os.Exit(crashAfterUnlockExitCode)
		}
		restart()
	} else {
		slot = recovery.NextSlot
	}
	if !active() || n.MomentumPool().Height() != recovery.Height || n.MomentumPool().Hash() != recovery.Tip {
		t.Fatal("recovered node must retain activation and the exact confirmed unlock tip")
	}
	unlocked := confirm(&nom.AccountBlock{Hash: recovery.UnlockSend, BlockType: nom.BlockTypeUserSend})
	execution := confirm(&nom.AccountBlock{Hash: recovery.UnlockReceive, BlockType: nom.BlockTypeContractReceive})
	if execution.FromBlockHash != recovery.UnlockSend || entry(recovery.FirstLock) != nil ||
		len(recovery.TimeoutEntry) == 0 || !bytes.Equal(entry(recovery.TimeoutLock), recovery.TimeoutEntry) ||
		len(execution.DescendantBlocks) != 1 || execution.DescendantBlocks[0].Hash != recovery.Payout {
		t.Fatal("reopened node must retain the unlock and consume only its original lock")
	}
	t.Logf("reopened the confirmed unlock before the user receive at momentum %d", n.MomentumPool().Height())
	firstReceive := receivePayout(execution, recipient, firstAmount)
	t.Logf("fixed-recipient unlock and user receive confirmed at momentum %d", n.MomentumPool().Height())
	if rollbackAfterReceive {
		oldHeight, oldHash := n.MomentumPool().Height(), n.MomentumPool().Hash()
		originalTiming := observeTiming(recovery.TimeoutLock)
		if err := n.MomentumPool().RollbackTo(earlyTiming.Height); err != nil {
			t.Fatalf("replace the confirmed unlock branch: %v", err)
		}
		if n.MomentumPool().Height() != earlyTiming.Height ||
			n.MomentumPool().Hash().String() != earlyTiming.MomentumHash {
			t.Fatal("rollback must return to the exact confirmed lock checkpoint")
		}
		lockedAmount, overflow := firstAmount.Add(secondAmount)
		lockedLocker, underflow := recovery.LockerStart.Sub(lockedAmount)
		lockedContract, contractOverflow := recovery.ContractStart.Add(lockedAmount)
		if overflow || underflow || contractOverflow {
			t.Fatal("fixture balances cannot represent both locks")
		}
		requireRestoredLocks := func() {
			t.Helper()
			if !active() || !bytes.Equal(entry(recovery.FirstLock), firstEntry) ||
				!bytes.Equal(entry(recovery.TimeoutLock), recovery.TimeoutEntry) ||
				balance(locker.Address) != lockedLocker || balance(recipient.Address) != recovery.RecipientStart ||
				balance(types.PtlcContract) != lockedContract {
				t.Fatal("the canonical state must restore both exact locks and remove the recipient credit")
			}
			store, release := n.MomentumPool().GetFrontierMomentumStore()
			defer release()
			for _, hash := range []types.Hash{recovery.UnlockSend, recovery.UnlockReceive, recovery.Payout, firstReceive} {
				if _, confirmed, err := store.GetBlockConfirmationHeight(hash); err != nil || confirmed {
					t.Fatalf("replaced account block still has canonical confirmation: confirmed=%t err=%v", confirmed, err)
				}
			}
		}
		requireRestoredLocks()
		restart()
		for n.MomentumPool().Height() < oldHeight {
			produce()
		}
		if n.MomentumPool().Hash() == oldHash {
			t.Fatal("the replacement chain must reach the same height with a different tip")
		}
		requireRestoredLocks()
		replacementTiming := observeTiming(recovery.TimeoutLock)
		t.Logf("replacement Momentum %d restored both locks and removed the original unlock and receive", oldHeight)

		send, replacement := ptlcCall(recipient, common.ZeroUint256(), pow.EmbeddedWResponsePlasma, unlocked.Data)
		replacementReceive := receivePayout(replacement, recipient, firstAmount)
		wantRecipient, overflow := recovery.RecipientStart.Add(firstAmount)
		wantContract, contractOverflow := recovery.ContractStart.Add(secondAmount)
		if overflow || contractOverflow || send.Hash == recovery.UnlockSend || replacementReceive == firstReceive ||
			entry(recovery.FirstLock) != nil || !bytes.Equal(entry(recovery.TimeoutLock), recovery.TimeoutEntry) ||
			balance(locker.Address) != lockedLocker || balance(recipient.Address) != wantRecipient ||
			balance(types.PtlcContract) != wantContract {
			t.Fatal("the replacement branch must record exactly one recipient credit and keep the independent lock")
		}
		t.Logf("replacement-branch unlock and exactly one recipient credit confirmed at Momentum %d", n.MomentumPool().Height())

		frontier, err := n.MomentumPool().Frontier()
		if err != nil {
			t.Fatal(err)
		}
		for frontier.TimestampUnix < uint64(expiresAt) {
			frontier = produce().Momentum
		}
		_, reclaim := ptlcCall(locker, common.ZeroUint256(), pow.EmbeddedWResponsePlasma, pack("Reclaim", recovery.TimeoutLock))
		receivePayout(reclaim, locker, secondAmount)
		reclaimedTiming := observeTiming(recovery.TimeoutLock)
		wantLocker, underflow := recovery.LockerStart.Sub(firstAmount)
		if underflow || reclaimedTiming.LockSHA256 != "" || balance(locker.Address) != wantLocker ||
			balance(recipient.Address) != wantRecipient || balance(types.PtlcContract) != recovery.ContractStart {
			t.Fatal("the replacement branch must return the second lock to its original locker")
		}
		writeTiming("LANE_A_REORG_OBSERVATIONS", originalTiming, replacementTiming, reclaimedTiming)
		return
	}

	frontier, err := n.MomentumPool().Frontier()
	if err != nil {
		t.Fatal(err)
	}
	budgetCutoff := uint64(expiresAt - 60)
	if frontier.TimestampUnix >= budgetCutoff {
		t.Fatal("fixture must finish the unlock before the disclosure budget cutoff")
	}
	for frontier.TimestampUnix < budgetCutoff {
		frontier = produce().Momentum
	}
	if frontier.TimestampUnix != budgetCutoff {
		t.Fatal("fixture must reach the exact disclosure budget cutoff")
	}
	cutoffTiming := observeTiming(recovery.TimeoutLock)
	for frontier.TimestampUnix < uint64(expiresAt) {
		frontier = produce().Momentum
	}
	_, reclaim := ptlcCall(locker, common.ZeroUint256(), pow.EmbeddedWResponsePlasma, pack("Reclaim", recovery.TimeoutLock))
	receivePayout(reclaim, locker, secondAmount)
	if entry(recovery.TimeoutLock) != nil {
		t.Fatal("Reclaim must consume the expired lock")
	}
	wantLocker, underflow := recovery.LockerStart.Sub(firstAmount)
	wantRecipient, overflow := recovery.RecipientStart.Add(firstAmount)
	if underflow || overflow {
		t.Fatal("fixture balances cannot represent the expected ZNN transfer")
	}
	if balance(locker.Address) != wantLocker || balance(recipient.Address) != wantRecipient ||
		balance(types.PtlcContract) != recovery.ContractStart {
		t.Fatal("confirmed ZNN balances must reflect only the successful unlock")
	}
	t.Logf("expired lock reclaimed and final ZNN balances checked at momentum %d", n.MomentumPool().Height())
	if earlyTiming.Height != 0 {
		writeTiming("LANE_A_TIMING_OBSERVATIONS", earlyTiming, cutoffTiming)
	}
}
