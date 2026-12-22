// The Lane A Signet pilot runs the Zenon leg on an isolated node whose
// Momentums follow the wall clock. tests/signet_lane_a_adaptor.py runs the
// Bitcoin leg on the public Signet, or on a private regtest node for a
// rehearsal, and the two talk over line-delimited JSON.
package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/0x3639/go-zenon-v1/internal/chain"
	"github.com/0x3639/go-zenon-v1/internal/common"
	"github.com/0x3639/go-zenon-v1/internal/consensus/engine"
	"github.com/0x3639/go-zenon-v1/internal/crypto"
	"github.com/0x3639/go-zenon-v1/internal/nom"
	"github.com/0x3639/go-zenon-v1/internal/pow"
	"github.com/0x3639/go-zenon-v1/internal/types"
	"github.com/0x3639/go-zenon-v1/internal/vm/contracts/ptlc"
	"github.com/0x3639/go-zenon-v1/internal/vm/vmerr"
	"github.com/0x3639/go-zenon-v1/internal/wallet"
)

const (
	signetPilotChainID uint64 = 1777
	// Each lock runs for twelve hours of wall-clock time. The depositor signs
	// only under a lock that outlasts its refund, even if Signet's blocks take
	// twice their target time and longer: about ten hours.
	signetPilotLockSeconds int64 = 12 * 60 * 60
)

type signetPilotObservation struct {
	ChainID      uint64 `json:"chain_id"`
	MomentumHash string `json:"momentum_hash"`
	Height       uint64 `json:"height"`
	Timestamp    uint64 `json:"timestamp"`
	PtlcID       string `json:"ptlc_id"`
	Expiry       int64  `json:"expiry"`
	LockSHA256   string `json:"lock_sha256"`
	Amount       string `json:"amount"`
	Token        string `json:"token"`
	Recipient    string `json:"recipient"`
	PointType    uint8  `json:"point_type"`
	Point        string `json:"point"`
	LockHeight   uint64 `json:"lock_height"`
}

type signetPilotOffer struct {
	Point string `json:"point"`
	Vout  uint32 `json:"vout"`
}

func TestVaultLaneASignetPilot(t *testing.T) {
	repo, cli, bitcoind, datadir := os.Getenv("LANE_A_REPO"), os.Getenv("LANE_A_ADAPTOR_CLI"),
		os.Getenv("LANE_A_BITCOIND"), os.Getenv("LANE_A_SIGNET_DATA")
	rehearsal := os.Getenv("LANE_A_SIGNET_REHEARSAL") == "1"
	if repo == "" || cli == "" || bitcoind == "" || (datadir == "" && !rehearsal) {
		t.Skip("set LANE_A_REPO, LANE_A_ADAPTOR_CLI, LANE_A_BITCOIND and LANE_A_SIGNET_DATA or LANE_A_SIGNET_REHEARSAL")
	}
	if rehearsal {
		datadir = t.TempDir()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Hour)
	defer cancel()

	// The accounts are the regtest qualification's deterministic fixtures.
	producer := NewDeterministicKeyPair(0x71)
	sporkKey := NewDeterministicKeyPair(0x72)
	locker := NewDeterministicKeyPair(0x73)
	recipient := NewDeterministicKeyPair(0x74)
	genesis := time.Now().Unix() - 30
	cfg := common.AlphanetParams().Config()
	cfg.ChainIdentifier = signetPilotChainID
	cfg.GenesisTimestampSec = genesis
	cfg.SporkEnforcementDelay = 2
	cfg.SporkAddress = sporkKey.Address
	params, err := common.NewProtocolParams(cfg)
	if err != nil {
		t.Fatal(err)
	}
	gen, err := BuildTestGenesis(signetPilotChainID, genesis, []*wallet.KeyPair{producer}, sporkKey,
		[]*wallet.KeyPair{locker, recipient}, params)
	if err != nil {
		t.Fatal(err)
	}
	clock := common.NewMockClock(time.Unix(genesis+10, 0).UTC())
	n, err := NewMockNode(ctx, MockNodeOptions{
		Name: "vault-lane-a-signet", DataPath: t.TempDir(), GenesisConfig: gen, Params: params,
		ProducerKey: producer, Clock: clock, DisableP2P: true, EnableRPC: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := n.Stop(); err != nil {
			t.Errorf("stop isolated node: %v", err)
		}
	}()

	// produceAt commits the Momentum of the first slot at or after `at`, once
	// the wall clock reaches it. Only the refund's reclaim skips ahead and, in a
	// rehearsal, the Momentums that bury the locks; the isolated node then keeps
	// its own time.
	step := uint64(n.Consensus().EpochTicker().BlockTime)
	next := uint64(genesis) + step
	ahead := false
	produceAt := func(at uint64, skip bool) *nom.DetailedMomentum {
		t.Helper()
		if at > next {
			next += (at - next + step - 1) / step * step
		}
		ahead = ahead || skip
		if wait := time.Until(time.Unix(int64(next), 0)); wait > 0 && !ahead {
			time.Sleep(wait)
		}
		clock.SetUnix(int64(next))
		before := n.MomentumPool().Height()
		result, err := n.ProduceSlotAt(ctx, next)
		if err != nil || result.Detailed == nil || n.MomentumPool().Height() != before+1 {
			t.Fatalf("slot %d did not commit one momentum: %v", next, err)
		}
		next += step
		return result.Detailed
	}
	produce := func() *nom.DetailedMomentum {
		return produceAt(uint64(time.Now().Unix()), false)
	}
	frontier := func() *nom.Momentum {
		t.Helper()
		momentum, err := n.MomentumPool().Frontier()
		if err != nil || momentum == nil {
			t.Fatalf("frontier: %v", err)
		}
		return momentum
	}
	balance := func(addr types.Address) common.Uint256 {
		t.Helper()
		s, release := n.MomentumPool().GetFrontierMomentumStore()
		defer release()
		value, err := s.GetAccountStore(addr).GetBalance(types.ZnnTokenStandard)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	readEntry := func(s *chain.MomentumStore, id types.Hash) []byte {
		t.Helper()
		key := ptlc.PtlcInfoKey(id)
		value, present, err := s.GetAccountStore(types.PtlcContract).GetStorage(key[:])
		if err != nil {
			t.Fatal(err)
		}
		if !present {
			return nil
		}
		return bytes.Clone(value)
	}
	entry := func(id types.Hash) []byte {
		s, release := n.MomentumPool().GetFrontierMomentumStore()
		defer release()
		return readEntry(s, id)
	}
	confirm := func(block *nom.AccountBlock) *nom.AccountBlock {
		t.Helper()
		s, release := n.MomentumPool().GetFrontierMomentumStore()
		defer release()
		height, ok, err := s.GetBlockConfirmationHeight(block.Hash)
		if err != nil || !ok || height == 0 {
			t.Fatalf("block type %d is not confirmed: %v", block.BlockType, err)
		}
		stored, err := s.GetAccountBlockByHash(block.Hash)
		if err != nil || stored == nil || stored.Hash != block.Hash {
			t.Fatalf("confirmed account block lookup: %v", err)
		}
		return stored
	}
	publish := func(block *nom.AccountBlock) {
		t.Helper()
		if _, err := n.HTTPCall("ledger.publishRawTransaction", []any{block}); err != nil {
			t.Fatalf("publish block type %d: %v", block.BlockType, err)
		}
		produce()
		confirm(block)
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
				return send, confirm(block)
			}
		}
		t.Fatal("signed PTLC call did not yield a confirmed contract receive")
		return nil, nil
	}
	receivePayout := func(execution *nom.AccountBlock, payee *wallet.KeyPair, amount common.Uint256) {
		t.Helper()
		if len(execution.DescendantBlocks) != 1 {
			t.Fatalf("contract receive has %d descendants, want 1", len(execution.DescendantBlocks))
		}
		payout := confirm(execution.DescendantBlocks[0])
		if payout.BlockType != nom.BlockTypeContractSend || payout.ToAddress != payee.Address ||
			payout.Amount != amount || payout.TokenStandard != types.ZnnTokenStandard {
			t.Fatal("the PTLC payout must match the exact ZNN amount and destination")
		}
		account, release := n.AccountPool().GetFrontierAccountStore(payee.Address)
		previous, err := account.Identifier()
		release()
		if err != nil {
			t.Fatal(err)
		}
		receive := &nom.AccountBlock{
			Version: cfg.AccountBlockVersion, ChainIdentifier: signetPilotChainID, BlockType: nom.BlockTypeUserReceive,
			PreviousHash: previous.Hash, Height: previous.Height + 1, MomentumAcknowledged: frontier().Identifier(),
			Address: payee.Address, FromBlockHash: payout.Hash, FusedPlasma: pow.AccountBlockBasePlasma,
			PublicKey: payee.Public,
		}
		receive.Hash = receive.ComputeHash()
		signature, err := payee.Sign(receive.Hash[:])
		if err != nil {
			t.Fatal(err)
		}
		receive.Signature = signature[:]
		publish(receive)
	}
	// observe reads the lock and the frontier from one state view.
	observe := func(id types.Hash, expiry int64) signetPilotObservation {
		t.Helper()
		s, release := n.MomentumPool().GetFrontierMomentumStore()
		defer release()
		frontier, err := s.Frontier()
		if err != nil || frontier == nil || !s.IsSporkActive(types.PtlcSpork) {
			t.Fatalf("expected a frontier with PTLC active: %v", err)
		}
		value := readEntry(s, id)
		var stored ptlc.PtlcInfo
		if value == nil || ptlc.ABI().UnpackVariable(&stored, "ptlcInfo", value) != nil ||
			stored.ExpirationTime != expiry || stored.Destination != recipient.Address {
			t.Fatal("the observation must bind the confirmed recipient and expiration")
		}
		// The contract's receive of the lock's send block created the lock.
		contract := s.GetAccountStore(types.PtlcContract)
		tip, err := contract.Identifier()
		if err != nil {
			t.Fatal(err)
		}
		var created uint64
		for height := tip.Height; height > 0 && created == 0; height-- {
			block, err := contract.ByHeight(height)
			if err != nil {
				t.Fatal(err)
			}
			if block != nil && block.FromBlockHash == id {
				if created, _, err = s.GetBlockConfirmationHeight(block.Hash); err != nil {
					t.Fatal(err)
				}
			}
		}
		digest := sha256.Sum256(value)
		return signetPilotObservation{
			ChainID: frontier.ChainIdentifier, MomentumHash: frontier.Hash.String(), Height: frontier.Height,
			Timestamp: frontier.TimestampUnix, PtlcID: id.String(), Expiry: expiry,
			LockSHA256: hex.EncodeToString(digest[:]), Amount: stored.Amount.String(),
			Token: stored.TokenStandard.String(), Recipient: stored.Destination.String(),
			PointType: stored.PointType, Point: hex.EncodeToString(stored.PointLock), LockHeight: created,
		}
	}

	activation, err := n.BuildActivateSporkSend(sporkKey, types.PtlcSpork, pow.EmbeddedSimplePlasma)
	if err != nil {
		t.Fatal(err)
	}
	publish(activation)
	active := func() bool {
		s, release := n.MomentumPool().GetFrontierMomentumStore()
		defer release()
		return s.IsSporkActive(types.PtlcSpork)
	}
	for i := 0; i < 6 && !active(); i++ {
		produce()
	}
	if !active() {
		t.Fatal("PTLC spork did not become active")
	}
	t.Logf("PTLC spork active at momentum %d", n.MomentumPool().Height())

	args := []string{"-B", "-m", "tests.signet_lane_a_adaptor", cli, bitcoind, datadir, t.TempDir()}
	if rehearsal {
		args = append(args, "--rehearsal")
	}
	worker := exec.CommandContext(ctx, "python3", args...)
	worker.Dir, worker.Stderr = repo, os.Stderr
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
	encoder := json.NewEncoder(request)
	var offer struct {
		Funding struct {
			Txid   string `json:"txid"`
			Height uint64 `json:"height"`
			Block  string `json:"block"`
		} `json:"funding"`
		Payout signetPilotOffer `json:"payout"`
		Refund signetPilotOffer `json:"refund"`
	}
	if err := decoder.Decode(&offer); err != nil {
		t.Fatalf("read the confirmed Bitcoin funding: %v", err)
	}
	t.Logf("Bitcoin funding %s confirmed in block %s at height %d", offer.Funding.Txid, offer.Funding.Block, offer.Funding.Height)

	lockerStart, recipientStart, contractStart := balance(locker.Address), balance(recipient.Address), balance(types.PtlcContract)
	const payoutUnits, refundUnits = 12_345, 23_456
	payoutAmount, refundAmount := common.FromUint64(payoutUnits), common.FromUint64(refundUnits)
	type pilotLock struct {
		hash   types.Hash
		point  []byte
		expiry int64
		amount common.Uint256
	}
	lock := func(offered signetPilotOffer, amount common.Uint256) pilotLock {
		t.Helper()
		point, err := hex.DecodeString(offered.Point)
		if err != nil || len(point) != 32 {
			t.Fatal("expected a 32-byte BIP-340 point")
		}
		expiry := time.Now().Unix() + signetPilotLockSeconds
		send, create := ptlcCall(locker, amount, pow.EmbeddedSimplePlasma,
			pack("Create", expiry, ptlc.PointTypeBIP340, point, recipient.Address))
		var stored ptlc.PtlcInfo
		if len(create.DescendantBlocks) != 0 || ptlc.ABI().UnpackVariable(&stored, "ptlcInfo", entry(send.Hash)) != nil ||
			stored.TimeLocked != locker.Address || stored.Amount != amount || !bytes.Equal(stored.PointLock, point) {
			t.Fatal("the confirmed lock differs from the offered terms")
		}
		return pilotLock{send.Hash, point, expiry, amount}
	}
	payoutLock, refundLock := lock(offer.Payout, payoutAmount), lock(offer.Refund, refundAmount)
	// The depositor signs once no node would drop the locks for a longer chain,
	// five minutes later. A rehearsal skips the wait.
	for range engine.LegacyMaxReorgDepth {
		produceAt(next, rehearsal)
	}
	if err := encoder.Encode(map[string]signetPilotObservation{
		"payout": observe(payoutLock.hash, payoutLock.expiry),
		"refund": observe(refundLock.hash, refundLock.expiry),
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("locks %s and %s hold %d and %d ZNN units at momentum %d until %d and %d",
		payoutLock.hash.String(), refundLock.hash.String(), payoutUnits, refundUnits,
		n.MomentumPool().Height(), payoutLock.expiry, refundLock.expiry)

	var paid struct {
		Status   string `json:"status"`
		Height   uint64 `json:"height"`
		Block    string `json:"block"`
		Txid     string `json:"txid"`
		Wtxid    string `json:"wtxid"`
		Secret   string `json:"secret"`
		OddNonce bool   `json:"odd_nonce"`
	}
	if err := decoder.Decode(&paid); err != nil {
		t.Fatalf("read the Bitcoin payout: %v", err)
	}
	secret, err := hex.DecodeString(paid.Secret)
	if err != nil || len(secret) != 32 || paid.Status != "confirmed" || len(paid.Txid) != 64 || len(paid.Block) != 64 {
		t.Fatal("expected a confirmed payout and a 32-byte scalar from its witness")
	}
	defer clear(secret)
	point, err := crypto.BIP340Pubkey(secret)
	if err != nil || !bytes.Equal(point[:], payoutLock.point) {
		t.Fatal("the confirmed Bitcoin witness did not open the payout lock's point")
	}
	message := ptlc.UnlockMessageHash(signetPilotChainID, ptlc.PointTypeBIP340, payoutLock.hash, recipient.Address)
	var wrongKey, aux [32]byte
	wrongKey[31] = 0x29
	if _, err := rand.Read(aux[:]); err != nil {
		t.Fatal(err)
	}
	wrong, err := crypto.SignBIP340(wrongKey[:], message[:], aux[:])
	if err != nil || !errors.Is(ptlc.VerifyWitness(ptlc.PointTypeBIP340, payoutLock.point, message, wrong[:]), vmerr.ErrInvalidPointSignature) {
		t.Fatal("the wrong scalar must fail BIP-340 witness verification")
	}
	locked := entry(payoutLock.hash)
	_, refused := ptlcCall(recipient, common.ZeroUint256(), pow.EmbeddedWResponsePlasma,
		pack("Unlock", payoutLock.hash, wrong[:]))
	if len(refused.DescendantBlocks) != 0 || !bytes.Equal(entry(payoutLock.hash), locked) {
		t.Fatal("a wrong-point Unlock changed the lock")
	}
	if _, err := rand.Read(aux[:]); err != nil {
		t.Fatal(err)
	}
	witness, err := crypto.SignBIP340(secret, message[:], aux[:])
	if err != nil {
		t.Fatal(err)
	}
	_, unlock := ptlcCall(recipient, common.ZeroUint256(), pow.EmbeddedWResponsePlasma,
		pack("Unlock", payoutLock.hash, witness[:]))
	unlockedAt := frontier()
	unlockedHeight, unlockedTime := unlockedAt.Height, unlockedAt.TimestampUnix
	if unlockedTime >= uint64(payoutLock.expiry) {
		t.Fatal("the unlock must confirm before the payout lock expires")
	}
	receivePayout(unlock, recipient, payoutAmount)
	if entry(payoutLock.hash) != nil {
		t.Fatal("the unlock must consume the payout lock")
	}
	t.Logf("Bitcoin tx %s wtxid %s confirmed in block %s at height %d; Zenon unlock %s confirmed at momentum %d, %d s before expiry",
		paid.Txid, paid.Wtxid, paid.Block, paid.Height, unlock.Hash.String(), unlockedHeight, uint64(payoutLock.expiry)-unlockedTime)
	if err := encoder.Encode(map[string]any{"zenon_unlock": unlock.Hash.String(), "momentum": unlockedHeight,
		"timestamp": unlockedTime}); err != nil {
		t.Fatal(err)
	}

	// The locker cannot reclaim before the expiry.
	held := entry(refundLock.hash)
	_, early := ptlcCall(locker, common.ZeroUint256(), pow.EmbeddedWResponsePlasma,
		pack("Reclaim", refundLock.hash))
	if len(early.DescendantBlocks) != 0 || !bytes.Equal(entry(refundLock.hash), held) {
		t.Fatal("a Reclaim before the expiry changed the lock")
	}
	var refunded struct {
		Status string `json:"status"`
		Height uint64 `json:"height"`
		Block  string `json:"block"`
		Txid   string `json:"txid"`
	}
	if err := decoder.Decode(&refunded); err != nil {
		t.Fatalf("read the Bitcoin refund: %v", err)
	}
	if err := worker.Wait(); err != nil {
		t.Fatalf("Bitcoin leg: %v", err)
	}
	refundedAt := time.Now().Unix()
	if refunded.Status != "refunded" || len(refunded.Txid) != 64 || len(refunded.Block) != 64 || refundedAt >= refundLock.expiry {
		t.Fatal("expected the Bitcoin CSV refund to confirm before the refund lock expires")
	}
	t.Logf("Bitcoin CSV refund %s confirmed in block %s at height %d, %d s before the refund lock expires",
		refunded.Txid, refunded.Block, refunded.Height, refundLock.expiry-refundedAt)
	// Nothing else waits on the isolated node, so it skips to the expiry.
	produceAt(uint64(refundLock.expiry), true)
	_, reclaim := ptlcCall(locker, common.ZeroUint256(), pow.EmbeddedWResponsePlasma, pack("Reclaim", refundLock.hash))
	receivePayout(reclaim, locker, refundAmount)
	wantLocker, underflow := lockerStart.Sub(payoutAmount)
	wantRecipient, overflow := recipientStart.Add(payoutAmount)
	if underflow || overflow || entry(refundLock.hash) != nil || balance(locker.Address) != wantLocker ||
		balance(recipient.Address) != wantRecipient || balance(types.PtlcContract) != contractStart {
		t.Fatal("the final ZNN balances must reflect only the unlock")
	}
	t.Logf("the expired refund lock %s was reclaimed and the final ZNN balances checked at momentum %d",
		refundLock.hash.String(), n.MomentumPool().Height())
}
