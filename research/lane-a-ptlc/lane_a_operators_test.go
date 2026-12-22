// Lane A's two operators each run a program of their own, lane_a/depositor.py
// and lane_a/counterparty.py, with a Bitcoin node of their own. These tests run
// the isolated Zenon node and are both parties' wallet on it.
// tests/lane_a_operators.py starts the programs and hands their wallet requests
// on, one JSON line each way.
package node

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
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

const (
	operatorsChainID uint64 = 1777
	operatorsAmount  uint64 = 12_345
)

// operatorsScenarios says for each scenario whether it pays out.
var operatorsScenarios = map[string]bool{"payout": true, "restarts": true, "refund": false, "lost_lock": false}

// operatorsSpeed is how long the node takes for a Momentum, which is always ten
// seconds later than the last one on its own clock, and how long a swap may
// take.
type operatorsSpeed struct {
	momentum, limit time.Duration
}

// The swaps on a private regtest network, whose blocks come more than a
// hundred times too fast as well.
func TestVaultLaneAOperators(t *testing.T) {
	repo, cli, bitcoind := os.Getenv("LANE_A_REPO"), os.Getenv("LANE_A_ADAPTOR_CLI"), os.Getenv("LANE_A_BITCOIND")
	if repo == "" || cli == "" || bitcoind == "" {
		t.Skip("set LANE_A_REPO, LANE_A_ADAPTOR_CLI and LANE_A_BITCOIND")
	}
	for scenario := range operatorsScenarios {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			runLaneAOperators(t, scenario, operatorsSpeed{50 * time.Millisecond, 150 * time.Second}, repo,
				"tests.regtest_lane_a_operators", cli, bitcoind, scenario)
		})
	}
}

// One of the swaps on the public Signet, with Momentums that keep to the wall
// clock.
func TestVaultLaneASignetPilot(t *testing.T) {
	repo, cli, bitcoind := os.Getenv("LANE_A_REPO"), os.Getenv("LANE_A_ADAPTOR_CLI"), os.Getenv("LANE_A_BITCOIND")
	synced, scenario := os.Getenv("LANE_A_SIGNET_DATA"), os.Getenv("LANE_A_SIGNET_SCENARIO")
	if repo == "" || cli == "" || bitcoind == "" || synced == "" || scenario == "" {
		t.Skip("set LANE_A_REPO, LANE_A_ADAPTOR_CLI, LANE_A_BITCOIND, LANE_A_SIGNET_DATA and LANE_A_SIGNET_SCENARIO")
	}
	runLaneAOperators(t, scenario, operatorsSpeed{10 * time.Second, 320 * time.Minute}, repo,
		"tests.signet_lane_a_operators", cli, bitcoind, synced, scenario)
}

// operatorsRequest is what a party's program asks of its wallet, or what the
// fixture itself, as the party "network", says about the swap.
type operatorsRequest struct {
	Party     string                   `json:"party"`
	Op        string                   `json:"op"`
	PtlcID    types.Hash               `json:"ptlc_id"`
	Amount    string                   `json:"amount"`
	Token     types.ZenonTokenStandard `json:"token"`
	Recipient types.Address            `json:"recipient"`
	Point     string                   `json:"point"`
	Expiry    int64                    `json:"expiry"`
	Secret    string                   `json:"secret"`
	Seconds   uint64                   `json:"seconds"`
	Depositor struct {
		Unlock types.Hash `json:"zenon_unlock"`
	} `json:"depositor"`
	Counterparty struct {
		Reclaim types.Hash `json:"zenon_reclaim"`
	} `json:"counterparty"`
}

type operatorsAnswer map[string]any

// operatorsLog passes on what the programs report, as they report it.
type operatorsLog struct{ t *testing.T }

func (l operatorsLog) Write(lines []byte) (int, error) {
	l.t.Log(string(bytes.TrimSpace(lines)))
	return len(lines), nil
}

func runLaneAOperators(t *testing.T, scenario string, speed operatorsSpeed, repo, module string, arguments ...string) {
	t.Helper()
	paidOut, known := operatorsScenarios[scenario]
	if !known {
		t.Fatalf("unknown scenario %q", scenario)
	}
	ctx, cancel := context.WithTimeout(context.Background(), speed.limit)
	defer cancel()
	locker, recipient := NewDeterministicKeyPair(0x73), NewDeterministicKeyPair(0x74)
	chain := newOperatorsChain(ctx, t, speed.momentum, locker, recipient)
	counterparty, depositor := newOperatorsWallet(chain, locker), newOperatorsWallet(chain, recipient)
	wallets := map[string]*operatorsWallet{"counterparty": counterparty, "depositor": depositor}
	lockerStart, recipientStart := chain.balance(locker.Address), chain.balance(recipient.Address)
	contractStart := chain.balance(types.PtlcContract)

	fixture := exec.CommandContext(ctx, "python3", append([]string{"-B", "-m", module}, arguments...)...)
	// An interrupt lets the fixture stop the nodes and programs that it started.
	fixture.Cancel = func() error { return fixture.Process.Signal(os.Interrupt) }
	fixture.WaitDelay = 20 * time.Second
	fixture.Dir, fixture.Stderr = repo, operatorsLog{t}
	answers, err := fixture.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := fixture.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if fixture.ProcessState == nil {
			_ = answers.Close()
			cancel()
			_ = fixture.Wait()
		}
	}()
	requests := make(chan operatorsRequest)
	go func() {
		defer close(requests)
		for decoder := json.NewDecoder(output); ; {
			var request operatorsRequest
			if decoder.Decode(&request) != nil {
				return
			}
			select {
			case requests <- request:
			case <-ctx.Done():
				return
			}
		}
	}()

	// One goroutine makes the Momentums and answers the wallets' requests, so
	// each answer comes from one state of the chain.
	var result *operatorsRequest
	for open := true; open; {
		var request operatorsRequest
		select {
		case <-time.After(time.Until(chain.due)):
			chain.produce(0)
			continue
		case request, open = <-requests:
		}
		if !open || result != nil {
			break
		}
		var answer operatorsAnswer
		switch {
		case wallets[request.Party] != nil:
			answer = wallets[request.Party].answer(request)
		case request.Op == "skip":
			chain.produce(request.Seconds)
			answer = operatorsAnswer{"skipped": request.Seconds}
		case request.Op == "result":
			result = &request
			continue
		default:
			t.Fatalf("unexpected request %q of %q", request.Op, request.Party)
		}
		if err := json.NewEncoder(answers).Encode(answer); err != nil {
			t.Fatalf("answer %s to the %s: %v", request.Op, request.Party, err)
		}
	}
	if err := fixture.Wait(); err != nil || result == nil {
		t.Fatalf("the operators' programs did not finish the swap: %v", err)
	}

	if len(counterparty.locks) != 1 || len(depositor.locks) != 0 {
		t.Fatal("the counterparty must lock its ZNN exactly once")
	}
	for _, id := range counterparty.locks {
		unlock, reclaim := depositor.closed[id], counterparty.closed[id]
		if unlock.IsZero() == paidOut || reclaim.IsZero() != paidOut ||
			result.Depositor.Unlock != unlock || result.Counterparty.Reclaim != reclaim {
			t.Fatal("the outcome must name the block that closed the lock")
		}
		if chain.lockEntry(id) != nil {
			t.Fatal("the lock must be gone")
		}
	}
	wantLocker, wantRecipient := lockerStart, recipientStart
	if paidOut {
		var underflow, overflow bool
		wantLocker, underflow = lockerStart.Sub(common.FromUint64(operatorsAmount))
		wantRecipient, overflow = recipientStart.Add(common.FromUint64(operatorsAmount))
		if underflow || overflow {
			t.Fatal("the parties' balances cannot hold the agreed ZNN")
		}
	}
	if chain.balance(locker.Address) != wantLocker || chain.balance(recipient.Address) != wantRecipient ||
		chain.balance(types.PtlcContract) != contractStart {
		t.Fatal("the final ZNN balances must follow from the outcome")
	}
	t.Logf("the final ZNN balances match the outcome at momentum %d", chain.MomentumPool().Height())
}

// operatorsWallet answers the requests of ZenonWallet in lane_a/swap.py for
// one party. It knows the locks that it created and closed.
type operatorsWallet struct {
	chain  *operatorsChain
	key    *wallet.KeyPair
	locks  map[string]types.Hash     // point to PTLC ID
	closed map[types.Hash]types.Hash // PTLC ID to the contract's block that closed it
}

func newOperatorsWallet(chain *operatorsChain, key *wallet.KeyPair) *operatorsWallet {
	return &operatorsWallet{chain, key, map[string]types.Hash{}, map[types.Hash]types.Hash{}}
}

func (w *operatorsWallet) answer(request operatorsRequest) operatorsAnswer {
	t := w.chain.t
	t.Helper()
	switch request.Op {
	case "frontier":
		return w.chain.frontier()
	case "observe":
		return w.chain.observe(request.PtlcID)
	case "find_lock":
		if id, known := w.locks[request.Point]; known {
			return operatorsAnswer{"ptlc_id": id}
		}
		return operatorsAnswer{"ptlc_id": nil}
	case "lock":
		point, err := hex.DecodeString(request.Point)
		if err != nil || len(point) != 32 {
			t.Fatal("expected a 32-byte BIP-340 point")
		}
		amount, err := common.ParseDecimal(request.Amount, len(request.Amount))
		if err != nil || amount != common.FromUint64(operatorsAmount) || request.Token != types.ZnnTokenStandard {
			t.Fatalf("expected a lock of %d ZNN units", operatorsAmount)
		}
		if _, known := w.locks[request.Point]; known {
			t.Fatal("a second lock for the same point")
		}
		send, _ := w.chain.call(w.key, amount, pow.EmbeddedSimplePlasma,
			"Create", request.Expiry, ptlc.PointTypeBIP340, point, request.Recipient)
		if w.chain.lockEntry(send.Hash) == nil {
			return operatorsAnswer{"error": "the contract refused the lock"}
		}
		w.locks[request.Point] = send.Hash
		t.Logf("momentum %d: lock %s", w.chain.MomentumPool().Height(), send.Hash)
		return operatorsAnswer{"ptlc_id": send.Hash}
	case "unlock":
		secret, err := hex.DecodeString(request.Secret)
		if err != nil {
			t.Fatal("expected the secret in hexadecimal")
		}
		defer clear(secret)
		message := ptlc.UnlockMessageHash(operatorsChainID, ptlc.PointTypeBIP340, request.PtlcID, w.key.Address)
		var aux [32]byte
		if _, err := rand.Read(aux[:]); err != nil {
			t.Fatal(err)
		}
		witness, err := crypto.SignBIP340(secret, message[:], aux[:])
		if err != nil {
			t.Fatalf("sign with the secret: %v", err)
		}
		return w.close(request.PtlcID, "Unlock", request.PtlcID, witness[:])
	case "reclaim":
		return w.close(request.PtlcID, "Reclaim", request.PtlcID)
	}
	t.Fatalf("unknown wallet request %q", request.Op)
	return nil
}

// close has the contract close a lock and receives the ZNN. The same request
// again gets the same block.
func (w *operatorsWallet) close(id types.Hash, method string, args ...any) operatorsAnswer {
	t := w.chain.t
	t.Helper()
	if block, known := w.closed[id]; known {
		return operatorsAnswer{"block": block}
	}
	_, execution := w.chain.call(w.key, common.ZeroUint256(), pow.EmbeddedWResponsePlasma, method, args...)
	if len(execution.DescendantBlocks) == 0 {
		return operatorsAnswer{"error": "the contract refused " + method}
	}
	w.chain.receive(w.key, execution.DescendantBlocks[0])
	w.closed[id] = execution.Hash
	t.Logf("momentum %d: %s of lock %s in block %s", w.chain.MomentumPool().Height(), method, id, execution.Hash)
	return operatorsAnswer{"block": execution.Hash}
}

// operatorsChain is an isolated node with PTLC active. Its clock moves only
// with its Momentums, from the present on: the depositor's program does not
// sign while its Zenon node is behind.
type operatorsChain struct {
	*MockNode
	t     *testing.T
	ctx   context.Context
	clock *common.MockClock
	slot  uint64
	// The next Momentum's time on the wall clock, and the time between two.
	due  time.Time
	pace time.Duration
}

func newOperatorsChain(
	ctx context.Context, t *testing.T, pace time.Duration, users ...*wallet.KeyPair,
) *operatorsChain {
	t.Helper()
	producer, sporkKey := NewDeterministicKeyPair(0x71), NewDeterministicKeyPair(0x72)
	genesis := time.Now().Unix()
	cfg := common.AlphanetParams().Config()
	cfg.ChainIdentifier = operatorsChainID
	cfg.GenesisTimestampSec = genesis
	cfg.SporkEnforcementDelay = 2
	cfg.SporkAddress = sporkKey.Address
	params, err := common.NewProtocolParams(cfg)
	if err != nil {
		t.Fatal(err)
	}
	gen, err := BuildTestGenesis(operatorsChainID, genesis, []*wallet.KeyPair{producer}, sporkKey, users, params)
	if err != nil {
		t.Fatal(err)
	}
	clock := common.NewMockClock(time.Unix(genesis, 0).UTC())
	n, err := NewMockNode(ctx, MockNodeOptions{
		Name: "vault-lane-a-operators", DataPath: t.TempDir(), GenesisConfig: gen, Params: params,
		ProducerKey: producer, Clock: clock, DisableP2P: true, EnableRPC: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := n.Stop(); err != nil {
			t.Errorf("stop isolated node: %v", err)
		}
	})
	c := &operatorsChain{
		MockNode: n, t: t, ctx: ctx, clock: clock, slot: uint64(genesis), due: time.Unix(genesis, 0).Add(pace), pace: pace,
	}
	activation, err := n.BuildActivateSporkSend(sporkKey, types.PtlcSpork, pow.EmbeddedSimplePlasma)
	if err != nil {
		t.Fatal(err)
	}
	c.publish(activation)
	for i := 0; i < 6 && !c.ptlcActive(); i++ {
		c.produce(0)
	}
	if !c.ptlcActive() {
		t.Fatal("PTLC spork did not become active")
	}
	return c
}

// produce waits until the next Momentum is due and commits it. With `skip` its
// slot is that many seconds later than its turn.
func (c *operatorsChain) produce(skip uint64) *nom.DetailedMomentum {
	c.t.Helper()
	time.Sleep(time.Until(c.due))
	c.due = c.due.Add(c.pace)
	c.slot += skip + uint64(c.Consensus().EpochTicker().BlockTime)
	c.clock.SetUnix(int64(c.slot))
	before := c.MomentumPool().Height()
	result, err := c.ProduceSlotAt(c.ctx, c.slot)
	if err != nil || result.Detailed == nil || c.MomentumPool().Height() != before+1 {
		c.t.Fatalf("slot %d did not commit one momentum: %v", c.slot, err)
	}
	return result.Detailed
}

func (c *operatorsChain) ptlcActive() bool {
	store, release := c.MomentumPool().GetFrontierMomentumStore()
	defer release()
	return store.IsSporkActive(types.PtlcSpork)
}

func (c *operatorsChain) balance(address types.Address) common.Uint256 {
	c.t.Helper()
	store, release := c.MomentumPool().GetFrontierMomentumStore()
	defer release()
	value, err := store.GetAccountStore(address).GetBalance(types.ZnnTokenStandard)
	if err != nil {
		c.t.Fatal(err)
	}
	return value
}

// confirmed is the stored form of a block that a Momentum holds.
func (c *operatorsChain) confirmed(block *nom.AccountBlock) *nom.AccountBlock {
	c.t.Helper()
	store, release := c.MomentumPool().GetFrontierMomentumStore()
	defer release()
	height, ok, err := store.GetBlockConfirmationHeight(block.Hash)
	if err != nil || !ok || height == 0 {
		c.t.Fatalf("block type %d is not confirmed: %v", block.BlockType, err)
	}
	stored, err := store.GetAccountBlockByHash(block.Hash)
	if err != nil || stored == nil || stored.Hash != block.Hash {
		c.t.Fatalf("confirmed account block lookup: %v", err)
	}
	return stored
}

func (c *operatorsChain) publish(block *nom.AccountBlock) {
	c.t.Helper()
	if _, err := c.HTTPCall("ledger.publishRawTransaction", []any{block}); err != nil {
		c.t.Fatalf("publish block type %d: %v", block.BlockType, err)
	}
	c.produce(0)
	c.confirmed(block)
}

// call sends a signed call to the PTLC contract and returns it with the
// contract's receive block, which carries out the call or refuses it.
func (c *operatorsChain) call(
	signer *wallet.KeyPair, amount common.Uint256, plasma uint64, method string, args ...any,
) (*nom.AccountBlock, *nom.AccountBlock) {
	c.t.Helper()
	data, err := ptlc.ABI().PackMethod(method, args...)
	if err != nil {
		c.t.Fatalf("pack %s: %v", method, err)
	}
	send, err := c.BuildSignedUserSend(signer, types.PtlcContract, types.ZnnTokenStandard, amount, data, plasma)
	if err != nil {
		c.t.Fatal(err)
	}
	c.publish(send)
	for _, block := range c.produce(0).AccountBlocks {
		if block.Address == types.PtlcContract && block.BlockType == nom.BlockTypeContractReceive &&
			block.FromBlockHash == send.Hash {
			return send, c.confirmed(block)
		}
	}
	c.t.Fatalf("the contract did not receive %s", method)
	return nil, nil
}

// receive adds a payment of the contract to the payee's account.
func (c *operatorsChain) receive(payee *wallet.KeyPair, payment *nom.AccountBlock) {
	c.t.Helper()
	payment = c.confirmed(payment)
	if payment.BlockType != nom.BlockTypeContractSend || payment.ToAddress != payee.Address ||
		payment.TokenStandard != types.ZnnTokenStandard {
		c.t.Fatal("the contract paid someone else")
	}
	account, release := c.AccountPool().GetFrontierAccountStore(payee.Address)
	previous, err := account.Identifier()
	release()
	if err != nil {
		c.t.Fatal(err)
	}
	momentum, err := c.MomentumPool().Frontier()
	if err != nil || momentum == nil {
		c.t.Fatalf("frontier: %v", err)
	}
	receive := &nom.AccountBlock{
		Version: c.Params().Config().AccountBlockVersion, ChainIdentifier: operatorsChainID,
		BlockType: nom.BlockTypeUserReceive, PreviousHash: previous.Hash, Height: previous.Height + 1,
		MomentumAcknowledged: momentum.Identifier(), Address: payee.Address, FromBlockHash: payment.Hash,
		FusedPlasma: pow.AccountBlockBasePlasma, PublicKey: payee.Public,
	}
	receive.Hash = receive.ComputeHash()
	signature, err := payee.Sign(receive.Hash[:])
	if err != nil {
		c.t.Fatal(err)
	}
	receive.Signature = signature[:]
	c.publish(receive)
}

// lockEntry is the contract's stored entry of a lock, or nil without one.
func (c *operatorsChain) lockEntry(id types.Hash) []byte {
	c.t.Helper()
	store, release := c.MomentumPool().GetFrontierMomentumStore()
	defer release()
	key := ptlc.PtlcInfoKey(id)
	value, present, err := store.GetAccountStore(types.PtlcContract).GetStorage(key[:])
	if err != nil {
		c.t.Fatal(err)
	}
	if !present {
		return nil
	}
	return bytes.Clone(value)
}

func (c *operatorsChain) frontier() operatorsAnswer {
	c.t.Helper()
	momentum, err := c.MomentumPool().Frontier()
	if err != nil || momentum == nil {
		c.t.Fatalf("frontier: %v", err)
	}
	return operatorsAnswer{"chain_id": momentum.ChainIdentifier, "momentum_hash": momentum.Hash,
		"height": momentum.Height, "timestamp": momentum.TimestampUnix}
}

// observe adds a lock to the frontier. No Momentum can come between the two.
func (c *operatorsChain) observe(id types.Hash) operatorsAnswer {
	c.t.Helper()
	answer := c.frontier()
	answer["ptlc_id"] = id
	value := c.lockEntry(id)
	if value == nil {
		return answer
	}
	var stored ptlc.PtlcInfo
	if err := ptlc.ABI().UnpackVariable(&stored, "ptlcInfo", value); err != nil {
		c.t.Fatal(err)
	}
	digest := sha256.Sum256(value)
	answer["expiry"], answer["lock_height"] = stored.ExpirationTime, c.lockHeight(id)
	answer["lock_sha256"] = hex.EncodeToString(digest[:])
	answer["amount"], answer["token"] = stored.Amount.String(), stored.TokenStandard
	answer["recipient"], answer["point_type"] = stored.Destination, stored.PointType
	answer["point"] = hex.EncodeToString(stored.PointLock)
	return answer
}

// lockHeight is the Momentum with the contract's receive of the lock's send
// block. That receive created the lock.
func (c *operatorsChain) lockHeight(id types.Hash) uint64 {
	c.t.Helper()
	store, release := c.MomentumPool().GetFrontierMomentumStore()
	defer release()
	contract := store.GetAccountStore(types.PtlcContract)
	tip, err := contract.Identifier()
	if err != nil {
		c.t.Fatal(err)
	}
	for height := tip.Height; height > 0; height-- {
		block, err := contract.ByHeight(height)
		if err != nil {
			c.t.Fatal(err)
		}
		if block != nil && block.FromBlockHash == id {
			created, confirmed, err := store.GetBlockConfirmationHeight(block.Hash)
			if err != nil || !confirmed {
				c.t.Fatalf("the contract's receive of the lock is not confirmed: %v", err)
			}
			return created
		}
	}
	c.t.Fatal("the contract has not received the lock's send block")
	return 0
}
