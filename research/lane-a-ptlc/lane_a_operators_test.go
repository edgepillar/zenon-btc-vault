// Lane A's two operators each run a program of their own, lane_a/depositor.py
// and lane_a/counterparty.py, with a Bitcoin node and a Zenon wallet of their
// own. These tests run an isolated Zenon network: one node that makes the
// Momentums, and one for each party's wallet to ask. tests/lane_a_operators.py
// starts all the rest.
package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/zenon-network/go-zenon/internal/common"
	"github.com/zenon-network/go-zenon/internal/nom"
	"github.com/zenon-network/go-zenon/internal/pow"
	"github.com/zenon-network/go-zenon/internal/types"
	"github.com/zenon-network/go-zenon/internal/vm/contracts/plasma"
	"github.com/zenon-network/go-zenon/internal/vm/contracts/ptlc"
	"github.com/zenon-network/go-zenon/internal/wallet"
)

const (
	operatorsChainID uint64 = 1777
	operatorsAmount  uint64 = 12_345
	// Enough fused QSR for the plasma of any three blocks of a wallet.
	operatorsQSR uint64 = 105
)

// operatorsScenarios says for each scenario whether it pays out.
var operatorsScenarios = map[string]bool{"payout": true, "restarts": true, "refund": false, "lost_lock": false}

// operatorsSpeed is how long the node takes for a Momentum, which is always ten
// seconds later than the last one on its own clock, and how long a swap may
// take.
type operatorsSpeed struct {
	momentum, limit time.Duration
}

// The swaps on a private regtest network. Blocks and Momentums come about a
// hundred times too fast.
func TestVaultLaneAOperators(t *testing.T) {
	repo, cli, bitcoind := os.Getenv("LANE_A_REPO"), os.Getenv("LANE_A_ADAPTOR_CLI"), os.Getenv("LANE_A_BITCOIND")
	if repo == "" || cli == "" || bitcoind == "" || os.Getenv("LANE_A_WALLET") == "" {
		t.Skip("set LANE_A_REPO, LANE_A_ADAPTOR_CLI, LANE_A_BITCOIND and LANE_A_WALLET")
	}
	for scenario := range operatorsScenarios {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			runLaneAOperators(t, scenario, operatorsSpeed{100 * time.Millisecond, 150 * time.Second}, repo,
				"tests.regtest_lane_a_operators", cli, bitcoind, scenario)
		})
	}
}

// One of the swaps on the public Signet, with Momentums that keep to the wall
// clock.
func TestVaultLaneASignetPilot(t *testing.T) {
	repo, cli, bitcoind := os.Getenv("LANE_A_REPO"), os.Getenv("LANE_A_ADAPTOR_CLI"), os.Getenv("LANE_A_BITCOIND")
	synced, scenario := os.Getenv("LANE_A_SIGNET_DATA"), os.Getenv("LANE_A_SIGNET_SCENARIO")
	if repo == "" || cli == "" || bitcoind == "" || os.Getenv("LANE_A_WALLET") == "" || synced == "" || scenario == "" {
		t.Skip("set LANE_A_REPO, LANE_A_ADAPTOR_CLI, LANE_A_BITCOIND, LANE_A_WALLET, LANE_A_SIGNET_DATA and " +
			"LANE_A_SIGNET_SCENARIO")
	}
	runLaneAOperators(t, scenario, operatorsSpeed{10 * time.Second, 320 * time.Minute}, repo,
		"tests.signet_lane_a_operators", cli, bitcoind, synced, scenario)
}

// operatorsRequest is what the fixture asks of the Zenon node's operator, and
// at the end how the swap went.
type operatorsRequest struct {
	Op        string        `json:"op"`
	Party     string        `json:"party"`
	Address   types.Address `json:"address"`
	Amount    uint64        `json:"amount"`
	Seconds   uint64        `json:"seconds"`
	Depositor struct {
		Unlock types.Hash `json:"zenon_unlock"`
	} `json:"depositor"`
	Counterparty struct {
		Reclaim types.Hash `json:"zenon_reclaim"`
	} `json:"counterparty"`
}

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
	chain := newOperatorsChain(ctx, t, speed.momentum)
	contractStart := chain.balance(types.PtlcContract)

	command := append([]string{"-B", "-m", module, "--zenon-wallet", os.Getenv("LANE_A_WALLET")}, arguments...)
	fixture := exec.CommandContext(ctx, "python3", command...)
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

	accounts, funded := map[string]types.Address{}, map[string]uint64{}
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
		answer := map[string]any{}
		switch request.Op {
		case "fund":
			accounts[request.Party], funded[request.Party] = request.Address, request.Amount
			node := chain.join(request.Party)
			answer["rpc"], answer["payment"] = node.url, chain.fund(request.Address, request.Amount, operatorsQSR)
			answer["plasma_owner"] = chain.bank.Address
			node.follow(chain)
		case "skip":
			chain.produce(request.Seconds)
		case "result":
			result = &request
			continue
		default:
			t.Fatalf("unexpected request %q", request.Op)
		}
		if err := json.NewEncoder(answers).Encode(answer); err != nil {
			t.Fatalf("answer %s: %v", request.Op, err)
		}
	}
	if err := fixture.Wait(); err != nil || result == nil {
		t.Fatalf("the operators' programs did not finish the swap: %v", err)
	}

	// The contract has seen one lock, and one call that closed it.
	closer, method, named := "counterparty", ptlc.SelectorReclaim, result.Counterparty.Reclaim
	if paidOut {
		closer, method, named = "depositor", ptlc.SelectorUnlock, result.Depositor.Unlock
		funded["counterparty"] -= operatorsAmount
		funded["depositor"] += operatorsAmount
	}
	calls := chain.calls()
	if len(calls) != 2 || !calls[0].is(accounts["counterparty"], ptlc.SelectorCreate, 0) ||
		calls[0].send.Amount != common.FromUint64(operatorsAmount) || !calls[1].is(accounts[closer], method, 1) {
		t.Fatalf("the contract has seen other calls than the outcome says: %v", calls)
	}
	if calls[1].answer.Hash != named {
		t.Fatal("the outcome must name the block that closed the lock")
	}
	for party, address := range accounts {
		if chain.balance(address) != common.FromUint64(funded[party]) {
			t.Fatalf("the %s's final ZNN balance must follow from the outcome", party)
		}
	}
	if len(accounts) != 2 || chain.balance(types.PtlcContract) != contractStart {
		t.Fatal("the contract must keep nothing")
	}
	for _, node := range chain.parties {
		node.follow(chain)
	}
	t.Logf("the final ZNN balances match the outcome at momentum %d", chain.MomentumPool().Height())
}

// operatorsGate stands between a node's RPC and the wallets that ask it.
type operatorsGate struct {
	mutex sync.Mutex
	node  http.Handler
	fault operatorsFault
}

// operatorsFault takes a request in the node's place. It can still ask the
// node, and what it writes is the wallet's answer.
type operatorsFault func(method string, answer http.ResponseWriter, node func(http.ResponseWriter))

func (g *operatorsGate) set(fault operatorsFault) {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	g.fault = fault
}

func (g *operatorsGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mutex.Lock()
	rpc, fault := g.node, g.fault
	g.mutex.Unlock()
	body, err := io.ReadAll(r.Body)
	var request struct {
		Method string `json:"method"`
	}
	if err != nil || json.Unmarshal(body, &request) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	node := func(w http.ResponseWriter) {
		r.Body = io.NopCloser(bytes.NewReader(body))
		rpc.ServeHTTP(w, r)
	}
	if fault == nil {
		node(w)
		return
	}
	fault(request.Method, w, node)
}

// operatorsNode is a Zenon node with a gate in front of its RPC.
type operatorsNode struct {
	*MockNode
	t       *testing.T
	ctx     context.Context
	options MockNodeOptions
	gate    operatorsGate
	url     string
	online  bool
}

// newOperatorsNode starts a node. Its gate has an address that the counterparty
// reaches from its own network namespace, if it has one.
func newOperatorsNode(ctx context.Context, t *testing.T, options MockNodeOptions) *operatorsNode {
	t.Helper()
	host := os.Getenv("LANE_A_RUNNER_HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	options.DataPath, options.EnableRPC = t.TempDir(), true
	n := &operatorsNode{t: t, ctx: ctx, options: options, url: "http://" + listener.Addr().String()}
	n.start()
	t.Cleanup(func() {
		if err := n.Stop(); err != nil {
			t.Errorf("stop %s: %v", options.Name, err)
		}
	})
	server := &http.Server{Handler: &n.gate}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return n
}

// start runs the node on what its directory holds of the chain.
func (n *operatorsNode) start() {
	n.t.Helper()
	node, err := NewMockNode(n.ctx, n.options)
	if err != nil {
		n.t.Fatal(err)
	}
	n.MockNode = node
	n.gate.mutex.Lock()
	defer n.gate.mutex.Unlock()
	n.gate.node = httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: node.HTTPAddr()})
}

// restart stops the node and starts it again. It then has no peers and no
// pending blocks.
func (n *operatorsNode) restart() {
	n.t.Helper()
	n.online = false
	if err := n.Stop(); err != nil {
		n.t.Fatal(err)
	}
	n.start()
}

// dial connects the node to the network if it should be there and has no peer,
// since a test node does not look for one by itself.
func (n *operatorsNode) dial(network *operatorsChain) {
	if n.online && n.P2P().PeerCount() == 0 {
		_ = n.P2P().AddPeer(network.SelfDialAddr())
	}
}

// follow puts the node on the network and waits until it has the network's
// chain. If that takes long, the network goes on: a node gives up a request or
// a sync only after some time, and its time passes only with Momentums.
func (n *operatorsNode) follow(network *operatorsChain) {
	n.t.Helper()
	n.online = true
	head := network.MomentumPool().Hash()
	for began := time.Now(); !n.has(head); time.Sleep(5 * time.Millisecond) {
		if n.ctx.Err() != nil {
			n.t.Fatalf("%s is at momentum %d and the network at %d", n.options.Name, n.MomentumPool().Height(),
				network.MomentumPool().Height())
		}
		n.dial(network)
		if time.Since(began) > time.Second {
			network.produce(0)
		}
	}
}

// has tells whether a Momentum is on the node's chain.
func (n *operatorsNode) has(momentum types.Hash) bool {
	store, release := n.MomentumPool().GetFrontierMomentumStore()
	defer release()
	known, err := store.ByHash(momentum)
	return err == nil && known != nil
}

// operatorsChain is an isolated Zenon network with PTLC active, with the node
// that makes its Momentums. The clock of all its nodes moves only with these,
// from the present on: the depositor's program does not begin while its Zenon
// node is behind. The bank pays for what the wallets need.
type operatorsChain struct {
	*operatorsNode
	clock *common.MockClock
	slot  uint64
	bank  *wallet.KeyPair
	// parties are the other nodes.
	parties []*operatorsNode
	// The next Momentum's time on the wall clock, and the time between two.
	due  time.Time
	pace time.Duration
	// The crowd fills every Momentum once it is there, unless a place costs more than `most` times the lowest price.
	crowd []*wallet.KeyPair
	most  uint64
	// watched are accounts whose pending blocks the log shows.
	watched []types.Address
}

func newOperatorsChain(ctx context.Context, t *testing.T, pace time.Duration, crowd ...*wallet.KeyPair) *operatorsChain {
	t.Helper()
	producer, sporkKey, bank := NewDeterministicKeyPair(0x71), NewDeterministicKeyPair(0x72), NewDeterministicKeyPair(0x73)
	genesis := time.Now().Unix()
	cfg := common.AlphanetParams().Config()
	cfg.ChainIdentifier = operatorsChainID
	cfg.GenesisTimestampSec = genesis
	cfg.SporkEnforcementDelay = 2
	cfg.SporkAddress = sporkKey.Address
	sporks := []types.SporkId{types.PtlcSpork}
	if len(crowd) > 0 {
		// Dynamic Plasma, with room for twenty simple blocks in a Momentum. The public network has ten times as much.
		sporks = append(sporks, types.DynamicPlasmaSpork)
		cfg.DefaultMaxBasePlasmaInMomentum, cfg.DefaultFusedPlasmaTarget, cfg.DefaultPowPlasmaTarget = 420_000, 105_000, 105_000
	}
	params, err := common.NewProtocolParams(cfg)
	if err != nil {
		t.Fatal(err)
	}
	gen, err := BuildTestGenesis(operatorsChainID, genesis, []*wallet.KeyPair{producer}, sporkKey, append([]*wallet.KeyPair{bank}, crowd...),
		params)
	if err != nil {
		t.Fatal(err)
	}
	clock := common.NewMockClock(time.Unix(genesis, 0).UTC())
	n := newOperatorsNode(ctx, t, MockNodeOptions{
		Name: "vault-lane-a-network", GenesisConfig: gen, Params: params, ProducerKey: producer, Clock: clock,
	})
	c := &operatorsChain{
		operatorsNode: n, clock: clock, slot: uint64(genesis), bank: bank, due: time.Unix(genesis, 0).Add(pace), pace: pace,
		crowd: crowd,
	}
	for _, id := range sporks {
		activation, err := n.BuildActivateSporkSend(sporkKey, id, pow.EmbeddedSimplePlasma)
		if err != nil {
			t.Fatal(err)
		}
		c.publish(activation)
		for i := 0; i < 6 && !c.active(id); i++ {
			c.produce(0)
		}
		if !c.active(id) {
			t.Fatalf("spork %v did not become active", id)
		}
	}
	return c
}

// join gives a party a node of its own, which has the chain only from the
// network's node.
func (c *operatorsChain) join(party string) *operatorsNode {
	c.t.Helper()
	n := newOperatorsNode(c.ctx, c.t, MockNodeOptions{
		Name: "vault-lane-a-" + party, GenesisConfig: c.options.GenesisConfig, Params: c.options.Params, Clock: c.clock,
	})
	c.parties = append(c.parties, n)
	n.follow(c)
	return n
}

// produce waits until the next Momentum is due and commits it. With `skip` its
// slot is that many seconds later than its turn.
func (c *operatorsChain) produce(skip uint64) {
	c.t.Helper()
	if c.most > 0 {
		c.jam()
	}
	time.Sleep(time.Until(c.due))
	c.due = c.due.Add(c.pace)
	c.slot += skip + uint64(c.Consensus().EpochTicker().BlockTime)
	c.clock.SetUnix(int64(c.slot))
	before := c.MomentumPool().Height()
	result, err := c.ProduceSlotAt(c.ctx, c.slot)
	if err != nil || result.Detailed == nil || c.MomentumPool().Height() != before+1 {
		c.t.Fatalf("slot %d did not commit one momentum: %v", c.slot, err)
	}
	for _, party := range c.parties {
		party.dial(c)
	}
}

// jam gives the node a block of everybody in the crowd, each of which pays a third more than it has to.
func (c *operatorsChain) jam() {
	c.t.Helper()
	var asked struct {
		Fused uint64 `json:"requiredFusedPlasma"`
	}
	raw, err := c.HTTPCall("embedded.plasma.getRequiredPoWForAccountBlock", []any{map[string]any{
		"address": c.crowd[0].Address, "blockType": nom.BlockTypeUserSend, "toAddress": c.bank.Address, "data": []byte{}}})
	if err := errors.Join(err, json.Unmarshal(raw, &asked)); err != nil {
		c.t.Fatal(err)
	}
	taken := 0
	if asked.Fused <= c.most*pow.AccountBlockBasePlasma {
		for _, one := range c.crowd {
			block, err := c.BuildSignedUserSend(one, c.bank.Address, types.ZnnTokenStandard, common.FromUint64(1), nil, asked.Fused*4/3)
			if err != nil {
				c.t.Fatal(err)
			}
			if _, err := c.HTTPCall("ledger.publishRawTransaction", []any{block}); err == nil {
				taken++
			}
		}
	}
	line := fmt.Sprintf("AT %d price %d crowd %d:", c.MomentumPool().Height(), asked.Fused*1000/pow.AccountBlockBasePlasma, taken)
	for _, address := range c.watched {
		for _, block := range c.AccountPool().GetUncommittedAccountBlocksByAddress(address) {
			line += fmt.Sprintf(" [%d of base %d has fused %d and work %d]", block.Height, block.BasePlasma, block.FusedPlasma, block.Difficulty/pow.PoWDifficultyPerPlasma)
		}
	}
	c.t.Log(line)
}

func (c *operatorsChain) active(id types.SporkId) bool {
	store, release := c.MomentumPool().GetFrontierMomentumStore()
	defer release()
	return store.IsSporkActive(id)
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

// publish hands a block to the node, and a Momentum holds it afterwards.
func (c *operatorsChain) publish(block *nom.AccountBlock) {
	c.t.Helper()
	if _, err := c.HTTPCall("ledger.publishRawTransaction", []any{block}); err != nil {
		c.t.Fatalf("publish block type %d: %v", block.BlockType, err)
	}
	c.produce(0)
	c.confirmedAt(block)
}

// confirmedAt is the height of the Momentum that holds a block.
func (c *operatorsChain) confirmedAt(block *nom.AccountBlock) uint64 {
	c.t.Helper()
	store, release := c.MomentumPool().GetFrontierMomentumStore()
	defer release()
	height, ok, err := store.GetBlockConfirmationHeight(block.Hash)
	if err != nil || !ok || height == 0 {
		c.t.Fatalf("block type %d is not confirmed: %v", block.BlockType, err)
	}
	return height
}

// fund fuses QSR for the plasma of an account's blocks, and sends it ZNN if it
// asks for any. The account still has to receive that payment.
func (c *operatorsChain) fund(address types.Address, znn, qsr uint64) *types.Hash {
	c.t.Helper()
	data, err := plasma.ABI().PackMethod("Fuse", address)
	if err != nil {
		c.t.Fatal(err)
	}
	fuse, err := c.BuildSignedUserSend(c.bank, types.PlasmaContract, types.QsrTokenStandard,
		common.FromUint64(qsr*pow.CostPerFusionUnit), data, 2*pow.EmbeddedSimplePlasma)
	if err != nil {
		c.t.Fatal(err)
	}
	c.publish(fuse)
	c.produce(0)
	if znn == 0 {
		return nil
	}
	payment, err := c.BuildSignedUserSend(c.bank, address, types.ZnnTokenStandard, common.FromUint64(znn), nil,
		pow.AccountBlockBasePlasma)
	if err != nil {
		c.t.Fatal(err)
	}
	c.publish(payment)
	return &payment.Hash
}

// operatorsCall is a call to the PTLC contract with the contract's answer.
type operatorsCall struct {
	send, answer *nom.AccountBlock
}

// is tells who made the call, which one it was, and how often the contract
// paid in answer.
func (c operatorsCall) is(caller types.Address, method [4]byte, payments int) bool {
	return c.send.Address == caller && bytes.HasPrefix(c.send.Data, method[:]) &&
		len(c.answer.DescendantBlocks) == payments
}

// knows tells whether the network has a block, in a Momentum or waiting for one.
func (c *operatorsChain) knows(block *nom.AccountBlock) bool {
	for _, pending := range c.AccountPool().GetUncommittedAccountBlocksByAddress(block.Address) {
		if pending.Hash == block.Hash {
			return true
		}
	}
	store, release := c.MomentumPool().GetFrontierMomentumStore()
	defer release()
	known, err := store.GetAccountBlockByHash(block.Hash)
	return err == nil && known != nil
}

// calls lists all calls that the contract has answered on this chain.
func (c *operatorsChain) calls() []operatorsCall {
	c.t.Helper()
	store, release := c.MomentumPool().GetFrontierMomentumStore()
	defer release()
	contract := store.GetAccountStore(types.PtlcContract)
	tip, err := contract.Identifier()
	if err != nil {
		c.t.Fatal(err)
	}
	var calls []operatorsCall
	for height := uint64(1); height <= tip.Height; height++ {
		answer, err := contract.ByHeight(height)
		if err != nil {
			c.t.Fatal(err)
		}
		if answer == nil || answer.BlockType != nom.BlockTypeContractReceive {
			continue
		}
		send, err := store.GetAccountBlockByHash(answer.FromBlockHash)
		if err != nil || send == nil {
			c.t.Fatalf("the contract has answered an unknown call: %v", err)
		}
		calls = append(calls, operatorsCall{send, answer})
	}
	return calls
}
