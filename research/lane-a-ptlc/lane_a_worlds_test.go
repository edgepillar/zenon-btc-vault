// Random worlds for the Zenon wallets of a Lane A swap, research/lane-a-ptlc/wallet. Both parties' programs ask
// their wallets at the same time, as lane_a/counterparty.py and lane_a/depositor.py do. Between any two answers of
// the node a Momentum can come, a longer chain can take the place of the last ones, the node can stop or lose an
// answer, somebody can send an old block again or open the lock for its recipient, and a wallet can be killed.
// On one chain others fill the Momentums, and on another one each party has a node of its own, which can leave the
// network and lose its last Momentums. Then the world calms down, and what the wallets have said has to be true.
package node

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zenon-network/go-zenon/internal/common"
	"github.com/zenon-network/go-zenon/internal/crypto"
	"github.com/zenon-network/go-zenon/internal/nom"
	"github.com/zenon-network/go-zenon/internal/pow"
	"github.com/zenon-network/go-zenon/internal/types"
	"github.com/zenon-network/go-zenon/internal/vm/contracts/ptlc"
	"github.com/zenon-network/go-zenon/internal/wallet"
)

const (
	// How many Momentums a program waits for until it counts a lock as made or as closed, as the swap's terms say.
	worldsDepth = 6
	// How often the programs may ask in the rough part of a world, and how often for one thing in the calm part.
	roughAsks, calmAsks = 1_500, 40
	// After so many asks half of what could go wrong still does.
	tiring = 200
	// A wallet has enough plasma for all blocks that can be pending at once, so none has to work for long.
	worldsQSR = 4_000
)

// laneAAct is something that only the test itself may do, since it can end the test.
type laneAAct struct {
	do   func()
	done chan struct{}
}

// laneAWorlds is one chain on which swap after swap takes place.
type laneAWorlds struct {
	t                 *testing.T
	chain             *operatorsChain
	locker, recipient *laneAWallet
	acts              chan laneAAct

	// The wallets ask at the same time.
	mutex  sync.Mutex
	random *rand.Rand
	rough  bool
	asks   int // how often the programs have asked since the swap began
	away   int // how many more requests the node does not answer
	course []string
	counts map[string]int      // how often each thing has happened on this chain
	given  []*nom.AccountBlock // what the wallets have given the node since the swap began

	// Only acts use these.
	floor, calls uint64 // the heights of the chain and of the contract at which the swap began
	peak         uint64 // the highest that the chain has been
	deep         bool   // whether the chain has lost as many Momentums as a program waits for
	forks        int    // how often the chain has lost Momentums
	// homes are the parties' own nodes, if they have some, and away for how many more Momentums each is off the network.
	homes map[*operatorsNode]int
	// The crowd fills a Momentum while a place costs no more than `most` times the least price, and bids so many
	// percent of the lowest price then.
	most, bid uint64
}

// laneASwap is one lock, and what its two parties make of it.
type laneASwap struct {
	laneALock
	point          []byte
	amount, expiry uint64
	opens          bool        // whether the recipient learns the secret
	made           chan string // the lock, or nothing if the locker has none
	// none is whether the locker's wallet has said that there is no lock for the point, and closed whether the
	// recipient's has said that the lock has paid it, for as long as a program waits.
	none, closed bool
}

func (c *laneAWorlds) chance(share float64) bool {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.random.Float64() < share
}

func (c *laneAWorlds) number(limit int) int {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.random.IntN(limit)
}

func (c *laneAWorlds) note(format string, values ...any) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.course = append(c.course, fmt.Sprintf(format, values...))
}

func (c *laneAWorlds) count(what string) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.counts[what]++
}

// act has the test do something, and waits for it.
func (c *laneAWorlds) act(do func()) {
	act := laneAAct{do, make(chan struct{})}
	select {
	case c.acts <- act:
		select {
		case <-act.done:
		case <-c.t.Context().Done():
		}
	case <-c.t.Context().Done():
	}
}

// run lets programs go side by side, and does what they and the gates ask for.
func (c *laneAWorlds) run(programs ...func()) {
	c.t.Helper()
	var running sync.WaitGroup
	for _, program := range programs {
		running.Go(program)
	}
	ended := make(chan struct{})
	go func() {
		running.Wait()
		close(ended)
	}()
	for {
		select {
		case act := <-c.acts:
			act.do()
			close(act.done)
		case <-ended:
			return
		}
	}
}

// momentums makes some Momentums, the first of them later than its turn.
func (c *laneAWorlds) momentums(count int, skip uint64) {
	for range count {
		c.jam()
		c.chain.produce(skip)
		skip = 0
		for home, away := range c.homes {
			switch {
			case c.rough && away > 0:
				c.homes[home]--
			case !home.online && !c.behind(home):
				// It would bring its own chain to the network.
			case !c.rough:
				home.follow(c.chain)
			default:
				home.online = true
				home.dial(c.chain)
				if c.chance(0.8) {
					c.reach(home)
				}
			}
		}
	}
}

// behind tells whether a party's node has fewer Momentums than the network.
func (c *laneAWorlds) behind(home *operatorsNode) bool {
	return home.MomentumPool().Height() < c.chain.MomentumPool().Height()
}

// reach gives a node a moment for the last Momentum.
func (c *laneAWorlds) reach(home *operatorsNode) {
	head := c.chain.MomentumPool().Hash()
	for began := time.Now(); !home.has(head) && time.Since(began) < 30*time.Millisecond; {
		time.Sleep(time.Millisecond)
	}
}

// leave takes a node off the network for some Momentums. It loses its pending blocks, and with a crash also some
// Momentums, which it gets from the network again.
func (c *laneAWorlds) leave(home *operatorsNode, away, lost int) {
	c.note("  a party's node is away for %d Momentums, and has lost %d", away, lost)
	c.count("times that a party's node was away")
	home.restart()
	c.homes[home] = away
	if height := home.MomentumPool().Height(); lost > 0 && height > c.floor+uint64(lost) {
		c.forks++
		if err := home.MomentumPool().RollbackTo(height - uint64(lost)); err != nil {
			c.t.Fatal(err)
		}
	}
}

// jam gives the node a block of everybody in the crowd, unless a place has become too dear for them.
func (c *laneAWorlds) jam() {
	if c.most == 0 {
		return
	}
	lowest, _ := c.chain.tempting()
	if lowest > c.most*pow.AccountBlockBasePlasma {
		return
	}
	c.count("full Momentums")
	for _, one := range c.chain.crowd {
		// After a fork the node can still hold a block that no longer fits, and then it takes none of this one.
		block, err := c.chain.BuildSignedUserSend(one, c.chain.bank.Address, types.ZnnTokenStandard,
			common.FromUint64(1), nil, lowest*c.bid/100)
		if err == nil {
			_, err = c.chain.HTTPCall(publishMethod, []any{block})
		}
		if err != nil {
			c.count("refused blocks of the crowd")
		}
	}
}

// send gives the node a block that somebody else has. The node may refuse it.
func (c *laneAWorlds) send(block *nom.AccountBlock) {
	_, err := c.chain.HTTPCall(publishMethod, []any{block})
	c.note("  somebody sends block %s: %v", block.Hash.String()[:8], err)
}

// fork takes the last Momentums from the chain. With `longer` one more than that comes at once, as if the node had
// changed to a longer chain, and some of the wallets' blocks are there again.
func (c *laneAWorlds) fork(depth int, longer bool) {
	height := c.chain.MomentumPool().Height()
	if height <= c.floor {
		return
	}
	depth = min(depth, int(height-c.floor))
	c.forks++
	c.peak = max(c.peak, height)
	c.deep = c.deep || c.peak-(height-uint64(depth)) >= worldsDepth
	c.note("  the chain loses %d of %d Momentums, longer %v", depth, height, longer)
	c.count("forks")
	if len(c.homes) > 0 {
		// The parties' nodes learn of the other chain once it is longer.
		for home := range c.homes {
			home.online = false
		}
		c.chain.restart()
	}
	if err := c.chain.MomentumPool().RollbackTo(height - uint64(depth)); err != nil {
		c.t.Fatal(err)
	}
	if !longer {
		return
	}
	c.mutex.Lock()
	given := append([]*nom.AccountBlock{}, c.given...)
	c.mutex.Unlock()
	for range depth + 1 {
		for _, block := range given {
			if c.chance(0.3) {
				c.send(block)
			}
		}
		c.momentums(1, uint64(10*c.number(3)))
	}
}

// laneAGate stands between a wallet and the node.
type laneAGate struct {
	worlds *laneAWorlds
	wallet *laneAWallet
	name   string
	home   *operatorsNode
}

func (g *laneAGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c := g.worlds
	body, err := io.ReadAll(r.Body)
	var request struct {
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err != nil || json.Unmarshal(body, &request) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	node := func(w http.ResponseWriter) {
		r.Body = io.NopCloser(bytes.NewReader(body))
		g.home.gate.ServeHTTP(w, r)
		block := new(nom.AccountBlock)
		if request.Method == publishMethod && json.Unmarshal(request.Params[0], block) == nil {
			c.mutex.Lock()
			if !slices.ContainsFunc(c.given, func(other *nom.AccountBlock) bool { return other.Hash == block.Hash }) {
				c.given = append(c.given, block)
				c.counts["blocks of the wallets"]++
			}
			c.mutex.Unlock()
			c.note("  %s gives block %s at %d on momentum %d", g.name, block.Hash.String()[:8], block.Height,
				block.MomentumAcknowledged.Height)
		}
	}
	c.mutex.Lock()
	c.counts["requests"]++
	// A rough world grows tired, so that a wallet that never comes to an end has no excuse.
	rough, away := c.rough && c.random.Float64()*float64(c.asks+tiring) < tiring, c.away > 0
	if away {
		c.away--
	}
	c.mutex.Unlock()
	if c.chance(0.2) {
		c.act(func() { c.momentums(1, 0) })
	}
	if !rough {
		node(w)
		return
	}
	if away {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	c.disturb(g.home)
	fate := c.number(100)
	if request.Method == publishMethod {
		// What the wallet has signed and what the node has are two things then.
		fate = c.number(12)
	}
	switch fate {
	case 0:
		w.WriteHeader(http.StatusBadGateway)
	case 1, 2:
		c.note("  %s gets no answer to %s", g.name, request.Method)
		c.count("lost answers")
		node(httptest.NewRecorder())
		panic(http.ErrAbortHandler)
	case 3:
		c.note("  %s is killed before %s", g.name, request.Method)
		c.count("killed wallets")
		g.wallet.kill()
		panic(http.ErrAbortHandler)
	case 4:
		c.note("  %s is killed after %s", g.name, request.Method)
		c.count("killed wallets")
		node(httptest.NewRecorder())
		g.wallet.kill()
		panic(http.ErrAbortHandler)
	case 5:
		// The answer comes a Momentum late.
		late := httptest.NewRecorder()
		node(late)
		c.act(func() { c.momentums(1, 0) })
		for name, values := range late.Header() {
			w.Header()[name] = values
		}
		w.WriteHeader(late.Code)
		_, _ = w.Write(late.Body.Bytes())
	default:
		node(w)
	}
}

// disturb does now and then what the rest of the world can do at any time.
func (c *laneAWorlds) disturb(home *operatorsNode) {
	switch c.number(200) {
	case 0, 1, 2, 3:
		depth := 1 + c.number(worldsDepth-1)
		if c.chance(0.05) {
			depth = 1 + c.number(2*worldsDepth)
		}
		longer := c.chance(0.8)
		c.act(func() { c.fork(depth, longer) })
	case 4:
		c.note("  the node starts again")
		c.count("starts of the node")
		c.act(func() { c.chain.restart() })
	case 5:
		c.mutex.Lock()
		c.away = c.random.IntN(8)
		c.mutex.Unlock()
	case 6, 7:
		c.mutex.Lock()
		var block *nom.AccountBlock
		if len(c.given) > 0 {
			block = c.given[c.random.IntN(len(c.given))]
		}
		c.mutex.Unlock()
		if block != nil {
			c.act(func() { c.send(block) })
		}
	case 8, 9, 10:
		if home != c.chain.operatorsNode {
			away, lost := c.number(12), 0
			if c.chance(0.3) {
				lost = 1 + c.number(worldsDepth)
			}
			c.act(func() { c.leave(home, away, lost) })
		}
	}
}

// ask has a program ask its wallet until the answer is more than that only time can tell. If the wallet has been
// killed, it starts again, and the answer is nil.
func (c *laneAWorlds) ask(wallet *laneAWallet, op string, fields laneAFields) laneAFields {
	var answer laneAFields
	var forks int
	for asked := 1; ; asked++ {
		c.mutex.Lock()
		c.asks++
		stuck := c.rough && c.asks > roughAsks || !c.rough && asked > calmAsks
		c.mutex.Unlock()
		if stuck {
			c.t.Errorf("the wallet never answers %s: %v", op, answer)
			return laneAFields{"error": "never"}
		}
		if op == "observe" {
			c.act(func() { forks = c.forks })
		}
		answer = <-wallet.send(op, fields)
		if answer == nil && wallet.killed.Load() {
			_ = wallet.process.Wait()
			wallet.start(operatorsChainID)
			return nil
		}
		if answer == nil || answer["unavailable"] == nil {
			c.note("%s: %v", op, answer)
			if op == "observe" && answer["momentum_hash"] != nil {
				c.act(func() { c.check(answer, forks) })
			}
			return answer
		}
		c.note("%s: %v", op, answer)
	}
}

// insist asks again after each time that the wallet was killed.
func (c *laneAWorlds) insist(wallet *laneAWallet, op string, fields laneAFields) laneAFields {
	for {
		if answer := c.ask(wallet, op, fields); answer != nil {
			return answer
		}
	}
}

// about lists the contract's answers to calls since the swap began that are about a lock, or that make one for a point.
func (c *laneAWorlds) about(what []byte) (calls []operatorsCall) {
	c.t.Helper()
	store, release := c.chain.MomentumPool().GetFrontierMomentumStore()
	defer release()
	contract := store.GetAccountStore(types.PtlcContract)
	tip, err := contract.Identifier()
	if err != nil {
		c.t.Fatal(err)
	}
	for height := c.calls + 1; height <= tip.Height; height++ {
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
		if bytes.Contains(send.Data, what) || bytes.Equal(send.Hash[:], what) {
			calls = append(calls, operatorsCall{send, answer})
		}
	}
	return calls
}

// outcome is the height at which a lock came and the one at which it went, with the call that closed it.
func (c *laneAWorlds) outcome(id types.Hash) (made, gone uint64, closed *operatorsCall) {
	c.t.Helper()
	for _, call := range c.about(id[:]) {
		switch paid := len(call.answer.DescendantBlocks) == 1; {
		case call.send.Hash == id && !paid:
			made = c.chain.confirmedAt(call.answer)
		case call.send.Hash != id && paid:
			if closed != nil {
				c.t.Errorf("the contract has paid lock %s out twice", id)
			}
			gone, closed = c.chain.confirmedAt(call.answer), &call
		}
	}
	return made, gone, closed
}

// check compares what a wallet says about a lock with the chain, unless that has changed since. A wallet can see that
// the contract has closed the lock in a Momentum that the chain loses right after, and then the one before it as the
// last one, and it cannot know that. So there is nothing to compare if the chain has forked since the wallet began.
func (c *laneAWorlds) check(view laneAFields, forks int) {
	momentum, err := types.ParseHash(view["momentum_hash"].(string))
	if err != nil {
		c.t.Error(err)
		return
	}
	id, err := types.ParseHash(view["ptlc_id"].(string))
	if err != nil {
		c.t.Error(err)
		return
	}
	if !c.chain.has(momentum) {
		return
	}
	height := uint64(view["height"].(float64))
	made, gone, _ := c.outcome(id)
	if view["expiry"] == nil && c.forks > forks {
		return
	}
	if open := made > 0 && made <= height && (gone == 0 || gone > height); open != (view["expiry"] != nil) {
		c.t.Errorf("the lock was there from %d to %d, and the wallet said: %v", made, gone, view)
	} else if open && view["lock_height"] != float64(made) {
		c.t.Errorf("the lock came at %d, and the wallet said: %v", made, view)
	}
}

// try asks once. The answer is nil if the wallet has been killed or cannot tell.
func (c *laneAWorlds) try(wallet *laneAWallet, op string, fields laneAFields) laneAFields {
	answer := <-wallet.send(op, fields)
	c.note("%s once: %v", op, answer)
	if answer == nil && wallet.killed.Load() {
		_ = wallet.process.Wait()
		wallet.start(operatorsChainID)
	}
	if answer["unavailable"] != nil {
		return nil
	}
	return answer
}

// find looks for a lock. If there is none, the chain often changes right after that, and somebody has the old blocks.
func (c *laneAWorlds) find(s *laneASwap) laneAFields {
	answer := c.insist(c.locker, "find_lock", s.fields)
	s.none = answer["ptlc_id"] == nil
	if s.none && c.chance(0.5) {
		depth := 1 + c.number(worldsDepth-1)
		c.act(func() { c.fork(depth, true) })
	}
	return answer
}

// counterparty is the program of the party that locks the ZNN. Its operator can have left another swap half done, and
// then the same wallet still has that one's lock to look after.
func (c *laneAWorlds) counterparty(s, other *laneASwap) {
	defer close(s.made)
	if other != nil {
		for range 1 + c.number(3) {
			if c.try(c.locker, "lock", other.fields) != nil {
				break
			}
		}
		defer func() {
			if c.chance(0.7) {
				c.find(other)
			}
		}()
	}
	op := "lock"
	answer := c.ask(c.locker, op, s.fields)
	for answer == nil {
		// A program that starts again only looks for the lock. The wallet takes the same request again as well.
		if c.chance(0.7) {
			op = "find_lock"
		}
		answer = c.ask(c.locker, op, s.fields)
	}
	if op == "find_lock" && answer["ptlc_id"] == nil || answer["error"] != nil {
		answer = c.find(s)
	}
	id, made := answer["ptlc_id"].(string)
	if !made {
		return
	}
	s.made <- id
	reclaim := laneAFields{"ptlc_id": id}
	for {
		view := c.insist(c.locker, "observe", reclaim)
		if view["error"] != nil || view["expiry"] == nil {
			return
		}
		if view["timestamp"].(float64) >= view["expiry"].(float64) {
			break
		}
		if view["expiry"].(float64) > view["timestamp"].(float64)+1_000 && c.chance(0.9) {
			return // It expires long after this world has calmed down.
		}
	}
	c.close(c.locker, "reclaim", reclaim)
}

// depositor is the program of the party that gets the ZNN once it knows the secret.
func (c *laneAWorlds) depositor(s *laneASwap) {
	id, made := <-s.made
	if !made {
		return
	}
	unlock := laneAFields{"ptlc_id": id, "secret": hex.EncodeToString(s.secret[:])}
	for depth := float64(0); depth < worldsDepth; {
		view := c.insist(c.recipient, "observe", unlock)
		if view["error"] != nil || view["expiry"] == nil && c.chance(0.3) {
			return
		}
		if view["expiry"] != nil {
			depth = view["height"].(float64) - view["lock_height"].(float64) + 1
		}
	}
	if !s.opens {
		return
	}
	if c.chance(0.2) {
		c.act(func() { c.proxy(id, s.secret) })
	}
	s.closed = c.close(c.recipient, "unlock", unlock)
}

// proxy has the bank open the lock for its recipient.
func (c *laneAWorlds) proxy(id string, secret [32]byte) {
	lock, err := types.ParseHash(id)
	if err != nil {
		c.t.Fatal(err)
	}
	var aux [32]byte
	message := ptlc.UnlockMessageHash(operatorsChainID, ptlc.PointTypeBIP340, lock, c.recipient.address)
	witness, err := crypto.SignBIP340(secret[:], message[:], aux[:])
	if err != nil {
		c.t.Fatal(err)
	}
	data, err := ptlc.ABI().PackMethod("ProxyUnlock", lock, c.recipient.address, witness[:])
	if err != nil {
		c.t.Fatal(err)
	}
	call, err := c.chain.BuildSignedUserSend(c.chain.bank, types.PtlcContract, types.ZnnTokenStandard,
		common.ZeroUint256(), data, pow.EmbeddedWResponsePlasma)
	if err != nil {
		c.note("  nobody opens the lock for the recipient: %v", err)
		return
	}
	c.send(call)
}

// close is close_lock of lane_a/swap.py, with what its callers do after a refusal. It tells whether the lock is closed
// for this party.
func (c *laneAWorlds) close(wallet *laneAWallet, op string, fields laneAFields) bool {
	gone := float64(0)
	for act := true; ; {
		if act {
			if answer := c.insist(wallet, op, fields); answer["error"] != nil {
				view := c.insist(wallet, "observe", fields)
				if view["error"] != nil || view["expiry"] == nil || op == "unlock" &&
					view["timestamp"].(float64) >= view["expiry"].(float64) {
					return false
				}
				continue
			}
		}
		view := c.insist(wallet, "observe", fields)
		if view["error"] != nil {
			return false
		}
		act = view["expiry"] != nil
		if act {
			gone = 0
			continue
		}
		if gone == 0 {
			gone = view["height"].(float64)
		}
		if view["height"].(float64)-gone+1 >= worldsDepth {
			return c.insist(wallet, op, fields)["error"] == nil
		}
	}
}

// plan draws a lock. It can expire before it is there, or while the swap goes on.
func (c *laneAWorlds) plan(name string) *laneASwap {
	c.t.Helper()
	s := &laneASwap{laneALock: newLaneALock(c.chain, name, c.recipient), made: make(chan string, 1),
		opens: c.chance(0.8), amount: uint64(1 + c.number(int(operatorsAmount))), expiry: c.chain.slot + 86_400}
	switch kind := c.number(10); {
	case kind == 0:
		s.expiry = c.chain.slot + 10*uint64(c.number(6))
	case kind < 5:
		s.expiry = c.chain.slot + 10*uint64(20+c.number(60))
	}
	s.fields["amount"], s.fields["expiry"] = strconv.FormatUint(s.amount, 10), s.expiry
	s.fields["confirmations"] = worldsDepth
	point, err := hex.DecodeString(s.fields["point"].(string))
	if err != nil {
		c.t.Fatal(err)
	}
	s.point = point
	c.note("%s: %d ZNN until %d, opens %v", name, s.amount, s.expiry, s.opens)
	return s
}

// locks lists the locks that the contract has made for the locker and the swap's point.
func (c *laneAWorlds) locks(s *laneASwap) (made []types.Hash) {
	c.t.Helper()
	for _, call := range c.about(s.point) {
		if call.is(c.locker.address, ptlc.SelectorCreate, 0) {
			made = append(made, call.send.Hash)
		}
	}
	if len(made) > 1 || s.none && !c.deep && len(made) > 0 {
		c.t.Errorf("the locker's wallet has made the locks %v, and has said that there is none: %v", made, s.none)
	}
	return made
}

// swap plays one swap in a rough world, and compares its end with the chain in a calm one.
func (c *laneAWorlds) swap(seed uint64) {
	c.t.Helper()
	chain := c.chain
	c.random = rand.New(rand.NewPCG(seed, 0))
	clear(c.homes)
	for _, home := range chain.parties {
		c.homes[home] = 0
	}
	c.momentums(3, 0)
	c.floor, c.deep, c.given, c.course = chain.MomentumPool().Height(), false, nil, nil
	c.peak, c.asks, c.away = c.floor, 0, 0
	c.calls = c.height(types.PtlcContract)
	before := [2]common.Uint256{chain.balance(c.locker.address), chain.balance(c.recipient.address)}

	swaps := []*laneASwap{c.plan(fmt.Sprint("world ", seed)), nil}
	if c.chance(0.7) {
		swaps[1] = c.plan(fmt.Sprint("world ", seed, ", left half done"))
	}
	if len(chain.crowd) > 0 {
		c.most, c.bid = uint64(c.number(8)), uint64(100+c.number(150))
		c.note("the crowd pays up to %d times the least price, and bids %d%% of the lowest", c.most, c.bid)
	}
	c.rough = true
	c.run(func() { c.counterparty(swaps[0], swaps[1]) }, func() { c.depositor(swaps[0]) })
	c.rough, c.most = false, 0
	for home := range c.homes {
		for !home.online && !c.behind(home) {
			c.momentums(1, 0)
		}
	}
	if swaps[1] == nil {
		swaps = swaps[:1]
	}

	// Whatever the network still has of the wallets' blocks, and of the contract's answers, comes now.
	for _, block := range c.given {
		c.send(block)
	}
	c.momentums(4+6*len(c.homes), 0)
	for _, s := range swaps {
		c.locks(s)
		if signed := c.signed(s.point); len(signed) > 1 {
			c.count("locks signed more than once")
		}
	}
	c.run(func() {
		for _, s := range swaps {
			found := c.ask(c.locker, "find_lock", s.fields)["ptlc_id"]
			var made []types.Hash
			c.act(func() { made = c.locks(s) })
			if (found != nil) != (len(made) == 1) || found != nil && found != made[0].String() {
				c.t.Errorf("the wallet has found lock %v, and made %v", found, made)
			} else if found != nil {
				c.end(s, made[0])
			}
			s.none = found == nil
		}
	})
	for _, s := range swaps {
		outcome := "no lock"
		if made := c.locks(s); len(made) == 1 {
			outcome = "reclaimed"
			_, _, closed := c.outcome(made[0])
			if closed != nil && closed.answer.DescendantBlocks[0].ToAddress == c.recipient.address {
				outcome = "paid"
				before[0], _ = before[0].Sub(common.FromUint64(s.amount))
				before[1], _ = before[1].Add(common.FromUint64(s.amount))
			}
		}
		c.count("swaps: " + outcome)
	}
	if c.deep {
		c.count("worlds with a deep fork")
	}
	now := [2]common.Uint256{chain.balance(c.locker.address), chain.balance(c.recipient.address)}
	if now != before {
		c.t.Errorf("the parties have %v ZNN and not %v", now, before)
	}
}

// signed gives the blocks with which the locker's wallet has asked for a lock for the point.
func (c *laneAWorlds) signed(point []byte) map[types.Hash]bool {
	blocks := map[types.Hash]bool{}
	for _, block := range c.given {
		if block.Address == c.locker.address && bytes.Contains(block.Data, point) {
			blocks[block.Hash] = true
		}
	}
	return blocks
}

// end closes the lock in a calm world, if it is still open, and compares what both wallets say.
func (c *laneAWorlds) end(s *laneASwap, id types.Hash) {
	var closed *operatorsCall
	look := func() { c.act(func() { _, _, closed = c.outcome(id) }) }
	unlock := laneAFields{"ptlc_id": id.String(), "secret": hex.EncodeToString(s.secret[:])}
	look()
	if closed == nil {
		if s.closed && !c.deep {
			c.t.Errorf("the recipient's wallet had closed the lock, and it is open")
		}
		if c.chance(0.5) {
			c.ask(c.recipient, "unlock", unlock)
		}
		if look(); closed == nil {
			c.act(func() { c.momentums(1, max(s.expiry, c.chain.slot)-c.chain.slot) })
			c.ask(c.locker, "reclaim", unlock)
			look()
		}
	}
	if closed == nil {
		c.t.Errorf("neither party can close the lock")
		return
	}
	winner, loser, ops := c.recipient, c.locker, [2]string{"unlock", "reclaim"}
	if closed.answer.DescendantBlocks[0].ToAddress == c.locker.address {
		winner, loser, ops = c.locker, c.recipient, [2]string{"reclaim", "unlock"}
		if s.closed && !c.deep {
			c.t.Errorf("the recipient's wallet had closed the lock, and the locker has the ZNN")
		}
	}
	for range 2 {
		if answer := c.ask(winner, ops[0], unlock); answer["block"] != closed.answer.Hash.String() {
			c.t.Errorf("block %s has paid the lock out, and %s says: %v", closed.answer.Hash, ops[0], answer)
		}
	}
	if answer := c.ask(winner, "payment", unlock); answer["block"] != closed.answer.Hash.String() {
		c.t.Errorf("block %s has paid the lock out, and the wallet says: %v", closed.answer.Hash, answer)
	}
	if answer := c.ask(loser, ops[1], unlock); answer["error"] == nil {
		c.t.Errorf("the other party has the ZNN, and %s says: %v", ops[1], answer)
	}
	if answer := c.ask(loser, "payment", unlock); answer["block"] != nil || answer["error"] != nil {
		c.t.Errorf("the other party has the ZNN, and the wallet says: %v", answer)
	}
}

// story is the course of the swap, or its end.
func (c *laneAWorlds) story() string {
	return strings.Join(c.course[max(0, len(c.course)-300):], "\n")
}

func (c *laneAWorlds) height(address types.Address) uint64 {
	c.t.Helper()
	store, release := c.chain.MomentumPool().GetFrontierMomentumStore()
	defer release()
	tip, err := store.GetAccountStore(address).Identifier()
	if err != nil {
		c.t.Fatal(err)
	}
	return tip.Height
}

// LANE_A_WORLDS gives the first seed and the number of swaps on each of the three chains, such as 1000:500. After a
// failure the log has the whole course of the swap.
func TestVaultLaneAWalletWorlds(t *testing.T) {
	if os.Getenv("LANE_A_WALLET") == "" {
		t.Skip("set LANE_A_WALLET")
	}
	first, count := uint64(1), uint64(10)
	if worlds := os.Getenv("LANE_A_WORLDS"); worlds != "" {
		if _, err := fmt.Sscanf(worlds, "%d:%d", &first, &count); err != nil {
			t.Fatal(err)
		}
	}
	for name, size := range map[string]byte{"alone": 0, "in_a_crowd": 25, "with_own_nodes": 0} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var crowd []*wallet.KeyPair
			for one := range size {
				crowd = append(crowd, NewDeterministicKeyPair(0x80+one))
			}
			chain := newOperatorsChain(t.Context(), t, 0, crowd...)
			c := &laneAWorlds{t: t, chain: chain, acts: make(chan laneAAct), counts: map[string]int{},
				homes: map[*operatorsNode]int{}}
			c.locker = newLaneAWallet(chain, 2*operatorsAmount*count, worldsQSR)
			c.recipient = newLaneAWallet(chain, 0, worldsQSR)
			for party, wallet := range map[string]*laneAWallet{"locker": c.locker, "recipient": c.recipient} {
				gate := &laneAGate{c, wallet, "the " + party, chain.operatorsNode}
				if name == "with_own_nodes" {
					gate.home = chain.join(party)
				}
				server := httptest.NewServer(gate)
				t.Cleanup(server.Close)
				wallet.restart("-rpc", server.URL, "-poll", "1ms", "-patience", "300ms")
			}
			for seed := first; seed < first+count; seed++ {
				began := time.Now()
				c.swap(seed)
				if t.Failed() {
					t.Fatalf("world %d:\n%s", seed, c.story())
				}
				if took := time.Since(began); took > 20*time.Second {
					t.Logf("world %d took %v:\n%s", seed, took, c.story())
				}
			}
			t.Logf("%d worlds: %v", count, c.counts)
		})
	}
}
