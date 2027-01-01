// Command lane-a-wallet is the Zenon wallet of one party in a Lane A swap. It
// answers the requests of ZenonWallet in lane_a/swap.py over the JSON-RPC of
// the party's own node, one JSON object per line, and signs with the first
// account of a Zenon key file. Its first line names that account. It is built
// inside go-zenon-v1.
//
// Each block goes to disk before it goes to the node. A request that comes
// again, also after a crash, finds the blocks that it has led to and waits for
// the one that stands. The wallet signs another only when no chain could hold
// both, or when the contract would not close a lock yet.
//
// An answer has the field "error" if the contract refuses, or the node twice,
// and "unavailable" if only time can tell.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zenon-network/go-zenon/internal/common"
	"github.com/zenon-network/go-zenon/internal/crypto"
	"github.com/zenon-network/go-zenon/internal/nom"
	"github.com/zenon-network/go-zenon/internal/pow"
	"github.com/zenon-network/go-zenon/internal/types"
	"github.com/zenon-network/go-zenon/internal/vm/contracts/ptlc"
	"github.com/zenon-network/go-zenon/internal/vm/vmerr"
	"github.com/zenon-network/go-zenon/internal/wallet"
)

const (
	mainnet      uint64 = 1
	maxRequest          = 16 << 10
	maxResponse         = 4 << 20
	maxBlocks           = 1024
	maxCalls            = 16 // how many of the contract's blocks to ask for at a time
	amountDigits        = 77
	nodeTimeout         = 15 * time.Second
	stopSeconds         = 5       // how long the last wallet may take to stop
	maxWait             = 5       // how many Momentums may leave a block out, although the first one usually takes it
	maxBelow            = 16      // how many blocks to look at below those of a job, as they may be pending too
	stretch      uint64 = 1 << 12 // how many nonces a processor tries before it looks up
	dynamic      uint64 = 2       // the version of the first Momentums that set prices for plasma
)

// later is an error that waiting can cure.
type later struct{ reason string }

func (l later) Error() string { return l.reason }

// refusal is the node's own reason for not doing something.
type refusal struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (r *refusal) Error() string { return r.Message }

// tooCheap tells whether the node refuses a block only for what it offers. Others have then raised the price since the
// wallet asked for it, or taken back what they had fused for the account. That need not last, and the next block asks
// for the price anew.
func tooCheap(err error) bool {
	refused := new(refusal)
	return errors.As(err, &refused) && slices.Contains([]string{pow.ErrBlockPriceTooSmall.Error(),
		vmerr.ErrNotEnoughPlasma.Error(), vmerr.ErrNotEnoughTotalPlasma.Error()}, refused.Message)
}

var errRefused = errors.New("the contract refused the call")

// node is the party's own Zenon node.
type node struct {
	url    string
	client http.Client
}

// ask calls a method. After any error but a refusal the call may still have
// taken effect.
func (n *node) ask(result any, method string, params ...any) error {
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return err
	}
	response, err := n.client.Post(n.url, "application/json", bytes.NewReader(body))
	if err != nil {
		return later{"the Zenon node does not answer"}
	}
	defer response.Body.Close()
	var answer struct {
		Result json.RawMessage `json:"result"`
		Error  *refusal        `json:"error"`
	}
	if response.StatusCode != http.StatusOK ||
		json.NewDecoder(io.LimitReader(response.Body, maxResponse)).Decode(&answer) != nil {
		return later{fmt.Sprintf("the Zenon node gave no answer to %s", method)}
	}
	if answer.Error != nil {
		return answer.Error
	}
	if err := json.Unmarshal(answer.Result, result); err != nil {
		return later{fmt.Sprintf("the Zenon node gave an invalid answer to %s", method)}
	}
	return nil
}

// read calls a method that changes nothing, so it can always be tried again.
func (n *node) read(result any, method string, params ...any) error {
	err := n.ask(result, method, params...)
	if refused := new(refusal); errors.As(err, &refused) {
		return later{fmt.Sprintf("the Zenon node refused %s: %s", method, refused.Message)}
	}
	return err
}

type momentum struct {
	Version   uint64     `json:"version"`
	Chain     uint64     `json:"chainIdentifier"`
	Hash      types.Hash `json:"hash"`
	Height    uint64     `json:"height"`
	Timestamp int64      `json:"timestamp"`
	// What the next Momentum asks for a thousand units of base plasma, in fused plasma or in work.
	FusionPrice uint64 `json:"nextFusionPrice"`
	WorkPrice   uint64 `json:"nextWorkPrice"`
}

// remote is what the node knows about an account's block. Without a
// confirmation no Momentum holds it yet. The counterpart of a call is the
// contract's answer, whose payments are its descendants.
type remote struct {
	Hash         types.Hash       `json:"hash"`
	Height       uint64           `json:"height"`
	Previous     types.Hash       `json:"previousHash"`
	Acknowledged types.HashHeight `json:"momentumAcknowledged"`
	BasePlasma   uint64           `json:"basePlasma"`
	Plasma       uint64           `json:"usedPlasma"`
	Fused        uint64           `json:"fusedPlasma"`
	To           types.Address    `json:"toAddress"`
	Data         []byte           `json:"data"`
	Confirmation *struct {
		Height uint64 `json:"momentumHeight"`
	} `json:"confirmationDetail"`
	Counterpart *remote  `json:"pairedAccountBlock"`
	Payments    []remote `json:"descendantBlocks"`
}

// job is something that the wallet does once. Its name is that of the file
// with its blocks. The draft says what a new block does, and without one the
// wallet signs none.
type job struct {
	name  string
	draft *nom.AccountBlock
	// payments is what the contract pays out if it accepts the call. It pays
	// back what came with a call that it refuses.
	payments int
	// again allows another block after a refusal.
	again bool
	// depth is how many Momentums have to confirm that none of the blocks can appear any more.
	depth uint64
}

// settled tells whether Momentums hold all that a block leads to.
func (j job) settled(block *remote) (bool, error) {
	if j.draft != nil && j.draft.BlockType == nom.BlockTypeUserReceive {
		return block.Confirmation != nil, nil
	}
	switch answer := block.Counterpart; {
	case block.Confirmation == nil || answer == nil || answer.Confirmation == nil:
		return false, nil
	case len(answer.Payments) != j.payments:
		return true, errRefused
	}
	return true, nil
}

// account is the party's account on the chain that its node follows.
type account struct {
	node  node
	key   *wallet.KeyPair
	chain uint64
	state string
	// How often to look, and how long one request may wait for Momentums, or work.
	poll, patience time.Duration
	// owners are the accounts of this party that can fuse QSR for this one.
	owners []types.Address
	// waiting has the height at which the wallet first saw a block of its own pending, after it gave the node the block.
	waiting map[types.Hash]uint64
	effort  effort
}

// effort is how many nonces the wallet has tried for the block after another one, and the best of them.
type effort struct {
	previous types.Hash
	tried    uint64
	best     uint64
	nonce    nom.Nonce
}

func (p *account) frontier() (momentum, error) {
	var frontier momentum
	if err := p.node.read(&frontier, "ledger.getFrontierMomentum"); err != nil {
		return frontier, err
	}
	if frontier.Chain != p.chain {
		return frontier, fmt.Errorf("the Zenon node follows chain %d", frontier.Chain)
	}
	return frontier, nil
}

// dropped tells whether a Momentum is not on the node's chain.
func (p *account) dropped(id types.HashHeight) (bool, error) {
	var known *momentum
	err := p.node.read(&known, "ledger.getMomentumByHash", id.Hash)
	return known == nil, err
}

// place is where the account's next block goes.
type place struct {
	// before are the account's blocks up to there, each on top of the one
	// before it. The last ones can still wait for a Momentum.
	before []remote
	after  types.HashHeight
	// stuck is a block that sits in the place for nothing: the chain has
	// dropped the Momentum that it acknowledges, or the network does not know
	// the block. The node keeps it, and includes no later block of the
	// account, until another block outbids it.
	stuck *remote
}

var (
	errMoved = later{"the account's chain has just changed"}
	errBelow = later{"a block of this wallet could still appear, and the one below it is missing"}
)

// kinds are what the names of the files with a job's blocks begin with.
var kinds = []string{"lock", "unlock", "reclaim", "receive"}

// nextPlace takes one look at the account's blocks up to the last one, from
// some below a height on, or below the last one if that is lower.
func (p *account) nextPlace(from uint64) (at place, err error) {
	from -= min(from-1, maxBelow)
	var page struct {
		List   []remote `json:"list"`
		Height uint64   `json:"count"`
	}
	if err := p.node.read(&page, "ledger.getAccountBlocksByHeight", p.key.Address, from, maxBlocks); err != nil {
		return at, err
	}
	if 0 < page.Height && page.Height < from {
		return p.nextPlace(page.Height)
	}
	for i, block := range page.List {
		if block.Height != from+uint64(i) || i > 0 && block.Previous != page.List[i-1].Hash {
			return at, errMoved
		}
		if block.Confirmation == nil {
			if gone, err := p.dropped(block.Acknowledged); err != nil {
				return at, err
			} else if gone {
				at.after, at.stuck = types.HashHeight{Hash: block.Previous, Height: block.Height - 1}, &page.List[i]
				break
			}
		}
		at.before, at.after = page.List[:i+1], types.HashHeight{Hash: block.Hash, Height: block.Height}
	}
	return at, nil
}

// unheard tells, once every few Momentums, that all of them have left out one
// of the wallet's blocks. A node sends a block to its peers when it gets it, and
// before v0.1.0-rc2 never again. If it had none then, the network hears of the
// account only through another block in the place of its first pending one, which
// unheard gives.
func (p *account) unheard(before []remote, block *remote, height uint64) (at place, unheard bool) {
	if block.Confirmation != nil {
		return at, false
	}
	since, known := p.waiting[block.Hash]
	if !known {
		p.waiting[block.Hash], since = height, height
	}
	if height < since+maxWait {
		return at, false
	}
	first := firstPending(before)
	at.before, at.stuck = before[:first], &before[first]
	at.after = types.HashHeight{Hash: at.stuck.Previous, Height: at.stuck.Height - 1}
	return at, true
}

// firstPending is the index of the first block without a Momentum, or -1.
func firstPending(blocks []remote) int {
	return slices.IndexFunc(blocks, func(block remote) bool { return block.Confirmation == nil })
}

// confirmed is a block that a Momentum holds, or nil.
func (p *account) confirmed(hash types.Hash) (*remote, error) {
	var held *remote
	err := p.node.read(&held, "ledger.getAccountBlockByHash", hash)
	return held, err
}

// carryOut sees one of the job's blocks through, up to the contract's answer.
// It sends another one only if the node refuses the first. If none stands or
// can still appear, and there is no draft for another, it returns nil.
func (p *account) carryOut(work job) (*remote, error) {
	blocks, err := p.kept(work.name)
	if err != nil {
		return nil, err
	}
	var awaited types.Hash
	// A node that is stopping, or changing to another chain, refuses what it would take a moment later. So a refusal is
	// final only if the node refuses again on a longer chain.
	var refusedAt uint64
	final := func(height uint64) bool {
		if refusedAt == 0 {
			refusedAt = height
		}
		return height > refusedAt
	}
	for end := time.Now().Add(p.patience); time.Now().Before(end); time.Sleep(p.poll) {
		frontier, err := p.frontier()
		if err != nil {
			return nil, err
		}
		from := uint64(math.MaxInt64)
		for _, block := range blocks {
			from = min(from, block.Height)
		}
		if n := len(blocks); n > 0 && frontier.Height < blocks[n-1].MomentumAcknowledged.Height {
			continue // The node still lacks Momentums that this wallet has seen, and maybe those with its blocks.
		}
		at, err := p.nextPlace(from)
		if err == errMoved {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, block := range at.before {
			own := slices.IndexFunc(blocks, func(own *nom.AccountBlock) bool { return own.Hash == block.Hash })
			if own < 0 {
				continue
			}
			switch done, err := work.settled(&block); {
			case !done:
				awaited = block.Hash
				if first, unheard := p.unheard(at.before, &block, frontier.Height); unheard {
					// Whatever becomes of the new block, this one can still be the one that the chain holds.
					_, err := p.issue(work.name, blocks, blocks[own], first, frontier)
					if !errors.As(err, new(later)) && !tooCheap(err) {
						delete(p.waiting, block.Hash) // Otherwise the next request goes on with it at once.
					}
					if err != nil {
						return nil, later{"a block that the network has left out keeps its place: " + err.Error()}
					}
					return nil, later{"another block takes the place of one that the network has left out"}
				}
			case err == nil || !work.again || awaited == block.Hash:
				return &block, err
			}
		}
		if awaited != types.ZeroHash {
			continue
		}
		// Nothing is on its way, unless a new Momentum took it out of the node's pool during that look.
		switch now, err := p.frontier(); {
		case err != nil:
			return nil, err
		case now != frontier:
			continue
		}
		var refused bool
		var cheap *nom.AccountBlock
		if awaited, refused, cheap, err = p.sendAgain(blocks, at.after); err != nil {
			return nil, err
		}
		if awaited != types.ZeroHash || refused && !final(frontier.Height) {
			continue
		}
		draft := work.draft
		if draft == nil {
			// One that has become too cheap could still appear once the price falls, which can take for ever.
			draft = cheap
		}
		if draft == nil {
			none := p.surelyNone(blocks, at, frontier.Height, work.depth)
			if none == errBelow {
				if restored, err := p.restore(at, frontier); err != nil {
					return nil, err
				} else if restored {
					continue
				}
			}
			return nil, none
		}
		// The account's chain up to the new block has none of the earlier ones in it, except those that the contract
		// refused. They are older than the new block, so no chain can hold one of them after it either.
		blocks, err = p.issue(work.name, blocks, draft, at, frontier)
		if tooCheap(err) || errors.As(err, new(*refusal)) && !final(frontier.Height) {
			continue
		}
		if err != nil {
			return nil, err
		}
		awaited = blocks[len(blocks)-1].Hash
	}
	return nil, later{"the Zenon chain does not hold the block yet"}
}

// issue signs a job's next block and writes it down before the node gets it.
func (p *account) issue(
	name string, blocks []*nom.AccountBlock, draft *nom.AccountBlock, at place, frontier momentum,
) ([]*nom.AccountBlock, error) {
	block, err := p.sign(draft, at, frontier)
	if err != nil {
		return nil, err
	}
	blocks = append(blocks, block)
	if err := p.keep(name, blocks); err != nil {
		return nil, err
	}
	return blocks, p.publish(block)
}

// sendAgain gives the node a block that has never reached it, or that it has
// lost, if the block's place is still free. It returns the block's hash, or
// zero if the node takes none, and then whether it has refused one for what it
// does, and the last one that it has refused for what it offers.
func (p *account) sendAgain(
	blocks []*nom.AccountBlock, after types.HashHeight,
) (taken types.Hash, refused bool, cheap *nom.AccountBlock, err error) {
	for _, block := range slices.Backward(blocks) {
		if block.Height != after.Height+1 || block.PreviousHash != after.Hash {
			continue
		}
		err := p.publish(block)
		if err == nil {
			return block.Hash, false, nil, nil
		}
		if errors.As(err, new(later)) {
			return types.ZeroHash, false, nil, err
		}
		if !tooCheap(err) {
			refused = true
		} else if cheap == nil {
			cheap = block
		}
	}
	return types.ZeroHash, refused, cheap, nil
}

// restore gives the node the block that goes on top of the account's chain now,
// whatever the wallet has signed it for. The chain can have lost that block, and
// then no other one above it can appear or be ruled out. If it has become too
// cheap, another one takes its place. restore tells whether that has changed the
// account's chain, or can once the wallet looks again.
func (p *account) restore(at place, frontier momentum) (bool, error) {
	files, err := os.ReadDir(p.state)
	if err != nil {
		return false, err
	}
	for _, file := range files {
		if kind, _, _ := strings.Cut(file.Name(), "-"); !slices.Contains(kinds, kind) || filepath.Ext(file.Name()) != "" {
			continue
		}
		blocks, err := p.kept(file.Name())
		if err != nil {
			return false, err
		}
		taken, _, cheap, err := p.sendAgain(blocks, at.after)
		if err != nil || taken != types.ZeroHash {
			return err == nil, err
		}
		if cheap != nil {
			_, err := p.issue(file.Name(), blocks, cheap, at, frontier)
			if tooCheap(err) {
				err = nil
			}
			return err == nil, err
		}
	}
	return false, nil
}

// surelyNone is an error if one of the blocks could still appear, because the
// chain may get back the blocks below it, or the network may prefer it to one
// that is pending. The node has refused those whose place is free. A longer
// chain can also take away what rules a block out, unless that is deep enough.
func (p *account) surelyNone(blocks []*nom.AccountBlock, at place, height, depth uint64) error {
	taken, missing := at.after.Height+1, errBelow
	if first := firstPending(at.before); first >= 0 {
		taken, missing = at.before[first].Height-1, later{"a block of this wallet could still appear"}
	}
	for _, block := range blocks {
		if block.Height <= taken {
			continue
		}
		if gone, err := p.dropped(block.MomentumAcknowledged); err != nil {
			return err
		} else if !gone {
			return missing
		}
	}
	for _, block := range blocks {
		since := block.MomentumAcknowledged.Height
		for _, other := range at.before {
			if other.Confirmation != nil && other.Height <= block.Height {
				since = max(since, other.Confirmation.Height)
			}
		}
		if height+1 < since+depth {
			return later{"a longer chain could still bring back a block of this wallet"}
		}
	}
	return nil
}

func (p *account) publish(block *nom.AccountBlock) error {
	delete(p.waiting, block.Hash)
	var nothing any
	return p.node.ask(&nothing, "ledger.publishRawTransaction", block)
}

// price is what the node asks for one block of the account at the moment, and
// the plasma that the account has for it.
type price struct {
	Base       uint64 `json:"basePlasma"`
	Available  uint64 `json:"availablePlasma"`
	Fused      uint64 `json:"requiredFusedPlasma"`
	Difficulty uint64 `json:"requiredDifficulty"`
}

func (p *account) price(block *nom.AccountBlock) (asked price, err error) {
	err = p.node.read(&asked, "embedded.plasma.getRequiredPoWForAccountBlock", map[string]any{
		"address": p.key.Address, "blockType": block.BlockType, "toAddress": block.ToAddress, "data": block.Data,
	})
	return asked, err
}

// bid is what a block offers for its place, in fused plasma and in work. A full Momentum takes the blocks that offer
// the most for each unit of their base plasma, and after it the lowest price is higher. So a block that offers no more
// than that price can wait for ever. What a block uses of the account's plasma is free again once a Momentum holds the
// block, so there is nothing to save. Each one offers what this party has fused for the account, but for as much as one
// more block needs, if that leaves twice the lowest price. What others have fused counts only up to the lowest price,
// since they can take it back.
func (p *account) bid(asked price, at place, now momentum) (fused, difficulty uint64, err error) {
	sum, err := p.fused()
	if err != nil {
		return 0, 0, err
	}
	var held uint64
	for _, block := range at.before {
		if block.Confirmation == nil {
			held += block.Fused
		}
	}
	own := pow.FusionPlasmaForQsr(sum, now.Version >= dynamic)
	own -= min(own, held)
	offer := func(available uint64) uint64 {
		spare := min(own, available)
		return max(min(asked.Fused, available), min(spare, 2*asked.Fused), spare-min(spare, asked.Fused))
	}
	if at.stuck == nil {
		return offer(asked.Available), asked.Difficulty, nil
	}

	// The new block sets free what the stuck one and those after it hold, which the node does not count as available.
	var account struct {
		Plasma uint64 `json:"maxPlasma"`
	}
	if err := p.node.read(&account, "embedded.plasma.get", p.key.Address); err != nil {
		return 0, 0, err
	}
	fused = offer(account.Plasma - min(account.Plasma, held))
	perFused, perWork := now.FusionPrice, now.WorkPrice
	if now.Version < dynamic {
		perFused, perWork = pow.PriceScaleFactor, pow.PriceScaleFactor
	}
	// The network may only lack the stuck block, so the first one in its place adds next to nothing. If others outbid that
	// one too, each new one does twice the work of the last, and as much as an eighth of the lowest price more.
	worked, work := at.stuck.Plasma-min(at.stuck.Plasma, at.stuck.Fused), uint64(1)
	if worked > 0 {
		work = 2*worked + asked.Base*perWork/pow.PriceScaleFactor/8
	}
	// Each kind of plasma counts by the other one's price. The offer has to reach the lowest price and beat the stuck one.
	worth := func(fused, work uint64) *big.Int {
		return new(big.Int).Add(product(fused, perWork), product(work, perFused))
	}
	lowest := new(big.Int).Div(product(asked.Base, perFused, perWork), product(pow.PriceScaleFactor))
	stuck := worth(at.stuck.Fused, worked)
	stuck.Mul(stuck, product(asked.Base)).Div(stuck, product(max(1, at.stuck.BasePlasma)))
	for _, least := range []*big.Int{lowest, stuck} {
		if lacks := least.Sub(least, worth(fused, 0)); lacks.Sign() >= 0 {
			if lacks.Div(lacks, product(max(1, perFused))); !lacks.IsUint64() {
				return 0, 0, later{"a place in a Momentum costs too much"}
			}
			work = max(work, lacks.Uint64()+1)
		}
	}
	work = min(work, pow.MaxPoWPlasmaForAccountBlock(now.Version >= dynamic))
	fused = min(fused, pow.MaxPlasmaForAccountBlock(now.Version >= dynamic)-work)
	return fused, work * pow.PoWDifficultyPerPlasma, nil
}

func product(factors ...uint64) *big.Int {
	result := big.NewInt(1)
	for _, factor := range factors {
		result.Mul(result, new(big.Int).SetUint64(factor))
	}
	return result
}

// work finds the nonce for a block that the account lacks plasma for, on all
// processors but one. It takes no longer than p.patience, so that the program
// can do something else in between, and the next request goes on from there.
// The price can have changed by then. A nonce depends only on the account and
// its last block, so the best one so far can still be good enough.
func (p *account) work(block *nom.AccountBlock) (nom.Nonce, error) {
	if p.effort.previous != block.PreviousHash {
		p.effort = effort{previous: block.PreviousHash}
	}
	data := pow.GetDataHash(block.Address, block.PreviousHash)
	target := pow.GetTargetByDifficulty(block.Difficulty)
	var next atomic.Uint64
	next.Store(p.effort.tried)
	var best sync.Mutex
	// better notes a nonce if it beats the others, and tells whether one is good enough by now.
	better := func(value uint64, nonce nom.Nonce) bool {
		best.Lock()
		defer best.Unlock()
		if value > p.effort.best {
			p.effort.best, p.effort.nonce = value, nonce
		}
		return p.effort.best >= target
	}
	end := time.Now().Add(p.patience)
	var workers sync.WaitGroup
	for range max(1, runtime.GOMAXPROCS(0)-1) {
		workers.Go(func() {
			var highest uint64
			var nonce nom.Nonce
			for !better(highest, nonce) && time.Now().Before(end) {
				last := next.Add(stretch)
				for number := last - stretch; number < last && highest < target; number++ {
					var tried nom.Nonce
					binary.LittleEndian.PutUint64(tried.Data[:], number)
					digest := pow.GetPoWDigest(tried, data)
					if value := binary.LittleEndian.Uint64(digest[:8]); value > highest {
						highest, nonce = value, tried
					}
				}
			}
		})
	}
	workers.Wait()
	p.effort.tried = next.Load()
	if p.effort.best >= target {
		return p.effort.nonce, nil
	}
	return nom.Nonce{}, later{"the account lacks plasma, and the work in its place is not done yet"}
}

// sign completes a draft, or a copy of an earlier block, as the next block of
// the account. Work makes up for plasma that the account lacks.
func (p *account) sign(draft *nom.AccountBlock, at place, frontier momentum) (*nom.AccountBlock, error) {
	block := draft.Copy()
	block.Version, block.ChainIdentifier = 1, p.chain
	block.Address, block.PublicKey = p.key.Address, bytes.Clone(p.key.Public)
	block.Height, block.PreviousHash = at.after.Height+1, at.after.Hash
	block.MomentumAcknowledged = types.HashHeight{Hash: frontier.Hash, Height: frontier.Height}
	asked, err := p.price(block)
	if err != nil {
		return nil, err
	}
	if block.FusedPlasma, block.Difficulty, err = p.bid(asked, at, frontier); err != nil {
		return nil, err
	}
	block.Nonce = nom.Nonce{}
	if block.Difficulty > 0 {
		if block.Nonce, err = p.work(block); err != nil {
			return nil, err
		}
	}
	block.Hash = block.ComputeHash()
	signature, err := p.key.Sign(block.Hash[:])
	if err != nil {
		return nil, err
	}
	block.Signature = signature[:]
	return block, nil
}

func (p *account) kept(name string) ([]*nom.AccountBlock, error) {
	data, err := os.ReadFile(filepath.Join(p.state, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var blocks []*nom.AccountBlock
	return blocks, json.Unmarshal(data, &blocks)
}

// keep writes a job's blocks so that a crash leaves the old file or the new one.
func (p *account) keep(name string, blocks []*nom.AccountBlock) error {
	data, err := json.Marshal(blocks)
	if err != nil {
		return err
	}
	path := filepath.Join(p.state, name)
	file, err := os.OpenFile(path+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Rename(path+".new", path); err != nil {
		return err
	}
	directory, err := os.Open(p.state)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

// request is one line of a program.
type request struct {
	Op        string                   `json:"op"`
	PtlcID    types.Hash               `json:"ptlc_id"`
	Amount    string                   `json:"amount"`
	Token     types.ZenonTokenStandard `json:"token"`
	Recipient types.Address            `json:"recipient"`
	Point     string                   `json:"point"`
	Expiry    int64                    `json:"expiry"`
	Secret    string                   `json:"secret"`
	// Confirmations is how deep the chain has to hold what the wallet says about a lock that is not there.
	Confirmations uint64 `json:"confirmations"`
}

type answer map[string]any

func (p *account) answer(line []byte) answer {
	var asked request
	if err := json.Unmarshal(line, &asked); err != nil {
		return answer{"error": "invalid request"}
	}
	operations := map[string]func(request) (answer, error){
		"balance": p.balance, "plasma": p.plasma, "frontier": p.now, "observe": p.observe,
		"lock": p.lock, "find_lock": p.findLock, "unlock": p.unlock, "reclaim": p.reclaim,
		"payment": p.payment,
	}
	operation := operations[asked.Op]
	if operation == nil {
		return answer{"error": "unknown request"}
	}
	result, err := operation(asked)
	if errors.As(err, new(later)) {
		return answer{"unavailable": err.Error()}
	}
	if err != nil {
		return answer{"error": err.Error()}
	}
	return result
}

// balance is what the account holds of a token.
func (p *account) balance(asked request) (answer, error) {
	if _, err := p.frontier(); err != nil {
		return nil, err
	}
	var info struct {
		Balances map[string]struct {
			Balance string `json:"balance"`
		} `json:"balanceInfoMap"`
	}
	if err := p.node.read(&info, "ledger.getAccountInfoByAddress", p.key.Address); err != nil {
		return nil, err
	}
	amount := info.Balances[asked.Token.String()].Balance
	if amount == "" {
		amount = "0"
	}
	return answer{"amount": amount}, nil
}

// fused is the QSR that this party's own accounts have fused for this one.
func (p *account) fused() (sum common.Uint256, err error) {
	for _, owner := range p.owners {
		for page, full := uint32(0), true; full; page++ {
			var fusions struct {
				List []struct {
					Amount      string        `json:"qsrAmount"`
					Beneficiary types.Address `json:"beneficiary"`
				} `json:"list"`
			}
			if err := p.node.read(&fusions, "embedded.plasma.getEntriesByAddress", owner, page, maxBlocks); err != nil {
				return sum, err
			}
			for _, fusion := range fusions.List {
				if fusion.Beneficiary != p.key.Address {
					continue
				}
				amount, err := common.ParseDecimal(fusion.Amount, 0)
				if err != nil {
					return sum, err
				}
				sum, _ = sum.Add(amount)
			}
			full = len(fusions.List) == maxBlocks
		}
	}
	return sum, nil
}

// plasma is what the account can use now, and what a call that opens a lock
// costs of it. Anyone can fuse QSR for the account, and take it back just when
// it is needed, so only this party's own QSR counts.
func (p *account) plasma(request) (answer, error) {
	if _, err := p.frontier(); err != nil {
		return nil, err
	}
	fused, err := p.fused()
	if err != nil {
		return nil, err
	}
	unlock, err := call(types.ZnnTokenStandard, common.ZeroUint256(), "Unlock", types.ZeroHash, make([]byte, 64))
	if err != nil {
		return nil, err
	}
	asked, err := p.price(unlock)
	return answer{"available": min(asked.Available, pow.FusionPlasmaForQsr(fused, true)), "unlock": asked.Fused}, err
}

func (p *account) now(request) (answer, error) {
	frontier, err := p.frontier()
	return answer{"chain_id": frontier.Chain, "momentum_hash": frontier.Hash, "height": frontier.Height,
		"timestamp": frontier.Timestamp}, err
}

// observe gives a lock and the frontier from one view of the chain. The node
// answers one question at a time, so the frontier has to be the same before
// and after the others. If the chain has gone on and come back meanwhile, the
// lock can come from a Momentum that is no more.
func (p *account) observe(asked request) (answer, error) {
	for end := time.Now().Add(p.patience); time.Now().Before(end); {
		before, err := p.now(asked)
		if err != nil {
			return nil, err
		}
		lock, err := p.entry(asked.PtlcID)
		if err != nil {
			return nil, err
		}
		after, err := p.now(asked)
		if err != nil {
			return nil, err
		}
		if before["momentum_hash"] != after["momentum_hash"] {
			continue
		}
		if made, open := lock["lock_height"]; open && made.(uint64) > after["height"].(uint64) {
			continue
		}
		after["ptlc_id"] = asked.PtlcID
		for name, value := range lock {
			after[name] = value
		}
		return after, nil
	}
	return nil, later{"the Zenon chain moves too fast for one view of it"}
}

// entry is what the contract holds for a lock, or nil, with the Momentum whose
// block created it. The node also counts the contract's pending blocks, which
// say nothing about the frontier yet.
func (p *account) entry(id types.Hash) (answer, error) {
	var raw json.RawMessage
	err := p.node.ask(&raw, "embedded.ptlc.getById", id)
	if refused := new(refusal); errors.As(err, &refused) {
		if refused.Message == vmerr.ErrDataNonExistent.Error() {
			return nil, p.noneWaits(id)
		}
		return nil, later{"the Zenon node refused to show the lock: " + refused.Message}
	}
	if err != nil {
		return nil, err
	}
	var entry struct {
		Amount      string                   `json:"amount"`
		Token       types.ZenonTokenStandard `json:"tokenStandard"`
		Expiry      int64                    `json:"expirationTime"`
		PointType   uint8                    `json:"pointType"`
		Point       []byte                   `json:"pointLock"`
		Destination types.Address            `json:"destination"`
	}
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, later{"the Zenon node gave an invalid lock"}
	}
	created, err := p.confirmed(id)
	if err != nil {
		return nil, err
	}
	if created == nil || created.Counterpart == nil || created.Counterpart.Confirmation == nil {
		return nil, later{"the Zenon node does not hold the block that created the lock"}
	}
	digest := sha256.Sum256(raw)
	return answer{
		"expiry": entry.Expiry, "lock_height": created.Counterpart.Confirmation.Height,
		"lock_sha256": hex.EncodeToString(digest[:]), "amount": entry.Amount, "token": entry.Token,
		"recipient": entry.Destination, "point_type": entry.PointType, "point": hex.EncodeToString(entry.Point),
	}, nil
}

// noneWaits is an error if the contract has an answer to a call about the lock
// that no Momentum holds yet.
func (p *account) noneWaits(id types.Hash) error {
	var pending struct {
		List []remote `json:"list"`
	}
	err := p.node.read(&pending, "ledger.getUnconfirmedBlocksByAddress", types.PtlcContract, 0, maxBlocks)
	if err != nil {
		return err
	}
	for _, block := range pending.List {
		if block.Counterpart == nil || concerns(block.Counterpart.Data, id) {
			return later{"no Momentum holds the block yet that closes the lock"}
		}
	}
	return nil
}

// call is a call to the PTLC contract that still lacks its place on the chain.
func call(
	token types.ZenonTokenStandard, amount common.Uint256, method string, args ...any,
) (*nom.AccountBlock, error) {
	data, err := ptlc.ABI().PackMethod(method, args...)
	return &nom.AccountBlock{BlockType: nom.BlockTypeUserSend, ToAddress: types.PtlcContract, TokenStandard: token,
		Amount: amount, Data: data}, err
}

// execute carries out a call that makes a lock, and adds to the account what
// the contract pays back if it refuses the lock. A failure to collect that is
// no refusal.
func (p *account) execute(work job) (*remote, error) {
	held, refused := p.carryOut(work)
	if held == nil {
		return nil, refused
	}
	for _, payment := range held.Counterpart.Payments {
		if _, err := p.receive(payment.Hash); err != nil {
			return nil, later{err.Error()}
		}
	}
	return held, refused
}

// lockJob makes at most one lock for a point, whatever becomes of it.
func lockJob(point []byte, draft *nom.AccountBlock) job {
	return job{name: "lock-" + hex.EncodeToString(point), draft: draft}
}

func (p *account) lock(asked request) (answer, error) {
	point, err := scalarBytes(asked.Point)
	if err != nil {
		return nil, err
	}
	amount, err := common.ParseDecimal(asked.Amount, amountDigits)
	if err != nil {
		return nil, err
	}
	draft, err := call(asked.Token, amount, "Create", asked.Expiry, ptlc.PointTypeBIP340, point, asked.Recipient)
	if err != nil {
		return nil, err
	}
	work := lockJob(point, draft)
	blocks, err := p.kept(work.name)
	if err != nil {
		return nil, err
	}
	for _, block := range blocks {
		if !bytes.Equal(block.Data, draft.Data) || block.Amount != amount || block.TokenStandard != asked.Token {
			return nil, errors.New("the wallet has made another lock for this point")
		}
	}
	held, err := p.execute(work)
	if err != nil {
		return nil, err
	}
	return answer{"ptlc_id": held.Hash}, nil
}

// findLock is the lock that this wallet made for a point. If the wallet signed
// one before a crash, the lock could still appear, so findLock sees it through.
// It says that there is none only once that is as deep in the chain as asked.
func (p *account) findLock(asked request) (answer, error) {
	point, err := scalarBytes(asked.Point)
	if err != nil {
		return nil, err
	}
	work := lockJob(point, nil)
	work.depth = asked.Confirmations
	held, err := p.execute(work)
	switch {
	case errors.Is(err, errRefused):
		// On a longer chain the contract could answer the same call at another time.
		if frontier, err := p.frontier(); err != nil {
			return nil, err
		} else if frontier.Height+1 < held.Counterpart.Confirmation.Height+work.depth {
			return nil, later{"a longer chain could still bring the lock that the contract has refused"}
		}
		return answer{"ptlc_id": nil}, nil
	case err == nil && held == nil:
		return answer{"ptlc_id": nil}, nil
	case err != nil:
		return nil, err
	}
	return answer{"ptlc_id": held.Hash}, nil
}

func (p *account) unlock(asked request) (answer, error) {
	secret, err := scalarBytes(asked.Secret)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	var aux [32]byte
	if _, err := rand.Read(aux[:]); err != nil {
		return nil, err
	}
	message := ptlc.UnlockMessageHash(p.chain, ptlc.PointTypeBIP340, asked.PtlcID, p.key.Address)
	witness, err := crypto.SignBIP340(secret, message[:], aux[:])
	if err != nil {
		return nil, err
	}
	return p.closeLock("Unlock", asked.PtlcID, asked.PtlcID, witness[:])
}

func (p *account) reclaim(asked request) (answer, error) {
	return p.closeLock("Reclaim", asked.PtlcID, asked.PtlcID)
}

// closeLock has the contract pay out a lock to this account, unless it has done
// so already, and adds the payment to the account.
func (p *account) closeLock(method string, id types.Hash, args ...any) (answer, error) {
	draft, err := call(types.ZnnTokenStandard, common.ZeroUint256(), method, args...)
	if err != nil {
		return nil, err
	}
	work := job{name: strings.ToLower(method) + "-" + id.String(), draft: draft, payments: 1, again: true}
	closed, err := p.closing(id)
	var refused error
	if err == nil && closed == nil {
		if _, refused = p.carryOut(work); refused != nil && !errors.Is(refused, errRefused) {
			return nil, refused
		}
		// The contract also refuses if somebody else's call came first.
		closed, err = p.closing(id)
	}
	switch {
	case err != nil:
		return nil, err
	case closed == nil && refused != nil:
		return nil, refused
	case closed == nil:
		return nil, errMoved
	}
	if _, err := p.receive(closed.Payments[0].Hash); err != nil {
		return nil, later{err.Error()}
	}
	return answer{"block": closed.Hash}, nil
}

// payment is the contract's block that has paid out a lock to this account, if
// there is one. It only looks, for a program that does not know after a restart
// whether it has opened the lock.
func (p *account) payment(asked request) (answer, error) {
	closed, err := p.closing(asked.PtlcID)
	if err != nil || closed == nil {
		return answer{"block": nil}, err
	}
	return answer{"block": closed.Hash}, nil
}

// closing is the contract's block that paid out a lock to this account, or nil.
// Anyone who knows the secret can have the contract pay the recipient, so the
// call need not be this wallet's. After a reorganization another block can have
// made the payment.
func (p *account) closing(id types.Hash) (*remote, error) {
	created, err := p.confirmed(id)
	if err != nil || created == nil || created.Counterpart == nil {
		return nil, err
	}
	for from := created.Counterpart.Height + 1; ; from += maxCalls {
		var page struct {
			List []remote `json:"list"`
		}
		err := p.node.read(&page, "ledger.getAccountBlocksByHeight", types.PtlcContract, from, maxCalls)
		if err != nil {
			return nil, err
		}
		for _, block := range page.List {
			if block.Confirmation != nil && block.Counterpart != nil && concerns(block.Counterpart.Data, id) &&
				len(block.Payments) == 1 && block.Payments[0].To == p.key.Address {
				return &block, nil
			}
		}
		if len(page.List) < maxCalls {
			return nil, nil
		}
	}
}

// concerns tells whether a call to the contract is about a lock. All calls that
// close one name it first, after the method.
func concerns(data []byte, id types.Hash) bool {
	return len(data) >= 4+len(id) && bytes.Equal(data[4:4+len(id)], id[:])
}

// receive adds a payment to the account, unless another wallet with the same
// key has done so.
func (p *account) receive(payment types.Hash) (types.Hash, error) {
	sent, err := p.confirmed(payment)
	if err != nil {
		return types.ZeroHash, err
	}
	switch {
	case sent == nil:
		return types.ZeroHash, later{"no Momentum holds the payment yet"}
	case sent.To != p.key.Address:
		return types.ZeroHash, errors.New("the payment is for another account")
	case sent.Counterpart != nil:
		return sent.Counterpart.Hash, nil
	}
	held, err := p.carryOut(job{name: "receive-" + payment.String(),
		draft: &nom.AccountBlock{BlockType: nom.BlockTypeUserReceive, FromBlockHash: payment}})
	if err != nil {
		return types.ZeroHash, err
	}
	return held.Hash, nil
}

func scalarBytes(text string) ([]byte, error) {
	value, err := hex.DecodeString(text)
	if err != nil || len(value) != 32 {
		return nil, errors.New("expected 32 bytes in hexadecimal")
	}
	return value, nil
}

// serve introduces the account and answers until the program closes its end.
// The wallet then stops at once: what is on its way is on disk.
func (p *account) serve(in io.Reader, out io.Writer) error {
	answers := json.NewEncoder(out)
	if err := answers.Encode(answer{"chain_id": p.chain, "address": p.key.Address}); err != nil {
		return err
	}
	requests := make(chan []byte)
	go func() {
		lines := bufio.NewScanner(in)
		lines.Buffer(nil, maxRequest)
		for lines.Scan() {
			requests <- bytes.Clone(lines.Bytes())
		}
		os.Exit(0)
	}()
	for line := range requests {
		if err := answers.Encode(p.answer(line)); err != nil {
			return err
		}
	}
	return nil
}

func run() error {
	url := flag.String("rpc", "http://127.0.0.1:35997", "the JSON-RPC of the party's own node")
	chain := flag.Uint64("chain", 0, "the chain identifier that the node has to follow")
	keyFile := flag.String("keyfile", "", "the Zenon key file")
	passwordFile := flag.String("password-file", "", "a file with the key file's password")
	state := flag.String("state", "", "a private directory for the blocks that the wallet signs")
	create := flag.Bool("create", false, "make the key file, print its address and stop")
	payment := flag.String("receive", "", "add the payment with this hash to the account, however long that takes, and stop")
	lock := flag.String("reclaim", "", "take the ZNN of the expired lock with this ID back, and stop")
	poll := flag.Duration("poll", time.Second, "how often to look at the node")
	patience := flag.Duration("patience", time.Minute, "how long a request may wait for Momentums, or work")
	owner := flag.String("plasma-owner", "", "another address of this party, which has fused QSR for the account")
	flag.Parse()

	password, err := os.ReadFile(*passwordFile)
	if err != nil {
		return err
	}
	secret := strings.TrimRight(string(password), "\r\n")
	if *create {
		return createKey(*keyFile, secret)
	}
	if *chain == 0 || *chain == mainnet {
		return errors.New("name a test network with -chain: this prototype does not sign for Zenon's mainnet")
	}
	key, err := openKey(*keyFile, secret)
	if err != nil {
		return err
	}
	defer key.Zeroize()

	// Two wallets with one key would take each other's place on the chain, also with a directory each.
	owned, err := os.Open(*keyFile)
	if err != nil {
		return err
	}
	defer owned.Close()
	for end := time.Now().Add(stopSeconds * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if err := syscall.Flock(int(owned.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			break
		}
		if time.Now().After(end) {
			return fmt.Errorf("another wallet uses %s", *keyFile)
		}
	}
	owners := []types.Address{key.Address}
	if *owner != "" {
		address, err := types.ParseAddress(*owner)
		if err != nil {
			return err
		}
		owners = append(owners, address)
	}
	p := &account{node{*url, http.Client{Timeout: nodeTimeout}}, key, *chain, *state, *poll, *patience, owners,
		map[types.Hash]uint64{}, effort{}}
	if *payment != "" {
		hash, err := types.ParseHash(*payment)
		if err != nil {
			return err
		}
		return p.await(func() (types.Hash, error) { return p.receive(hash) })
	}
	if *lock != "" {
		id, err := types.ParseHash(*lock)
		if err != nil {
			return err
		}
		return p.await(func() (types.Hash, error) {
			closed, err := p.reclaim(request{PtlcID: id})
			if err != nil {
				return types.ZeroHash, err
			}
			return closed["block"].(types.Hash), nil
		})
	}
	return p.serve(os.Stdin, os.Stdout)
}

// await receives a payment, however long that takes, and says what it waits
// for. It prints the block that added the payment to the account.
func (p *account) await(step func() (types.Hash, error)) error {
	for reason := ""; ; time.Sleep(p.poll) {
		block, err := step()
		if err == nil {
			fmt.Println(block)
		}
		if !errors.As(err, new(later)) {
			return err
		}
		if reason != err.Error() {
			reason = err.Error()
			fmt.Fprintln(os.Stderr, "lane-a-wallet: waiting:", reason)
		}
	}
}

func createKey(path, password string) error {
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s is in the way", path)
	}
	keys, err := wallet.NewRandomKeyStore()
	if err != nil {
		return err
	}
	defer keys.Zeroize()
	file, err := keys.Encrypt(password)
	if err != nil {
		return err
	}
	if err := file.Write(path); err != nil {
		return err
	}
	fmt.Println(keys.BaseAddress)
	return nil
}

func openKey(path, password string) (*wallet.KeyPair, error) {
	file, err := wallet.ReadKeyFile(path)
	if err != nil {
		return nil, err
	}
	keys, err := file.Decrypt(password)
	if err != nil {
		return nil, err
	}
	defer keys.Zeroize()
	return keys.DeriveForIndexPath(0)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "lane-a-wallet:", err)
		os.Exit(1)
	}
}
