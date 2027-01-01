package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zenon-network/go-zenon/internal/common"
	"github.com/zenon-network/go-zenon/internal/nom"
	"github.com/zenon-network/go-zenon/internal/pow"
	"github.com/zenon-network/go-zenon/internal/types"
	"github.com/zenon-network/go-zenon/internal/vm/contracts/ptlc"
	"github.com/zenon-network/go-zenon/internal/vm/vmerr"
	"github.com/zenon-network/go-zenon/internal/wallet"
)

// These tests give the wallet the answers of a node that only they can make: a chain that moves between two of them,
// a block that the network has left out, or any price. The tests of the node's own package run it on a real chain.

const testChain = 1777

// name is a hash that a test can tell from others.
func name(of string, number uint64) (hash types.Hash) {
	copy(hash[:], of)
	hash[30], hash[31] = byte(number>>8), byte(number)
	return hash
}

// fake is a node with one account's blocks and what a test has it say about others.
type fake struct {
	height uint64 // of the last Momentum
	pace   uint64 // how many Momentums come before each look at the last one
	blocks []remote
	gone   map[types.Hash]bool // Momentums that the chain has dropped
	known  map[types.Hash]*remote
	calls  []remote // the blocks of the contract
	closed bool     // whether the contract has no lock any more, also after pending blocks
	prices momentum
	asked  price
	plasma uint64 // of the whole account
	fusion []map[string]any
	// refuses is what the node says to the next blocks, and given are the ones that it got, with the height at the time.
	refuses []error
	given   []*nom.AccountBlock
	givenAt []uint64
	// With holds a Momentum comes whenever a block waits for one, with the contract's answer to it.
	holds bool
}

func (f *fake) answer(method string, params []json.RawMessage) (any, error) {
	parameter := func(index int, value any) {
		if err := json.Unmarshal(params[index], value); err != nil {
			panic(err)
		}
	}
	switch method {
	case "ledger.getFrontierMomentum":
		f.height += f.pace
		if last := len(f.blocks) - 1; f.holds && last >= 0 && f.blocks[last].Confirmation == nil {
			f.height++
			confirm(&f.blocks[last], f.height)
			f.blocks[last].Counterpart = &remote{}
			confirm(f.blocks[last].Counterpart, f.height)
		}
		last := f.prices
		last.Chain, last.Hash, last.Height = testChain, name("momentum", f.height), f.height
		return last, nil
	case "ledger.getMomentumByHash":
		var hash types.Hash
		if parameter(0, &hash); f.gone[hash] {
			return nil, nil
		}
		return momentum{Hash: hash}, nil
	case "ledger.getAccountBlocksByHeight":
		var address types.Address
		var from, count uint64
		parameter(0, &address)
		parameter(1, &from)
		parameter(2, &count)
		blocks := f.blocks
		if address == types.PtlcContract {
			blocks = f.calls
		}
		page := []remote{}
		for _, block := range blocks {
			if block.Height >= from && uint64(len(page)) < count {
				page = append(page, block)
			}
		}
		return map[string]any{"list": page, "count": len(blocks)}, nil
	case "ledger.getAccountBlockByHash":
		var hash types.Hash
		parameter(0, &hash)
		return f.known[hash], nil
	case "ledger.getAccountInfoByAddress":
		held := map[string]any{types.QsrTokenStandard.String(): map[string]any{"balance": "5"}}
		return map[string]any{"balanceInfoMap": held}, nil
	case "ledger.getUnconfirmedBlocksByAddress":
		pending := slices.DeleteFunc(slices.Clone(f.calls), func(block remote) bool { return block.Confirmation != nil })
		return map[string]any{"list": pending}, nil
	case "embedded.ptlc.getById":
		if f.closed {
			return nil, vmerr.ErrDataNonExistent
		}
		return map[string]any{"amount": "7", "tokenStandard": types.ZnnTokenStandard, "expirationTime": 9, "pointType": 1,
			"pointLock": make([]byte, 32), "destination": types.PtlcContract}, nil
	case "embedded.plasma.getEntriesByAddress":
		return map[string]any{"list": f.fusion}, nil
	case "embedded.plasma.get":
		return map[string]any{"maxPlasma": f.plasma}, nil
	case "embedded.plasma.getRequiredPoWForAccountBlock":
		return f.asked, nil
	case "ledger.publishRawTransaction":
		block := new(nom.AccountBlock)
		parameter(0, block)
		f.given, f.givenAt = append(f.given, block), append(f.givenAt, f.height)
		if len(f.refuses) > 0 {
			refused := f.refuses[0]
			if f.refuses = f.refuses[1:]; refused != nil {
				f.height++
				return nil, refused
			}
		}
		f.blocks = append(slices.Clone(f.blocks[:block.Height-1]), remote{Hash: block.Hash, Height: block.Height,
			Previous: block.PreviousHash, Acknowledged: block.MomentumAcknowledged})
		return nil, nil
	}
	return nil, errors.New("unknown method " + method)
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var asked struct {
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {
		panic(err)
	}
	result, err := f.answer(asked.Method, asked.Params)
	answer := map[string]any{"jsonrpc": "2.0", "id": 1, "result": result}
	if err != nil {
		answer = map[string]any{"jsonrpc": "2.0", "id": 1, "error": refusal{Code: -32000, Message: err.Error()}}
	}
	if err := json.NewEncoder(w).Encode(answer); err != nil {
		panic(err)
	}
}

// party is a wallet at such a node.
func party(t *testing.T, node *fake) *account {
	t.Helper()
	server := httptest.NewServer(node)
	t.Cleanup(server.Close)
	keys, err := wallet.NewRandomKeyStore()
	if err != nil {
		t.Fatal(err)
	}
	key, err := keys.DeriveForIndexPath(0)
	if err != nil {
		t.Fatal(err)
	}
	if node.prices.Version == 0 {
		node.prices = momentum{Version: dynamic, FusionPrice: pow.MinResourcePrice, WorkPrice: pow.MinResourcePrice}
	}
	return &account{node: newNode(server.URL), key: key, chain: testChain, state: t.TempDir(), poll: time.Millisecond,
		patience: 2 * time.Second, owners: []types.Address{key.Address}, waiting: map[types.Hash]uint64{}}
}

func newNode(url string) (n node) {
	n.url = url
	return n
}

// fuse has the party's own account fuse QSR for the first address.
func (f *fake) fuse(beneficiary types.Address, qsr uint64) {
	f.fusion = append(f.fusion, map[string]any{
		"qsrAmount": common.FromUint64(qsr * pow.CostPerFusionUnit).String(), "beneficiary": beneficiary})
}

// blocks are an account's blocks from the first on. Momentums hold as many of them, and the others are pending.
func blocks(held, pending uint64) (list []remote) {
	for height := uint64(1); height <= held+pending; height++ {
		block := remote{Hash: name("block", height), Height: height, Previous: name("block", height-1),
			Acknowledged: types.HashHeight{Hash: name("seen", height), Height: height}}
		if height <= held {
			confirm(&block, height)
		}
		list = append(list, block)
	}
	return list
}

func confirm(block *remote, height uint64) {
	block.Confirmation = &struct {
		Height uint64 `json:"momentumHeight"`
	}{height}
}

const unit = pow.PlasmaPerFusionUnit // the plasma of one QSR

func TestBidCountsOnlyTheOwnPlasma(t *testing.T) {
	for _, each := range []struct {
		reason                         string
		own, others, pending, held, is uint64
	}{
		{"less than the lowest price", 5, 0, 0, 0, 5}, {"others pay the lowest price", 0, 500, 0, 0, 10},
		{"a little more", 15, 500, 0, 0, 15}, {"twice the lowest price", 25, 0, 0, 0, 20},
		{"all but one more block's", 100, 0, 0, 0, 90}, {"what others add can go", 100, 900, 0, 0, 90},
		{"a pending block holds some", 100, 0, 70, 0, 20}, {"a held one gives it back", 100, 0, 0, 70, 90},
	} {
		node := &fake{}
		p := party(t, node)
		node.fuse(types.PtlcContract, 10_000) // for somebody else
		node.fuse(p.key.Address, each.own)
		before := blocks(1, 1)
		before[0].Fused, before[1].Fused = each.held*unit, each.pending*unit
		available := (each.own + each.others - each.pending) * unit
		asked := price{Base: 10 * unit, Available: available, Fused: 10 * unit, Difficulty: 7}
		fused, difficulty, err := p.bid(asked, place{before: before}, node.prices)
		if err != nil || fused != each.is*unit || difficulty != 7 {
			t.Errorf("%s: %d QSR and difficulty %d, %v", each.reason, fused/unit, difficulty, err)
		}
	}
}

func TestBidInThePlaceOfAnotherBlock(t *testing.T) {
	stuck := func(fused, worked, base uint64) *remote {
		return &remote{Fused: fused, Plasma: fused + worked, BasePlasma: base}
	}
	for _, each := range []struct {
		reason              string
		version             uint64
		perFused, perWork   uint64
		own, others, before uint64
		stuck               *remote
		base, fused, work   uint64
	}{
		{"the first one adds next to nothing", 2, 1_000, 1_000, 10, 0, 0, stuck(21_000, 0, 21_000), 21_000, 21_000, 1},
		{"what others fused can go", 2, 1_000, 1_000, 0, 100, 0, stuck(21_000, 0, 21_000), 21_000, 21_000, 1},
		{"the own plasma beats it", 2, 1_000, 1_000, 100, 0, 0, stuck(21_000, 0, 21_000), 21_000, 189_000, 1},
		{"the ones below keep theirs", 2, 1_000, 1_000, 100, 0, 42_000, stuck(21_000, 0, 21_000), 21_000, 147_000, 1},
		{"others took theirs back", 2, 1_000, 1_000, 0, 10, 42_000, stuck(0, 0, 21_000), 21_000, 0, 21_001},
		{"each later one works twice as much", 2, 1_000, 1_000, 10, 0, 0, stuck(21_000, 1, 21_000), 21_000, 21_000, 2_627},
		{"and more as work gets dear", 2, 1_000, 8_000, 10, 0, 0, stuck(21_000, 500, 21_000), 21_000, 21_000, 22_000},
		{"the prices have risen", 2, 2_000, 3_000, 10, 0, 0, stuck(21_000, 0, 21_000), 21_000, 21_000, 31_501},
		{"it offered three times the price", 2, 1_000, 1_000, 10, 0, 0, stuck(63_000, 0, 21_000), 42_000, 21_000, 105_001},
		{"before the prices", 1, 0, 0, 10, 0, 0, stuck(21_000, 1, 21_000), 21_000, 21_000, 2_627},
		{"the most work", 1, 0, 0, 10, 0, 0, stuck(21_000, 60_000, 21_000), 21_000, 21_000,
			pow.PreDPMaxPoWPlasmaForAccountBlock},
		{"the most of both", 1, 0, 0, 5_000, 0, 0, stuck(21_000, 60_000, 21_000), 21_000,
			pow.PreDPMaxPlasmaForAccountBlock - pow.PreDPMaxPoWPlasmaForAccountBlock, pow.PreDPMaxPoWPlasmaForAccountBlock},
	} {
		node := &fake{plasma: (each.own + each.others) * unit}
		p := party(t, node)
		node.fuse(p.key.Address, each.own)
		at := place{before: blocks(0, 1), stuck: each.stuck}
		at.before[0].Fused = each.before
		now := momentum{Version: each.version, FusionPrice: each.perFused, WorkPrice: each.perWork}
		fused, difficulty, err := p.bid(price{Base: each.base, Fused: 21_000}, at, now)
		if err != nil || fused != each.fused || difficulty != each.work*pow.PoWDifficultyPerPlasma {
			t.Errorf("%s: %d fused and work for %d, %v", each.reason, fused, difficulty/pow.PoWDifficultyPerPlasma, err)
		}
	}
	node := &fake{}
	p := party(t, node)
	_, _, err := p.bid(price{Base: 21_000}, place{stuck: stuck(0, 0, 21_000)},
		momentum{Version: dynamic, FusionPrice: 1_000, WorkPrice: 1_000_000_000_000_000_000})
	if !errors.As(err, new(later)) {
		t.Errorf("a price that nobody can pay: %v", err)
	}
}

// The node's own rules judge what the wallet offers: at least the lowest price, more than the stuck block, and no more
// work than that takes.
func TestBidPassesTheNodesRules(t *testing.T) {
	random := rand.New(rand.NewPCG(20_270_101, 1))
	node := &fake{}
	p := party(t, node)
	for index := range 4_000 {
		own, others := random.Uint64N(200), random.Uint64N(200)*random.Uint64N(2)
		node.fusion, node.plasma = nil, (own+others)*unit
		node.fuse(p.key.Address, own)
		now := momentum{Version: dynamic, FusionPrice: 1_000 + random.Uint64N(9_000)*random.Uint64N(2),
			WorkPrice: 1_000 + random.Uint64N(90_000)*random.Uint64N(2)}
		asked := price{Base: 21_000 + random.Uint64N(60_000)}
		asked.Fused = (asked.Base*now.FusionPrice + pow.PriceScaleFactor - 1) / pow.PriceScaleFactor
		stuck := &remote{Fused: random.Uint64N(node.plasma + 1), BasePlasma: 21_000 + random.Uint64N(60_000)}
		worked := random.Uint64N(200_000) * random.Uint64N(2)
		stuck.Plasma = stuck.Fused + worked
		fused, difficulty, err := p.bid(asked, place{stuck: stuck}, now)
		if err != nil {
			t.Fatal(err)
		}
		good := func(difficulty uint64) bool {
			higher, _ := pow.HigherPrice(fused, difficulty, asked.Base, stuck.Fused, worked*pow.PoWDifficultyPerPlasma,
				stuck.BasePlasma, now.FusionPrice, now.WorkPrice, true)
			return higher > 0 && pow.ValidPrice(fused, difficulty, asked.Base, now.FusionPrice, now.WorkPrice, true)
		}
		least := uint64(1)
		if worked > 0 {
			least = 2*worked + asked.Base*now.WorkPrice/8_000
		}
		work := difficulty / pow.PoWDifficultyPerPlasma
		// The wallet goes one unit above the lowest price, which the node would take as it is.
		if !good(difficulty) || work < least || work > least+1 && good((work-2)*pow.PoWDifficultyPerPlasma) {
			t.Fatalf("world %d: %d fused and work for %d in the place of %+v at %+v", index, fused, work, stuck, now)
		}
		if fused > max(own*unit, min(asked.Fused, node.plasma)) {
			t.Fatalf("world %d: %d fused, where the party has %d", index, fused, own*unit)
		}
	}
}

func TestNextPlace(t *testing.T) {
	gone := func(heights ...uint64) map[types.Hash]bool {
		dropped := map[types.Hash]bool{}
		for _, height := range heights {
			dropped[name("seen", height)] = true
		}
		return dropped
	}
	for _, each := range []struct {
		reason         string
		held, pending  uint64
		from           uint64
		gone           map[types.Hash]bool
		first, last    uint64
		stuck, waiting uint64
	}{
		{"behind the last block", 3, 2, 5, nil, 1, 5, 0, 4},
		{"in the place of the last one", 3, 2, 5, gone(5), 1, 4, 5, 4},
		{"in the place of the first of two", 3, 2, 5, gone(4), 1, 3, 4, 0},
		{"of two lost ones in that of the first", 3, 2, 5, gone(4, 5), 1, 3, 4, 0},
		{"a held block stays, whatever it had seen", 3, 2, 5, gone(2), 1, 5, 0, 4},
		{"some blocks lower", 40, 0, 40, nil, 24, 40, 0, 0},
		{"below the last one of a chain that is shorter now", 5, 0, 30, nil, 1, 5, 0, 0},
	} {
		at, err := party(t, &fake{blocks: blocks(each.held, each.pending), gone: each.gone}).nextPlace(each.from)
		if err != nil {
			t.Fatal(each.reason, err)
		}
		if at.before[0].Height != each.first || at.before[len(at.before)-1].Height != each.last ||
			at.after != (types.HashHeight{Hash: name("block", each.last), Height: each.last}) {
			t.Errorf("%s: after %v", each.reason, at.after)
		}
		if (at.stuck != nil) != (each.stuck > 0) || at.stuck != nil && at.stuck.Height != each.stuck {
			t.Errorf("%s: in the place of %v", each.reason, at.stuck)
		}
		var waiting uint64
		if first := firstPending(at.before); first >= 0 {
			waiting = at.before[first].Height
		}
		if waiting != each.waiting {
			t.Errorf("%s: the first pending one is block %d", each.reason, waiting)
		}
	}
	for changed := range 3 {
		for _, change := range []func(*remote){
			func(block *remote) { block.Height++ }, func(block *remote) { block.Previous = name("another", 0) },
		} {
			moved := blocks(3, 0)
			change(&moved[changed])
			// The first one has none before it in the list.
			at, err := party(t, &fake{blocks: moved}).nextPlace(3)
			whole := changed == 0 && moved[0].Height == 1
			if whole != (err == nil) || err != nil && err != error(errMoved) {
				t.Errorf("block %d changed: %v, %v", changed+1, at.after, err)
			}
		}
	}
}

func TestSendAgainOnlyWhereThePlaceIsFree(t *testing.T) {
	after := types.HashHeight{Hash: name("block", 3), Height: 3}
	block := func(hash string, height uint64, previous types.Hash) *nom.AccountBlock {
		return &nom.AccountBlock{
			BlockType: nom.BlockTypeUserReceive, Hash: name(hash, 0), Height: height, PreviousHash: previous}
	}
	fits, too := block("fits", 4, after.Hash), block("too", 4, after.Hash)
	kept := []*nom.AccountBlock{too, fits, block("elsewhere", 4, name("another", 3)), block("later", 5, after.Hash)}
	refused := errors.New("no")
	for _, each := range []struct {
		refuses []error
		taken   types.Hash
		refused bool
		given   int
	}{
		{nil, fits.Hash, false, 1}, {[]error{refused}, too.Hash, false, 2},
		{[]error{refused, refused}, types.ZeroHash, true, 2},
	} {
		node := &fake{blocks: blocks(3, 0), refuses: each.refuses}
		taken, wasRefused, _, err := party(t, node).sendAgain(kept, after)
		if err != nil || taken != each.taken || wasRefused != each.refused || len(node.given) != each.given {
			t.Errorf("after %v: %v, %v, %v with %d given", each.refuses, taken, wasRefused, err, len(node.given))
		}
	}
	node := &fake{blocks: blocks(3, 0)}
	taken, wasRefused, _, err := party(t, node).sendAgain(kept[2:], after)
	if err != nil || !taken.IsZero() || wasRefused || len(node.given) > 0 {
		t.Errorf("without a free place: %v, %v, %v", taken, wasRefused, err)
	}
}

func TestSurelyNone(t *testing.T) {
	kept := func(height uint64) *nom.AccountBlock {
		seen := types.HashHeight{Hash: name("seen", height), Height: height}
		return &nom.AccountBlock{Height: height, MomentumAcknowledged: seen}
	}
	for _, each := range []struct {
		reason string
		held   uint64
		blocks []*nom.AccountBlock
		gone   uint64
		none   bool
	}{
		{"the place on top is free, and the node refused it", 3, []*nom.AccountBlock{kept(2), kept(4)}, 0, true},
		{"it needs others below it", 3, []*nom.AccountBlock{kept(4), kept(5)}, 0, false},
		{"and those can never come", 3, []*nom.AccountBlock{kept(4), kept(5)}, 5, true},
		{"another block is pending in its place", 2, []*nom.AccountBlock{kept(3)}, 0, false},
		{"it is older than the pending one", 2, []*nom.AccountBlock{kept(2)}, 0, true},
		{"another block is the account's first one", 0, []*nom.AccountBlock{kept(1)}, 0, false},
	} {
		node := &fake{blocks: blocks(each.held, 3-each.held), gone: map[types.Hash]bool{name("seen", each.gone): true}}
		p := party(t, node)
		at := place{before: node.blocks, after: types.HashHeight{Hash: name("block", 3), Height: 3}}
		err := p.surelyNone(each.blocks, at, 100, 0)
		if (err == nil) != each.none || err != nil && !errors.As(err, new(later)) {
			t.Errorf("%s: %v", each.reason, err)
		}
	}
}

// What rules a block out is the Momentum with another one in its place, or the one in the place of the Momentum that
// the block needs. Both have to be deep enough.
func TestNoneIsSureOnlyOnceItIsDeep(t *testing.T) {
	node := &fake{blocks: blocks(3, 0), gone: map[types.Hash]bool{name("seen", 0): true}}
	p := party(t, node)
	at := place{before: node.blocks, after: types.HashHeight{Hash: name("block", 3), Height: 3}}
	for i := range node.blocks {
		confirm(&node.blocks[i], uint64(20+10*i))
	}
	kept := func(height, seen uint64) *nom.AccountBlock {
		return &nom.AccountBlock{Height: height, MomentumAcknowledged: types.HashHeight{Hash: name("seen", 0), Height: seen}}
	}
	for _, each := range []struct {
		blocks []*nom.AccountBlock
		since  uint64
	}{
		{[]*nom.AccountBlock{kept(1, 5)}, 20}, {[]*nom.AccountBlock{kept(2, 5)}, 30}, {[]*nom.AccountBlock{kept(3, 5)}, 40},
		{[]*nom.AccountBlock{kept(5, 5)}, 40}, {[]*nom.AccountBlock{kept(5, 50)}, 50}, {[]*nom.AccountBlock{kept(1, 50)}, 50},
		{[]*nom.AccountBlock{kept(3, 5), kept(1, 5)}, 40}, {nil, 0},
	} {
		for depth := range uint64(8) {
			for height := uint64(15); height < 60; height++ {
				err := p.surelyNone(each.blocks, at, height, depth)
				if deep := len(each.blocks) == 0 || height+1 >= each.since+depth; (err == nil) != deep {
					t.Fatalf("since %d, at %d and for a depth of %d: %v", each.since, height, depth, err)
				}
			}
		}
	}
}

func TestUnheardWaitsForFiveMomentums(t *testing.T) {
	p := party(t, &fake{})
	before := blocks(2, 2)
	for height := uint64(10); height < 15; height++ {
		if _, unheard := p.unheard(before, &before[3], height); unheard {
			t.Fatalf("after %d Momentums", height-10)
		}
	}
	at, unheard := p.unheard(before, &before[3], 15)
	if !unheard || len(at.before) != 2 || at.stuck != &before[2] ||
		at.after != (types.HashHeight{Hash: name("block", 2), Height: 2}) {
		t.Errorf("%v: %+v", unheard, at)
	}
	if _, unheard := p.unheard(before, &before[1], 100); unheard {
		t.Error("a Momentum holds the block")
	}
}

// receipt is the simplest job: a Momentum that holds the block is all that it waits for.
func receipt() job {
	draft := &nom.AccountBlock{BlockType: nom.BlockTypeUserReceive, FromBlockHash: name("payment", 0)}
	return job{name: "receipt", draft: draft}
}

// A job's first block stands far below the last one, which the chain has dropped.
func TestTheOldestBlockOfAJobIsFound(t *testing.T) {
	node := &fake{height: 100, blocks: blocks(40, 0)}
	p := party(t, node)
	if err := p.keep("receipt", []*nom.AccountBlock{
		{BlockType: nom.BlockTypeUserReceive, Hash: name("block", 5), Height: 5},
		{BlockType: nom.BlockTypeUserReceive, Hash: name("dropped", 0), Height: 41, PreviousHash: name("block", 40)},
	}); err != nil {
		t.Fatal(err)
	}
	held, err := p.carryOut(receipt())
	if err != nil || held.Hash != name("block", 5) || len(node.given) > 0 {
		t.Errorf("%v, %v, and the node got %d blocks", held, err, len(node.given))
	}
}

// A node that has lost Momentums can lack the one with the wallet's block. Another block would then be a second one.
func TestANodeBehindTheLastBlockGetsNoOther(t *testing.T) {
	node := &fake{height: 99, blocks: blocks(3, 0), plasma: 100 * unit}
	p := party(t, node)
	p.patience = 50 * time.Millisecond
	seen := types.HashHeight{Hash: name("momentum", 100), Height: 100}
	if err := p.keep("receipt", []*nom.AccountBlock{{BlockType: nom.BlockTypeUserReceive, Hash: name("lost", 0), Height: 5,
		PreviousHash: name("block", 4), MomentumAcknowledged: seen}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.carryOut(receipt()); !errors.As(err, new(later)) || len(node.given) > 0 {
		t.Errorf("one Momentum behind: %v, and the node got %d blocks", err, len(node.given))
	}
	node.height = 100
	if _, err := p.carryOut(receipt()); !errors.As(err, new(later)) || len(node.given) != 1 || node.given[0].Height != 4 {
		t.Errorf("with that Momentum: %v, and the node got %v", err, node.given)
	}
}

// Each time the wallet has asked for the price, others raise it, or take back what they had fused for the account. So
// the node refuses one block after the other, each on a longer chain, until the price stays for a moment.
func TestThePriceRisesAgainAndAgain(t *testing.T) {
	cheap := []error{pow.ErrBlockPriceTooSmall, vmerr.ErrNotEnoughPlasma, vmerr.ErrNotEnoughTotalPlasma}
	node := &fake{height: 100, blocks: blocks(3, 0), refuses: slices.Repeat(cheap, 10), holds: true}
	held, err := party(t, node).carryOut(receipt())
	if err != nil || held.Height != 4 || held.Hash != node.given[len(node.given)-1].Hash || len(node.refuses) > 0 {
		t.Fatalf("%v, %v after %d blocks", held, err, len(node.given))
	}
	// Whatever else the node has against a block, it says so twice.
	refused := errors.New("no")
	node = &fake{height: 100, blocks: blocks(3, 0), refuses: []error{cheap[0], refused, refused, refused, refused}}
	if _, err := party(t, node).carryOut(receipt()); err == nil || err.Error() != "no" {
		t.Fatalf("%v after %d blocks", err, len(node.given))
	}
}

// After a crash the wallet may have signed a block that the node does not have. Only a refusal of the block itself
// means that it will never come, since the price can fall again. Until then it could take for ever, so the wallet signs
// the same for a higher price.
func TestABlockThatIsTooCheapNowGetsADearerOneInItsPlace(t *testing.T) {
	refused := errors.New("no")
	for _, each := range []struct {
		refuses []error
		given   int
	}{
		{[]error{refused, refused}, 2}, {[]error{pow.ErrBlockPriceTooSmall}, 2},
		// It gets the old one, a new one, both again, and then another.
		{slices.Repeat([]error{pow.ErrBlockPriceTooSmall}, 4), 5}, {nil, 1},
	} {
		node := &fake{height: 100, blocks: blocks(3, 0), refuses: slices.Clone(each.refuses), holds: true}
		p := party(t, node)
		signed := &nom.AccountBlock{BlockType: nom.BlockTypeUserReceive, Hash: name("signed", 0), Height: 4,
			PreviousHash: name("block", 3), FromBlockHash: name("payment", 9)}
		if err := p.keep("receipt", []*nom.AccountBlock{signed}); err != nil {
			t.Fatal(err)
		}
		held, err := p.carryOut(job{name: "receipt"})
		if err != nil || len(node.given) != each.given {
			t.Fatalf("after %v: %v, and the node got %d blocks", each.refuses, err, len(node.given))
		}
		last := node.given[each.given-1]
		switch {
		case len(each.refuses) > 0 && each.refuses[0] == refused:
			if held != nil {
				t.Errorf("the node refuses the block, and the wallet waits for %v", held)
			}
		case held == nil || held.Hash != last.Hash || last.Height != 4 || last.PreviousHash != signed.PreviousHash ||
			last.FromBlockHash != signed.FromBlockHash || (last.Hash == signed.Hash) != (each.refuses == nil):
			t.Errorf("after %v: %v with the block %+v", each.refuses, held, last)
		}
	}
}

// The chain has lost two blocks of the wallet. A request about the upper one brings the lower one back first, though
// that belongs to something else. If the lower one has become too cheap, another one comes in its place, however often
// the price rises meanwhile, and then the upper one can never appear.
func TestALostBlockComesBackWithTheOneBelowIt(t *testing.T) {
	cheap := pow.ErrBlockPriceTooSmall
	for _, each := range []struct {
		refuses []error
		given   int
	}{{nil, 2}, {[]error{cheap}, 2}, {[]error{cheap, cheap}, 3}} {
		node := &fake{height: 100, blocks: blocks(3, 0), holds: true, refuses: slices.Clone(each.refuses)}
		p := party(t, node)
		seen := types.HashHeight{Hash: name("momentum", 90), Height: 90}
		lower := &nom.AccountBlock{BlockType: nom.BlockTypeUserReceive, Hash: name("lower", 0), Height: 4,
			PreviousHash: name("block", 3), MomentumAcknowledged: seen}
		upper := &nom.AccountBlock{BlockType: nom.BlockTypeUserReceive, Hash: name("upper", 0), Height: 5,
			PreviousHash: lower.Hash, MomentumAcknowledged: seen}
		if err := p.keep("lock-2", []*nom.AccountBlock{upper}); err != nil {
			t.Fatal(err)
		}
		// Without the lower one the wallet can only wait.
		if held, err := p.carryOut(job{name: "lock-2"}); held != nil || err != errBelow || len(node.given) > 0 {
			t.Errorf("without the lower one: %v, %v", held, err)
		}
		err := errors.Join(p.keep("receive-1", []*nom.AccountBlock{lower}),
			os.WriteFile(filepath.Join(p.state, "password"), []byte("no block"), 0o600))
		if err != nil {
			t.Fatal(err)
		}
		held, err := p.carryOut(job{name: "lock-2"})
		if err != nil || len(node.given) != each.given || node.given[0].Hash != lower.Hash {
			t.Fatalf("after %v: %v, and the node got %v", each.refuses, err, node.given)
		}
		last := node.given[each.given-1]
		if dear := len(each.refuses) > 0; dear && (held != nil || last.Height != 4 || last.Hash == lower.Hash) ||
			!dear && (held == nil || held.Hash != upper.Hash || last.Hash != upper.Hash) {
			t.Errorf("after %v: %v, and the last block is %+v", each.refuses, held, last)
		}
	}
}

// The node keeps a block that no other node has, and refuses the one in its place. The wallet tries that once every
// few Momentums, not with every request. But if only the price has risen, it asks for that again at once.
func TestABlockThatTheNetworkLeavesOut(t *testing.T) {
	refused := errors.New("no")
	node := &fake{height: 100, pace: 1, blocks: blocks(2, 1), plasma: 100 * unit,
		refuses: []error{refused, refused, pow.ErrBlockPriceTooSmall},
		asked:   price{Base: 21_000, Available: 90 * unit, Fused: 21_000}}
	p := party(t, node)
	node.fuse(p.key.Address, 100)
	node.blocks[2].Fused, node.blocks[2].Plasma, node.blocks[2].BasePlasma = 21_000, 21_000, 21_000
	mine := &nom.AccountBlock{BlockType: nom.BlockTypeUserReceive, Hash: node.blocks[2].Hash, Height: 3}
	if err := p.keep("receipt", []*nom.AccountBlock{mine}); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 3; attempt++ {
		if _, err := p.carryOut(receipt()); !errors.As(err, new(later)) || !strings.Contains(err.Error(), "keeps its place") {
			t.Fatal(err)
		}
		if len(node.given) != attempt {
			t.Fatalf("%d blocks after %d attempts", len(node.given), attempt)
		}
	}
	for index := range 2 {
		if waited := node.givenAt[index+1] - node.givenAt[index]; waited < maxWait {
			t.Errorf("attempt %d came after %d Momentums", index+2, waited)
		}
	}
	// The node takes the fourth one.
	if _, err := p.carryOut(receipt()); err == nil || !strings.Contains(err.Error(), "takes the place") {
		t.Fatal(err)
	}
	if waited := node.givenAt[3] - node.givenAt[2]; waited >= maxWait {
		t.Errorf("after a rise of the price it waited for %d Momentums", waited)
	}
	last := node.given[3]
	if last.Height != 3 || last.PreviousHash != name("block", 2) || last.FromBlockHash != mine.FromBlockHash ||
		last.FusedPlasma != 90*unit || !pow.CheckPoWNonce(last) || last.Difficulty == 0 {
		t.Errorf("the new block: %+v", last)
	}
	confirm(&node.blocks[2], node.height)
	if held, err := p.carryOut(receipt()); err != nil || held.Hash != last.Hash {
		t.Errorf("%v, %v", held, err)
	}
}

func TestWorkIsForOnePlaceOnly(t *testing.T) {
	p := party(t, &fake{})
	for number := range uint64(8) {
		block := &nom.AccountBlock{Address: p.key.Address, PreviousHash: name("block", number), Difficulty: 40_000}
		for range 2 {
			nonce, err := p.work(block)
			if block.Nonce = nonce; err != nil || !pow.CheckPoWNonce(block) {
				t.Fatalf("block %d: %v", number, err)
			}
		}
		// At a lower price the work is done already.
		tried := p.effort.tried
		block.Difficulty /= 2
		if _, err := p.work(block); err != nil || p.effort.tried != tried {
			t.Fatalf("block %d: %v after %d and %d nonces", number, err, tried, p.effort.tried)
		}
	}
	p.patience = 0
	hard := &nom.AccountBlock{Address: p.key.Address, Difficulty: 1 << 60}
	if _, err := p.work(hard); !errors.As(err, new(later)) {
		t.Errorf("without time: %v", err)
	}
}

func TestTheAnswersToOneProgram(t *testing.T) {
	p := party(t, &fake{height: 100})
	point := strings.Repeat("7a", 32)
	terms := map[string]any{"op": "lock", "point": point, "amount": "12345", "token": types.ZnnTokenStandard,
		"recipient": p.key.Address, "expiry": 9_000}
	ask := func(changes map[string]any) answer {
		asked := map[string]any{}
		for _, fields := range []map[string]any{terms, changes} {
			for field, value := range fields {
				asked[field] = value
			}
		}
		line, err := json.Marshal(asked)
		if err != nil {
			t.Fatal(err)
		}
		return p.answer(line)
	}
	bytes, _ := hex.DecodeString(point)
	draft, err := call(types.ZnnTokenStandard, common.FromUint64(12_345), "Create", int64(9_000), ptlc.PointTypeBIP340,
		bytes, p.key.Address)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.keep("lock-"+point, []*nom.AccountBlock{draft}); err != nil {
		t.Fatal(err)
	}
	for field, value := range map[string]any{
		"amount": "12346", "token": types.QsrTokenStandard, "expiry": 9_001, "recipient": types.PtlcContract,
	} {
		if answer := ask(map[string]any{field: value}); answer["error"] != "the wallet has made another lock for this point" {
			t.Errorf("another %s: %v", field, answer)
		}
	}
	for _, text := range []string{"", "7a", strings.Repeat("7a", 31), strings.Repeat("7a", 33), strings.Repeat("zz", 32)} {
		if answer := ask(map[string]any{"point": text}); answer["error"] != "expected 32 bytes in hexadecimal" {
			t.Errorf("the point %q: %v", text, answer)
		}
	}
	for token, amount := range map[types.ZenonTokenStandard]string{
		types.QsrTokenStandard: "5", types.ZnnTokenStandard: "0",
	} {
		if answer := ask(map[string]any{"op": "balance", "token": token}); answer["amount"] != amount {
			t.Errorf("the balance of %s: %v", token, answer)
		}
	}
}

func TestALockAndWhatClosedIt(t *testing.T) {
	id := name("lock", 0)
	node := &fake{height: 100, known: map[types.Hash]*remote{}}
	p := party(t, node)
	created := func(counterpart *remote) *remote { return &remote{Hash: id, Counterpart: counterpart} }
	made := &remote{Height: 7}
	for _, block := range []*remote{nil, created(nil), created(made)} {
		node.known[id] = block
		if entry, err := p.entry(id); !errors.As(err, new(later)) {
			t.Errorf("the block that created it is %+v: %v, %v", block, entry, err)
		}
		if closed, err := p.closing(id); err != nil || closed != nil {
			t.Errorf("the block that created it is %+v: closed by %v, %v", block, closed, err)
		}
	}
	confirm(made, 42)
	if entry, err := p.entry(id); err != nil || entry["lock_height"] != uint64(42) || entry["amount"] != "7" {
		t.Errorf("%v, %v", entry, err)
	}
	// The chain can go on and come back while the wallet looks. Then the lock is from a Momentum that is no more.
	p.patience = 50 * time.Millisecond
	for height, fits := range map[uint64]bool{99: true, 100: true, 101: false} {
		confirm(made, height)
		view, err := p.observe(request{PtlcID: id})
		if errors.As(err, new(later)) == fits || fits && view["lock_height"] != height {
			t.Errorf("a lock from Momentum %d, and the last one is 100: %v, %v", height, view, err)
		}
	}
	data := func(id types.Hash) []byte { return append([]byte("name"), id[:]...) }
	// The node shows the contract with its pending blocks, and the wallet what the Momentums hold.
	another := remote{Counterpart: &remote{Data: data(name("lock", 1))}}
	closes := remote{Counterpart: &remote{Data: data(id)}}
	for _, each := range []struct {
		calls []remote
		waits bool
	}{{nil, false}, {[]remote{another}, false}, {[]remote{another, closes}, true}, {[]remote{{}}, true}} {
		node.closed, node.calls = true, each.calls
		if entry, err := p.entry(id); entry != nil || errors.As(err, new(later)) != each.waits || !each.waits && err != nil {
			t.Errorf("with %d pending blocks: %v, %v", len(each.calls), entry, err)
		}
	}
	confirm(&closes, 100)
	node.calls = []remote{closes}
	if view, err := p.observe(request{PtlcID: id}); err != nil || view["expiry"] != nil || view["height"] != uint64(100) {
		t.Errorf("once a Momentum holds it: %v, %v", view, err)
	}
	node.closed = false
	closing := func(height uint64, change func(*remote)) remote {
		block := remote{Hash: name("closing", height), Height: height, Counterpart: &remote{Data: data(id)},
			Payments: []remote{{To: p.key.Address}}}
		confirm(&block, height)
		if change != nil {
			change(&block)
		}
		return block
	}
	others := []func(*remote){
		func(block *remote) { block.Confirmation = nil }, func(block *remote) { block.Counterpart = nil },
		func(block *remote) { block.Counterpart.Data = data(name("lock", 1)) },
		func(block *remote) { block.Counterpart.Data = data(id)[:35] },
		func(block *remote) { block.Payments = nil }, func(block *remote) { block.Payments[0].To = types.PtlcContract },
	}
	// It can be the contract's next block, or come after several pages of others.
	for _, height := range []uint64{8, 8 + maxCalls - 1, 8 + maxCalls, 60} {
		node.calls = nil
		for other := uint64(1); other < height; other++ {
			node.calls = append(node.calls, closing(other, others[other%uint64(len(others))]))
		}
		if closed, err := p.closing(id); err != nil || closed != nil {
			t.Errorf("without one: %v, %v", closed, err)
		}
		node.calls = append(node.calls, closing(height, nil))
		if closed, err := p.closing(id); err != nil || closed == nil || closed.Height != height {
			t.Errorf("at %d: %v, %v", height, closed, err)
		}
	}
}
