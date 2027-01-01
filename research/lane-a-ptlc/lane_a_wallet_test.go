// The Zenon wallet of a Lane A party, research/lane-a-ptlc/wallet, on the
// isolated network: killed at its worst moments, cut off from its node, and
// with a node that drops its blocks or has no peers. Whatever happens, one
// request leads to one lock or one payment.
package node

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	publishMethod = "ledger.publishRawTransaction"
	priceMethod   = "embedded.plasma.getRequiredPoWForAccountBlock"
	// A Momentum twenty times a second, and a wallet that looks more often.
	laneAPace = 50 * time.Millisecond
)

// laneAFields is one request to a wallet, or its answer.
type laneAFields map[string]any

// laneAWallet is a wallet program that the test asks as a party's program does.
type laneAWallet struct {
	chain   *operatorsChain
	command []string
	address types.Address
	process *exec.Cmd
	in      io.WriteCloser
	out     *bufio.Reader
	killed  atomic.Bool
}

// newLaneAWallet makes a key, funds its account and starts the wallet.
func newLaneAWallet(chain *operatorsChain, znn, qsr uint64) *laneAWallet {
	t := chain.t
	t.Helper()
	home, executable := t.TempDir(), os.Getenv("LANE_A_WALLET")
	key, password := filepath.Join(home, "key"), filepath.Join(home, "password")
	if err := os.WriteFile(password, []byte("a test password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	created, err := exec.Command(executable, "-create", "-keyfile", key, "-password-file", password).Output()
	if err != nil {
		t.Fatalf("create the key: %v", err)
	}
	address, err := types.ParseAddress(strings.TrimSpace(string(created)))
	if err != nil {
		t.Fatal(err)
	}
	w := &laneAWallet{chain: chain, address: address, command: []string{
		executable, "-rpc", chain.url, "-chain", strconv.FormatUint(operatorsChainID, 10), "-keyfile", key,
		"-password-file", password, "-state", home, "-poll", "5ms", "-patience", "3s",
		"-plasma-owner", chain.bank.Address.String()}}
	if payment := chain.fund(address, znn, qsr); payment != nil {
		if err := awaitMomentums(chain, w.receive(payment)); err != nil {
			t.Fatalf("receive the ZNN: %v", err)
		}
	}
	w.start(operatorsChainID)
	t.Cleanup(func() { w.stop() })
	return w
}

// receive adds a payment to the wallet's account, while the wallet itself does
// not run.
func (w *laneAWallet) receive(payment *types.Hash) <-chan error {
	command := exec.CommandContext(w.chain.ctx, w.command[0],
		append(slices.Clip(w.command[1:]), "-receive", payment.String())...)
	command.Stderr = operatorsLog{w.chain.t}
	received := make(chan error, 1)
	go func() { received <- command.Run() }()
	return received
}

// awaitMomentums makes Momentums until the answer is there.
func awaitMomentums[T any](chain *operatorsChain, answers <-chan T) T {
	chain.t.Helper()
	for {
		select {
		case answer := <-answers:
			return answer
		case <-time.After(time.Until(chain.due)):
			chain.produce(0)
		}
	}
}

func (w *laneAWallet) start(chainID uint64) {
	t := w.chain.t
	t.Helper()
	w.killed.Store(false)
	w.process = exec.Command(w.command[0], w.command[1:]...)
	w.process.Stderr = operatorsLog{t}
	in, err := w.process.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.process.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.process.Start(); err != nil {
		t.Fatal(err)
	}
	w.in, w.out = in, bufio.NewReader(out)
	if hello := w.read(); hello["address"] != w.address.String() || hello["chain_id"] != float64(chainID) {
		t.Fatalf("the wallet introduced itself as %v", hello)
	}
}

func (w *laneAWallet) stop() {
	_ = w.in.Close()
	_ = w.process.Wait()
}

// restart stops the wallet and starts it with more options.
func (w *laneAWallet) restart(options ...string) {
	w.chain.t.Helper()
	w.stop()
	w.command = append(w.command, options...)
	w.start(operatorsChainID)
}

// kept gives the blocks that the wallet has signed for one thing.
func (w *laneAWallet) kept(name string) (blocks []nom.AccountBlock) {
	w.chain.t.Helper()
	data, err := os.ReadFile(filepath.Join(w.command[slices.Index(w.command, "-state")+1], name))
	if err := errors.Join(err, json.Unmarshal(data, &blocks)); err != nil {
		w.chain.t.Fatal(err)
	}
	return blocks
}

func (w *laneAWallet) kill() {
	w.killed.Store(true)
	_ = w.process.Process.Kill()
}

// read gives the wallet's next line, or nil if it has died.
func (w *laneAWallet) read() (answer laneAFields) {
	if line, err := w.out.ReadBytes('\n'); err == nil {
		_ = json.Unmarshal(line, &answer)
	}
	return answer
}

func (w *laneAWallet) send(op string, fields laneAFields) <-chan laneAFields {
	request := laneAFields{"op": op}
	for name, value := range fields {
		request[name] = value
	}
	answers := make(chan laneAFields, 1)
	go func() {
		_ = json.NewEncoder(w.in).Encode(request)
		answers <- w.read()
	}()
	return answers
}

func (w *laneAWallet) ask(op string, fields laneAFields) laneAFields {
	w.chain.t.Helper()
	return awaitMomentums(w.chain, w.send(op, fields))
}

// insist asks again while only time can tell, as the programs do.
func (w *laneAWallet) insist(op string, fields laneAFields) laneAFields {
	w.chain.t.Helper()
	var answer laneAFields
	for range 10 {
		if answer = w.ask(op, fields); answer["unavailable"] == nil {
			return answer
		}
	}
	w.chain.t.Fatalf("the wallet never answers %s: %v", op, answer)
	return nil
}

// disturb asks while the fault is there, and starts the wallet again if the
// fault has killed it.
func (w *laneAWallet) disturb(fault operatorsFault, op string, fields laneAFields) {
	t := w.chain.t
	t.Helper()
	w.chain.gate.set(fault)
	if answer := w.ask(op, fields); (answer == nil) != w.killed.Load() || answer != nil && answer["unavailable"] == nil {
		t.Fatalf("%s during the fault: %v", op, answer)
	}
	w.chain.gate.set(nil)
	if w.killed.Load() {
		_ = w.process.Wait()
		w.start(operatorsChainID)
	}
}

// settle asks until the answer is final. Asking once more changes nothing.
func (w *laneAWallet) settle(op string, fields laneAFields) laneAFields {
	w.chain.t.Helper()
	answer := w.insist(op, fields)
	if again := w.insist(op, fields); answer["error"] != nil || !reflect.DeepEqual(again, answer) {
		w.chain.t.Fatalf("%s: %v, and then %v", op, answer, again)
	}
	return answer
}

// laneALock is a lock's request, and the secret that opens it.
type laneALock struct {
	secret [32]byte
	fields laneAFields
}

func newLaneALock(chain *operatorsChain, name string, recipient *laneAWallet) laneALock {
	secret := sha256.Sum256([]byte(name))
	point, err := crypto.BIP340Pubkey(secret[:])
	if err != nil {
		chain.t.Fatal(err)
	}
	return laneALock{secret, laneAFields{
		"amount": strconv.FormatUint(operatorsAmount, 10), "token": types.ZnnTokenStandard, "recipient": recipient.address,
		"point": hex.EncodeToString(point[:]), "expiry": chain.slot + 86_400}}
}

// whenPublishing has the connection break when the wallet publishes a block.
func whenPublishing(first func(node func(http.ResponseWriter))) operatorsFault {
	return func(method string, answer http.ResponseWriter, node func(http.ResponseWriter)) {
		if method != publishMethod {
			node(answer)
			return
		}
		first(node)
		panic(http.ErrAbortHandler)
	}
}

func TestVaultLaneAWallet(t *testing.T) {
	if os.Getenv("LANE_A_WALLET") == "" {
		t.Skip("set LANE_A_WALLET")
	}
	// Each fault hits every kind of block that the wallet publishes for a swap.
	for name, fault := range map[string]func(*laneAWallet) operatorsFault{
		"killed_before_the_node_has_the_block": func(w *laneAWallet) operatorsFault {
			return whenPublishing(func(func(http.ResponseWriter)) { w.kill() })
		},
		"killed_before_the_nodes_answer": func(w *laneAWallet) operatorsFault {
			return whenPublishing(func(node func(http.ResponseWriter)) {
				node(httptest.NewRecorder())
				w.kill()
			})
		},
		"answer_lost": func(*laneAWallet) operatorsFault {
			return whenPublishing(func(node func(http.ResponseWriter)) { node(httptest.NewRecorder()) })
		},
		"node_away": func(*laneAWallet) operatorsFault {
			return func(_ string, answer http.ResponseWriter, _ func(http.ResponseWriter)) {
				answer.WriteHeader(http.StatusBadGateway)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			chain := newOperatorsChain(t.Context(), t, laneAPace)
			locker := newLaneAWallet(chain, 3*operatorsAmount, operatorsQSR)
			recipient := newLaneAWallet(chain, 0, operatorsQSR)
			first, second := newLaneALock(chain, "first", recipient), newLaneALock(chain, "second", recipient)

			locker.disturb(fault(locker), "lock", first.fields)
			// After a crash the program only looks for the lock. If the wallet has signed one, it has to appear.
			found := locker.settle("find_lock", first.fields)["ptlc_id"]
			id := locker.settle("lock", first.fields)["ptlc_id"]
			if signed := name != "node_away"; signed && found != id || !signed && found != nil {
				t.Fatalf("the wallet found %v and made %v", found, id)
			}
			seen := recipient.insist("observe", laneAFields{"ptlc_id": id})
			for name, value := range map[string]any{
				"amount": first.fields["amount"], "token": types.ZnnTokenStandard.String(), "point": first.fields["point"],
				"recipient": recipient.address.String(), "expiry": float64(first.fields["expiry"].(uint64)),
				"point_type": float64(ptlc.PointTypeBIP340), "chain_id": float64(operatorsChainID), "ptlc_id": id,
			} {
				if seen[name] != value {
					t.Fatalf("the lock's %s is %v and not %v", name, seen[name], value)
				}
			}
			// A second lock for the point, on other terms, is none that a program should get.
			other := newLaneALock(chain, "first", recipient)
			other.fields["amount"] = "1"
			if answer := locker.ask("lock", other.fields); answer["error"] == nil {
				t.Fatalf("a second lock for one point: %v", answer)
			}
			unlock := laneAFields{"ptlc_id": id, "secret": hex.EncodeToString(first.secret[:])}
			paid := func(wallet *laneAWallet) any {
				return wallet.insist("payment", laneAFields{"ptlc_id": id})["block"]
			}
			if block := paid(recipient); block != nil {
				t.Fatalf("the lock paid the recipient before its unlock: %v", block)
			}
			recipient.disturb(fault(recipient), "unlock", unlock)
			unlocked := recipient.settle("unlock", unlock)["block"]
			// A program that no longer knows whether it has opened the lock can ask. The locker got nothing.
			if block := paid(recipient); block == nil || block != unlocked {
				t.Fatalf("the lock paid the recipient with %v and not %v", block, unlocked)
			}
			if block := paid(locker); block != nil {
				t.Fatalf("the lock paid the locker with %v", block)
			}

			// The contract refuses a lock that comes too late, and pays the ZNN back. The wallet tries no other.
			late := newLaneALock(chain, "late", recipient)
			late.fields["expiry"] = chain.slot
			locker.disturb(fault(locker), "lock", late.fields)
			for range 2 {
				if answer := locker.insist("lock", late.fields); answer["error"] == nil {
					t.Fatalf("a lock that comes too late: %v", answer)
				}
				if found := locker.settle("find_lock", late.fields); found["ptlc_id"] != nil {
					t.Fatalf("the wallet found a lock that the contract refused: %v", found)
				}
			}
			if chain.balance(locker.address) != common.FromUint64(2*operatorsAmount) {
				t.Fatal("the wallet must have collected the ZNN of the refused lock")
			}
			// On a longer chain the lock could still come in time, so a program can ask for a surer answer.
			sure := maps.Clone(late.fields)
			refused := chain.calls()
			sure["confirmations"] = chain.MomentumPool().Height() - chain.confirmedAt(refused[len(refused)-1].answer) + 3
			for range 2 {
				if answer := <-locker.send("find_lock", sure); answer["unavailable"] == nil {
					t.Fatalf("a lock that a longer chain could still bring: %v", answer)
				}
				chain.produce(0)
			}
			if answer := <-locker.send("find_lock", sure); answer["unavailable"] != nil || answer["ptlc_id"] != nil {
				t.Fatalf("a lock that no longer chain brings: %v", answer)
			}

			if found := locker.settle("find_lock", second.fields); found["ptlc_id"] != nil {
				t.Fatalf("the wallet found a lock that nobody made: %v", found)
			}
			id = locker.insist("lock", second.fields)["ptlc_id"]
			reclaim := laneAFields{"ptlc_id": id}
			if answer := locker.insist("reclaim", reclaim); answer["error"] == nil {
				t.Fatalf("a reclaim before the lock expired: %v", answer)
			}
			chain.produce(86_400)
			locker.disturb(fault(locker), "reclaim", reclaim)
			reclaimed := locker.settle("reclaim", reclaim)["block"]
			gone := locker.insist("observe", reclaim)
			if gone["expiry"] != nil || gone["height"] == nil {
				t.Fatalf("the lock is still there: %v", gone)
			}

			calls := chain.calls()
			if len(calls) != 6 || !calls[0].is(locker.address, ptlc.SelectorCreate, 0) ||
				!calls[1].is(recipient.address, ptlc.SelectorUnlock, 1) || !calls[2].is(locker.address, ptlc.SelectorCreate, 1) ||
				!calls[3].is(locker.address, ptlc.SelectorCreate, 0) || !calls[4].is(locker.address, ptlc.SelectorReclaim, 0) ||
				!calls[5].is(locker.address, ptlc.SelectorReclaim, 1) {
				t.Fatalf("the contract has seen %d calls: %v", len(calls), calls)
			}
			if calls[1].answer.Hash.String() != unlocked || calls[5].answer.Hash.String() != reclaimed {
				t.Fatal("the wallet must name the block that closed the lock")
			}
			if height := chain.confirmedAt(calls[0].answer); seen["lock_height"] != float64(height) {
				t.Fatalf("the lock came with Momentum %d and not %v", height, seen["lock_height"])
			}
			held := recipient.insist("balance", laneAFields{"token": types.ZnnTokenStandard})
			if held["amount"] != first.fields["amount"] ||
				chain.balance(locker.address) != common.FromUint64(2*operatorsAmount) {
				t.Fatalf("the ZNN must be with the two accounts: %v", held)
			}
		})
	}
}

// A longer chain can drop a block that a Momentum held, and the Momentum that
// the block acknowledges.
func TestVaultLaneAWalletReorg(t *testing.T) {
	if os.Getenv("LANE_A_WALLET") == "" {
		t.Skip("set LANE_A_WALLET")
	}
	t.Parallel()
	chain := newOperatorsChain(t.Context(), t, laneAPace)
	locker, recipient := newLaneAWallet(chain, 3*operatorsAmount, operatorsQSR), newLaneAWallet(chain, 0, operatorsQSR)
	// apart puts some Momentums between the last step and the next one, so that a rollback drops the next one alone.
	apart := func() {
		for range 3 {
			chain.produce(0)
		}
	}
	rollBack := func(height uint64) {
		t.Helper()
		if err := chain.MomentumPool().RollbackTo(height); err != nil {
			t.Fatal(err)
		}
	}
	// only gives the contract's last call, after a check that it had no other of its kind.
	only := func(method [4]byte) operatorsCall {
		t.Helper()
		calls := chain.calls()
		last := calls[len(calls)-1]
		for _, call := range calls[:len(calls)-1] {
			if call.is(last.send.Address, method, len(last.answer.DescendantBlocks)) {
				t.Fatalf("the contract has seen a second call: %v", calls)
			}
		}
		return last
	}

	apart()
	lock := newLaneALock(chain, "dropped", recipient)
	first := locker.insist("lock", lock.fields)["ptlc_id"]
	acknowledged := only(ptlc.SelectorCreate).send.MomentumAcknowledged.Height
	// The Momentum that the block acknowledges stays, and so the same block comes back.
	rollBack(acknowledged)
	if again := locker.insist("lock", lock.fields)["ptlc_id"]; again != first ||
		only(ptlc.SelectorCreate).send.Hash.String() != first {
		t.Fatalf("lock %v has become %v", first, again)
	}
	// Without that Momentum the block is void. But the node could also be behind its chain, so the wallet waits for more
	// Momentums before it says that there is no lock. The chain changes while the wallet looks at it.
	chain.gate.set(func(method string, answer http.ResponseWriter, node func(http.ResponseWriter)) {
		if method == "ledger.getAccountBlocksByHeight" && chain.MomentumPool().Height() >= acknowledged {
			_ = chain.MomentumPool().RollbackTo(acknowledged - 1)
		}
		node(answer)
	})
	if answer := <-locker.send("find_lock", lock.fields); answer["unavailable"] == nil ||
		chain.MomentumPool().Height() != acknowledged-1 {
		t.Fatalf("the node's chain ends before the lock: %v", answer)
	}
	chain.gate.set(nil)
	if found := locker.settle("find_lock", lock.fields); found["ptlc_id"] != nil {
		t.Fatalf("the wallet found a lock that the chain has dropped: %v", found)
	}
	// Then another block takes its place.
	second := locker.insist("lock", lock.fields)["ptlc_id"]
	if second == first || only(ptlc.SelectorCreate).send.Hash.String() != second ||
		locker.insist("find_lock", lock.fields)["ptlc_id"] != second {
		t.Fatalf("lock %v has become %v", first, second)
	}

	// The same happens to a block that still waits for its Momentum. v1.0.0-rc1 lets go of it. An older node goes on
	// holding it, and would include no later block of the account.
	apart()
	unlock := laneAFields{"ptlc_id": second, "secret": hex.EncodeToString(lock.secret[:])}
	answers := recipient.send("unlock", unlock)
	for !chain.AccountPool().HasUncommittedBlocks(recipient.address) {
		time.Sleep(time.Millisecond)
	}
	stuck := chain.AccountPool().GetUncommittedAccountBlocksByAddress(recipient.address)[0]
	rollBack(stuck.MomentumAcknowledged.Height - 1)
	if answer := awaitMomentums(chain, answers); answer["unavailable"] == nil {
		t.Fatalf("a block without its Momentum: %v", answer)
	}
	left := chain.AccountPool().GetUncommittedAccountBlocksByAddress(recipient.address)
	if len(left) > 1 || len(left) == 1 && left[0].Hash != stuck.Hash {
		t.Fatalf("the node holds other blocks: %v", left)
	}
	t.Logf("the node holds %d blocks without their Momentum", len(left))
	block := recipient.insist("unlock", unlock)["block"]
	if closed := only(ptlc.SelectorUnlock); closed.answer.Hash.String() != block || closed.send.Hash == stuck.Hash ||
		!closed.is(recipient.address, ptlc.SelectorUnlock, 1) {
		t.Fatalf("the unlock ended as %v", block)
	} else if len(left) == 1 && closed.send.TotalPlasma <= stuck.TotalPlasma {
		// Of two that pay the same, the node takes the one with the smaller hash. That would be luck.
		t.Fatalf("the unlock pays %d plasma, and the one in its place %d", closed.send.TotalPlasma, stuck.TotalPlasma)
	}
	if chain.balance(recipient.address) != common.FromUint64(operatorsAmount) {
		t.Fatal("the recipient must have the ZNN once")
	}
}

// On a longer chain the contract can answer the same call with another payment.
// The recipient then has nothing from the first one.
func TestVaultLaneAWalletPayment(t *testing.T) {
	if os.Getenv("LANE_A_WALLET") == "" {
		t.Skip("set LANE_A_WALLET")
	}
	t.Parallel()
	chain := newOperatorsChain(t.Context(), t, laneAPace)
	locker, recipient := newLaneAWallet(chain, operatorsAmount, operatorsQSR), newLaneAWallet(chain, 0, operatorsQSR)
	lock := newLaneALock(chain, "paid twice", recipient)
	unlock := laneAFields{"secret": hex.EncodeToString(lock.secret[:])}
	unlock["ptlc_id"] = locker.insist("lock", lock.fields)["ptlc_id"]
	for range 3 {
		chain.produce(0)
	}
	first := recipient.settle("unlock", unlock)["block"]
	send := chain.calls()[1].send
	if err := chain.MomentumPool().RollbackTo(chain.confirmedAt(send) - 1); err != nil {
		t.Fatal(err)
	}
	// All nodes had the call, so the longer chain has it too.
	chain.produce(0)
	if !chain.knows(send) {
		chain.publish(send)
	}
	for range 3 {
		chain.produce(0)
	}
	if calls := chain.calls(); len(calls) != 2 || calls[1].send.Hash != send.Hash ||
		calls[1].answer.Hash.String() == first || chain.balance(recipient.address) != common.ZeroUint256() {
		t.Fatalf("expected another payment for the same call: %v", calls)
	}
	second := recipient.settle("unlock", unlock)["block"]
	if calls := chain.calls(); len(calls) != 2 || calls[1].answer.Hash.String() != second ||
		chain.balance(recipient.address) != common.FromUint64(operatorsAmount) {
		t.Fatalf("the unlock ended as %v, and the contract has seen %v", second, calls)
	}
}

// Anyone who knows the secret can have the contract pay the lock's recipient,
// before the recipient asks for that or while its own call is on its way. And
// anyone can make calls about a lock that lead to nothing.
func TestVaultLaneAWalletProxy(t *testing.T) {
	if os.Getenv("LANE_A_WALLET") == "" {
		t.Skip("set LANE_A_WALLET")
	}
	t.Parallel()
	chain := newOperatorsChain(t.Context(), t, laneAPace)
	locker, recipient := newLaneAWallet(chain, 2*operatorsAmount, operatorsQSR), newLaneAWallet(chain, 0, operatorsQSR)
	early, late := newLaneALock(chain, "opened before", recipient), newLaneALock(chain, "opened meanwhile", recipient)
	var unlocks [2]laneAFields
	for i, lock := range []laneALock{early, late} {
		unlocks[i] = laneAFields{"secret": hex.EncodeToString(lock.secret[:])}
		unlocks[i]["ptlc_id"] = locker.insist("lock", lock.fields)["ptlc_id"]
	}
	// proxy has the bank call the contract to open a lock for the recipient.
	proxy := func(unlock laneAFields, secret [32]byte) {
		t.Helper()
		lock, err := types.ParseHash(unlock["ptlc_id"].(string))
		if err != nil {
			t.Fatal(err)
		}
		message := ptlc.UnlockMessageHash(operatorsChainID, ptlc.PointTypeBIP340, lock, recipient.address)
		var aux [32]byte
		witness, err := crypto.SignBIP340(secret[:], message[:], aux[:])
		if err != nil {
			t.Fatal(err)
		}
		data, err := ptlc.ABI().PackMethod("ProxyUnlock", lock, recipient.address, witness[:])
		if err != nil {
			t.Fatal(err)
		}
		call, err := chain.BuildSignedUserSend(chain.bank, types.PtlcContract, types.ZnnTokenStandard,
			common.ZeroUint256(), data, pow.EmbeddedWResponsePlasma)
		if err != nil {
			t.Fatal(err)
		}
		chain.publish(call)
	}
	// The wallet asks for sixteen of the contract's blocks at a time. After these calls the one that pays for the first
	// lock begins the second sixteen.
	const useless = 14
	for range useless {
		proxy(unlocks[0], late.secret)
	}
	proxy(unlocks[0], early.secret)
	chain.produce(0)
	first := recipient.settle("unlock", unlocks[0])

	signed, opened := make(chan struct{}), make(chan struct{})
	var once sync.Once
	chain.gate.set(func(method string, answer http.ResponseWriter, node func(http.ResponseWriter)) {
		if method == publishMethod {
			once.Do(func() { close(signed) })
			<-opened
		}
		node(answer)
	})
	answers := recipient.send("unlock", unlocks[1])
	select {
	case <-signed:
	case answer := <-answers:
		t.Fatalf("the unlock of a lock that is still there: %v", answer)
	}
	proxy(unlocks[1], late.secret)
	chain.produce(0)
	close(opened)
	second := awaitMomentums(chain, answers)
	if again := recipient.insist("unlock", unlocks[1]); second["block"] == nil || !reflect.DeepEqual(again, second) {
		t.Fatalf("the unlock ended as %v, and then as %v", second, again)
	}
	// For the locker both locks are gone, and the ZNN with them.
	if answer := locker.insist("reclaim", unlocks[1]); answer["error"] == nil {
		t.Fatalf("a reclaim of a lock that the recipient has opened: %v", answer)
	}
	calls := chain.calls()
	if len(calls) != 2+useless+4 {
		t.Fatalf("the contract has seen %d calls: %v", len(calls), calls)
	}
	calls = calls[2+useless:]
	if !calls[0].is(chain.bank.Address, ptlc.SelectorProxyUnlock, 1) ||
		!calls[1].is(chain.bank.Address, ptlc.SelectorProxyUnlock, 1) ||
		!calls[2].is(recipient.address, ptlc.SelectorUnlock, 0) || !calls[3].is(locker.address, ptlc.SelectorReclaim, 0) {
		t.Fatalf("the contract has seen the calls %v", calls)
	}
	if calls[0].answer.Hash.String() != first["block"] || calls[1].answer.Hash.String() != second["block"] {
		t.Fatal("the wallet must name the block that closed the lock")
	}
	if chain.balance(recipient.address) != common.FromUint64(2*operatorsAmount) {
		t.Fatal("the recipient must have the ZNN of both locks")
	}
}

// A node that is stopping, or changing to another chain, refuses a block that it
// would take a moment later. The wallet then neither gives up nor says that
// there is no lock.
func TestVaultLaneAWalletRefusal(t *testing.T) {
	if os.Getenv("LANE_A_WALLET") == "" {
		t.Skip("set LANE_A_WALLET")
	}
	t.Parallel()
	chain := newOperatorsChain(t.Context(), t, laneAPace)
	locker, recipient := newLaneAWallet(chain, 2*operatorsAmount, operatorsQSR), newLaneAWallet(chain, 0, operatorsQSR)
	refuseOnce := func() {
		var refused atomic.Bool
		chain.gate.set(func(method string, answer http.ResponseWriter, node func(http.ResponseWriter)) {
			if method == publishMethod && refused.CompareAndSwap(false, true) {
				_, _ = io.WriteString(answer, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"retry"}}`)
				return
			}
			node(answer)
		})
	}

	lock := newLaneALock(chain, "refused", recipient)
	refuseOnce()
	id := locker.settle("lock", lock.fields)["ptlc_id"]
	refuseOnce()
	recipient.settle("unlock", laneAFields{"ptlc_id": id, "secret": hex.EncodeToString(lock.secret[:])})

	// After a crash the wallet has the block, and the node may be the one that is not ready.
	lost := newLaneALock(chain, "refused after a crash", recipient)
	locker.disturb(whenPublishing(func(func(http.ResponseWriter)) { locker.kill() }), "lock", lost.fields)
	refuseOnce()
	found := locker.settle("find_lock", lost.fields)["ptlc_id"]
	calls := chain.calls()
	if len(calls) != 3 || calls[0].send.Hash.String() != id || calls[2].send.Hash.String() != found {
		t.Fatalf("the wallet made %v and found %v, and the contract has seen %v", id, found, calls)
	}
}

// A node forgets its pending blocks when it stops. The wallet sends them again,
// each once the one below it is back.
func TestVaultLaneAWalletNodeLoss(t *testing.T) {
	if os.Getenv("LANE_A_WALLET") == "" {
		t.Skip("set LANE_A_WALLET")
	}
	t.Parallel()
	chain := newOperatorsChain(t.Context(), t, laneAPace)
	locker := newLaneAWallet(chain, 2*operatorsAmount, operatorsQSR)
	// Without a Momentum the wallet need not wait long.
	locker.restart("-patience", "300ms")
	first, second := newLaneALock(chain, "below", locker), newLaneALock(chain, "above", locker)
	for _, lock := range []laneALock{first, second} {
		if answer := <-locker.send("lock", lock.fields); answer["unavailable"] == nil {
			t.Fatalf("a lock without a Momentum: %v", answer)
		}
	}
	pending := chain.AccountPool().GetUncommittedAccountBlocksByAddress(locker.address)
	if len(pending) != 2 {
		t.Fatalf("the node holds %d pending blocks", len(pending))
	}
	chain.restart()
	// The blocks have waited long, but the network gets them only when the node does. So the same ones come back.
	for range 6 {
		chain.produce(0)
	}
	// Neither lock is there. But the node may have the first block when the connection breaks, and then the second one
	// could follow.
	chain.gate.set(whenPublishing(func(func(http.ResponseWriter)) {}))
	for _, lock := range []laneALock{first, second} {
		if answer := <-locker.send("find_lock", lock.fields); answer["unavailable"] == nil {
			t.Fatalf("the wallet has signed a lock and says: %v", answer)
		}
	}
	chain.gate.set(nil)
	// A program knows only its own lock, which can be the upper one.
	for i, lock := range []laneALock{second, first} {
		if found := locker.insist("find_lock", lock.fields)["ptlc_id"]; found != pending[1-i].Hash.String() {
			t.Fatalf("lock %s has become %v", pending[1-i].Hash, found)
		}
	}
	if calls := chain.calls(); len(calls) != 2 {
		t.Fatalf("the contract has seen %d calls: %v", len(calls), calls)
	}
}

// Whoever has lost the program's directory and the wallet's still has the key
// file, and the lock's ID from the log.
func TestVaultLaneAWalletReclaim(t *testing.T) {
	if os.Getenv("LANE_A_WALLET") == "" {
		t.Skip("set LANE_A_WALLET")
	}
	t.Parallel()
	chain := newOperatorsChain(t.Context(), t, laneAPace)
	locker, recipient := newLaneAWallet(chain, operatorsAmount, operatorsQSR), newLaneAWallet(chain, 0, operatorsQSR)
	id := locker.insist("lock", newLaneALock(chain, "lost", recipient).fields)["ptlc_id"].(string)
	locker.stop()
	command := append(slices.Clone(locker.command[1:]), "-reclaim", id)
	command[slices.Index(command, "-state")+1] = t.TempDir()
	type end struct {
		block string
		err   error
	}
	byHand := func() end {
		ends := make(chan end, 1)
		go func() {
			said, err := exec.CommandContext(chain.ctx, locker.command[0], command...).Output()
			var failed *exec.ExitError
			if errors.As(err, &failed) {
				err = errors.New(string(failed.Stderr))
			}
			ends <- end{strings.TrimSpace(string(said)), err}
		}()
		return awaitMomentums(chain, ends)
	}
	if early := byHand(); early.err == nil || !strings.Contains(early.err.Error(), "the contract refused the call") {
		t.Fatalf("a reclaim before the lock expired: %v", early)
	}
	chain.produce(86_400)
	first := byHand()
	if second := byHand(); first.err != nil || second != first {
		t.Fatalf("the reclaim by hand: %v, and then %v", first, second)
	}
	calls := chain.calls()
	if last := calls[len(calls)-1]; last.answer.Hash.String() != first.block ||
		chain.balance(locker.address) != common.FromUint64(operatorsAmount) {
		t.Fatalf("the reclaim ended as %v, and the contract has seen %v", first, calls)
	}
}

// A node sends a block to its peers only when it gets it. If it has none then,
// the wallet has to make the network hear of the block later.
func TestVaultLaneAWalletPeers(t *testing.T) {
	if os.Getenv("LANE_A_WALLET") == "" {
		t.Skip("set LANE_A_WALLET")
	}
	t.Parallel()
	chain := newOperatorsChain(t.Context(), t, laneAPace)
	w := newLaneAWallet(chain, operatorsAmount, operatorsQSR)
	own := chain.join("party")
	w.restart("-rpc", own.url, "-patience", "300ms")

	// The node has no peers when the wallet receives the ZNN for a second lock.
	payment := chain.fund(w.address, operatorsAmount, operatorsQSR)
	own.follow(chain)
	own.restart()
	w.stop()
	received := w.receive(payment)
	for !own.AccountPool().HasUncommittedBlocks(w.address) {
		select {
		case err := <-received:
			t.Fatalf("receive without the network: %v", err)
		case <-time.After(time.Millisecond):
		}
	}
	own.follow(chain)
	if err := awaitMomentums(chain, received); err != nil {
		t.Fatalf("receive what the network has left out: %v", err)
	}
	w.start(operatorsChainID)

	// unheard asks for something while the node has no peers, and gives the block that the wallet makes.
	unheard := func(op string, fields laneAFields) *nom.AccountBlock {
		t.Helper()
		answer := w.ask(op, fields)
		pending := own.AccountPool().GetUncommittedAccountBlocksByAddress(w.address)
		if answer["unavailable"] == nil || len(pending) == 0 {
			t.Fatalf("%s without the network: %v", op, answer)
		}
		return pending[len(pending)-1]
	}

	own.restart()
	low, high := newLaneALock(chain, "low", w), newLaneALock(chain, "high", w)
	first, second := unheard("lock", low.fields), unheard("lock", high.fields)
	own.follow(chain)
	// The network lacks both, so the second lock gets the place of the first one. Until a Momentum holds it there, the
	// first one could still appear.
	for _, lock := range []laneALock{high, low} {
		if answer := <-w.send("find_lock", lock.fields); answer["unavailable"] == nil {
			t.Fatalf("the wallet has signed a lock and says: %v", answer)
		}
	}
	id := w.insist("find_lock", high.fields)["ptlc_id"]
	if found := w.settle("find_lock", low.fields); found["ptlc_id"] != nil {
		t.Fatalf("the wallet found a lock whose place another has: %v", found)
	}
	other := w.insist("lock", low.fields)["ptlc_id"]
	if id == nil || id == second.Hash.String() || other == nil || other == first.Hash.String() {
		t.Fatalf("the locks %s and %s have become %v and %v", first.Hash, second.Hash, other, id)
	}

	// The network can also hear of a block after all. Here it takes the block just before the node gets the next one.
	own.restart()
	unlock := laneAFields{"ptlc_id": id, "secret": hex.EncodeToString(high.secret[:])}
	third := unheard("unlock", unlock)
	var heard atomic.Bool
	own.gate.set(func(method string, answer http.ResponseWriter, node func(http.ResponseWriter)) {
		if method == publishMethod && heard.CompareAndSwap(false, true) {
			// Once it has peers and new Momentums, the node may have sent the block again by itself.
			if _, err := chain.HTTPCall(publishMethod, []any{third}); err != nil && !chain.knows(third) {
				t.Errorf("the network refused the unlock: %v", err)
			}
			for own.AccountPool().HasUncommittedBlocks(w.address) && t.Context().Err() == nil {
				time.Sleep(time.Millisecond)
			}
		}
		node(answer)
	})
	own.follow(chain)
	unlocked := w.insist("unlock", unlock)["block"]
	calls := chain.calls()
	if len(calls) != 3 || calls[0].send.Hash.String() != id || calls[1].send.Hash.String() != other ||
		calls[2].send.Hash != third.Hash || calls[2].answer.Hash.String() != unlocked {
		t.Fatalf("the wallet closed the lock with %v, and the contract has seen %v", unlocked, calls)
	}
}

// A Momentum can come while the wallet looks at a lock. What it says must still
// be true at the height that it names.
func TestVaultLaneAWalletView(t *testing.T) {
	if os.Getenv("LANE_A_WALLET") == "" {
		t.Skip("set LANE_A_WALLET")
	}
	t.Parallel()
	chain := newOperatorsChain(t.Context(), t, laneAPace)
	locker, recipient := newLaneAWallet(chain, operatorsAmount, operatorsQSR), newLaneAWallet(chain, 0, operatorsQSR)
	lock := newLaneALock(chain, "seen", recipient)
	id := locker.insist("lock", lock.fields)["ptlc_id"]
	// Every other answer about the lock reaches the wallet one Momentum late.
	var looks atomic.Int64
	chain.gate.set(func(method string, answer http.ResponseWriter, node func(http.ResponseWriter)) {
		if method != "embedded.ptlc.getById" || looks.Add(1)%2 == 0 {
			node(answer)
			return
		}
		height, late := chain.MomentumPool().Height(), httptest.NewRecorder()
		node(late)
		for chain.MomentumPool().Height() == height && t.Context().Err() == nil {
			time.Sleep(time.Millisecond)
		}
		// The node compresses its answers, and says so in a header.
		maps.Copy(answer.Header(), late.Header())
		_, _ = answer.Write(late.Body.Bytes())
	})
	views := []laneAFields{locker.insist("observe", laneAFields{"ptlc_id": id})}
	unlocked := recipient.send("unlock", laneAFields{"ptlc_id": id, "secret": hex.EncodeToString(lock.secret[:])})
	for open := true; open; {
		view := locker.insist("observe", laneAFields{"ptlc_id": id})
		views, open = append(views, view), view["expiry"] != nil
	}
	if answer := awaitMomentums(chain, unlocked); answer["block"] == nil {
		t.Fatalf("the unlock ended as %v", answer)
	}
	closed := chain.confirmedAt(chain.calls()[1].answer)
	for _, view := range views {
		if open := view["expiry"] != nil; open != (view["height"].(float64) < float64(closed)) {
			t.Fatalf("the lock was closed at %d, and the wallet said: %v", closed, view)
		}
	}
}

// Others fill the Momentums and offer more than they have to. A lock and the call that opens it go through as long as
// this party's own plasma is worth more, and with work where it is not. How long the work takes is a matter of luck, and
// the price moves meanwhile. The test has these Momentums to itself, since the wallets work on all processors.
func TestVaultLaneAWalletCrowd(t *testing.T) {
	if os.Getenv("LANE_A_WALLET") == "" {
		t.Skip("set LANE_A_WALLET")
	}
	for name, sizes := range map[string]struct{ qsr, most, momentums uint64 }{
		"plasma": {150, 2, 8}, "work": {operatorsQSR, 3, 500},
	} {
		t.Run(name, func(t *testing.T) {
			var crowd []*wallet.KeyPair
			for seed := byte(0x80); len(crowd) < 25; seed++ {
				crowd = append(crowd, NewDeterministicKeyPair(seed))
			}
			chain := newOperatorsChain(t.Context(), t, 200*time.Millisecond, crowd...)
			locker, recipient := newLaneAWallet(chain, operatorsAmount, sizes.qsr), newLaneAWallet(chain, 0, sizes.qsr)
			for _, party := range []*laneAWallet{locker, recipient} {
				party.restart("-patience", "20s")
			}
			lock := newLaneALock(chain, name, recipient)
			chain.most = sizes.most
			for range 15 {
				chain.produce(0)
			}
			within := func(party *laneAWallet, op string, fields laneAFields) laneAFields {
				// The wallet signs when a place is cheapest, and that is when the others come.
				for _, yes := chain.tempting(); !yes; _, yes = chain.tempting() {
					chain.produce(0)
				}
				began := chain.MomentumPool().Height()
				answer := party.insist(op, fields)
				took := chain.MomentumPool().Height() - began
				t.Logf("%s took %d Momentums", op, took)
				if answer["error"] != nil || took > sizes.momentums {
					t.Fatalf("%s after %d Momentums: %v", op, took, answer)
				}
				return answer
			}
			unlock := laneAFields{"secret": hex.EncodeToString(lock.secret[:])}
			unlock["ptlc_id"] = within(locker, "lock", lock.fields)["ptlc_id"]
			within(recipient, "unlock", unlock)
			if chain.balance(recipient.address) != common.FromUint64(operatorsAmount) {
				t.Fatal("the recipient must have the ZNN")
			}
			for _, call := range chain.calls() {
				t.Logf("base plasma %d, fused %d, work %d", call.send.BasePlasma, call.send.FusedPlasma,
					call.send.Difficulty/pow.PoWDifficultyPerPlasma)
				if worked := call.send.Difficulty > 0; worked && name == "plasma" {
					t.Fatal("an account with plasma of its own must not work")
				}
			}
		})
	}
}

// Without enough plasma the wallet works for its block. It signs for one test
// network, only one wallet at a time uses a key, and no new key replaces an old
// one.
func TestVaultLaneAWalletLimits(t *testing.T) {
	if os.Getenv("LANE_A_WALLET") == "" {
		t.Skip("set LANE_A_WALLET")
	}
	t.Parallel()
	chain := newOperatorsChain(t.Context(), t, laneAPace)
	// A lock takes the plasma of 25 QSR, and a call that opens one that of 35.
	poor := newLaneAWallet(chain, operatorsAmount, 20)
	if answer := poor.insist("plasma", nil); answer["available"] != float64(20*pow.PlasmaPerFusionUnit) ||
		answer["unlock"] != float64(pow.EmbeddedWResponsePlasma) {
		t.Fatalf("the wallet says of its plasma: %v", answer)
	}
	// Blocks that are not confirmed yet hold on to theirs.
	chain.gate.set(func(method string, answer http.ResponseWriter, node func(http.ResponseWriter)) {
		if method != priceMethod {
			node(answer)
			return
		}
		_, _ = io.WriteString(answer, `{"jsonrpc": "2.0", "id": 1, "result": {"availablePlasma": 21000}}`)
	})
	if answer := poor.insist("plasma", nil); answer["available"] != float64(21000) {
		t.Fatalf("the wallet counts plasma that is spent: %v", answer)
	}
	chain.gate.set(nil)
	// Another party could take back what it has fused.
	poor.restart("-plasma-owner", poor.address.String())
	if answer := poor.insist("plasma", nil); answer["available"] != float64(0) {
		t.Fatalf("the wallet counts the plasma of others: %v", answer)
	}
	// Each request leaves the work after a moment, even if the price is so high that it would never be done, and the
	// next one goes on with it.
	poor.restart("-patience", "300ms")
	work := func(fields laneAFields) (answer laneAFields) {
		for range 600 {
			if answer = poor.ask("lock", fields); answer["unavailable"] == nil {
				break
			}
		}
		return answer
	}
	fields := newLaneALock(chain, "poor", poor).fields
	chain.gate.set(func(method string, answer http.ResponseWriter, node func(http.ResponseWriter)) {
		if method != priceMethod {
			node(answer)
			return
		}
		_, _ = io.WriteString(answer, `{"jsonrpc": "2.0", "id": 1, "result": {"basePlasma": 52500,
			"availablePlasma": 0, "requiredFusedPlasma": 52500, "requiredDifficulty": 1000000000000000000}}`)
	})
	select {
	case answer := <-poor.send("lock", fields):
		if answer["unavailable"] == nil {
			t.Fatalf("the wallet did work without end and says: %v", answer)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the wallet works without end")
	}
	// The price can rise while the wallet works, and then the node refuses the block. The next one needs no new work if
	// the old is good enough for it.
	var refused, dearer atomic.Bool
	chain.gate.set(func(method string, answer http.ResponseWriter, node func(http.ResponseWriter)) {
		switch {
		case method == publishMethod && !dearer.Load():
			refused.Store(true)
			_, _ = io.WriteString(answer, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"retry"}}`)
		case method == priceMethod && refused.Load():
			var price struct {
				Result map[string]uint64 `json:"result"`
			}
			recorder := httptest.NewRecorder()
			node(recorder)
			// The wallet's client takes compressed answers.
			plain, err := gzip.NewReader(recorder.Body)
			if err == nil {
				err = json.NewDecoder(plain).Decode(&price)
			}
			if err != nil || price.Result == nil {
				t.Errorf("the node gave no price: %v", err)
				return
			}
			price.Result["requiredDifficulty"]++
			dearer.Store(true)
			_ = json.NewEncoder(answer).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": price.Result})
		default:
			node(answer)
		}
	})
	poor.restart("-patience", "3s")
	if answer := work(fields); answer["ptlc_id"] == nil {
		t.Fatalf("the lock ended as %v", answer)
	}
	chain.gate.set(nil)
	poor.restart("-patience", "300ms")
	if blocks := poor.kept("lock-" + fields["point"].(string)); len(blocks) != 2 ||
		blocks[1].Difficulty != blocks[0].Difficulty+1 || blocks[1].Nonce != blocks[0].Nonce {
		t.Fatalf("the wallet worked anew, or not at all: %v", blocks)
	}
	if calls := chain.calls(); len(calls) != 1 || calls[0].send.Difficulty == 0 {
		t.Fatalf("expected one lock with work: %v", calls)
	}
	// The ZNN is spent.
	unpaid := newLaneALock(chain, "too much", poor)
	if answer := work(unpaid.fields); answer["error"] == nil {
		t.Fatalf("a lock of ZNN that the account lacks: %v", answer)
	}
	if found := poor.settle("find_lock", unpaid.fields); found["ptlc_id"] != nil {
		t.Fatalf("the wallet found a lock that the node refused: %v", found)
	}

	alter := func(option, value string) *exec.Cmd {
		arguments := append([]string{}, poor.command[1:]...)
		return exec.Command(poor.command[0], append(arguments, option, value)...)
	}
	for option, refused := range map[string]struct{ value, reason string }{
		"-chain":         {"1", "mainnet"},
		"-state":         {t.TempDir(), "another wallet uses"},
		"-password-file": {os.DevNull, "decryption failed"},
		"-create":        {"", "in the way"},
	} {
		output, err := alter(option, refused.value).CombinedOutput()
		if err == nil || !strings.Contains(string(output), refused.reason) {
			t.Fatalf("a wallet with %s %s: %v, %s", option, refused.value, err, output)
		}
	}
	poor.stop()
	poor.command = append(poor.command, "-chain", "1778")
	poor.start(1778)
	if answer := poor.ask("frontier", nil); answer["error"] == nil {
		t.Fatalf("a wallet for another chain follows this one: %v", answer)
	}
}
