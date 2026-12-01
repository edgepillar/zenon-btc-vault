package praxis

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"math/bits"
	"runtime"
	"sync"
	"sync/atomic"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fp"
)

// SearchBudget bounds the baby table and the signed exponent interval.
// For a table of b steps and g intervals, it covers [-b(g-1), bg-1].
type SearchBudget struct {
	BabySteps, GiantSteps int
}

var ErrSearchBudget = errors.New("Praxis signed search exhausted its budget")

type babyStepLookup interface {
	match(uint64, func(int) bool)
}

// Publish the tag and one-based step together. Zero denotes an empty
// slot, and inserts never move or remove a slot claimed by a worker.
type compactBabyStepTable []atomic.Uint64

func (t compactBabyStepTable) insert(fingerprint uint64, step int) {
	entry := (fingerprint & 0xffffffff00000000) | uint64(step+1)
	for slot := int(fingerprint % uint64(len(t))); ; slot = nextBabyStepSlot(slot, len(t)) {
		if t[slot].Load() == 0 && t[slot].CompareAndSwap(0, entry) {
			return
		}
	}
}

func (t compactBabyStepTable) match(fingerprint uint64, verify func(int) bool) {
	tag := fingerprint >> 32
	for slot := int(fingerprint % uint64(len(t))); ; slot = nextBabyStepSlot(slot, len(t)) {
		entry := t[slot].Load()
		if entry == 0 || (entry>>32 == tag && verify(int(uint32(entry))-1)) {
			return
		}
	}
}

// The wider table keeps the one-based index in a separate slice. Its
// builder uses one worker.
type wideBabyStepTable struct {
	tags  []uint32
	steps []uint64
}

func nextBabyStepSlot(slot, size int) int {
	slot++
	if slot == size {
		return 0
	}
	return slot
}

func (t wideBabyStepTable) insert(fingerprint uint64, step int) {
	slot := int(fingerprint % uint64(len(t.steps)))
	for t.steps[slot] != 0 {
		slot = nextBabyStepSlot(slot, len(t.steps))
	}
	t.tags[slot], t.steps[slot] = uint32(fingerprint>>32), uint64(step+1)
}

func (t wideBabyStepTable) match(fingerprint uint64, verify func(int) bool) {
	tag := uint32(fingerprint >> 32)
	for slot := int(fingerprint % uint64(len(t.steps))); t.steps[slot] != 0; slot = nextBabyStepSlot(slot, len(t.steps)) {
		if t.tags[slot] == tag && verify(int(t.steps[slot])-1) {
			return
		}
	}
}

func searchFingerprint(coefficient *bw6.E3) uint64 {
	// Inversion fixes B0 in the target subgroup. Hash its reduced Montgomery
	// coefficients directly for the in-memory index of both signs. A match
	// still requires exact exponentiation.
	var encoded [3 * fp.Bytes]byte
	words := encoded[:0]
	for _, element := range [3]*fp.Element{&coefficient.A0, &coefficient.A1, &coefficient.A2} {
		for _, limb := range element {
			words = binary.LittleEndian.AppendUint64(words, limb)
		}
	}
	digest := sha256.Sum256(words)
	return binary.BigEndian.Uint64(digest[:8])
}

type searchTrace struct {
	previous, current bw6.E3
}

func newSearchTrace(value, step *bw6.GT) searchTrace {
	var previous bw6.GT
	previous.Conjugate(step).Mul(&previous, value)
	return searchTrace{previous: previous.B0, current: value.B0}
}

// For z[n] = z[0]*s^n in the target subgroup, s^-1 is the conjugate
// of s. The sum s+s^-1 = 2*s.B0 lies in E3, so the relation
// z[n+1] = (s+s^-1)*z[n] - z[n-1] also holds on B0 alone.
func (t *searchTrace) advance(stepTrace *bw6.E3) {
	var next bw6.E3
	next.Mul(stepTrace, &t.current).Sub(&next, &t.previous)
	t.previous, t.current = t.current, next
}

func searchCenter(packed []byte, count int, width uint64) (center, bound *big.Int) {
	weight := 0
	for _, b := range packed {
		weight += bits.OnesCount8(b)
	}
	var n, g, halfSum, term big.Int
	n.SetInt64(int64(count))
	g.SetUint64(width)
	term.Add(&g, big.NewInt(1))
	bound = new(big.Int).Mul(&term, big.NewInt(int64(count)+1))
	halfSum.Mul(&term, &n).Add(&halfSum, big.NewInt(1)).Rsh(&halfSum, 1)
	term.Add(&g, big.NewInt(3)).Mul(&term, big.NewInt(2+2*int64(weight)-int64(count)))
	term.Div(&term, big.NewInt(4))
	return new(big.Int).Add(&halfSum, &term), bound
}

func searchSigned(ctx context.Context, base, target bw6.GT, bound *big.Int, limits SearchBudget) (*big.Int, error) {
	if target.IsOne() {
		return new(big.Int), nil
	}
	if base.IsOne() || bound.Sign() < 0 || limits.BabySteps <= 0 || limits.GiantSteps <= 0 {
		return nil, ErrSearchBudget
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if base.IsZero() || target.IsZero() || !base.IsInSubGroup() || !target.IsInSubGroup() {
		return nil, errors.New("Praxis signed search requires elements in the target subgroup")
	}
	count := limits.BabySteps
	if bound.IsInt64() && bound.Int64() < int64(count) {
		count = int(bound.Int64()) + 1
	}
	// Keep the table below 75 percent occupancy and check its maximum
	// backing size before allocation.
	slots := uint64(count) + uint64(count)/3 + 1
	if slots > uint64(math.MaxInt/16) {
		return nil, ErrSearchBudget
	}
	table, err := buildBabyStepTable(ctx, base, count, int(slots))
	if err != nil {
		return nil, err
	}
	return scanGiantSteps(ctx, table, base, target, bound, limits.GiantSteps, count)
}

func buildBabyStepTable(ctx context.Context, base bw6.GT, count, slots int) (babyStepLookup, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if uint64(count) > math.MaxUint32 {
		table := wideBabyStepTable{make([]uint32, slots), make([]uint64, slots)}
		fillBabySteps(ctx, base, 0, count, table.insert)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return table, nil
	}
	table := make(compactBabyStepTable, slots)
	workers := min(runtime.GOMAXPROCS(0), max(1, count/4096))
	batch, remainder := count/workers, count%workers
	var group sync.WaitGroup
	for worker := range workers {
		start := worker*batch + min(worker, remainder)
		end := start + batch
		if worker < remainder {
			end++
		}
		group.Go(func() { fillBabySteps(ctx, base, start, end, table.insert) })
	}
	group.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return table, nil
}

func fillBabySteps(ctx context.Context, base bw6.GT, start, end int, insert func(uint64, int)) {
	var value bw6.GT
	value.Exp(base, big.NewInt(int64(start)))
	trace := newSearchTrace(&value, &base)
	var stepTrace bw6.E3
	stepTrace.Double(&base.B0)
	for i := start; i < end; i++ {
		if (i-start)%4096 == 0 {
			if ctx.Err() != nil {
				return
			}
		}
		insert(searchFingerprint(&trace.current), i)
		trace.advance(&stepTrace)
	}
}

type signedSearchIntervals struct {
	width, lower, upper big.Int
	rounds              int
}

func newSignedSearchIntervals(bound *big.Int, giantSteps, count int) signedSearchIntervals {
	var intervals signedSearchIntervals
	size := big.NewInt(int64(count))
	var limit big.Int
	limit.SetInt64(int64(giantSteps)).Mul(&limit, size)
	intervals.lower.Sub(&limit, size)
	if intervals.lower.Cmp(bound) > 0 {
		intervals.lower.Set(bound)
	}
	intervals.lower.Neg(&intervals.lower)
	intervals.upper.Sub(&limit, big.NewInt(1))
	if intervals.upper.Cmp(bound) > 0 {
		intervals.upper.Set(bound)
	}

	// Each anchor covers b-1 steps in either direction, so successive
	// anchors can be separated by 2b-1 with the same table and bounds.
	intervals.width.SetInt64(int64(count)*2 - 1)
	var rounds big.Int
	rounds.SetInt64(int64(count)-1).Add(&rounds, &intervals.upper).Quo(&rounds, &intervals.width)
	intervals.rounds = int(rounds.Int64()) + 1
	return intervals
}

func runSignedSearchWorkers(ctx context.Context, rounds int, scan func(context.Context, int, int) *big.Int) (*big.Int, error) {
	workers := min(runtime.GOMAXPROCS(0), max(1, rounds/4096))
	searchContext, cancel := context.WithCancel(ctx)
	defer cancel()
	var found *big.Int
	var finish sync.Once
	var done sync.WaitGroup
	for start := range workers {
		done.Go(func() {
			candidate := scan(searchContext, start, workers)
			if candidate != nil {
				finish.Do(func() {
					found = candidate
					cancel()
				})
			}
		})
	}
	done.Wait()
	if found != nil {
		return found, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, ErrSearchBudget
}

type giantSearch struct {
	signedSearchIntervals
	base, target, factor bw6.GT
}

func scanGiantSteps(ctx context.Context, table babyStepLookup, base, target bw6.GT,
	bound *big.Int, giantSteps, count int) (*big.Int, error) {
	search := giantSearch{signedSearchIntervals: newSignedSearchIntervals(bound, giantSteps, count), base: base, target: target}
	search.factor.Exp(base, &search.width)
	return runSignedSearchWorkers(ctx, search.rounds, func(ctx context.Context, start, workers int) *big.Int {
		return searchGiantRounds(ctx, table, &search, start, workers)
	})
}

// Each worker owns every interval at its starting index modulo workers.
// It advances both signs and reads the shared, immutable baby-step table.
func searchGiantRounds(ctx context.Context, table babyStepLookup, search *giantSearch, start, workers int) *big.Int {
	stride := big.NewInt(int64(workers))
	var forward, backward bw6.GT
	forward.Exp(search.factor, stride)
	backward.Conjugate(&forward)
	upper, lower := search.target, search.target
	var offset, negative big.Int
	if start > 0 {
		var initial bw6.GT
		offset.SetInt64(int64(start))
		initial.Exp(search.factor, &offset)
		lower.Mul(&lower, &initial)
		upper.Mul(&upper, initial.Conjugate(&initial))
		offset.Mul(&offset, &search.width)
	}
	upperTrace, lowerTrace := newSearchTrace(&upper, &backward), newSearchTrace(&lower, &forward)
	var stepTrace bw6.E3
	stepTrace.Double(&forward.B0)
	stride.Mul(stride, &search.width)
	verify := func(candidate *big.Int) bool {
		if candidate.Cmp(&search.lower) < 0 || candidate.Cmp(&search.upper) > 0 {
			return false
		}
		var check bw6.GT
		return check.Exp(search.base, candidate).Equal(&search.target)
	}
	find := func(coefficient *bw6.E3, anchor *big.Int) *big.Int {
		var found *big.Int
		table.match(searchFingerprint(coefficient), func(i int) bool {
			step := big.NewInt(int64(i))
			candidate := new(big.Int).Add(anchor, step)
			if verify(candidate) || (i > 0 && verify(candidate.Sub(anchor, step))) {
				found = candidate
				return true
			}
			return false
		})
		return found
	}
	for round := uint64(start); round < uint64(search.rounds); round += uint64(workers) {
		if ctx.Err() != nil {
			return nil
		}
		if found := find(&upperTrace.current, &offset); found != nil {
			return found
		}
		if round > 0 {
			if found := find(&lowerTrace.current, negative.Neg(&offset)); found != nil {
				return found
			}
		}
		upperTrace.advance(&stepTrace)
		lowerTrace.advance(&stepTrace)
		offset.Add(&offset, stride)
	}
	return nil
}
