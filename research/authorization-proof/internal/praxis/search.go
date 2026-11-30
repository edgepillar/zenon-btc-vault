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

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fp"
)

// SearchBudget bounds the baby table and the signed exponent interval.
// For a table of b steps and g intervals, it covers [-b(g-1), bg-1].
type SearchBudget struct {
	BabySteps, GiantSteps int
}

var ErrSearchBudget = errors.New("Praxis signed search exhausted its budget")

type babyStepIndex interface {
	~uint32 | ~uint64
}

// Steps are stored one-based so that a zero step marks an empty slot.
// The full digest prefix selects the first slot. A shorter tag filters
// occupied slots before the exact group check.
type babyStepTable[I babyStepIndex] struct {
	tags  []uint32
	steps []I
}

func (t babyStepTable[I]) next(slot int) int {
	slot++
	if slot == len(t.steps) {
		return 0
	}
	return slot
}

func (t babyStepTable[I]) insert(fingerprint uint64, step int) {
	slot := int(fingerprint % uint64(len(t.steps)))
	for t.steps[slot] != 0 {
		slot = t.next(slot)
	}
	t.tags[slot], t.steps[slot] = uint32(fingerprint>>32), I(step+1)
}

func (t babyStepTable[I]) match(fingerprint uint64, verify func(int) bool) {
	tag := uint32(fingerprint >> 32)
	for slot := int(fingerprint % uint64(len(t.steps))); t.steps[slot] != 0; slot = t.next(slot) {
		if t.tags[slot] == tag && verify(int(t.steps[slot])-1) {
			return
		}
	}
}

func searchFingerprint(point *bw6.GT) uint64 {
	// On GT, inversion is conjugation, which fixes the B0 coefficients.
	// This indexes both signs. A match still requires exact exponentiation.
	var encoded [3 * fp.Bytes]byte
	a0, a1, a2 := point.B0.A0.Bytes(), point.B0.A1.Bytes(), point.B0.A2.Bytes()
	copy(encoded[:fp.Bytes], a0[:])
	copy(encoded[fp.Bytes:2*fp.Bytes], a1[:])
	copy(encoded[2*fp.Bytes:], a2[:])
	digest := sha256.Sum256(encoded[:])
	return binary.BigEndian.Uint64(digest[:8])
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
	// backing size before allocating either slice.
	slots := uint64(count) + uint64(count)/3 + 1
	if slots > uint64(math.MaxInt/16) {
		return nil, ErrSearchBudget
	}
	if uint64(count) <= math.MaxUint32 {
		return searchWithTable[uint32](ctx, base, target, bound, limits.GiantSteps, count, int(slots))
	}
	return searchWithTable[uint64](ctx, base, target, bound, limits.GiantSteps, count, int(slots))
}

func searchWithTable[I babyStepIndex](ctx context.Context, base, target bw6.GT, bound *big.Int,
	giantSteps, count, slots int) (*big.Int, error) {
	table, err := buildBabyStepTable[I](ctx, base, count, slots)
	if err != nil {
		return nil, err
	}
	return scanGiantSteps(ctx, table, base, target, bound, giantSteps, count)
}

func buildBabyStepTable[I babyStepIndex](ctx context.Context, base bw6.GT, count, slots int) (babyStepTable[I], error) {
	table := babyStepTable[I]{make([]uint32, slots), make([]I, slots)}
	var value bw6.GT
	value.SetOne()
	for i := range count {
		if i%4096 == 0 {
			if err := ctx.Err(); err != nil {
				return babyStepTable[I]{}, err
			}
		}
		table.insert(searchFingerprint(&value), i)
		value.Mul(&value, &base)
	}
	return table, nil
}

type giantSearch struct {
	base, target, factor bw6.GT
	width, lower, upper  big.Int
	rounds               int
}

func scanGiantSteps[I babyStepIndex](ctx context.Context, table babyStepTable[I], base, target bw6.GT,
	bound *big.Int, giantSteps, count int) (*big.Int, error) {
	search := giantSearch{base: base, target: target}
	size := big.NewInt(int64(count))
	var limit big.Int
	limit.SetInt64(int64(giantSteps)).Mul(&limit, size)
	search.lower.Sub(&limit, size)
	if search.lower.Cmp(bound) > 0 {
		search.lower.Set(bound)
	}
	search.lower.Neg(&search.lower)
	search.upper.Sub(&limit, big.NewInt(1))
	if search.upper.Cmp(bound) > 0 {
		search.upper.Set(bound)
	}

	// Each anchor covers b-1 steps in either direction, so successive
	// anchors can be separated by 2b-1 with the same table and bounds.
	width := int64(count)*2 - 1
	search.width.SetInt64(width)
	search.factor.Exp(base, &search.width)
	var rounds big.Int
	rounds.SetInt64(int64(count)-1).Add(&rounds, &search.upper).Quo(&rounds, &search.width)
	search.rounds = int(rounds.Int64()) + 1
	workers := min(runtime.GOMAXPROCS(0), max(1, search.rounds/4096))
	searchContext, cancel := context.WithCancel(ctx)
	defer cancel()
	var found *big.Int
	var finish sync.Once
	var done sync.WaitGroup
	for start := range workers {
		done.Go(func() {
			candidate := searchGiantRounds(searchContext, table, &search, start, workers)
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

// Each worker owns every interval at its starting index modulo workers.
// It advances both signs and reads the shared, immutable baby-step table.
func searchGiantRounds[I babyStepIndex](ctx context.Context, table babyStepTable[I], search *giantSearch, start, workers int) *big.Int {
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
	stride.Mul(stride, &search.width)
	verify := func(candidate *big.Int) bool {
		if candidate.Cmp(&search.lower) < 0 || candidate.Cmp(&search.upper) > 0 {
			return false
		}
		var check bw6.GT
		return check.Exp(search.base, candidate).Equal(&search.target)
	}
	find := func(point *bw6.GT, anchor *big.Int) *big.Int {
		var found *big.Int
		table.match(searchFingerprint(point), func(i int) bool {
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
		if found := find(&upper, &offset); found != nil {
			return found
		}
		if round > 0 {
			if found := find(&lower, negative.Neg(&offset)); found != nil {
				return found
			}
		}
		upper.Mul(&upper, &backward)
		lower.Mul(&lower, &forward)
		offset.Add(&offset, stride)
	}
	return nil
}
