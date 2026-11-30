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
)

// SearchBudget bounds the table size and the number of outward rounds in
// the signed search. Each round after the first visits both signs.
type SearchBudget struct {
	BabySteps, GiantSteps int
}

var ErrSearchBudget = errors.New("Praxis signed search exhausted its budget")

type babyStepIndex interface {
	~uint32 | ~uint64
}

// Steps are stored one-based so that a zero step marks an empty slot.
// Separate slices avoid padding between a fingerprint and its step index.
type babyStepTable[I babyStepIndex] struct {
	fingerprints []uint64
	steps        []I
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
	t.fingerprints[slot], t.steps[slot] = fingerprint, I(step+1)
}

func (t babyStepTable[I]) match(fingerprint uint64, verify func(int) bool) {
	for slot := int(fingerprint % uint64(len(t.steps))); t.steps[slot] != 0; slot = t.next(slot) {
		if t.fingerprints[slot] == fingerprint && verify(int(t.steps[slot])-1) {
			return
		}
	}
}

func searchFingerprint(point *bw6.GT) uint64 {
	encoded := point.Bytes()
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
	table, interval, err := buildBabyStepTable[I](ctx, base, count, slots)
	if err != nil {
		return nil, err
	}
	return scanGiantSteps(ctx, table, base, target, interval, bound, giantSteps, count)
}

func buildBabyStepTable[I babyStepIndex](ctx context.Context, base bw6.GT, count, slots int) (babyStepTable[I], bw6.GT, error) {
	table := babyStepTable[I]{make([]uint64, slots), make([]I, slots)}
	var value bw6.GT
	value.SetOne()
	for i := range count {
		if i%4096 == 0 {
			if err := ctx.Err(); err != nil {
				return babyStepTable[I]{}, bw6.GT{}, err
			}
		}
		table.insert(searchFingerprint(&value), i)
		value.Mul(&value, &base)
	}
	return table, value, nil
}

func scanGiantSteps[I babyStepIndex](ctx context.Context, table babyStepTable[I], base, target, interval bw6.GT,
	bound *big.Int, giantSteps, count int) (*big.Int, error) {
	workers := min(runtime.GOMAXPROCS(0), max(1, giantSteps/4096))
	searchContext, cancel := context.WithCancel(ctx)
	defer cancel()
	var found *big.Int
	var finish sync.Once
	var done sync.WaitGroup
	for start := range workers {
		done.Go(func() {
			candidate := searchGiantRounds(searchContext, table, base, target, interval, bound, giantSteps, count, start, workers)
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
func searchGiantRounds[I babyStepIndex](ctx context.Context, table babyStepTable[I], base, target, interval bw6.GT,
	bound *big.Int, giantSteps, count, start, workers int,
) *big.Int {
	width := big.NewInt(int64(count))
	stride := big.NewInt(int64(workers))
	var forward, backward bw6.GT
	forward.Exp(interval, stride)
	backward.Inverse(&forward)
	upper, lower := target, target
	var offset, negative, lastNegative big.Int
	if start > 0 {
		var initial bw6.GT
		offset.SetInt64(int64(start))
		initial.Exp(interval, &offset)
		lower.Mul(&lower, &initial)
		upper.Mul(&upper, initial.Inverse(&initial))
		offset.Mul(&offset, width)
	}
	stride.Mul(stride, width)
	find := func(point *bw6.GT, start *big.Int) *big.Int {
		var found *big.Int
		table.match(searchFingerprint(point), func(i int) bool {
			candidate := new(big.Int).Add(start, big.NewInt(int64(i)))
			var magnitude big.Int
			if magnitude.Abs(candidate).Cmp(bound) > 0 {
				return false
			}
			var check bw6.GT
			if !check.Exp(base, candidate).Equal(&target) {
				return false
			}
			found = candidate
			return true
		})
		return found
	}
	for round := uint64(start); round < uint64(giantSteps); round += uint64(workers) {
		if ctx.Err() != nil {
			return nil
		}
		if offset.Cmp(bound) <= 0 {
			if found := find(&upper, &offset); found != nil {
				return found
			}
		}
		if round > 0 {
			if found := find(&lower, negative.Neg(&offset)); found != nil {
				return found
			}
		}
		if lastNegative.Sub(&offset, width).Cmp(bound) >= 0 {
			break
		}
		upper.Mul(&upper, &backward)
		lower.Mul(&lower, &forward)
		offset.Add(&offset, stride)
	}
	return nil
}
