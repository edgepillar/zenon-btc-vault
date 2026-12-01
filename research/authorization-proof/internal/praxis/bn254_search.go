package praxis

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"math/big"
	"runtime"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
)

type bn254SearchTrace struct {
	previous, current bn254.E6
}

func newBN254SearchTrace(value, step *bn254.GT) bn254SearchTrace {
	var previous bn254.GT
	previous.Conjugate(step).Mul(&previous, value)
	return bn254SearchTrace{previous.C0, value.C0}
}

func (t *bn254SearchTrace) advance(stepTrace *bn254.E6) {
	var next bn254.E6
	next.Mul(stepTrace, &t.current).Sub(&next, &t.previous)
	t.previous, t.current = t.current, next
}

func bn254SearchFingerprint(trace *bn254.E6) uint64 {
	// Conjugation preserves C0. The same table indexes both signs.
	var encoded [6 * fp.Bytes]byte
	words := encoded[:0]
	for _, coefficient := range [6]*fp.Element{&trace.B0.A0, &trace.B0.A1, &trace.B1.A0, &trace.B1.A1, &trace.B2.A0, &trace.B2.A1} {
		for _, limb := range coefficient {
			words = binary.LittleEndian.AppendUint64(words, limb)
		}
	}
	digest := sha256.Sum256(words)
	return binary.BigEndian.Uint64(digest[:8])
}

func searchBN254Signed(ctx context.Context, base, target bn254.GT, bound *big.Int, budget SearchBudget) (*big.Int, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if bound.Sign() < 0 || budget.BabySteps <= 0 || budget.GiantSteps <= 0 {
		return nil, ErrSearchBudget
	}
	if target.IsOne() {
		return new(big.Int), nil
	}
	if base.IsOne() || base.IsZero() || target.IsZero() || !base.IsInSubGroup() || !target.IsInSubGroup() {
		return nil, ErrSearchBudget
	}
	count := budget.BabySteps
	if bound.IsInt64() && bound.Int64() < int64(count) {
		count = int(bound.Int64()) + 1
	}
	slots := uint64(count) + uint64(count)/3 + 1
	if uint64(count) > math.MaxUint32 || slots > uint64(math.MaxInt/8) {
		return nil, ErrSearchBudget
	}
	table := make(compactBabyStepTable, int(slots))
	var babyStepTrace bn254.E6
	babyStepTrace.Double(&base.C0)
	workers := min(runtime.GOMAXPROCS(0), max(1, count/4096))
	var group sync.WaitGroup
	for i := range workers {
		start, end := count*i/workers, count*(i+1)/workers
		group.Go(func() {
			var first bn254.GT
			first.Exp(base, big.NewInt(int64(start)))
			trace := newBN254SearchTrace(&first, &base)
			for j := start; j < end; j++ {
				if (j-start)%4096 == 0 && ctx.Err() != nil {
					return
				}
				table.insert(bn254SearchFingerprint(&trace.current), j)
				trace.advance(&babyStepTrace)
			}
		})
	}
	group.Wait()
	return scanBN254GiantSteps(ctx, table, base, target, bound, count, budget.GiantSteps)
}

func scanBN254GiantSteps(ctx context.Context, table compactBabyStepTable, base, target bn254.GT, bound *big.Int, count, rounds int) (*big.Int, error) {
	width := big.NewInt(int64(count))
	var forward, backward bn254.GT
	forward.Exp(base, width)
	backward.Conjugate(&forward)
	traces := [2]bn254SearchTrace{newBN254SearchTrace(&target, &backward), newBN254SearchTrace(&target, &forward)}
	var stepTrace bn254.E6
	stepTrace.Double(&forward.C0)
	var stride, maxStride, lower, offset, candidate, distance big.Int
	maxStride.Add(bound, big.NewInt(int64(count-1)))
	lower.Mul(width, big.NewInt(1-int64(rounds)))
	for round := 0; round < rounds && stride.Cmp(&maxStride) <= 0; round++ {
		if round%4096 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		for side := range traces {
			if side == 0 || round != 0 {
				offset.Set(&stride)
				if side == 1 {
					offset.Neg(&offset)
				}
				matched := false
				table.match(bn254SearchFingerprint(&traces[side].current), func(baby int) bool {
					for _, step := range [2]int{baby, -baby} {
						candidate.Add(&offset, distance.SetInt64(int64(step)))
						if candidate.Cmp(&lower) < 0 || distance.Abs(&candidate).Cmp(bound) > 0 {
							continue
						}
						var actual bn254.GT
						if actual.Exp(base, &candidate).Equal(&target) {
							matched = true
							return true
						}
					}
					return false
				})
				if matched {
					return &candidate, nil
				}
			}
			traces[side].advance(&stepTrace)
		}
		stride.Add(&stride, width)
	}
	return nil, ErrSearchBudget
}
