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
	values [16]fp.Element
	index  int
}

type bn254SearchProjection [6]fp.Element

func (p *bn254SearchProjection) project(value *bn254.E6) fp.Element {
	var sum, term fp.Element
	for i, component := range [6]*fp.Element{&value.B0.A0, &value.B0.A1, &value.B1.A0, &value.B1.A1, &value.B2.A0, &value.B2.A1} {
		sum.Add(&sum, term.Mul(&p[i], component))
	}
	return sum
}

// For a unitary step s, s^(p^6) = s^-1. The six conjugate inverse
// pairs give the reciprocal polynomial prod_i (X² - 2*C0(s^(p^i))*X + 1).
// Frobenius permutes the factors, so its coefficients are in Fp.
// See Praxis §5.2 for the base-field recurrence used in the search.
func bn254SearchRecurrence(step bn254.GT) [6]fp.Element {
	var polynomial [13]bn254.E6
	polynomial[0].SetOne()
	for i := range 6 {
		var linear, product bn254.E6
		linear.Double(&step.C0).Neg(&linear)
		for j := 2*i + 2; j > 0; j-- {
			polynomial[j].Add(&polynomial[j], product.Mul(&polynomial[j-1], &linear))
			if j >= 2 {
				polynomial[j].Add(&polynomial[j], &polynomial[j-2])
			}
		}
		step.Frobenius(&step)
	}
	var coeffs [6]fp.Element
	for i := range coeffs {
		coeffs[i].Neg(&polynomial[6+i].B0.A0)
	}
	return coeffs
}

func newBN254SearchTrace(value, step *bn254.GT, projection *bn254SearchProjection) bn254SearchTrace {
	var start bn254.GT
	start.Exp(*step, big.NewInt(-11)).Mul(&start, value)
	var trace bn254SearchTrace
	for i := range 11 {
		trace.values[i] = projection.project(&start.C0)
		start.Mul(&start, step)
	}
	trace.index = 11
	trace.values[trace.index] = projection.project(&value.C0)
	return trace
}

func (t *bn254SearchTrace) advance(coeffs *[6]fp.Element) {
	next := t.index + 1
	middle := next - 6
	var value, pair fp.Element
	value.Mul(&coeffs[0], &t.values[middle&15])
	for i := 1; i < len(coeffs); i++ {
		pair.Add(&t.values[(middle-i)&15], &t.values[(middle+i)&15]).Mul(&pair, &coeffs[i])
		value.Add(&value, &pair)
	}
	t.index = next & 15
	t.values[t.index].Sub(&value, &t.values[(next-12)&15])
}

func (t *bn254SearchTrace) fingerprint() uint64 {
	// Conjugation preserves C0. Both signs share a projection, and every
	// fingerprint match is still checked in the full target group.
	var encoded [fp.Bytes]byte
	words := encoded[:0]
	for _, limb := range t.values[t.index] {
		words = binary.LittleEndian.AppendUint64(words, limb)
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
	var projection bn254SearchProjection
	projection[0].SetOne()
	for i := 1; i < len(projection); i++ {
		if _, err := projection[i].SetRandom(); err != nil {
			return nil, err
		}
	}
	babyRecurrence := bn254SearchRecurrence(base)
	table := make(compactBabyStepTable, int(slots))
	workers := min(runtime.GOMAXPROCS(0), max(1, count/4096))
	var group sync.WaitGroup
	for i := range workers {
		start, end := count*i/workers, count*(i+1)/workers
		group.Go(func() {
			var first bn254.GT
			first.Exp(base, big.NewInt(int64(start)))
			trace := newBN254SearchTrace(&first, &base, &projection)
			for j := start; j < end; j++ {
				if (j-start)%4096 == 0 && ctx.Err() != nil {
					return
				}
				table.insert(trace.fingerprint(), j)
				trace.advance(&babyRecurrence)
			}
		})
	}
	group.Wait()
	return scanBN254GiantSteps(ctx, table, base, target, bound, count, budget.GiantSteps, &projection)
}

func scanBN254GiantSteps(ctx context.Context, table compactBabyStepTable, base, target bn254.GT,
	bound *big.Int, count, rounds int, projection *bn254SearchProjection) (*big.Int, error) {
	intervals := newSignedSearchIntervals(bound, rounds, count)
	var factor bn254.GT
	factor.Exp(base, &intervals.width)
	return runSignedSearchWorkers(ctx, intervals.rounds, func(ctx context.Context, start, workers int) *big.Int {
		// Round indices are interleaved so all workers search near the
		// center first while reading the same immutable table.
		workerIndex := big.NewInt(int64(start))
		workerCount := big.NewInt(int64(workers))
		var initial, forward, backward bn254.GT
		initial.Exp(factor, workerIndex)
		forward.Exp(factor, workerCount)
		backward.Conjugate(&forward)
		var upper, lower bn254.GT
		lower.Mul(&target, &initial)
		upper.Mul(&target, initial.Conjugate(&initial))
		upperTrace := newBN254SearchTrace(&upper, &backward, projection)
		lowerTrace := newBN254SearchTrace(&lower, &forward, projection)
		recurrence := bn254SearchRecurrence(forward)
		var index, anchor, candidate, step big.Int

		find := func(trace *bn254SearchTrace, round uint64, negative bool) bool {
			matched := false
			table.match(trace.fingerprint(), func(baby int) bool {
				// The recurrence and table use the round index. Compute the
				// full signed exponent only for a possible table match.
				anchor.Mul(&intervals.width, index.SetUint64(round))
				if negative {
					anchor.Neg(&anchor)
				}
				for _, signed := range [2]int{baby, -baby} {
					candidate.Add(&anchor, step.SetInt64(int64(signed)))
					if candidate.Cmp(&intervals.lower) >= 0 && candidate.Cmp(&intervals.upper) <= 0 {
						var actual bn254.GT
						if actual.Exp(base, &candidate).Equal(&target) {
							matched = true
							return true
						}
					}
				}
				return false
			})
			return matched
		}
		for round, scanned := uint64(start), 0; round < uint64(intervals.rounds); round, scanned = round+uint64(workers), scanned+1 {
			if scanned%256 == 0 && ctx.Err() != nil {
				return nil
			}
			if find(&upperTrace, round, false) || (round != 0 && find(&lowerTrace, round, true)) {
				return &candidate
			}
			upperTrace.advance(&recurrence)
			lowerTrace.advance(&recurrence)
		}
		return nil
	})
}
