package praxis

import (
	"context"
	"crypto/sha256"
	"errors"
	"math/big"
	"math/bits"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
)

// SearchBudget bounds the table size and the number of outward rounds in
// the signed search. Each round after the first visits both signs.
type SearchBudget struct {
	BabySteps, GiantSteps int
}

var ErrSearchBudget = errors.New("Praxis signed search exhausted its budget")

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
	if base.IsOne() || limits.BabySteps <= 0 || limits.GiantSteps <= 0 {
		return nil, ErrSearchBudget
	}
	count := limits.BabySteps
	if bound.IsInt64() && bound.Int64() < int64(count) {
		count = int(bound.Int64()) + 1
	}
	table := make(map[[32]byte]int, count)
	var value bw6.GT
	value.SetOne()
	for i := range count {
		if i%4096 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		encoded := value.Bytes()
		table[sha256.Sum256(encoded[:])] = i
		value.Mul(&value, &base)
	}
	stride := big.NewInt(int64(count))
	var forward, backward bw6.GT
	forward.Set(&value)
	backward.Inverse(&forward)
	upper, lower := target, target
	var offset, negative, lastNegative big.Int
	find := func(point bw6.GT, start *big.Int) *big.Int {
		encoded := point.Bytes()
		i, found := table[sha256.Sum256(encoded[:])]
		if !found {
			return nil
		}
		candidate := new(big.Int).Add(start, big.NewInt(int64(i)))
		var magnitude big.Int
		if magnitude.Abs(candidate).Cmp(bound) > 0 {
			return nil
		}
		var check bw6.GT
		if check.Exp(base, candidate).Equal(&target) {
			return candidate
		}
		return nil
	}
	for i := 0; i < limits.GiantSteps; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if offset.Cmp(bound) <= 0 {
			if found := find(upper, &offset); found != nil {
				return found, nil
			}
		}
		if i > 0 {
			if found := find(lower, negative.Neg(&offset)); found != nil {
				return found, nil
			}
		}
		if lastNegative.Sub(&offset, stride).Cmp(bound) >= 0 {
			break
		}
		upper.Mul(&upper, &backward)
		lower.Mul(&lower, &forward)
		offset.Add(&offset, stride)
	}
	return nil, ErrSearchBudget
}
