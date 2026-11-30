package praxis

import (
	"errors"
	"math/big"
	"runtime"
	"slices"
	"testing"
	"time"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
)

func TestBabyStepTableCollision(t *testing.T) {
	table := babyStepTable[uint32]{make([]uint64, 5), make([]uint32, 5)}
	table.insert(4, 0)
	table.insert(9, 1)
	table.insert(4, 2)
	var visited []int
	table.match(4, func(step int) bool {
		visited = append(visited, step)
		return step == 2
	})
	if !slices.Equal(visited, []int{0, 2}) {
		t.Fatalf("the wrapped probe must retain each matching step, got %v", visited)
	}
	table.match(14, func(int) bool {
		t.Fatal("a different fingerprint was returned")
		return false
	})
}

func TestSignedSearchLargeTable(t *testing.T) {
	_, _, g1, g2 := bw6.Generators()
	base, err := bw6.Pair([]bw6.G1Affine{g1}, []bw6.G2Affine{g2})
	if err != nil {
		t.Fatal(err)
	}
	const babySteps = 1 << 18
	offset := big.NewInt(-7*babySteps + 229)
	var target bw6.GT
	target.Exp(base, offset)
	started := time.Now()
	found, err := searchSigned(t.Context(), base, target, big.NewInt(7*babySteps),
		SearchBudget{BabySteps: babySteps, GiantSteps: 8})
	if err != nil || found.Cmp(offset) != 0 {
		t.Fatalf("the signed search should recover %s, got %v: %v", offset, found, err)
	}
	t.Logf("PRAXIS_SIGNED_SEARCH baby_steps=%d giant_rounds=8 negative_offset=%s elapsed_ms=%d",
		babySteps, offset, time.Since(started).Milliseconds())
}

func TestSignedSearchParallelRounds(t *testing.T) {
	_, _, g1, g2 := bw6.Generators()
	base, err := bw6.Pair([]bw6.G1Affine{g1}, []bw6.G2Affine{g2})
	if err != nil {
		t.Fatal(err)
	}
	const width, rounds = 256, 1 << 17
	budget := SearchBudget{BabySteps: width, GiantSteps: rounds}
	bound := big.NewInt(width * (rounds + 2))
	positive := big.NewInt(width*(rounds-1) + 47)
	negative := big.NewInt(-width*(rounds-2) + 3)
	procs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(procs)
	for _, workers := range []int{1, 4} {
		runtime.GOMAXPROCS(workers)
		started := time.Now()
		for _, offset := range []*big.Int{positive, negative} {
			var target bw6.GT
			target.Exp(base, offset)
			found, err := searchSigned(t.Context(), base, target, bound, budget)
			if err != nil || found.Cmp(offset) != 0 {
				t.Fatalf("expected %s with %d workers, got %v: %v", offset, workers, found, err)
			}
		}
		t.Logf("PRAXIS_SIGNED_SEARCH_ROUNDS workers=%d giant_rounds=%d searches=2 elapsed_ms=%d",
			workers, rounds, time.Since(started).Milliseconds())
	}
	var beyond bw6.GT
	beyond.Exp(base, big.NewInt(width*(rounds+1)))
	if found, err := searchSigned(t.Context(), base, beyond, bound, budget); found != nil || !errors.Is(err, ErrSearchBudget) {
		t.Fatalf("expected the shared round budget to stop the search, got %v: %v", found, err)
	}
}
