package praxis

import (
	"math/big"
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
