package praxis

import (
	"errors"
	"math/big"
	"os"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
)

func TestBabyStepTableCollision(t *testing.T) {
	const first = 1<<32 + 3
	const sameTag = first + 5
	const differentTag = first + (5 << 32)
	for _, table := range []interface {
		babyStepLookup
		insert(uint64, int)
	}{make(compactBabyStepTable, 5), wideBabyStepTable{make([]uint32, 5), make([]uint64, 5)}} {
		table.insert(first, 0)
		table.insert(differentTag, 1)
		table.insert(sameTag, 2)
		var visited []int
		table.match(sameTag, func(step int) bool {
			visited = append(visited, step)
			return step == 2
		})
		if !slices.Equal(visited, []int{0, 2}) {
			t.Fatalf("the wrapped probe must retain each matching step, got %v", visited)
		}
		table.match(differentTag+(5<<32), func(int) bool {
			t.Fatal("a different tag was returned")
			return false
		})
	}
}

func TestBabyStepTableConcurrentBuild(t *testing.T) {
	const entries, slots = 64, 97
	const fingerprint = slots - 1
	table := make(compactBabyStepTable, slots)
	var group sync.WaitGroup
	for step := range entries {
		group.Go(func() { table.insert(fingerprint, step) })
	}
	group.Wait()
	var seen [entries]bool
	table.match(fingerprint, func(step int) bool {
		if step < 0 || step >= len(seen) || seen[step] {
			t.Fatalf("invalid or duplicate step %d after concurrent insertion", step)
		}
		seen[step] = true
		return false
	})
	for step, present := range seen {
		if !present {
			t.Fatalf("concurrent insertion lost step %d", step)
		}
	}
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

func TestSignedSearchWindowBoundaries(t *testing.T) {
	_, _, g1, g2 := bw6.Generators()
	base, err := bw6.Pair([]bw6.G1Affine{g1}, []bw6.G2Affine{g2})
	if err != nil {
		t.Fatal(err)
	}
	var inverse bw6.GT
	inverse.Inverse(&base)
	if inverse.Equal(&base) || searchFingerprint(&inverse) != searchFingerprint(&base) {
		t.Fatal("the lookup must associate both signs with the same fingerprint")
	}
	for _, fixture := range []struct{ baby, giant, bound, first, last int }{
		{baby: 4, giant: 5, bound: 21, first: -16, last: 19},
		{baby: 4, giant: 1, bound: 21, first: 0, last: 3},
		{baby: 4, giant: 5, bound: 3, first: -3, last: 3},
		{baby: 1, giant: 4, bound: 5, first: -3, last: 3},
	} {
		budget := SearchBudget{BabySteps: fixture.baby, GiantSteps: fixture.giant}
		bound := big.NewInt(int64(fixture.bound))
		for offset := fixture.first - 1; offset <= fixture.last+1; offset++ {
			want := big.NewInt(int64(offset))
			var target bw6.GT
			target.Exp(base, want)
			found, err := searchSigned(t.Context(), base, target, bound, budget)
			if offset < fixture.first || offset > fixture.last {
				if found != nil || !errors.Is(err, ErrSearchBudget) {
					t.Fatalf("offset %d outside [%d, %d] was not refused: %v, %v", offset, fixture.first, fixture.last, found, err)
				}
			} else if err != nil || found == nil || found.Cmp(want) != 0 {
				t.Fatalf("offset %d inside [%d, %d] was not recovered: %v, %v", offset, fixture.first, fixture.last, found, err)
			}
		}
	}
}

func TestSignedSearchProductionTable(t *testing.T) {
	if os.Getenv("PRAXIS_MEASURE_FULL_TABLE") != "true" {
		t.Skip("The hosted opening-cost job provisions the full baby-step table")
	}
	_, _, g1, g2 := bw6.Generators()
	base, err := bw6.Pair([]bw6.G1Affine{g1}, []bw6.G2Affine{g2})
	if err != nil {
		t.Fatal(err)
	}
	const babySteps, rounds = 1 << 28, 1 << 20
	const slots = babySteps + babySteps/3 + 1
	t.Logf("PRAXIS_FULL_TABLE_START baby_steps=%d slots=%d table_bytes=%d workers=%d",
		babySteps, slots, 8*int64(slots), runtime.GOMAXPROCS(0))
	started := time.Now()
	table, err := buildBabyStepTable(t.Context(), base, babySteps, slots)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PRAXIS_FULL_TABLE_BUILT elapsed_ms=%d", time.Since(started).Milliseconds())
	bound := big.NewInt(int64(babySteps) * (rounds + 1))
	for _, offset := range []int64{int64(babySteps)*(rounds-1) + 47, -int64(babySteps)*(rounds-2) + 3} {
		want := big.NewInt(offset)
		var target bw6.GT
		target.Exp(base, want)
		started = time.Now()
		found, err := scanGiantSteps(t.Context(), table, base, target, bound, rounds, babySteps)
		if err != nil || found == nil || found.Cmp(want) != 0 {
			t.Fatalf("the full table did not recover the expected offset %d: %v, %v", offset, found, err)
		}
		t.Logf("PRAXIS_FULL_TABLE_SCAN giant_round_budget=%d fixture_sign=%d elapsed_ms=%d", rounds, want.Sign(), time.Since(started).Milliseconds())
	}
}
