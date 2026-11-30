package praxis

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"os"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fp"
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

func TestSignedSearchFingerprintPaths(t *testing.T) {
	_, _, g1, g2 := bw6.Generators()
	base, err := bw6.Pair([]bw6.G1Affine{g1}, []bw6.G2Affine{g2})
	if err != nil {
		t.Fatal(err)
	}
	var accumulated bw6.GT
	accumulated.SetOne()
	for exponent := range int64(128) {
		var powered, decoded, inverse bw6.GT
		powered.Exp(base, big.NewInt(exponent))
		encoded := powered.Bytes()
		if err := decoded.SetBytes(encoded[:]); err != nil {
			t.Fatal(err)
		}
		inverse.Inverse(&decoded)
		want := searchFingerprint(&accumulated.B0)
		if searchFingerprint(&powered.B0) != want || searchFingerprint(&decoded.B0) != want || searchFingerprint(&inverse.B0) != want {
			t.Fatalf("power, product, decoded point and inverse differ for exponent %d", exponent)
		}
		accumulated.Mul(&accumulated, &base)
	}
}

func TestSignedSearchTrace(t *testing.T) {
	_, _, g1, g2 := bw6.Generators()
	base, err := bw6.Pair([]bw6.G1Affine{g1}, []bw6.G2Affine{g2})
	if err != nil {
		t.Fatal(err)
	}
	for _, stride := range []int64{1, 9, -9} {
		var step bw6.GT
		step.Exp(base, big.NewInt(stride))
		var stepTrace bw6.E3
		stepTrace.Double(&step.B0)
		for _, start := range []int64{0, 29, -37} {
			var value bw6.GT
			value.Exp(base, big.NewInt(start))
			trace := newSearchTrace(&value, &step)
			for index := range 128 {
				if trace.current != value.B0 {
					t.Fatalf("trace for start %d and stride %d differs at step %d", start, stride, index)
				}
				value.Mul(&value, &step)
				trace.advance(&stepTrace)
			}
		}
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
	if inverse.Equal(&base) || searchFingerprint(&inverse.B0) != searchFingerprint(&base.B0) {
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

func BenchmarkPraxisSearchFingerprint(b *testing.B) {
	_, _, g1, g2 := bw6.Generators()
	base, err := bw6.Pair([]bw6.G1Affine{g1}, []bw6.G2Affine{g2})
	if err != nil {
		b.Fatal(err)
	}
	var points [128]bw6.GT
	points[0].SetOne()
	for i := 1; i < len(points); i++ {
		points[i].Mul(&points[i-1], &base)
	}
	for _, variant := range []struct {
		name string
		hash func(*bw6.E3) uint64
	}{
		{"field-bytes", func(coefficient *bw6.E3) uint64 {
			var encoded [3 * fp.Bytes]byte
			a0, a1, a2 := coefficient.A0.Bytes(), coefficient.A1.Bytes(), coefficient.A2.Bytes()
			copy(encoded[:fp.Bytes], a0[:])
			copy(encoded[fp.Bytes:2*fp.Bytes], a1[:])
			copy(encoded[2*fp.Bytes:], a2[:])
			digest := sha256.Sum256(encoded[:])
			return binary.BigEndian.Uint64(digest[:8])
		}},
		{"montgomery-words", searchFingerprint},
	} {
		b.Run(variant.name, func(b *testing.B) {
			for i := 0; b.Loop(); i++ {
				variant.hash(&points[i%len(points)].B0)
			}
		})
	}
}

func BenchmarkPraxisSearchTraversal(b *testing.B) {
	_, _, g1, g2 := bw6.Generators()
	base, err := bw6.Pair([]bw6.G1Affine{g1}, []bw6.G2Affine{g2})
	if err != nil {
		b.Fatal(err)
	}
	var start bw6.GT
	start.Exp(base, big.NewInt(23))
	b.Run("target-group", func(b *testing.B) {
		value := start
		b.ReportAllocs()
		for b.Loop() {
			searchFingerprint(&value.B0)
			value.Mul(&value, &base)
		}
	})
	b.Run("cubic-trace", func(b *testing.B) {
		trace := newSearchTrace(&start, &base)
		var stepTrace bw6.E3
		stepTrace.Double(&base.B0)
		b.ReportAllocs()
		for b.Loop() {
			searchFingerprint(&trace.current)
			trace.advance(&stepTrace)
		}
	})
}
