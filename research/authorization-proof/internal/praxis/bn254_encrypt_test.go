package praxis

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

func TestBN254CiphertextStream(t *testing.T) {
	t.Run("Default", func(t *testing.T) {
		statement, p := bn254Fixture(t)
		checkBN254CiphertextStream(t, statement, p)
	})
	t.Run("DegreeOneFormMatrix", func(t *testing.T) {
		statement, p := bn254Fixture(t)
		p.RingDegree, p.MatrixRows = 1, 3
		checkBN254CiphertextStream(t, statement, p)
	})
	t.Run("AlternateChunks", func(t *testing.T) {
		statement := bn254RepeatedFixture(t, 16)
		p := BN254Parameters{RingDegree: 2, MatrixRows: 15, LeftLegs: 4, RightLegs: 4,
			QuotientChunks: 22, RemainderChunks: 16, ExtensionConstant: *new(fr.Element).SetUint64(5), SearchRange: 16}
		checkBN254CiphertextStream(t, statement, p)
	})
}

func checkBN254CiphertextStream(t *testing.T, statement *bqs.LinkedQuadraticSystem, p BN254Parameters) {
	t.Helper()
	binding := sha256.Sum256([]byte("bound BN254 fixture"))
	payload := []byte("BN254 fixture payload")
	size, err := BN254CiphertextSize(p, statement, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	var encoded bytes.Buffer
	if n, err := EncryptBN254(t.Context(), p, statement, binding, payload, &encoded, size-1); !errors.Is(err, ErrCiphertextBudget) || n != 0 || encoded.Len() != 0 {
		t.Fatalf("expected a preflight budget refusal: %d, %v", n, err)
	}
	if n, err := EncryptBN254(t.Context(), p, statement, binding, payload, &encoded, size); err != nil || n != size || int64(encoded.Len()) != size {
		t.Fatalf("expected a complete BN254 ciphertext: %d, %v", n, err)
	}
	ciphertext := bytes.Clone(encoded.Bytes())
	prefixBytes := bn254HeaderBytes + len(payload) + payloadTag
	prefix := bytes.NewReader(ciphertext)
	if err := CheckBN254CiphertextHeader(p, statement, binding, len(payload), prefix, size); err != nil ||
		prefix.Len() != len(ciphertext)-prefixBytes {
		t.Fatalf("the public header check consumed unexpected bytes: %v", err)
	}
	alteredLayout := p
	alteredLayout.SearchRange++
	if err := CheckBN254CiphertextHeader(alteredLayout, statement, binding, len(payload),
		bytes.NewReader(ciphertext[:prefixBytes]), size); err == nil {
		t.Fatal("the public header accepted a different search range")
	}
	alteredLayout = p
	alteredLayout.QuotientChunks = 1
	alteredSize, err := BN254CiphertextSize(alteredLayout, statement, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckBN254CiphertextHeader(alteredLayout, statement, binding, len(payload),
		bytes.NewReader(ciphertext[:prefixBytes]), alteredSize); err == nil {
		t.Fatal("the public header accepted a different quotient split")
	}
	if err := CheckBN254CiphertextHeader(p, statement, binding, len(payload),
		bytes.NewReader(ciphertext[:prefixBytes-1]), size); err == nil {
		t.Fatal("the public header accepted a truncated encrypted payload")
	}
	packed, err := statement.Pack(fr.Vector{fr.One()})
	if err != nil {
		t.Fatal(err)
	}
	search := SearchBudget{BabySteps: 32, GiantSteps: 8}
	open := func(stream, witness []byte, pin [32]byte) ([]byte, error) {
		return DecryptBN254Pinned(t.Context(), p, statement, binding, witness, len(payload), bytes.NewReader(stream), size, search, pin)
	}
	pin := sha256.Sum256(ciphertext)
	if got, err := open(ciphertext, packed, pin); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("the valid BN254 witness did not open the authenticated payload: %v", err)
	}
	if _, err := open(ciphertext, make([]byte, len(packed)), pin); err == nil {
		t.Fatal("an invalid BN254 witness opened the ciphertext")
	}
	tampered := bytes.Clone(ciphertext)
	tampered[bn254HeaderBytes] ^= 1
	if _, err := open(tampered, packed, pin); !errors.Is(err, ErrCiphertextDigest) {
		t.Fatalf("expected the pinned stream digest to refuse an altered payload: %v", err)
	}
	if _, err := open(tampered, packed, sha256.Sum256(tampered)); err == nil {
		t.Fatal("an altered BN254 payload authenticated with its updated stream digest")
	}
	if _, err := open(ciphertext[:len(ciphertext)-1], packed, pin); err == nil {
		t.Fatal("a truncated BN254 ciphertext opened")
	}
	const trailingBytes = 4096
	trailing := bytes.NewReader(append(bytes.Clone(ciphertext), make([]byte, trailingBytes)...))
	if _, err := DecryptBN254Pinned(t.Context(), p, statement, binding, packed, len(payload), trailing, size, search, pin); err == nil ||
		trailing.Len() != trailingBytes-1 {
		t.Fatalf("expected trailing-data refusal after one extra byte, got %d bytes left: %v", trailing.Len(), err)
	}
	header := encoded.Next(bn254HeaderBytes)
	const magicBytes = len(bn254StreamMagic)
	if string(header[:magicBytes]) != bn254StreamMagic || !bytes.Equal(header[magicBytes:magicBytes+sha256.Size], binding[:]) {
		t.Fatal("the BN254 header differs from the registered binding")
	}
	layout, err := bn254CipherLayout(p, statement)
	if err != nil {
		t.Fatal(err)
	}
	statementID, err := statement.StatementDigest()
	if err != nil {
		t.Fatal(err)
	}
	extension := p.ExtensionConstant.Bytes()
	digest := layout.layoutDigest(statementID, "zenon-btc-vault/praxis/bn254/layout/v1", extension[:])
	if !bytes.Equal(header[magicBytes+sha256.Size:magicBytes+2*sha256.Size], digest[:]) {
		t.Fatal("the BN254 header does not bind the exact layout")
	}
	var alphaKey bn254.GT
	if err := alphaKey.SetBytes(header[magicBytes+3*sha256.Size : len(header)-nonceBytes-4]); err != nil || !alphaKey.IsInSubGroup() {
		t.Fatalf("invalid BN254 GT encoding: %v", err)
	}
	sealed := int(binary.BigEndian.Uint32(header[len(header)-4:]))
	if sealed != len(payload)+payloadTag || bytes.Equal(encoded.Next(sealed), payload) {
		t.Fatal("the payload does not have the expected authenticated framing")
	}
	checkG1 := func(count int) {
		t.Helper()
		for range count {
			var point bn254.G1Affine
			n, err := point.SetBytes(encoded.Next(bn254.SizeOfG1AffineCompressed))
			if err != nil || n != bn254.SizeOfG1AffineCompressed {
				t.Fatalf("invalid BN254 G1 encoding: %v", err)
			}
		}
	}
	checkG2 := func(count int) {
		t.Helper()
		for range count {
			var point bn254.G2Affine
			n, err := point.SetBytes(encoded.Next(bn254.SizeOfG2AffineCompressed))
			if err != nil || n != bn254.SizeOfG2AffineCompressed {
				t.Fatalf("invalid BN254 G2 encoding: %v", err)
			}
		}
	}
	for range statement.WitnessBits() + 1 {
		checkG1(layout.g1PerCoordinate)
		checkG2(layout.g2PerCoordinate)
	}
	g1, g2 := layout.auxiliaryPointCounts()
	checkG1(int(g1))
	checkG2(int(g2))
	if encoded.Len() != 0 {
		t.Fatal("unexpected bytes after the full BN254 ciphertext")
	}
	checkBN254FormColumns(t, [32]byte(header[magicBytes+2*sha256.Size:magicBytes+3*sha256.Size]), layout)
	t.Logf("BN254_CIPHERTEXT_FIXTURE bytes=%d witness_bits=%d opened=true tamper_rejected=true quotient_chunks=%d remainder_chunks=%d ring_degree=%d matrix_rows=%d",
		size, statement.WitnessBits(), p.QuotientChunks, p.RemainderChunks, p.RingDegree, p.MatrixRows)
}

func checkBN254FormColumns(t *testing.T, seed [32]byte, layout streamLayout[fr.Element]) {
	t.Helper()
	matrix, err := newBN254FormMatrix(seed, layout.RingDegree, layout.MatrixRows)
	if err != nil {
		t.Fatal(err)
	}
	const witnessBits = 5
	const witness = 0b10101
	form, err := matrix.WitnessForm([]byte{witness}, witnessBits)
	if err != nil {
		t.Fatal(err)
	}
	points := tieEvaluationPoints[fr.Element, *fr.Element](layout.omega, *new(fr.Element).SetUint64(17))
	var got [3]fr.Element
	if err := matrix.EvaluateColumns(witnessBits, points, func(index int, column [3]fr.Element) error {
		if index == 0 || witness&(1<<(index-1)) != 0 {
			for i := range got {
				got[i].Add(&got[i], &column[i])
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i, point := range points {
		var want fr.Element
		for j := len(form) - 1; j >= 0; j-- {
			want.Mul(&want, &point).Add(&want, &form[j])
		}
		if got[i] != want {
			t.Fatalf("BN254 columns differ from the witness form at point %d", i)
		}
	}
}

func TestBN254SignedSearch(t *testing.T) {
	_, _, g1, g2 := bn254.Generators()
	base, err := bn254.Pair([]bn254.G1Affine{g1}, []bn254.G2Affine{g2})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("ProjectedRecurrence", func(t *testing.T) {
		var projection bn254SearchProjection
		for i := range projection {
			projection[i].SetUint64(uint64(i) + 1)
		}
		for _, exponent := range []int64{0, 1, -91, 125_879} {
			var step, value bn254.GT
			step.Exp(base, big.NewInt(exponent))
			value.Exp(base, big.NewInt(1619))
			recurrence := bn254SearchRecurrence(step)
			trace := newBN254SearchTrace(&value, &step, &projection)
			for i := range 128 {
				expected := projection.project(&value.C0)
				if !trace.values[trace.index].Equal(&expected) {
					t.Fatalf("projection for stride %d disagrees with group multiplication at step %d", exponent, i)
				}
				trace.advance(&recurrence)
				value.Mul(&value, &step)
			}
		}
	})
	for _, exponent := range []int64{-48, -22, -7, 0, 9, 20, 55} {
		var target bn254.GT
		target.Exp(base, big.NewInt(exponent))
		got, err := searchBN254Signed(t.Context(), base, target, big.NewInt(60), SearchBudget{BabySteps: 8, GiantSteps: 7})
		if err != nil || got.Cmp(big.NewInt(exponent)) != 0 {
			t.Fatalf("search for %d returned %v: %v", exponent, got, err)
		}
	}
	var target bn254.GT
	target.Exp(base, big.NewInt(-49))
	if got, err := searchBN254Signed(t.Context(), base, target, big.NewInt(60), SearchBudget{BabySteps: 8, GiantSteps: 7});
		got != nil || !errors.Is(err, ErrSearchBudget) {
		t.Fatalf("out-of-budget search returned %v: %v", got, err)
	}
	t.Run("InterleavedBoundaries", func(t *testing.T) {
		const babySteps, giantSteps = 8, 16_385
		const lower, upper = -babySteps * (giantSteps - 1), babySteps*giantSteps - 1
		bound := big.NewInt(upper + 1)
		budget := SearchBudget{BabySteps: babySteps, GiantSteps: giantSteps}
		for _, exponent := range []int64{lower, -61_447, 61_462, upper, lower - 1, upper + 1} {
			want := big.NewInt(exponent)
			var target bn254.GT
			target.Exp(base, want)
			got, err := searchBN254Signed(t.Context(), base, target, bound, budget)
			if exponent < lower || exponent > upper {
				if got != nil || !errors.Is(err, ErrSearchBudget) {
					t.Fatalf("out-of-budget exponent %d returned %v: %v", exponent, got, err)
				}
			} else if err != nil || got.Cmp(want) != 0 {
				t.Fatalf("search for %d returned %v: %v", exponent, got, err)
			}
		}
	})
}

func TestBN254FrontierSearch(t *testing.T) {
	if os.Getenv("PRAXIS_MEASURE_BN254_FRONTIER_SEARCH") != "true" {
		t.Skip("the full-table frontier measurement is opt-in")
	}
	const witnessBits, babySteps = 494_000, 1 << 28
	searchRange := int64(1 << 54)
	giantSteps := int64(80_558_834_299)
	// The parameter checker derives each sufficient budget for the same
	// 2^-100 honest exhaustion bound and the same table size.
	switch os.Getenv("PRAXIS_BN254_FRONTIER_SEARCH_RANGE") {
	case "", "18014398509481984":
	case "13510798882111488":
		searchRange, giantSteps = 3<<52, 60_419_125_725
	default:
		t.Fatal("the selected frontier search range is not a benchmark fixture")
	}
	if int64(int(giantSteps)) != giantSteps {
		t.Fatal("the frontier search requires a 64-bit runner")
	}
	_, _, g1, g2 := bn254.Generators()
	base, err := bn254.Pair([]bn254.G1Affine{g1}, []bn254.G2Affine{g2})
	if err != nil {
		t.Fatal(err)
	}
	// Use one standard-deviation-scale offset under the centered sampler.
	// The group element is deterministic and carries no encrypted payload.
	width := big.NewInt(searchRange)
	varianceProxy := new(big.Int).Mul(width, width)
	varianceProxy.Mul(varianceProxy, big.NewInt(witnessBits+4)).Quo(varianceProxy, big.NewInt(48))
	offset := new(big.Int).Sqrt(varianceProxy)
	bound := new(big.Int).Mul(width, big.NewInt(witnessBits+1))
	var target bn254.GT
	target.Exp(base, offset)
	t.Logf("SP1_FRONTIER_SEARCH_START witness_bits=%d search_range=%d offset=%s baby_steps=%d giant_step_budget=%d",
		witnessBits, searchRange, offset, babySteps, giantSteps)
	started := time.Now()
	got, err := searchBN254Signed(t.Context(), base, target, bound, SearchBudget{BabySteps: babySteps, GiantSteps: int(giantSteps)})
	if err != nil || got == nil || got.Cmp(offset) != 0 {
		t.Fatalf("the frontier search did not recover the fixture offset %s: %v, %v", offset, got, err)
	}
	t.Logf("SP1_FRONTIER_SEARCH_COMPLETE offset=%s elapsed_seconds=%.3f", got, time.Since(started).Seconds())
}

var benchmarkBN254TraceFingerprint uint64

func BenchmarkBN254SearchTrace(b *testing.B) {
	_, _, g1, g2 := bn254.Generators()
	base, err := bn254.Pair([]bn254.G1Affine{g1}, []bn254.G2Affine{g2})
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Fp6", func(b *testing.B) {
		var previous, current, factor bn254.E6
		previous = base.C0
		current.SetOne()
		factor.Double(&base.C0)
		var fingerprint uint64
		b.ReportAllocs()
		for b.Loop() {
			var encoded [6 * fp.Bytes]byte
			data := encoded[:0]
			for _, coordinate := range [6]*fp.Element{&current.B0.A0, &current.B0.A1, &current.B1.A0, &current.B1.A1, &current.B2.A0, &current.B2.A1} {
				for _, limb := range coordinate {
					data = binary.LittleEndian.AppendUint64(data, limb)
				}
			}
			digest := sha256.Sum256(data)
			fingerprint = binary.BigEndian.Uint64(digest[:8])
			var next bn254.E6
			next.Mul(&factor, &current).Sub(&next, &previous)
			previous, current = current, next
		}
		benchmarkBN254TraceFingerprint = fingerprint
	})
	b.Run("Fp", func(b *testing.B) {
		var projection bn254SearchProjection
		for i := range projection {
			projection[i].SetUint64(uint64(i) + 1)
		}
		identity := new(bn254.GT).SetOne()
		trace := newBN254SearchTrace(identity, &base, &projection)
		recurrence := bn254SearchRecurrence(base)
		var fingerprint uint64
		b.ReportAllocs()
		for b.Loop() {
			fingerprint = trace.fingerprint()
			trace.advance(&recurrence)
		}
		benchmarkBN254TraceFingerprint = fingerprint
	})
}
