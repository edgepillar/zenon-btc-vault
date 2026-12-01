package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	groth254 "github.com/consensys/gnark/backend/groth16/bn254"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

// The archived registration and the output of SP1 run 46581645712.
const (
	sp1RetainedInstance = "9434f48af2c964cda23b0db5c0afbfe81509d4ca776b7802bbcb7ab74685e14c"
	sp1ProofBKeySHA     = "487f6737ecf814f0ff2a702c9cf4237d29ece7b6d68619807877555f3de1408d"
	sp1JournalScalar    = "1f3443136597ef34e9cc7b11b2938bbd789523f02809a513c4bd83643b6815a6"
)

func retainedSP1Statement(t *testing.T) *sp1ReleaseStatement {
	t.Helper()
	path := os.Getenv("RELEASE_SP1_GROTH16_KEY")
	if path == "" {
		t.Skip("the SP1 profile supplies the pinned Groth16 verifying key")
	}
	if os.Getenv("RELEASE_SP1_REGISTERED_INSTANCE") != sp1RetainedInstance ||
		os.Getenv("RELEASE_SP1_PROOF_B_KEY_SHA") != sp1ProofBKeySHA {
		t.Fatal("the replayed Proof B registration differs from the SP1 guest run")
	}
	instance, err := decodeDigest(sp1RetainedInstance)
	if err != nil {
		t.Fatal(err)
	}
	proofBKey, err := decodeDigest(sp1ProofBKeySHA)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := loadSP1ReleaseStatement(path, instance, proofBKey)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", statement.inputs[1].Bytes()) != sp1JournalScalar {
		t.Fatal("the independently hashed journal differs from the SP1 guest run")
	}
	return statement
}

func TestSP1Groth16Layout(t *testing.T) {
	statement := retainedSP1Statement(t)
	t.Logf("SP1_GROTH16_RETAINED_STATEMENT public_inputs=%d key_sha256=%s", len(statement.inputs), sp1Groth16KeySHA)
	proofPath := os.Getenv("RELEASE_SP1_GROTH16_PROOF")
	var proof *groth254.Proof
	if proofPath != "" {
		raw, err := readInput(proofPath, sp1ProofBytes)
		if err != nil {
			t.Fatal(err)
		}
		proof, err = statement.verifyOuterProof(raw)
		if err != nil {
			t.Fatal(err)
		}
		changedInputs := append(fr.Vector(nil), statement.inputs...)
		one := fr.One()
		changedInputs[1].Add(&changedInputs[1], &one)
		if err := groth254.Verify(proof, &statement.key, changedInputs); err == nil {
			t.Fatal("the verifier accepted the outer proof with a changed journal")
		}
		t.Logf("SP1_GROTH16_NATIVE_VERIFIED bytes=%d sha256=%x changed_journal=rejected", len(raw), sha256.Sum256(raw))
	}
	system, link, shared, err := statement.relation(proof)
	if err != nil {
		t.Fatal(err)
	}
	var selected *bqs.LinkedQuadraticSystem
	var selectedBudget, selectedDomain, selectedRowPoints int
	var selectedBytes int64
	for _, budget := range []int{2, 32, 128, 255, 511, sp1PraxisProductBudget, 2047} {
		compact, err := system.SubstituteProducts(budget)
		if err != nil {
			t.Fatal(err)
		}
		bits, rows, coset := compact.WitnessBits(), compact.Constraints(), compact.CosetSize()
		domain, rowPoints := bqs.QuadraticDomainSize(rows, bits, coset)
		eligible := domain <= 1<<28 && bits <= sp1PraxisWitnessLimit
		t.Logf("SP1_GROTH16_BQS_LAYOUT budget=%d witness_bits=%d constraints=%d coset=%d domain=%d necessary_numeric_bounds=%t",
			budget, bits, rows, coset, domain, eligible)
		if domain <= 1<<28 {
			pointBytes := paperBN254PointBytes(bits, rowPoints, coset, 8)
			t.Logf("SP1_GROTH16_CIPHERTEXT_PROJECTION budget=%d encoded_point_bytes=%d", budget, pointBytes)
			if selected == nil || pointBytes < selectedBytes || (pointBytes == selectedBytes && domain < selectedDomain) {
				selected, selectedBudget = compact, budget
				selectedDomain, selectedRowPoints, selectedBytes = domain, rowPoints, pointBytes
			}
		}
	}
	if selected == nil {
		t.Fatal("none of the measured layouts fit the BN254 evaluation domain")
	}
	t.Logf("SP1_GROTH16_SELECTED_LAYOUT budget=%d domain=%d row_points=%d encoded_point_bytes=%d quotient_buffer_fits=%t",
		selectedBudget, selectedDomain, selectedRowPoints, selectedBytes, bqs.FitsLinkedQuotient(selectedDomain, selectedRowPoints))
	statementDigest, err := selected.StatementDigest()
	if err != nil {
		t.Fatal(err)
	}
	point := *new(fr.Element).SetUint64(5)
	domain, err := selected.EvaluateUnpaddedDomain(point)
	if err != nil || domain.KeyVanishing.IsZero() || domain.OtherVanishing.IsZero() ||
		domain.RemainderVanishing.IsZero() || domain.RhoBasis.IsZero() {
		t.Fatalf("the selected statement has an invalid BN254 public basis: %v", err)
	}
	t.Logf("SP1_GROTH16_PRAXIS_DOMAIN statement_sha256=%x selected_points=%d",
		statementDigest, selectedRowPoints+selected.WitnessBits()+2)
	if os.Getenv("RELEASE_SP1_BN254_AUXILIARY") == "true" {
		profile := sp1PraxisParameters()
		projectedBytes, err := praxis.BN254CiphertextSize(profile, selected, 35)
		if err != nil {
			t.Fatal(err)
		}
		if plan := os.Getenv("RELEASE_SP1_PLAN"); plan != "" {
			expected := fmt.Sprintf(" statement_sha256=%x witness_bits=%d payload_bytes=35 projected_ciphertext_bytes=%d within_10_gib=%t necessary_witness_limit=%d within_necessary_100_bit_bound=%t",
				statementDigest, selected.WitnessBits(), projectedBytes, projectedBytes <= 10<<30, sp1PraxisWitnessLimit,
				selected.WitnessBits() <= sp1PraxisWitnessLimit)
			if !strings.HasSuffix(strings.TrimSpace(plan), expected) {
				t.Fatal("the command-line plan differs from the selected relation")
			}
		}
		start := time.Now()
		written, digest, err := praxis.MeasureBN254Auxiliary(t.Context(), profile, selected, 128<<20)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("SP1_GROTH16_PRAXIS_AUXILIARY forms=512 auxiliary_bytes=%d auxiliary_sha256=%x projected_ciphertext_bytes=%d search_range=%d necessary_witness_limit=%d within_necessary_100_bit_bound=%t elapsed_ms=%d",
			written, digest, projectedBytes, sp1PraxisSearchRange, sp1PraxisWitnessLimit,
			selected.WitnessBits() <= sp1PraxisWitnessLimit, time.Since(start).Milliseconds())
	}
	if proof != nil {
		public, err := statement.publicStatement()
		if err != nil {
			t.Fatal(err)
		}
		publicDigest, err := public.StatementDigest()
		if err != nil || statementDigest != publicDigest {
			t.Fatalf("the verified outer proof relation differs from the public plan: %v", err)
		}
		packed, err := selected.Pack(shared)
		if err != nil {
			t.Fatal(err)
		}
		if err := selected.CheckRows(packed); err != nil {
			t.Fatal(err)
		}
		t.Logf("SP1_GROTH16_BQS_VERIFIED budget=%d statement_sha256=%x witness_bytes=%d", selectedBudget, statementDigest, len(packed))
	}
	blockBits := selected.BlockWitnessBits()
	logSP1LinkedWitnessBreakdown(t, system, link, blockBits)
	foldedBits, err := selected.HintOutputWitnessBits(".foldedProductSumWitness", 2)
	if err != nil {
		t.Fatal(err)
	}
	remaining := selected.WitnessBits() - system.SharedBits() - foldedBits[0] - foldedBits[1] - foldedBits[2]
	if remaining < 0 || foldedBits[0] == 0 || foldedBits[1] == 0 || foldedBits[2] == 0 {
		t.Fatal("the folded hint outputs must be represented in the private coordinate budget")
	}
	t.Logf("SP1_GROTH16_FOLDED_OUTPUT_BITS remainders=%d quotients=%d carries=%d other_private=%d",
		foldedBits[0], foldedBits[1], foldedBits[2], remaining)
	link.reportTemplateWitnessBits(t, blockBits)
	const paperBits, paperCoset, paperRows = 391_693, 2048, 1694
	reference := paperBN254PointBytes(paperBits, paperRows*paperCoset, paperCoset, 11)
	if reference != 8_483_977_120 {
		t.Fatalf("Table 4 point-count calculation disagrees: %d", reference)
	}
	t.Logf("PRAXIS_TABLE4_REFERENCE point_bytes=%d paper_metadata_bytes=410 total_bytes=%d", reference, reference+410)
}

func logSP1LinkedWitnessBreakdown(t *testing.T, system *bqs.LinkedSystem, link *linkedRelease, blockBits []int) {
	t.Helper()
	var miller, variableG2, other int
	for i, privateBits := range blockBits {
		name := link.stages[i].name
		switch {
		case strings.HasPrefix(name, "groth16-miller-"):
			miller += privateBits
		case strings.HasPrefix(name, "variable-line-"):
			variableG2 += privateBits
		default:
			other += privateBits
		}
	}
	t.Logf("SP1_GROTH16_BQS_BREAKDOWN miller_step_bits=%d variable_g2_line_bits=%d other_private_bits=%d shared_bits=%d",
		miller, variableG2, other, system.SharedBits())
	var accumulator, square, g2Points, lines, otherShared int
	for name, wire := range link.wires {
		width := system.SharedBitOffset(wire+1) - system.SharedBitOffset(wire)
		switch {
		case strings.HasPrefix(name, "groth16.miller.") && strings.Contains(name, ".square_"):
			square += width
		case strings.HasPrefix(name, "groth16.miller."):
			accumulator += width
		case strings.HasPrefix(name, "g2.line."), strings.HasPrefix(name, "g2.window.") && strings.Contains(name, ".line_"):
			lines += width
		case strings.HasPrefix(name, "g2.state."), strings.HasPrefix(name, "g2.scaled-"), strings.HasPrefix(name, "g2.window."):
			g2Points += width
		default:
			otherShared += width
		}
	}
	if accumulator+square+g2Points+lines+otherShared != system.SharedBits() {
		t.Fatal("the shared wire breakdown does not cover every coordinate")
	}
	t.Logf("SP1_GROTH16_SHARED_BITS accumulators=%d square_intermediates=%d g2_points=%d g2_lines=%d other=%d",
		accumulator, square, g2Points, lines, otherShared)
}

type sp1CiphertextSizeSink struct {
	digest  hash.Hash
	written int64
}

func (s *sp1CiphertextSizeSink) Write(data []byte) (int, error) {
	const interval = 256 << 20
	n, err := s.digest.Write(data)
	next := s.written + int64(n)
	if next/interval != s.written/interval {
		fmt.Printf("SP1_PRAXIS_CIPHERTEXT_BYTES_WRITTEN bytes=%d\n", next)
	}
	s.written = next
	return n, err
}

const sp1CiphertextFixturePayload = "Public fixture for size measurement"

func sp1CiphertextFixtureBinding(statementID [32]byte) [32]byte {
	return sha256.Sum256(append([]byte("zenon-btc-vault/sp1/size-fixture/v1"), statementID[:]...))
}

func TestSP1Groth16CiphertextSize(t *testing.T) {
	if os.Getenv("RELEASE_SP1_CIPHERTEXT_SIZE") != "true" {
		t.Skip("the hosted size measurement is opt-in")
	}
	const limit = int64(10 << 30)
	payload := []byte(sp1CiphertextFixturePayload)
	var encrypt func(context.Context, []byte, io.Writer, int64) (int64, error)
	var size int64
	var err error
	if directory := os.Getenv("RELEASE_SP1_WINDOW_DIRECTORY"); directory != "" {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		layoutName, layout := sp1WindowedLayoutName, sp1MillerWindowed
		if os.Getenv("RELEASE_SP1_WINDOW_DENSE_GRID") == "true" {
			layoutName, layout = sp1Adaptive47LayoutName, sp1MillerAdaptiveDigits
			payload = sp1DenseFixturePayload()
		}
		registration := loadRetainedSP1Registration(t, directory, layoutName, layout)
		plan, err := registration.sealingPlan(len(payload), nil)
		if err != nil {
			t.Fatal(err)
		}
		statementID, err := plan.statementDigest()
		if err != nil {
			t.Fatal(err)
		}
		size, encrypt = plan.size, plan.encrypt
		t.Logf("SP1_WINDOW_PRAXIS_SEAL_PLAN registration_sha256=%x statement_sha256=%x projected_bytes=%d",
			registration.binding, statementID, size)
	} else {
		statement := retainedSP1Statement(t)
		public, err := statement.publicStatement()
		if err != nil {
			t.Fatal(err)
		}
		statementID, err := public.StatementDigest()
		if err != nil {
			t.Fatal(err)
		}
		binding := sp1CiphertextFixtureBinding(statementID)
		parameters := sp1PraxisParameters()
		size, err = praxis.BN254CiphertextSize(parameters, public, len(payload))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("SP1_PRAXIS_CIPHERTEXT_START statement_sha256=%x witness_bits=%d projected_bytes=%d budget_bytes=%d payload_bytes=%d",
			statementID, public.WitnessBits(), size, limit, len(payload))
		encrypt = func(ctx context.Context, payload []byte, output io.Writer, budget int64) (int64, error) {
			return praxis.EncryptBN254(ctx, parameters, public, binding, payload, output, budget)
		}
	}
	if size > limit {
		t.Fatalf("SP1 ciphertext projection bytes=%d budget=%d", size, limit)
	}
	measure := &sp1CiphertextSizeSink{digest: sha256.New()}
	var output io.Writer = measure
	var file *os.File
	if path := os.Getenv("RELEASE_SP1_CIPHERTEXT_FILE"); path != "" {
		file, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := file.Close(); err != nil {
				t.Error(err)
			}
		}()
		output = io.MultiWriter(file, measure)
	}
	start := time.Now()
	written, err := encrypt(t.Context(), payload, output, limit)
	if err != nil || written != size || written != measure.written {
		t.Fatalf("SP1 ciphertext bytes=%d sink_bytes=%d projected_bytes=%d error=%v", written, measure.written, size, err)
	}
	if file != nil {
		if err := file.Sync(); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("SP1_PRAXIS_CIPHERTEXT_MEASURED bytes=%d sha256=%x elapsed_seconds=%.3f payload=public_fixture",
		written, measure.digest.Sum(nil), time.Since(start).Seconds())
}

func TestSP1Groth16CiphertextOpen(t *testing.T) {
	if os.Getenv("RELEASE_SP1_CIPHERTEXT_OPEN") != "true" {
		t.Skip("the complete opening is opt-in")
	}
	if directory := os.Getenv("RELEASE_SP1_WINDOW_DIRECTORY"); directory != "" {
		openRegisteredSP1Fixture(t, directory)
		return
	}
	statement := retainedSP1Statement(t)
	raw, err := readInput(os.Getenv("RELEASE_SP1_GROTH16_PROOF"), sp1ProofBytes)
	if err != nil {
		t.Fatal(err)
	}
	assigned, packed, err := statement.packProof(raw)
	if err != nil {
		t.Fatal(err)
	}
	statementID, err := assigned.StatementDigest()
	if err != nil {
		t.Fatal(err)
	}
	// The public statement and this digest were fixed before fetching the
	// proof. DecryptBN254Pinned checks that digest through the layout header.
	pin, err := decodeDigest(os.Getenv("RELEASE_SP1_CIPHERTEXT_SHA"))
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(os.Getenv("RELEASE_SP1_CIPHERTEXT_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	const limit = int64(10 << 30)
	payload := []byte(sp1CiphertextFixturePayload)
	parameters := sp1PraxisParameters()
	size, err := praxis.BN254CiphertextSize(parameters, assigned, len(payload))
	if err != nil || size > limit {
		t.Fatalf("SP1 ciphertext size bytes=%d budget=%d error=%v", size, limit, err)
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		t.Fatalf("expected a regular %d-byte ciphertext: %v", size, err)
	}
	giantSteps := int64(1 << 35)
	if int64(int(giantSteps)) != giantSteps {
		t.Fatal("the full opening requires a 64-bit runner")
	}
	budget := praxis.SearchBudget{BabySteps: 1 << 28, GiantSteps: int(giantSteps)}
	t.Logf("SP1_PRAXIS_OPEN_START statement_sha256=%x proof_sha256=%x ciphertext_sha256=%x bytes=%d baby_steps=%d giant_steps=%d",
		statementID, sha256.Sum256(raw), pin, size, budget.BabySteps, budget.GiantSteps)
	start := time.Now()
	progress := newPraxisProgress(os.Stdout, "read", size)
	got, err := praxis.DecryptBN254Pinned(t.Context(), parameters, assigned, sp1CiphertextFixtureBinding(statementID),
		packed, len(payload), io.TeeReader(file, progress), limit, budget, pin)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("the native SP1 proof did not open the exact test payload: %v", err)
	}
	t.Logf("SP1_PRAXIS_OPENED statement_sha256=%x proof_sha256=%x ciphertext_sha256=%x bytes=%d elapsed_seconds=%.3f payload=public_fixture",
		statementID, sha256.Sum256(raw), pin, size, time.Since(start).Seconds())
}

func TestSP1Groth16ProofEncoding(t *testing.T) {
	_, _, g1, g2 := bn254.Generators()
	keyHash := sha256.Sum256([]byte("verifying key header fixture"))
	recursionRoot := sha256.Sum256([]byte("recursion root fixture"))
	proof := groth254.Proof{Ar: g1, Bs: g2, Krs: g1}
	var header [sp1ProofHeaderBytes]byte
	copy(header[:4], keyHash[:4])
	copy(header[36:68], recursionRoot[:])
	raw := append(header[:], proof.MarshalSolidity()...)
	decoded, err := decodeSP1Groth16Proof(raw, keyHash, recursionRoot)
	if err != nil || !decoded.Ar.Equal(&g1) || !decoded.Bs.Equal(&g2) || !decoded.Krs.Equal(&g1) {
		t.Fatalf("the Gnark proof point encoding did not round-trip: %v", err)
	}
	for _, offset := range []int{0, 35, 67, 99, sp1ProofHeaderBytes} {
		changed := bytes.Clone(raw)
		changed[offset] ^= 0x80
		if _, err := decodeSP1Groth16Proof(changed, keyHash, recursionRoot); err == nil {
			t.Fatalf("the decoder accepted changed data at offset %d", offset)
		}
	}
	if _, err := decodeSP1Groth16Proof(raw[:len(raw)-1], keyHash, recursionRoot); err == nil {
		t.Fatal("the decoder accepted a truncated proof")
	}
}

func TestSP1Groth16CompactMiller(t *testing.T) {
	_, _, g1, g2 := bn254.Generators()
	var doubledG1, tripledG1, quadrupledG1, negatedG1 bn254.G1Affine
	var doubledG2, negatedG2 bn254.G2Affine
	doubledG1.Add(&g1, &g1)
	tripledG1.Add(&doubledG1, &g1)
	quadrupledG1.Add(&doubledG1, &doubledG1)
	negatedG1.Neg(&g1)
	doubledG2.Add(&g2, &g2)
	negatedG2.Neg(&g2)
	fixed, err := bn254.MillerLoopFixedQ([]bn254.G1Affine{negatedG1, g1},
		[]millerLineTable{bn254.PrecomputeLines(g2), bn254.PrecomputeLines(negatedG2)})
	if err != nil || fixed.C1.IsZero() {
		t.Fatalf("the fixture requires a fixed factor outside Fp6: %v", err)
	}
	for _, fixture := range []struct {
		name string
		ar   bn254.G1Affine
		q    bn254.G2Affine
	}{
		{"real-axis", quadrupledG1, doubledG2},
		{"imaginary-axis", tripledG1, g2},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			checkSP1CompactMiller(t, g1, negatedG1, g2, fixture.ar, fixture.q, fixture.name == "imaginary-axis")
		})
	}
}

func checkSP1CompactMiller(t *testing.T, g1, negatedG1 bn254.G1Affine, g2 bn254.G2Affine, ar bn254.G1Affine, fixed bn254.G2Affine, imaginary bool) {
	t.Helper()
	// The fixed pair contributes exponent -2. In each fixture the
	// variable pair contributes exponent 2, so the total cancels.
	statement := sp1ReleaseStatement{publicKSum: g1}
	statement.key.G1.Alpha = g1
	statement.key.G2.Beta = g2
	statement.key.G2.Gamma = g2
	statement.key.G2.Delta.Neg(&fixed)
	proof := groth254.Proof{Ar: ar, Bs: g2, Krs: negatedG1}
	public, err := statement.publicStatement()
	if err != nil {
		t.Fatal(err)
	}
	publicDigest, err := public.StatementDigest()
	if err != nil {
		t.Fatal(err)
	}
	system, link, shared, err := statement.relation(&proof)
	if err != nil {
		t.Fatal(err)
	}
	if link.variableAxis.A0.IsZero() != imaginary {
		t.Fatal("the fixture selected an unexpected square-root axis")
	}
	compact, err := system.SubstituteProducts(sp1PraxisProductBudget)
	if err != nil {
		t.Fatal(err)
	}
	assignedDigest, err := compact.StatementDigest()
	if err != nil || assignedDigest != publicDigest {
		t.Fatalf("the public and assigned fixture statements differ: %v", err)
	}
	packed, err := compact.Pack(shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := compact.CheckRows(packed); err != nil {
		t.Fatal(err)
	}
	// A changed accumulator must fail the same packed quadratic rows.
	wire, ok := link.wires["groth16.miller.0_C0_B0_A0_0"]
	if !ok {
		t.Fatal("the fixture must bind the round-zero accumulator")
	}
	bit := system.SharedBitOffset(wire)
	packed[bit/8] ^= 1 << (bit % 8)
	var rejected *bqs.RejectedRow
	if err := compact.CheckRows(packed); !errors.As(err, &rejected) {
		t.Fatalf("expected a quadratic row to reject the changed accumulator: %v", err)
	}
	t.Logf("SP1_GROTH16_COMPACT_MILLER_FIXTURE statement_sha256=%x witness_bytes=%d changed_accumulator_row=%d", publicDigest, len(packed), rejected.Index)
}

// Proposition 5.7 with Table 4's factor grid and quotient chunk count.
// The vault's linked compiler pads row points to a power of two, so its
// projection uses eight remainder chunks. Size alone does not qualify the
// profile under Theorem 5.9 or account for its payload and header.
func paperBN254PointBytes(bits, rowPoints, coset, remainderChunks int) int64 {
	const forms, left, right, quotientChunks = 4608, 192, 12, 11
	points := bits + 2 + rowPoints
	quotientWidth := (points + quotientChunks - 1) / quotientChunks
	remainderWidth := rowPoints / remainderChunks
	g1 := int64(2*left+1)*int64(bits+1) + int64(quotientWidth+remainderWidth-remainderWidth/coset)
	g2Auxiliary := 2 * (3*right + 3*forms/2*(quotientChunks+remainderChunks) + 13*forms - 8)
	g2 := int64(12*right)*int64(bits+1) + int64(g2Auxiliary)
	return g1*bn254.SizeOfG1AffineCompressed + g2*bn254.SizeOfG2AffineCompressed
}
