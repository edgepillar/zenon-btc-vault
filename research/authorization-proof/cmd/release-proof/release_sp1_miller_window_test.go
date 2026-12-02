package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

func loadRetainedSP1Registration(t *testing.T, directory, layoutName string, layout sp1MillerLayout) praxisRegistration {
	t.Helper()
	const name = "native-proof-registration.json"
	source := os.Getenv("RELEASE_SP1_REGISTRATION_SOURCE")
	raw, err := readPinned(filepath.Join(source, name), os.Getenv("RELEASE_SP1_REGISTRATION_PIN"), 4096)
	if err != nil {
		t.Fatal(err)
	}
	var record publicProofRegistration
	if err := json.Unmarshal(raw, &record); err != nil || record.Schema != directPraxisRegistration {
		t.Fatalf("expected the retained native registration: %v", err)
	}
	if err := os.Mkdir(filepath.Join(directory, "setup"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		source, name, digest string
		limit                int64
	}{
		{filepath.Join(source, "setup", preparedSetupFile), filepath.Join("setup", preparedSetupFile), record.SetupSHA256, 8192},
		{filepath.Join(source, "setup", "release-bn254.vk"), filepath.Join("setup", "release-bn254.vk"), record.VerifyingKeySHA256, setupVerifyingLimit},
		{os.Getenv("RELEASE_SP1_GROTH16_KEY"), "sp1-groth16.vk", sp1Groth16KeySHA, 492},
	} {
		data, err := readPinned(fixture.source, fixture.digest, fixture.limit)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeProofArtifact(filepath.Join(directory, fixture.name), data); err != nil {
			t.Fatal(err)
		}
	}
	// Derive a schema 6 fixture from the pinned archival inputs without
	// changing the original registration or the Proof B instance.
	record.Schema = sp1PraxisRegistration
	record.PraxisSP1KeySHA256 = sp1Groth16KeySHA
	record.PraxisSP1ProgramKey = sp1ProgramKey
	record.PraxisSP1Layout = layoutName
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeProofArtifact(filepath.Join(directory, name), encoded); err != nil {
		t.Fatal(err)
	}
	selection, err := loadPraxisRegistration(directory, shaHex(encoded))
	if err != nil {
		t.Fatal(err)
	}
	if selection.sp1 == nil || selection.sp1.millerLayout != layout {
		t.Fatalf("the schema 6 fixture did not select the %s verifier", layoutName)
	}
	return selection
}

func TestSP1Groth16WindowedLayout(t *testing.T) {
	if os.Getenv("RELEASE_SP1_WINDOW_LAYOUT") != "true" {
		t.Skip("the hosted window measurement is opt-in")
	}
	raw, err := readInput(os.Getenv("RELEASE_SP1_GROTH16_PROOF"), sp1ProofBytes)
	if err != nil {
		t.Fatal(err)
	}
	layout := sp1MillerWindowed
	if os.Getenv("RELEASE_SP1_WINDOW_SPLIT_DIGITS") == "true" {
		layout = sp1MillerSplitDigits
	}
	if os.Getenv("RELEASE_SP1_WINDOW_ADAPTIVE_DIGITS") == "true" {
		if layout != sp1MillerSplitDigits {
			t.Fatal("adaptive digits require the split layout")
		}
		layout = sp1MillerAdaptiveDigits
	}
	if os.Getenv("RELEASE_SP1_WINDOW_UNIT_RESIDUE") == "true" {
		if layout != sp1MillerWindowed {
			t.Fatal("measure the unit residue independently of split digits")
		}
		layout = sp1MillerUnitResidue
	}
	denseGrid := os.Getenv("RELEASE_SP1_WINDOW_DENSE_GRID") == "true"
	if denseGrid && layout != sp1MillerAdaptiveDigits {
		t.Fatal("the dense grid requires the adaptive digit layout")
	}
	var layoutName string
	switch {
	case denseGrid:
		layoutName = sp1Adaptive47LayoutName
	case layout == sp1MillerWindowed:
		layoutName = sp1WindowedLayoutName
	}
	var statement *sp1ReleaseStatement
	var binding [32]byte
	parameters := sp1PraxisParameters()
	if layoutName != "" {
		registration := loadRetainedSP1Registration(t, t.TempDir(), layoutName, layout)
		statement = registration.sp1
		binding = registration.binding
		parameters = registration.sp1Parameters()
	} else {
		statement = retainedSP1Statement(t)
		statement.millerLayout = layout
	}
	proof, err := statement.verifyOuterProof(raw)
	if err != nil {
		t.Fatal(err)
	}
	publicSource, publicLink, _, err := statement.relation(nil)
	if err != nil {
		t.Fatal(err)
	}
	public, err := publicSource.SubstituteProducts(sp1PraxisProductBudget)
	if err != nil {
		t.Fatal(err)
	}
	statementID, err := public.StatementDigest()
	if err != nil {
		t.Fatal(err)
	}
	if layoutName != "" {
		t.Logf("SP1_WINDOW_REGISTRATION layout=%s registration_sha256=%x", layoutName, binding)
	} else {
		binding = sp1CiphertextFixtureBinding(statementID)
	}
	payload := []byte(sp1CiphertextFixturePayload)
	if denseGrid {
		payload = sp1DenseFixturePayload()
		t.Logf("SP1_WINDOW_GRID ring_degree=%d matrix_rows=%d left_legs=%d right_legs=%d quotient_chunks=%d remainder_chunks=%d search_range=%d payload_bytes=%d",
			parameters.RingDegree, parameters.MatrixRows, parameters.LeftLegs, parameters.RightLegs,
			parameters.QuotientChunks, parameters.RemainderChunks, parameters.SearchRange, len(payload))
	}
	const capBytes = int64(10 << 30)
	size, sizeErr := praxis.BN254CiphertextSize(parameters, public, len(payload))
	domain, rowPoints := bqs.QuadraticDomainSize(public.Constraints(), public.WitnessBits(), public.CosetSize())
	t.Logf("SP1_WINDOW_LAYOUT statement_sha256=%x witness_bits=%d rows=%d coset=%d domain=%d row_points=%d projected_bytes=%d",
		statementID, public.WitnessBits(), public.Constraints(), public.CosetSize(), domain, rowPoints, size)
	widths, err := public.HintOutputWitnessBits(".foldedProductSumWitness", 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("SP1_WINDOW_FOLDED_OUTPUT_BITS remainders=%d quotients=%d carries=%d split_digits=%t unit_residue=%t adaptive_digits=%t",
		widths[0], widths[1], widths[2], layout == sp1MillerSplitDigits, layout == sp1MillerUnitResidue, layout == sp1MillerAdaptiveDigits)
	blockBits := public.BlockWitnessBits()
	logSP1LinkedWitnessBreakdown(t, publicSource, publicLink, blockBits)
	for i, width := range blockBits {
		name := publicLink.stages[i].name
		if strings.HasPrefix(name, "groth16.miller.window.") {
			t.Logf("SP1_WINDOW_TABLE_WIDTH stage=%s private_bits=%d", name, width)
		}
		if name == "groth16-residue-terminal" {
			t.Logf("SP1_WINDOW_TERMINAL_WIDTH private_bits=%d total_shared_bits=%d", width, publicSource.SharedBits())
		}
	}
	if sizeErr != nil || size > capBytes {
		t.Fatalf("windowed ciphertext projection bytes=%d cap=%d: %v", size, capBytes, sizeErr)
	}

	assignedSource, link, shared, err := statement.relation(proof)
	if err != nil {
		t.Fatal(err)
	}
	assigned, err := assignedSource.SubstituteProducts(sp1PraxisProductBudget)
	if err != nil {
		t.Fatal(err)
	}
	assignedID, err := assigned.StatementDigest()
	if err != nil || assignedID != statementID {
		t.Fatalf("windowed assigned and public statements differ: %v", err)
	}
	packed, err := assigned.Pack(shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := assigned.CheckRows(packed); err != nil {
		t.Fatal(err)
	}
	if layout == sp1MillerUnitResidue {
		for name := range link.wires {
			if strings.HasPrefix(name, "groth16.residue.correction") {
				t.Fatalf("the unit residue still includes a correction coordinate %s", name)
			}
		}
		t.Log("SP1_WINDOW_UNIT_RESIDUE normalized_correction_one=true altered_terminal_accumulator=rejected correction_coordinates=0")
	}
	for _, name := range []string{"g2.state.63_Y_A0_0", "g2.window.5_X_A0_0", "groth16.miller.window.7_C0_B0_A0_0"} {
		wire, ok := link.wires[name]
		if !ok || assignedSource.SharedBitOffset(wire) == assignedSource.SharedBitOffset(wire+1) {
			t.Fatalf("missing retained coordinate for %s", name)
		}
		bit := assignedSource.SharedBitOffset(wire)
		packed[bit/8] ^= 1 << uint(bit%8)
		var rejected *bqs.RejectedRow
		if err := assigned.CheckRows(packed); !errors.As(err, &rejected) {
			t.Fatalf("the windowed verifier must reject a changed %s coordinate: %v", name, err)
		}
		packed[bit/8] ^= 1 << uint(bit%8)
	}
	t.Logf("SP1_WINDOW_PROOF_VERIFIED proof_sha256=%x witness_bytes=%d changed_table_coordinates=rejected", sha256.Sum256(raw), len(packed))
	if os.Getenv("RELEASE_SP1_WINDOW_PLAN_ONLY") == "true" {
		return
	}

	start := time.Now()
	sink := &sp1CiphertextSizeSink{digest: sha256.New()}
	written, err := praxis.EncryptBN254(t.Context(), parameters, assigned, binding, payload, sink, capBytes)
	if err != nil || written != size || written != sink.written {
		t.Fatalf("windowed ciphertext stream bytes=%d sink_bytes=%d projected_bytes=%d: %v", written, sink.written, size, err)
	}
	t.Logf("SP1_WINDOW_CIPHERTEXT_MEASURED bytes=%d sha256=%x elapsed_seconds=%.3f", written, sink.digest.Sum(nil), time.Since(start).Seconds())
}

func sp1DenseFixturePayload() []byte {
	return bytes.Repeat([]byte{'x'}, maxPraxisPayoutBytes)
}

func openRegisteredSP1Fixture(t *testing.T, directory string) {
	t.Helper()
	registration, err := loadPraxisRegistration(directory, os.Getenv("RELEASE_SP1_WINDOW_REGISTRATION_SHA"))
	if err != nil {
		t.Fatal(err)
	}
	if registration.sp1 == nil {
		t.Fatal("the retained registration did not select an SP1 verifier")
	}
	pin, err := decodeDigest(os.Getenv("RELEASE_SP1_CIPHERTEXT_SHA"))
	if err != nil {
		t.Fatal(err)
	}
	proofPath := os.Getenv("RELEASE_SP1_GROTH16_PROOF")
	proofSHA := os.Getenv("RELEASE_SP1_GROTH16_PROOF_SHA")
	ciphertext := os.Getenv("RELEASE_SP1_CIPHERTEXT_FILE")
	payload := []byte(sp1CiphertextFixturePayload)
	giantSteps := int64(1 << 35)
	switch registration.record.PraxisSP1Layout {
	case sp1WindowedLayoutName:
	case sp1Adaptive47LayoutName:
		payload = sp1DenseFixturePayload()
		// This budget covers the honest exhaustion bound at the measured
		// 611,194-coordinate width and a 2^28-entry baby-step table.
		giantSteps = 89_606_373_833
	default:
		t.Fatal("the retained registration did not select a windowed SP1 layout")
	}
	if int64(int(giantSteps)) != giantSteps {
		t.Fatal("the complete opening requires a 64-bit runner")
	}
	budget := praxis.SearchBudget{BabySteps: 1 << 28, GiantSteps: int(giantSteps)}
	started := time.Now()
	got, err := registration.openSP1Praxis(t.Context(), proofPath, proofSHA, ciphertext, pin, len(payload), budget, os.Stdout)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("the registered SP1 verifier did not open the exact test payload: %v", err)
	}
	t.Logf("SP1_WINDOW_PRAXIS_OPENED registration_sha256=%x proof_sha256=%s ciphertext_sha256=%x elapsed_seconds=%.3f payload=public_fixture layout=%s payload_bytes=%d",
		registration.binding, proofSHA, pin, time.Since(started).Seconds(), registration.record.PraxisSP1Layout, len(payload))
}

func TestSP1Groth16WindowedMiller(t *testing.T) {
	// Before the subgroup check, the circuit relies on the order of the
	// full twist to exclude exceptional affine additions.
	one := big.NewInt(1)
	r := fr.Modulus()
	order := new(big.Int).Lsh(fp.Modulus(), 1)
	order.Sub(order, r).Mul(order, r)
	requireUnit := func(multiple *big.Int) {
		if new(big.Int).GCD(nil, nil, order, multiple).Cmp(one) != 0 {
			t.Fatalf("exceptional Miller multiple %s", multiple)
		}
	}
	for _, multiple := range []int64{2, 3, 5, 7} {
		requireUnit(big.NewInt(multiple))
	}
	var referenceScalar big.Int
	for i := len(bn254.LoopCounter) - 1; i >= 0; i-- {
		referenceScalar.Lsh(&referenceScalar, 1).Add(&referenceScalar, big.NewInt(int64(bn254.LoopCounter[i])))
	}
	state := big.NewInt(1)
	additions := 0
	for i := len(sp1WindowDigits) - 2; i >= 0; i-- {
		d := big.NewInt(int64(sp1WindowDigits[i]))
		next := new(big.Int).Lsh(state, 1)
		next.Add(next, d)
		if d.Sign() != 0 {
			additions++
			requireUnit(new(big.Int).Sub(state, d))
			requireUnit(new(big.Int).Add(state, d))
			requireUnit(next)
		}
		state = next
	}
	if sp1WindowDigits[len(sp1WindowDigits)-1] != 1 || state.Cmp(&referenceScalar) != 0 {
		t.Fatalf("windowed Miller scalar %s, want %s", state, &referenceScalar)
	}
	if additions != 12 {
		t.Fatalf("expected 12 nonzero rounds, got %d", additions)
	}

	_, _, g1, g2 := bn254.Generators()
	var doubleG1 bn254.G1Affine
	var negativeG2 bn254.G2Affine
	doubleG1.Double(&g1)
	negativeG2.Neg(&g2)
	checkSP1MillerWindow(t, "generator", g1, g2, &referenceScalar)
	checkSP1MillerWindow(t, "signed-multiple", doubleG1, negativeG2, &referenceScalar)
	if path := os.Getenv("RELEASE_SP1_GROTH16_PROOF"); path != "" {
		statement := retainedSP1Statement(t)
		raw, err := readInput(path, sp1ProofBytes)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := statement.verifyOuterProof(raw)
		if err != nil {
			t.Fatal(err)
		}
		var deltaNeg bn254.G2Affine
		deltaNeg.Neg(&statement.key.G2.Delta)
		checkSP1MillerWindow(t, "verified-proof-A-B", proof.Ar, proof.Bs, &referenceScalar)
		checkSP1MillerWindow(t, "verified-proof-C-delta", proof.Krs, deltaNeg, &referenceScalar)
		checkSP1MillerResidueCharts(t, statement, proof)
	}
	t.Logf("SP1_MILLER_WINDOW doublings=%d addition_rounds=%d extra_odd_multiples=2 table_lines=4", len(sp1WindowDigits)-1, additions)
}

// checkSP1MillerWindow compares representatives modulo Fp6* with the
// inverse-root factor folded into the same precomputation as each f_d.
func checkSP1MillerWindow(t *testing.T, name string, point bn254.G1Affine, base bn254.G2Affine, scalar *big.Int) {
	t.Helper()
	lines := bn254.PrecomputeLines(base)
	native, err := bn254.MillerLoopFixedQ([]bn254.G1Affine{point}, []millerLineTable{lines})
	if err != nil {
		t.Fatal(err)
	}
	scale := millerScaleOf(point)
	type entry struct {
		point    bn254.G2Affine
		function bn254.E12
	}
	var inverseRoot, expectedFactor bn254.E12
	inverseRoot.SetOne()
	inverseRoot.C1.B0.SetOne()
	expectedFactor.Exp(inverseRoot, scalar)
	native.Mul(&native, &expectedFactor)
	table := map[int8]entry{1: {point: base, function: inverseRoot}}
	for _, pair := range [][2]int8{{1, 1}, {2, 1}, {2, 3}, {2, 5}} {
		left, right := table[pair[0]], table[pair[1]]
		var value entry
		value.function.Mul(&left.function, &right.function)
		value.point = multiplySP1WindowLine(t, &value.function, scale, left.point, right.point, pair[0] == pair[1])
		table[pair[0]+pair[1]] = value
	}
	state, accumulator := base, inverseRoot
	for i := len(sp1WindowDigits) - 2; i >= 0; i-- {
		accumulator.Square(&accumulator)
		digit := sp1WindowDigits[i]
		if digit == 0 {
			state = multiplySP1WindowLine(t, &accumulator, scale, state, state, true)
			continue
		}
		addend := table[digit]
		if digit < 0 {
			addend = table[-digit]
			addend.point.Neg(&addend.point)
			// Conjugation represents inversion modulo Fp6*. The
			// vertical factor in f_{-d} is also in Fp6*.
			addend.function.Conjugate(&addend.function)
		}
		accumulator.Mul(&accumulator, &addend.function)
		middle := multiplySP1WindowLine(t, &accumulator, scale, state, addend.point, false)
		state = multiplySP1WindowLine(t, &accumulator, scale, state, middle, false)
	}
	var endpoint bn254.G2Affine
	endpoint.ScalarMultiplication(&base, scalar)
	if !state.Equal(&endpoint) {
		t.Fatalf("%s: windowed and native G2 endpoints differ", name)
	}
	last := len(bn254.LoopCounter) - 1
	for _, index := range []int{1, 0} {
		c3, c4 := scale.evaluate(lines[index][last])
		accumulator.MulBy34(&c3, &c4)
	}
	var ratio bn254.E12
	ratio.Inverse(&native).Mul(&ratio, &accumulator)
	if ratio.IsZero() || !ratio.C1.IsZero() {
		t.Fatalf("%s: windowed and native Miller functions differ modulo Fp6*", name)
	}
	t.Logf("SP1_MILLER_WINDOW_EQUIVALENT fixture=%s endpoint=matched shifted_fp6_class=matched", name)
}

func multiplySP1WindowLine(t *testing.T, accumulator *bn254.E12, scale millerPointScale, left, right bn254.G2Affine, double bool) bn254.G2Affine {
	t.Helper()
	line, next, err := millerWindowLine(left, right, double)
	if err != nil {
		t.Fatal(err)
	}
	c3, c4 := scale.evaluate(line)
	accumulator.MulBy34(&c3, &c4)
	return next
}
