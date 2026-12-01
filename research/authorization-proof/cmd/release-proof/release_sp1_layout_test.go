package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	groth254 "github.com/consensys/gnark/backend/groth16/bn254"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

const sp1Groth16KeySHA = "4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696"

// Reproduced by praxis_parameter_check.py --bn254-envelope. The limit
// applies to Lemma B.7 (I5) at the fixed search range and lambda=100.
const (
	sp1PraxisSearchRange  = 1_736_375_024_658_487
	sp1PraxisWitnessLimit = 629_662
)

const sp1ProofHeaderBytes = 4 + 3*fr.Bytes
const sp1ProofBytes = sp1ProofHeaderBytes + 2*bn254.SizeOfG1AffineUncompressed + bn254.SizeOfG2AffineUncompressed

// The archived registration and the output of SP1 run 46581645712.
const (
	sp1RetainedInstance = "9434f48af2c964cda23b0db5c0afbfe81509d4ca776b7802bbcb7ab74685e14c"
	sp1ProofBKeySHA     = "487f6737ecf814f0ff2a702c9cf4237d29ece7b6d68619807877555f3de1408d"
	sp1ProgramKey       = "004e38a45e9b0c0f3f007a149dddeb9b4d2c682a47977bc75aa56b2e63013511"
	sp1RecursionRoot    = "002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352"
	sp1JournalScalar    = "1f3443136597ef34e9cc7b11b2938bbd789523f02809a513c4bd83643b6815a6"
)

func TestSP1Groth16Layout(t *testing.T) {
	path := os.Getenv("RELEASE_SP1_GROTH16_KEY")
	if path == "" {
		t.Skip("the SP1 profile supplies the pinned Groth16 verifying key")
	}
	keyBytes, err := readPinned(path, sp1Groth16KeySHA, 492)
	if err != nil {
		t.Fatal(err)
	}
	buffer := bytes.NewReader(keyBytes)
	var key groth254.VerifyingKey
	if _, err := key.ReadFrom(buffer); err != nil || buffer.Len() != 0 {
		t.Fatalf("invalid SP1 Groth16 key: %v", err)
	}
	if len(key.G1.K) != 6 || len(key.CommitmentKeys) != 0 || len(key.PublicAndCommitmentCommitted) != 0 {
		t.Fatal("expected a three-point verifier with five public inputs")
	}

	inputs := sp1RetainedPublicInputs(t)
	publicKSum := sp1RetainedPublicPoint(t, &key, inputs)
	proofPath := os.Getenv("RELEASE_SP1_GROTH16_PROOF")
	_, _, g1, g2 := bn254.Generators()
	proof := groth254.Proof{Ar: g1, Krs: g1, Bs: g2}
	if proofPath != "" {
		raw, err := readInput(proofPath, sp1ProofBytes)
		if err != nil {
			t.Fatal(err)
		}
		proof, err = decodeSP1Groth16Proof(raw, sha256.Sum256(keyBytes), inputs[3].Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if err := groth254.Verify(&proof, &key, inputs); err != nil {
			t.Fatalf("the outer proof does not verify for the retained statement: %v", err)
		}
		changedInputs := append(fr.Vector(nil), inputs...)
		one := fr.One()
		changedInputs[1].Add(&changedInputs[1], &one)
		if err := groth254.Verify(&proof, &key, changedInputs); err == nil {
			t.Fatal("the verifier accepted the outer proof with a changed journal")
		}
		t.Logf("SP1_GROTH16_NATIVE_VERIFIED bytes=%d sha256=%x changed_journal=rejected", len(raw), sha256.Sum256(raw))
	}
	link := &linkedRelease{wires: make(map[string]int), publicOnly: proofPath == ""}
	var alphaNeg bn254.G1Affine
	var gammaNeg, deltaNeg bn254.G2Affine
	alphaNeg.Neg(&key.G1.Alpha)
	gammaNeg.Neg(&key.G2.Gamma)
	deltaNeg.Neg(&key.G2.Delta)
	fixed, err := bn254.MillerLoopFixedQ([]bn254.G1Affine{alphaNeg, publicKSum},
		[]millerLineTable{bn254.PrecomputeLines(key.G2.Beta), bn254.PrecomputeLines(gammaNeg)})
	if err != nil {
		t.Fatal(err)
	}
	variable, err := bindVariableMillerLines(proof.Bs, proof.Ar, link)
	if err != nil {
		t.Fatal(err)
	}
	if err := bindMillerProduct("groth16", []bn254.G1Affine{proof.Ar, proof.Krs},
		[]millerLineTable{variable, bn254.PrecomputeLines(deltaNeg)}, &fixed,
		[]string{"proof.A", "proof.Krs"}, link); err != nil {
		t.Fatal(err)
	}
	blocks, shared, _ := link.blocksWithFixedWires(link.values, make([]bool, len(link.values)))
	system, err := bqs.NewLinkedSystem(len(shared), blocks)
	if err != nil {
		t.Fatal(err)
	}
	var selected *bqs.LinkedQuadraticSystem
	var selectedBudget, selectedDomain, selectedRowPoints int
	var selectedBytes int64
	for _, budget := range []int{2, 32, 128, 255, 511, 1023, 2047} {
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
		profile := praxis.BN254Parameters{
			RingDegree: 64, MatrixRows: 7, LeftLegs: 64, RightLegs: 4, QuotientChunks: 11, RemainderChunks: 8,
			ExtensionConstant: *new(fr.Element).SetUint64(5), SearchRange: sp1PraxisSearchRange,
		}
		projectedBytes, err := praxis.BN254CiphertextSize(profile, selected, 35)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		written, digest, err := praxis.MeasureBN254Auxiliary(t.Context(), profile, selected, 64<<20)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("SP1_GROTH16_PRAXIS_AUXILIARY forms=512 auxiliary_bytes=%d auxiliary_sha256=%x projected_ciphertext_bytes=%d search_range=%d necessary_witness_limit=%d within_necessary_100_bit_bound=%t elapsed_ms=%d",
			written, digest, projectedBytes, sp1PraxisSearchRange, sp1PraxisWitnessLimit,
			selected.WitnessBits() <= sp1PraxisWitnessLimit, time.Since(start).Milliseconds())
	}
	if proofPath != "" {
		packed, err := selected.Pack(shared)
		if err != nil {
			t.Fatal(err)
		}
		if err := selected.CheckRows(packed); err != nil {
			t.Fatal(err)
		}
		t.Logf("SP1_GROTH16_BQS_VERIFIED budget=%d witness_bytes=%d", selectedBudget, len(packed))
	}
	var miller, variableG2, other int
	blockBits := selected.BlockWitnessBits()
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
		miller, variableG2, other, selected.WitnessBits()-miller-variableG2-other)
	link.reportTemplateWitnessBits(t, blockBits)
	const paperBits, paperCoset, paperRows = 391_693, 2048, 1694
	reference := paperBN254PointBytes(paperBits, paperRows*paperCoset, paperCoset, 11)
	if reference != 8_483_977_120 {
		t.Fatalf("Table 4 point-count calculation disagrees: %d", reference)
	}
	t.Logf("PRAXIS_TABLE4_REFERENCE point_bytes=%d paper_metadata_bytes=410 total_bytes=%d", reference, reference+410)
}

// sp1RetainedPublicInputs reconstructs the statement from the replayed
// registration and the qualified guest.
func sp1RetainedPublicInputs(t *testing.T) fr.Vector {
	t.Helper()
	instanceText := os.Getenv("RELEASE_SP1_REGISTERED_INSTANCE")
	keyText := os.Getenv("RELEASE_SP1_PROOF_B_KEY_SHA")
	if instanceText != sp1RetainedInstance || keyText != sp1ProofBKeySHA {
		t.Fatal("the replayed Proof B registration differs from the SP1 guest run")
	}
	fieldElement := func(text string) fr.Element {
		t.Helper()
		encoded, err := decodeDigest(text)
		if err != nil {
			t.Fatal(err)
		}
		var scalar fr.Element
		if err := scalar.SetBytesCanonical(encoded[:]); err != nil {
			t.Fatal(err)
		}
		return scalar
	}
	var journal [64]byte
	if _, err := hex.Decode(journal[:], []byte(instanceText+keyText)); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(journal[:])
	hash[0] &= 0x1f
	if hex.EncodeToString(hash[:]) != sp1JournalScalar {
		t.Fatal("the independently hashed journal differs from the SP1 guest run")
	}
	// SP1 orders the program key, journal, exit code, recursion root and
	// nonce. Success and the registered nonce are both zero.
	inputs := fr.Vector{
		fieldElement(sp1ProgramKey), fieldElement(sp1JournalScalar), {},
		fieldElement(sp1RecursionRoot), {},
	}
	t.Logf("SP1_GROTH16_RETAINED_STATEMENT public_inputs=%d key_sha256=%s", len(inputs), sp1Groth16KeySHA)
	return inputs
}

func sp1RetainedPublicPoint(t *testing.T, key *groth254.VerifyingKey, inputs fr.Vector) bn254.G1Affine {
	t.Helper()
	var point bn254.G1Affine
	if _, err := point.MultiExp(key.G1.K[1:], inputs, ecc.MultiExpConfig{}); err != nil {
		t.Fatal(err)
	}
	point.Add(&point, &key.G1.K[0])
	if point.IsInfinity() {
		t.Fatal("the registered input sum must be finite")
	}
	return point
}

func decodeSP1Groth16Proof(raw []byte, keyHash, recursionRoot [32]byte) (groth254.Proof, error) {
	var proof groth254.Proof
	var zero [fr.Bytes]byte
	if len(raw) != sp1ProofBytes || !bytes.Equal(raw[:4], keyHash[:4]) ||
		!bytes.Equal(raw[4:36], zero[:]) || !bytes.Equal(raw[36:68], recursionRoot[:]) ||
		!bytes.Equal(raw[68:sp1ProofHeaderBytes], zero[:]) {
		return proof, errors.New("invalid SP1 outer proof length or registered header")
	}
	points := raw[sp1ProofHeaderBytes:]
	for _, point := range []struct {
		decode   func([]byte) (int, error)
		infinity func() bool
		width    int
	}{
		{proof.Ar.SetBytes, proof.Ar.IsInfinity, bn254.SizeOfG1AffineUncompressed},
		{proof.Bs.SetBytes, proof.Bs.IsInfinity, bn254.SizeOfG2AffineUncompressed},
		{proof.Krs.SetBytes, proof.Krs.IsInfinity, bn254.SizeOfG1AffineUncompressed},
	} {
		width, err := point.decode(points[:point.width])
		if err != nil || width != point.width || point.infinity() {
			return groth254.Proof{}, errors.New("invalid uncompressed point in SP1 outer proof")
		}
		points = points[point.width:]
	}
	return proof, nil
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
	var doubledG1, negatedG1 bn254.G1Affine
	var doubledG2 bn254.G2Affine
	doubledG1.Add(&g1, &g1)
	negatedG1.Neg(&g1)
	doubledG2.Add(&g2, &g2)
	// The two pairings cancel by bilinearity. Use distinct points so
	// the checked variable trajectory differs from the fixed key lines.
	link := &linkedRelease{wires: make(map[string]int)}
	variable, err := bindVariableMillerLines(g2, doubledG1, link)
	if err != nil {
		t.Fatal(err)
	}
	if err := bindMillerProduct("groth16", []bn254.G1Affine{doubledG1, negatedG1},
		[]millerLineTable{variable, bn254.PrecomputeLines(doubledG2)}, nil,
		[]string{"proof.A", "proof.Krs"}, link); err != nil {
		t.Fatal(err)
	}
	blocks, shared, indices := link.blocksWithFixedWires(link.values, make([]bool, len(link.values)))
	system, err := bqs.NewLinkedSystem(len(shared), blocks)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := system.SubstituteProducts(511)
	if err != nil {
		t.Fatal(err)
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
	bit := system.SharedBitOffset(indices[wire])
	packed[bit/8] ^= 1 << (bit % 8)
	var rejected *bqs.RejectedRow
	if err := compact.CheckRows(packed); !errors.As(err, &rejected) {
		t.Fatalf("expected a quadratic row to reject the changed accumulator: %v", err)
	}
	t.Logf("SP1_GROTH16_COMPACT_MILLER_FIXTURE witness_bytes=%d changed_accumulator_row=%d", len(packed), rejected.Index)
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
