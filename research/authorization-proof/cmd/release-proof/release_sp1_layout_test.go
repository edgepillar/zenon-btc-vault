package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	groth254 "github.com/consensys/gnark/backend/groth16/bn254"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

const sp1Groth16KeySHA = "4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696"

// The archived registration and the output of SP1 run 46581645712.
const (
	sp1RetainedInstance = "9434f48af2c964cda23b0db5c0afbfe81509d4ca776b7802bbcb7ab74685e14c"
	sp1ProofBKeySHA     = "487f6737ecf814f0ff2a702c9cf4237d29ece7b6d68619807877555f3de1408d"
	sp1ProgramKey       = "004e38a45e9b0c0f3f007a149dddeb9b4d2c682a47977bc75aa56b2e63013511"
	sp1RecursionRoot    = "002f850ee998974d6cc00e50cd0814b098c05bfade466d28573240d057f25352"
	sp1JournalScalar    = "1f3443136597ef34e9cc7b11b2938bbd789523f02809a513c4bd83643b6815a6"
)

func TestSP1Groth16Layout(t *testing.T) {
	measureSP1Groth16Layout(t, false)
}

func TestSP1Groth16MillerClassLayout(t *testing.T) {
	measureSP1Groth16Layout(t, true)
}

func measureSP1Groth16Layout(t *testing.T, useClass bool) {
	t.Helper()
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

	publicKSum := sp1RetainedPublicPoint(t, &key)
	_, _, g1, g2 := bn254.Generators()
	link := &linkedRelease{wires: make(map[string]int), publicOnly: true, millerClass: useClass}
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
	variable, err := bindVariableMillerLines(g2, link)
	if err != nil {
		t.Fatal(err)
	}
	if err := bindMillerProduct("groth16", []bn254.G1Affine{g1, g1},
		[]millerLineTable{variable, bn254.PrecomputeLines(deltaNeg)}, &fixed,
		[]string{"proof.A", "proof.Krs"}, link); err != nil {
		t.Fatal(err)
	}
	blocks, shared, _ := link.blocksWithFixedWires(link.values, make([]bool, len(link.values)))
	system, err := bqs.NewLinkedSystem(len(shared), blocks)
	if err != nil {
		t.Fatal(err)
	}
	for _, budget := range []int{2, 32, 128, 2047} {
		compact, err := system.SubstituteProducts(budget)
		if err != nil {
			t.Fatal(err)
		}
		bits, rows, coset := compact.WitnessBits(), compact.Constraints(), compact.CosetSize()
		domain, rowPoints := bqs.QuadraticDomainSize(rows, bits, coset)
		eligible := domain <= 1<<28 && bits <= 1_255_991
		t.Logf("SP1_GROTH16_BQS_LAYOUT miller_class=%t budget=%d witness_bits=%d constraints=%d coset=%d domain=%d necessary_numeric_bounds=%t",
			useClass, budget, bits, rows, coset, domain, eligible)
		if domain <= 1<<28 {
			t.Logf("SP1_GROTH16_CIPHERTEXT_PROJECTION miller_class=%t budget=%d encoded_point_bytes=%d",
				useClass, budget, paperBN254PointBytes(bits, rowPoints, coset, 8))
		}
		if budget == 2047 {
			var miller, variableG2, other int
			for i, privateBits := range compact.BlockWitnessBits() {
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
				miller, variableG2, other, bits-miller-variableG2-other)
		}
	}
	const paperBits, paperCoset, paperRows = 391_693, 2048, 1694
	reference := paperBN254PointBytes(paperBits, paperRows*paperCoset, paperCoset, 11)
	if reference != 8_483_977_120 {
		t.Fatalf("Table 4 point-count calculation disagrees: %d", reference)
	}
	t.Logf("PRAXIS_TABLE4_REFERENCE point_bytes=%d paper_metadata_bytes=410 total_bytes=%d", reference, reference+410)
}

// sp1RetainedPublicPoint reconstructs the verifier's linear combination
// from the independently replayed registration and the qualified guest.
func sp1RetainedPublicPoint(t *testing.T, key *groth254.VerifyingKey) bn254.G1Affine {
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
	inputs := []fr.Element{
		fieldElement(sp1ProgramKey), fieldElement(sp1JournalScalar), {},
		fieldElement(sp1RecursionRoot), {},
	}
	var point bn254.G1Affine
	if _, err := point.MultiExp(key.G1.K[1:], inputs, ecc.MultiExpConfig{}); err != nil {
		t.Fatal(err)
	}
	point.Add(&point, &key.G1.K[0])
	if point.IsInfinity() {
		t.Fatal("the registered input sum must be finite")
	}
	t.Logf("SP1_GROTH16_RETAINED_STATEMENT public_inputs=%d key_sha256=%s", len(inputs), sp1Groth16KeySHA)
	return point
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
