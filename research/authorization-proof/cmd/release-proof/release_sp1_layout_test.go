package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	groth254 "github.com/consensys/gnark/backend/groth16/bn254"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

const sp1Groth16KeySHA = "4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696"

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

	// The registration folds the five public scalars into a fixed G1
	// constant. The following K[0] fixture measures the circuit layout
	// before the program verifying key and journal are registered.
	_, _, g1, g2 := bn254.Generators()
	link := &linkedRelease{wires: make(map[string]int), publicOnly: true}
	membership, err := link.compileStage("sp1-g2-membership", &directG2Membership{})
	if err != nil {
		t.Fatal(err)
	}
	if err := link.addStage("sp1-g2-membership", membership, &directG2Membership{directG2Point(g2)},
		sharedReleasePort("Point", "proof.B")); err != nil {
		t.Fatal(err)
	}
	var alphaNeg bn254.G1Affine
	var gammaNeg, deltaNeg bn254.G2Affine
	alphaNeg.Neg(&key.G1.Alpha)
	gammaNeg.Neg(&key.G2.Gamma)
	deltaNeg.Neg(&key.G2.Delta)
	fixed, err := bn254.MillerLoopFixedQ([]bn254.G1Affine{alphaNeg, key.G1.K[0]},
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
		[]string{"proof.A", "proof.Krs"}, link, true); err != nil {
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
		t.Logf("SP1_GROTH16_BQS_LAYOUT budget=%d witness_bits=%d constraints=%d coset=%d domain=%d necessary_numeric_bounds=%t",
			budget, bits, rows, coset, domain, eligible)
		if domain <= 1<<28 {
			t.Logf("SP1_GROTH16_CIPHERTEXT_PROJECTION budget=%d encoded_point_bytes=%d",
				budget, paperBN254PointBytes(bits, rowPoints, coset, 8))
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
