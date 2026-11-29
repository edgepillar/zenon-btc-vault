package main

import (
	"crypto/sha256"
	"errors"
	"math/big"
	"math/bits"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

func checkRetainedBooleanRelation(t *testing.T, compiled constraint.ConstraintSystem, solved any, instance digest) {
	t.Helper()
	source, ok := compiled.(*bn254cs.R1CS)
	if !ok {
		t.Fatal("expected a BN254 R1CS verifier")
	}
	assignment, ok := solved.(*bn254cs.R1CSSolution)
	if !ok {
		t.Fatal("expected a BN254 R1CS assignment")
	}
	public := []fr.Element{fr.One(), {}, {}}
	public[1].SetBytes(instance[:16])
	public[2].SetBytes(instance[16:])
	relation, err := bqs.NewRowMeasurement(source, public)
	if err != nil {
		t.Fatal(err)
	}
	commitments, ok := source.GetCommitments().(constraint.Groth16Commitments)
	if !ok || len(commitments) != 1 {
		t.Fatal("unexpected backend commitment profile for the row measurement")
	}
	if err := relation.RequireNoExternalCommitments(); err == nil {
		t.Fatal("row measurement accepted a release predicate with an external commitment")
	}
	packed, err := relation.Pack(assignment.W)
	if err != nil {
		t.Fatal(err)
	}
	if err := relation.CheckRows(packed); err != nil {
		t.Fatalf("Boolean row measurement rejected the retained assignment: %v", err)
	}
	packedDigest := sha256.Sum256(packed)

	instance[31] ^= 1
	public[2].SetBytes(instance[16:])
	changed, err := bqs.NewRowMeasurement(source, public)
	if err != nil {
		t.Fatal(err)
	}
	var rejected *bqs.RejectedRow
	if err := changed.CheckRows(packed); !errors.As(err, &rejected) {
		t.Fatalf("changed public instance must fail an equation, got %v", err)
	}
	instanceRow := rejected.Index
	packed[0] ^= 1
	if err := relation.CheckRows(packed); !errors.As(err, &rejected) {
		t.Fatalf("changed proof bit must fail an equation, got %v", err)
	}
	proofRow := rejected.Index
	if err := relation.CheckRows(packed[:len(packed)-1]); err == nil {
		t.Fatal("Boolean row measurement accepted a truncated assignment")
	}

	rows := source.GetNbConstraints()
	points, requiredDomain, subgroupLimit := booleanRowDomain(relation.WitnessBits(), rows)
	t.Logf("BOOLEAN_ROWS witness_bits=%d packed_bytes=%d constraints=%d max_products=1 qap_points=%d fft_domain=%d fr_fft_limit=%d fft_fits=%t packed_sha256=%x changed_instance_row=%d changed_proof_row=%d external_commitments=%d committed_private_wires=%d standalone=false",
		relation.WitnessBits(), len(packed), rows, points, requiredDomain, subgroupLimit, requiredDomain <= subgroupLimit,
		packedDigest, instanceRow, proofRow, len(commitments), len(commitments[0].PrivateCommitted))
}

func booleanRowDomain(witnessBits, rows int) (points int, fftDomain, fftLimit uint64) {
	// Praxis Definition 4.6. A single product per constraint gives coset
	// size two. The FFT option rounds the total up to a power of two.
	points = witnessBits + 2 + 2*rows
	fftDomain = uint64(1) << bits.Len64(uint64(points-1))
	order := fr.Modulus()
	order.Sub(order, big.NewInt(1))
	fftLimit = uint64(1) << order.TrailingZeroBits()
	return
}
