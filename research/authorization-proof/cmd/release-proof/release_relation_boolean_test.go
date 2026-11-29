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
	relation, err := bqs.New(source, public)
	if err != nil {
		t.Fatal(err)
	}
	packed, err := relation.Pack(assignment.W)
	if err != nil {
		t.Fatal(err)
	}
	if err := relation.Check(packed); err != nil {
		t.Fatalf("Boolean verifier rejected the retained proof: %v", err)
	}
	packedDigest := sha256.Sum256(packed)

	instance[31] ^= 1
	public[2].SetBytes(instance[16:])
	changed, err := bqs.New(source, public)
	if err != nil {
		t.Fatal(err)
	}
	var rejected *bqs.RejectedRow
	if err := changed.Check(packed); !errors.As(err, &rejected) {
		t.Fatalf("changed public instance must fail an equation, got %v", err)
	}
	instanceRow := rejected.Index
	packed[0] ^= 1
	if err := relation.Check(packed); !errors.As(err, &rejected) {
		t.Fatalf("changed proof bit must fail an equation, got %v", err)
	}
	proofRow := rejected.Index
	if err := relation.Check(packed[:len(packed)-1]); err == nil {
		t.Fatal("Boolean verifier accepted a truncated assignment")
	}

	// Praxis Definition 4.6. A single product per constraint gives coset
	// size two. The FFT option rounds the total up to a power of two.
	rows := source.GetNbConstraints()
	points := relation.WitnessBits() + 2 + 2*rows
	requiredDomain := uint64(1) << bits.Len64(uint64(points-1))
	order := fr.Modulus()
	order.Sub(order, big.NewInt(1))
	subgroupLimit := uint64(1) << order.TrailingZeroBits()
	t.Logf("BOOLEAN_RELATION witness_bits=%d packed_bytes=%d constraints=%d max_products=1 qap_points=%d fft_domain=%d fr_fft_limit=%d fft_fits=%t packed_sha256=%x changed_instance_row=%d changed_proof_row=%d",
		relation.WitnessBits(), len(packed), rows, points, requiredDomain, subgroupLimit, requiredDomain <= subgroupLimit,
		packedDigest, instanceRow, proofRow)
}
