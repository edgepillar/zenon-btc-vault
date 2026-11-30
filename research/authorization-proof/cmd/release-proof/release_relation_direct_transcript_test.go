package main

import (
	"crypto/sha256"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bitsha256"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

func TestRetainedReleaseProofDirectTranscript(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	point := cert.proof.Commitments[0]
	message := point.Marshal()
	challenge, err := fr.Hash(message, []byte(constraint.CommitmentDst), 1)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := compilePath(ecc.BN254, "release-direct-commitment-transcript", &directReleaseTranscript{})
	if err != nil {
		t.Fatal(err)
	}
	source, ok := cs.(*bn254cs.R1CS)
	if !ok {
		t.Fatal("expected a BN254 R1CS")
	}
	rows, err := bqs.NewRowMeasurement(source, []fr.Element{fr.One()})
	if err != nil {
		t.Fatal(err)
	}
	if err := rows.RequireNoExternalCommitments(); err != nil {
		t.Fatal(err)
	}
	direct, err := rows.WithDerivedBooleanWidths()
	if err != nil {
		t.Fatal(err)
	}
	solve := func(p bn254.G1Affine, expected fr.Element) (any, error) {
		t.Helper()
		curve := directG1Assignment(p)
		witness, err := frontend.NewWitness(&directReleaseTranscript{
			X: curve.X, Y: curve.Y, Curve: curve.Curve, Challenge: expected,
		}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		return cs.Solve(witness)
	}
	solved, err := solve(point, challenge[0])
	if err != nil {
		t.Fatal(err)
	}
	packed, err := direct.Pack(solved.(*bn254cs.R1CSSolution).W)
	if err != nil {
		t.Fatal(err)
	}
	if err := direct.CheckRows(packed); err != nil {
		t.Fatal(err)
	}
	rejectTranscript := func(p bn254.G1Affine, expected fr.Element) {
		t.Helper()
		_, err := solve(p, expected)
		var row *bn254cs.UnsatisfiedConstraintError
		if !errors.As(err, &row) || row.CID != cs.GetNbConstraints()-1 {
			t.Fatalf("the commitment challenge equality must refuse the control: %v", err)
		}
	}
	var changed bn254.G1Affine
	changed.Neg(&point)
	rejectTranscript(changed, challenge[0])
	sha := sha256.Sum256(message)
	var rawSHA fr.Element
	rawSHA.SetBytes(sha[:])
	rejectTranscript(point, rawSHA)
	t.Logf("DIRECT_RELEASE_TRANSCRIPT constraints=%d witness_bits=%d external_commitments=0 retained_point=true changed_commitment=rejected raw_sha256=rejected",
		cs.GetNbConstraints(), direct.WitnessBits())
}
