package main

import (
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bitsha256"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

type directReleaseTranscript struct {
	X, Y      directfp.Limbs
	Curve     directfp.G1Witness
	Challenge frontend.Variable
}

func (c *directReleaseTranscript) Define(api frontend.API) error {
	if err := directfp.AssertFiniteG1(api, c.X, c.Y, c.Curve); err != nil {
		return err
	}
	var raw [64]bitsha256.Byte
	for i, coordinate := range []directfp.Limbs{c.X, c.Y} {
		for j := range coordinate {
			limb := api.ToBinary(coordinate[len(coordinate)-1-j], 64)
			for octet := range 8 {
				start := 8 * (7 - octet)
				copy(raw[32*i+8*j+octet][:], limb[start:start+8])
			}
		}
	}
	api.AssertIsEqual(directCommitmentChallenge(api, raw[:]), c.Challenge)
	return nil
}

func constantOctets(raw []byte) []bitsha256.Byte {
	out := make([]bitsha256.Byte, len(raw))
	for i, octet := range raw {
		out[i] = bitsha256.Constant(octet)
	}
	return out
}

// directCommitmentChallenge implements the retained key's one-element
// RFC 9380 SHA-256 expansion with no public scalars in its transcript.
func directCommitmentChallenge(api frontend.API, raw []bitsha256.Byte) frontend.Variable {
	dst := constantOctets(append([]byte(constraint.CommitmentDst), byte(len(constraint.CommitmentDst))))
	const expandedBytes = 48
	b0 := bitsha256.Sum(api, slices.Concat(constantOctets(make([]byte, 64)), raw,
		constantOctets([]byte{0, expandedBytes, 0}), dst))
	b1 := bitsha256.Sum(api, slices.Concat(b0[:], constantOctets([]byte{1}), dst))
	var mixed [32]bitsha256.Byte
	for i := range mixed {
		for j := range mixed[i] {
			mixed[i][j] = api.Xor(b0[i][j], b1[i][j])
		}
	}
	b2 := bitsha256.Sum(api, slices.Concat(mixed[:], constantOctets([]byte{2}), dst))
	var result frontend.Variable = 0
	for _, octet := range slices.Concat(b1[:], b2[:expandedBytes-len(b1)]) {
		result = api.Add(api.Mul(result, 256), api.FromBinary(octet[:]...))
	}
	return result
}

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
