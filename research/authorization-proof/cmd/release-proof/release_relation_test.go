package main

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend"
	groth254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/constraint"
)

// Compute the Groth16 equation over the three scalars that contribute to
// the public input point. The separate Pedersen equation is checked below.
func checkReleasePairing(t *testing.T, cert *releaseCertificate, scalars [3]fr.Element, want bool) {
	t.Helper()
	points, twists := releasePairingInputs(t, cert, scalars)
	valid, err := bn254.PairingCheck(points[:], twists[:])
	if err != nil || valid != want {
		t.Fatalf("Groth16 pairing = %v, want %v (error %v)", valid, want, err)
	}
}

func releasePairingInputs(t *testing.T, cert *releaseCertificate, scalars [3]fr.Element) ([4]bn254.G1Affine, [4]bn254.G2Affine) {
	t.Helper()
	proof, vk := &cert.proof, &cert.key
	var linear, alphaNeg bn254.G1Affine
	if _, err := linear.MultiExp(vk.G1.K[1:], scalars[:], ecc.MultiExpConfig{}); err != nil {
		t.Fatal(err)
	}
	linear.Add(&linear, &vk.G1.K[0]).Add(&linear, &proof.Commitments[0])
	alphaNeg.Neg(&vk.G1.Alpha)
	var deltaNeg, gammaNeg bn254.G2Affine
	deltaNeg.Neg(&vk.G2.Delta)
	gammaNeg.Neg(&vk.G2.Gamma)
	return [4]bn254.G1Affine{proof.Ar, proof.Krs, linear, alphaNeg}, [4]bn254.G2Affine{proof.Bs, deltaNeg, gammaNeg, vk.G2.Beta}
}

func retainedReleaseCertificate(t *testing.T) releaseCertificate {
	t.Helper()
	path := os.Getenv("RELEASE_RELATION_BUNDLE")
	if path == "" {
		t.Skip("The source-qualified hosted job supplies the retained proof")
	}
	var bundleSHA, keySHA, instance string
	switch profile := os.Getenv("RELEASE_RELATION_PROFILE"); profile {
	case "", "archive-p2wpkh":
		bundleSHA = "88ba7e016d83cdab05c7bcab3ab2c64fee8e2479375f83b1ffb7313242f0abde"
		keySHA = "78a73b6869736e5852297ed486709a38896c33b3f895155ea186fa7c87736520"
		instance = "0782e24fd97234d7f9fe498104e69d1f2211ed076b04c9cb96dcff8d6351ab7f"
	case "signed-taproot":
		bundleSHA = "db2cfeed519391e81119adda9580270a5640045ac39443dd6a3b2eef858ec628"
		keySHA = "89d90399d7b803734817b755e03ab1739539c3c34a449eb00f07ee6af50248d5"
		instance = "bd3a4972cc062335dde57b1d7b3f3ec5271ef7d8515066a079f639651038d20b"
	default:
		t.Fatalf("unknown retained release relation profile %q", profile)
	}
	raw, err := readPinned(path, bundleSHA, 4096)
	if err != nil {
		t.Fatal(err)
	}
	var bundle releaseBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	if len(bundle.Proof) != 196 || len(bundle.VerifyingKey) != 560 {
		t.Fatal("Unexpected release proof profile size")
	}
	cert, err := decodeReleaseBundle(bundle, instance, keySHA)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.proof.Commitments) != 1 || len(cert.key.CommitmentKeys) != 1 ||
		len(cert.key.G1.K) != 4 || len(cert.key.PublicAndCommitmentCommitted) != 1 ||
		len(cert.key.PublicAndCommitmentCommitted[0]) != 0 {
		t.Fatal("Expected two instance scalars and one commitment without public transcript inputs")
	}
	return cert
}

func TestRetainedReleaseProofRelation(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	commitment := cert.proof.Commitments[0]
	pedersen := cert.key.CommitmentKeys[0]
	if err := pedersen.Verify(commitment, cert.proof.CommitmentPok); err != nil {
		t.Fatalf("Pedersen verification: %v", err)
	}
	transcript := commitment.Marshal()
	scalars := releasePairingScalars(t, &cert)
	checkReleasePairing(t, &cert, scalars, true)
	if err := verifyPublic(&cert.proof, &cert.key, cert.instance); err != nil {
		t.Fatal(err)
	}

	t.Run("changed instance", func(t *testing.T) {
		changed := cert.instance
		changed[31] ^= 1
		if err := verifyPublic(&cert.proof, &cert.key, changed); err == nil {
			t.Fatal("Native verifier accepted a different instance")
		}
		modified := scalars
		modified[1].SetBytes(changed[16:])
		checkReleasePairing(t, &cert, modified, false)
	})
	t.Run("changed commitment proof of knowledge", func(t *testing.T) {
		proof := cert.proof
		proof.CommitmentPok.Neg(&proof.CommitmentPok)
		if err := pedersen.Verify(commitment, proof.CommitmentPok); err == nil {
			t.Fatal("The Pedersen verifier accepted an altered proof of knowledge")
		}
		if err := verifyPublic(&proof, &cert.key, cert.instance); err == nil {
			t.Fatal("Native verifier accepted an altered proof of knowledge")
		}
	})
	t.Run("raw SHA256 transcript", func(t *testing.T) {
		rawDigest := sha256.Sum256(transcript)
		modified := scalars
		modified[2].SetBytes(rawDigest[:])
		checkReleasePairing(t, &cert, modified, false)
		rawHash := backend.WithVerifierHashToFieldFunction(sha256.New())
		if err := groth254.Verify(&cert.proof, &cert.key, fr.Vector(scalars[:2]), rawHash); err == nil {
			t.Fatal("Native verifier accepted a different transcript hash")
		}
	})
}

func releasePairingScalars(t *testing.T, cert *releaseCertificate) (scalars [3]fr.Element) {
	t.Helper()
	derived, err := fr.Hash(cert.proof.Commitments[0].Marshal(), []byte(constraint.CommitmentDst), 1)
	if err != nil {
		t.Fatal(err)
	}
	scalars[0].SetBytes(cert.instance[:16])
	scalars[1].SetBytes(cert.instance[16:])
	scalars[2] = derived[0]
	return scalars
}
