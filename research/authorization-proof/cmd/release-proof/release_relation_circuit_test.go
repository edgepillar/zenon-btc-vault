package main

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
	"github.com/consensys/gnark/std/commitments/pedersen"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
)

func TestRetainedReleaseProofCircuit(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	key, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl](&cert.key)
	if err != nil {
		t.Fatal(err)
	}
	shape := &releaseRelationCircuit{Key: key, Proof: retainedProof{Commitments: make([]pedersen.Commitment[sw_bn254.G1Affine], 1)}}
	cs, err := compilePath(ecc.BN254, "release-verifier-relation", shape)
	if err != nil {
		t.Fatal(err)
	}
	converted, err := stdgroth16.ValueOfProof[sw_bn254.G1Affine, sw_bn254.G2Affine](&cert.proof)
	if err != nil {
		t.Fatal(err)
	}
	newWitness := func(t *testing.T, instance digest, proof retainedProof) witness.Witness {
		t.Helper()
		w, err := frontend.NewWitness(&releaseRelationCircuit{Instance: digestLimbs(instance), Proof: proof}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	solved, err := cs.Solve(newWitness(t, cert.instance, converted))
	if err != nil {
		t.Fatalf("retained proof circuit rejected: %v", err)
	}
	t.Run("Boolean relation", func(t *testing.T) {
		checkRetainedBooleanRelation(t, cs, solved, cert.instance)
	})
	reject := func(t *testing.T, instance digest, proof retainedProof) {
		t.Helper()
		if _, err := cs.Solve(newWitness(t, instance, proof)); err == nil {
			t.Fatal("retained proof circuit accepted a changed witness or instance")
		}
	}
	t.Run("changed instance", func(t *testing.T) {
		different := cert.instance
		different[31] ^= 1
		reject(t, different, converted)
	})
	t.Run("changed commitment opening", func(t *testing.T) {
		different := cert.proof
		different.CommitmentPok.Neg(&different.CommitmentPok)
		proof, err := stdgroth16.ValueOfProof[sw_bn254.G1Affine, sw_bn254.G2Affine](&different)
		if err != nil {
			t.Fatal(err)
		}
		reject(t, cert.instance, proof)
	})
}
