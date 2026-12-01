package main

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

func compileDirectRelation(t *testing.T, label string, circuit frontend.Circuit) constraint.ConstraintSystem {
	t.Helper()
	source, err := compileReleaseRelation(label, circuit)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func solveDirectRelation(t *testing.T, cs constraint.ConstraintSystem, value frontend.Circuit) error {
	t.Helper()
	return solveReleaseRelation(cs, value)
}

func TestRetainedReleaseProofDirectVariableLines(t *testing.T) {
	if err := directfp.ValidateMillerG2Trajectory(bn254.LoopCounter); err != nil {
		t.Fatal(err)
	}
	for _, digit := range []int8{-1, 1} {
		changed := bn254.LoopCounter
		changed[len(changed)-2] = digit
		if err := directfp.ValidateMillerG2Trajectory(changed); err == nil {
			t.Fatalf("accepted an exceptional first addition with digit %d", digit)
		}
	}
	cert := retainedReleaseCertificate(t)
	if _, err := bindVariableMillerLines(cert.proof.Bs, cert.proof.Ar, nil); err != nil {
		t.Fatal(err)
	}
}
