package main

import (
	"errors"
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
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
	cert := retainedReleaseCertificate(t)
	if _, err := bindVariableMillerLines(cert.proof.Bs, nil); err != nil {
		t.Fatal(err)
	}
}
