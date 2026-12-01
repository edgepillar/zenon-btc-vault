package main

import (
	"testing"

	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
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
	if _, err := bindVariableMillerLines(cert.proof.Bs, cert.proof.Ar, nil); err != nil {
		t.Fatal(err)
	}
}
