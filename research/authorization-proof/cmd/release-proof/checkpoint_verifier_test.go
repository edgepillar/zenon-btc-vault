package main

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/math/uints"
	"github.com/consensys/gnark/std/signature/eddsa"
)

type checkpointAuthenticationCircuit struct {
	Height     [8]frontend.Variable
	BlockHash  [32]frontend.Variable
	StateRoot  [32]frontend.Variable
	Signers    [quorumSize]frontend.Variable
	Signatures [quorumSize]eddsa.Signature
	Roster     [rosterSize]eddsa.PublicKey `gnark:"-"`
}

func (c *checkpointAuthenticationCircuit) Define(api frontend.API) error {
	s, err := newSMT(api)
	if err != nil {
		return err
	}
	verifier := testAuthorityCheckpointVerifier{
		roster: c.Roster, indices: c.Signers, signatures: c.Signatures,
	}
	_, err = verifier.AssertCheckpoint(s, s.bytes(c.Height[:]), s.bytes(c.BlockHash[:]), s.bytes(c.StateRoot[:]))
	return err
}

func TestTestAuthorityCheckpointAuthentication(t *testing.T) {
	roster, err := testAuthorityRoster()
	if err != nil {
		t.Fatal(err)
	}
	field := ecc.BN254.ScalarField()
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, &checkpointAuthenticationCircuit{Roster: roster.keys})
	if err != nil {
		t.Fatal(err)
	}
	point := checkpoint{height: 130, hash: digest{1}, root: digest{2}}
	signatures, err := roster.sign(point, [quorumSize]int{0, 2})
	if err != nil {
		t.Fatal(err)
	}
	assignment := checkpointAuthenticationCircuit{
		Signers: [quorumSize]frontend.Variable{0, 2}, Signatures: signatures,
	}
	assignBytes(assignment.Height[:], binary.BigEndian.AppendUint64(nil, point.height))
	assignBytes(assignment.BlockHash[:], point.hash[:])
	assignBytes(assignment.StateRoot[:], point.root[:])
	changedRoot := assignment
	changedRoot.StateRoot[0] = 3
	duplicateSigner := assignment
	duplicateSigner.Signers[1] = 0
	duplicateSigner.Signatures[1] = duplicateSigner.Signatures[0]

	for _, tc := range []struct {
		name       string
		assignment checkpointAuthenticationCircuit
		want       bool
	}{
		{"registered checkpoint", assignment, true},
		{"changed signed root", changedRoot, false},
		{"duplicate valid signer", duplicateSigner, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			witness, err := frontend.NewWitness(&tc.assignment, field)
			if err != nil {
				t.Fatal(err)
			}
			if err := circuit.IsSolved(witness); (err == nil) != tc.want {
				t.Fatalf("authenticated = %v, want %v (error %v)", err == nil, tc.want, err)
			}
		})
	}
}

type checkpointEligibilityCircuit struct {
	Height [8]frontend.Variable
	Entry  [batchEntrySize]frontend.Variable
}

func (c *checkpointEligibilityCircuit) Define(api frontend.API) error {
	s, err := newSMT(api)
	if err != nil {
		return err
	}
	return (testAuthorityCheckpointVerifier{}).AssertEligible(s, s.bytes(c.Height[:]), s.bytes(c.Entry[:]))
}

func TestTestAuthorityCheckpointEligibility(t *testing.T) {
	field := ecc.BN254.ScalarField()
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, &checkpointEligibilityCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name                                 string
		height, status, submitted, finalizes uint64
		word16                               uint64
		want                                 bool
	}{
		{"eligible at the cutoff", 130, 1, 100, 130, 0, true},
		{"eligible after the cutoff", 131, 1, 100, 130, 0, true},
		{"early checkpoint", 129, 1, 100, 130, 0, false},
		{"changed maturity", 130, 1, 100, 129, 0, false},
		{"wrong status", 130, 0, 100, 130, 0, false},
		{"zero submission", 130, 1, 0, 30, 0, false},
		{"nonzero entry word 16", 130, 1, 100, 130, 1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var entry [batchEntrySize]byte
			binary.BigEndian.PutUint64(entry[0*32+24:1*32], tc.status)
			binary.BigEndian.PutUint64(entry[12*32+24:13*32], tc.submitted)
			binary.BigEndian.PutUint64(entry[13*32+24:14*32], tc.finalizes)
			binary.BigEndian.PutUint64(entry[16*32+24:17*32], tc.word16)

			var assignment checkpointEligibilityCircuit
			assignBytes(assignment.Height[:], binary.BigEndian.AppendUint64(nil, tc.height))
			assignBytes(assignment.Entry[:], entry[:])
			witness, err := frontend.NewWitness(&assignment, field)
			if err != nil {
				t.Fatal(err)
			}
			if err := circuit.IsSolved(witness); (err == nil) != tc.want {
				t.Fatalf("eligible = %v, want %v (error %v)", err == nil, tc.want, err)
			}
		})
	}
}

var errPhaseACheckpointUnsupported = errors.New("Phase A checkpoint profile has no qualified verifier")

type phaseACheckpointStub struct{}

func (phaseACheckpointStub) AssertCheckpoint(smtCircuit, []uints.U8, []uints.U8, []uints.U8) ([]uints.U8, error) {
	return nil, errPhaseACheckpointUnsupported
}

func (phaseACheckpointStub) AssertEligible(smtCircuit, []uints.U8, []uints.U8) error {
	return errPhaseACheckpointUnsupported
}

type phaseAReleaseCircuit struct {
	Release releaseCircuit
}

func (c *phaseAReleaseCircuit) Define(api frontend.API) error {
	return c.Release.defineRelease(api, phaseACheckpointStub{})
}

func TestPhaseAStubRefusesReleaseCompilation(t *testing.T) {
	circuit, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &phaseAReleaseCircuit{})
	if circuit != nil || err == nil || !strings.Contains(err.Error(), errPhaseACheckpointUnsupported.Error()) {
		t.Fatalf("expected the Phase A verifier to refuse compilation, got %v", err)
	}
}
