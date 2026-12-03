package main

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/uints"
	"github.com/consensys/gnark/std/signature/eddsa"
)

// CheckpointVerifier constrains the checkpoint and its Settlement eligibility
// when the release circuit is compiled.
type CheckpointVerifier interface {
	AssertCheckpoint(s smtCircuit, height, blockHash, root []uints.U8) ([]uints.U8, error)
	AssertEligible(s smtCircuit, height, entry []uints.U8) error
}

type testAuthorityCheckpointVerifier struct {
	roster     [rosterSize]eddsa.PublicKey
	indices    [quorumSize]frontend.Variable
	signatures [quorumSize]eddsa.Signature
}

func (testAuthorityCheckpointVerifier) AssertEligible(s smtCircuit, height, entry []uints.U8) error {
	submitted, finalizes := s.entryWord64(entry, 12), s.entryWord64(entry, 13)
	s.api.AssertIsEqual(s.entryWord64(entry, 0), 1)
	s.api.AssertIsEqual(s.entryWord64(entry, 16), 0)
	s.api.AssertIsDifferent(submitted, 0)
	s.api.AssertIsEqual(finalizes, s.api.Add(submitted, 30))
	s.api.AssertIsLessOrEqual(finalizes, s.unsigned(height))
	return nil
}

func (s smtCircuit) entryWord64(entry []uints.U8, word int) frontend.Variable {
	raw := entry[word*32 : (word+1)*32]
	for _, b := range raw[:24] {
		s.api.AssertIsEqual(s.b.Value(b), 0)
	}
	return s.unsigned(raw[24:])
}
