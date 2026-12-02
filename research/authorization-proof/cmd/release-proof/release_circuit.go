package main

import (
	"crypto/sha3"
	"encoding/binary"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bw6761"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/math/uints"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
	"github.com/consensys/gnark/std/signature/eddsa"
)

type releaseCircuit struct {
	Instance       [2]frontend.Variable `gnark:",public"`
	Contract       [32]frontend.Variable
	Taproot        frontend.Variable
	Target         [taprootTargetSize]frontend.Variable
	SignedDigest   [32]frontend.Variable
	Height         [8]frontend.Variable
	BlockHash      [32]frontend.Variable
	StateRoot      [32]frontend.Variable
	BatchEntry     [batchEntrySize]frontend.Variable
	Signers        [quorumSize]frontend.Variable
	Signatures     [quorumSize]eddsa.Signature
	PathsProof     pathsProof
	PathsKey       pathsKey                    `gnark:"-"`
	Roster         [rosterSize]eddsa.PublicKey `gnark:"-"`
	RosterDigest   digest                      `gnark:"-"`
	BindCheckpoint bool                        `gnark:"-"`
}

func (s smtCircuit) selectTargetHash(taproot frontend.Variable, target []uints.U8, prefix, suffix []uints.U8) []uints.U8 {
	legacy := s.sum(prefix, target[:legacyTargetSize], suffix)
	current := s.sum(prefix, target, suffix)
	for i := range current {
		current[i] = s.selectedByte(taproot, s.b.Value(current[i]), s.b.Value(legacy[i]))
	}
	return current
}

func (s smtCircuit) entryWord64(entry []uints.U8, word int) frontend.Variable {
	raw := entry[word*32 : (word+1)*32]
	for _, b := range raw[:24] {
		s.api.AssertIsEqual(s.b.Value(b), 0)
	}
	return s.unsigned(raw[24:])
}

func (c *releaseCircuit) Define(api frontend.API) error {
	s, err := newSMT(api)
	if err != nil {
		return err
	}
	constant := uints.NewU8Array
	height, hash, state := s.bytes(c.Height[:]), s.bytes(c.BlockHash[:]), s.bytes(c.StateRoot[:])
	pointDigest, err := assertCheckpoint(s, height, hash, state, c.Roster, c.Signers, c.Signatures)
	if err != nil {
		return err
	}

	entry := s.bytes(c.BatchEntry[:])
	submitted, finalizes := s.entryWord64(entry, 12), s.entryWord64(entry, 13)
	api.AssertIsEqual(s.entryWord64(entry, 0), 1)
	api.AssertIsEqual(s.entryWord64(entry, 16), 0)
	api.AssertIsDifferent(submitted, 0)
	api.AssertIsEqual(finalizes, api.Add(submitted, 30))
	api.AssertIsLessOrEqual(finalizes, s.unsigned(height))

	contract, target, signed := s.bytes(c.Contract[:]), s.bytes(c.Target[:]), s.bytes(c.SignedDigest[:])
	api.AssertIsBoolean(c.Taproot)
	for i, b := range fixedHex(bitcoinGenesis) {
		api.AssertIsEqual(s.b.Value(target[i]), b)
	}
	for i, p2wpkh := range [4]int{0, 22, 0, 20} {
		p2tr := [4]int{0, 34, 0x51, 0x20}[i]
		api.AssertIsEqual(s.b.Value(target[76+i]), api.Select(c.Taproot, p2tr, p2wpkh))
	}
	for _, b := range target[legacyTargetSize:] {
		api.AssertIsEqual(api.Mul(api.Sub(1, c.Taproot), s.b.Value(b)), 0)
	}
	sats := s.unsigned(target[68:76])
	api.AssertIsLessOrEqual(api.Select(c.Taproot, 330, 294), sats)
	api.AssertIsLessOrEqual(sats, 21_000_000*100_000_000)

	path := sha3.Sum256(append(fixedHex(settlementPrefix), batchKey(1, 4)...))
	settlementPath := constant(path[:])
	authorizationPrefix := append(constant(append([]byte(authorizationDomain), sourceContext...)), contract...)
	authorization := s.selectTargetHash(c.Taproot, target, authorizationPrefix, nil)
	values := [3][]uints.U8{constant(fixedHex(moduleHex)), constant([]byte{0}), authorization}
	paths := [pathCount]pathDigests{
		{settlementPath, s.sum(settlementPath, entry), state},
	}
	for i, key := range contractKeys {
		p := s.sum(contract, constant([]byte(key)))
		paths[i+1] = pathDigests{p, s.sum(p, values[i]), entry[128:160]}
	}
	commitment := s.limbs(pathSetHash(s, paths))
	field, err := emulated.NewField[sw_bw6761.ScalarField](api)
	if err != nil {
		return err
	}
	pathWitness := stdgroth16.Witness[sw_bw6761.ScalarField]{
		Public: []emulated.Element[sw_bw6761.ScalarField]{
			*field.FromBits(api.ToBinary(commitment[0], 128)...),
			*field.FromBits(api.ToBinary(commitment[1], 128)...),
		},
	}
	verifier, err := stdgroth16.NewVerifier[sw_bw6761.ScalarField, sw_bw6761.G1Affine, sw_bw6761.G2Affine, sw_bw6761.GTEl](api)
	if err != nil {
		return err
	}
	if err := verifier.AssertProof(c.PathsKey, c.PathsProof, pathWitness, stdgroth16.WithSubgroupCheck()); err != nil {
		return err
	}

	domain := releaseDomain
	if c.BindCheckpoint {
		domain = replayReleaseDomain
	}
	instancePrefix := constant(append([]byte(domain), sourceContext...))
	instancePrefix = append(instancePrefix, constant(fixedHex(sourceGenesis))...)
	instancePrefix = append(instancePrefix, constant(fixedHex(settlementPrefix))...)
	instancePrefix = append(instancePrefix, constant(binary.BigEndian.AppendUint64(nil, 4))...)
	instancePrefix = append(instancePrefix, contract...)
	instancePrefix = append(instancePrefix, constant(fixedHex(moduleHex))...)
	instancePrefix = append(instancePrefix, constant(c.RosterDigest[:])...)
	if c.BindCheckpoint {
		instancePrefix = append(instancePrefix, pointDigest...)
	}
	s.bind(s.selectTargetHash(c.Taproot, target, instancePrefix, signed), c.Instance)
	return nil
}

func assignCheckpoint(c *releaseCircuit, point checkpoint, roster authorityRoster, signers [quorumSize]int) error {
	assignBytes(c.Height[:], binary.BigEndian.AppendUint64(nil, point.height))
	assignBytes(c.BlockHash[:], point.hash[:])
	assignBytes(c.StateRoot[:], point.root[:])
	for i, signer := range signers {
		c.Signers[i] = signer
	}
	var err error
	c.Signatures, err = roster.sign(point, signers)
	return err
}

func releaseAssignment(c releaseCase, paths provenPaths, roster authorityRoster) (*releaseCircuit, error) {
	w := &releaseCircuit{Instance: digestLimbs(releaseInstance(c, roster.digest)), Taproot: 0, PathsProof: paths.proof}
	var target [taprootTargetSize]byte
	copy(target[:], c.target)
	if len(c.target) == taprootTargetSize {
		w.Taproot = 1
	}
	assignBytes(w.Target[:], target[:])
	assignBytes(w.Contract[:], c.contract[:])
	assignBytes(w.SignedDigest[:], c.signed[:])
	assignBytes(w.BatchEntry[:], c.paths[0].value)
	err := assignCheckpoint(w, c.checkpoint, roster, [quorumSize]int{0, 2})
	return w, err
}
