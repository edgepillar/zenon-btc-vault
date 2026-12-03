package main

import (
	"crypto/sha3"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/uints"
)

// The path digest is checked against the aggregate path proof. The cutoff
// and StateRoot are supplied by the authenticated checkpoint.
type payableJoinedCircuit struct {
	PathDigest [2]frontend.Variable `gnark:",public"`
	StateRoot  [2]frontend.Variable `gnark:",public"`
	CutHeight  frontend.Variable    `gnark:",public"`
	Root       [32]frontend.Variable
	Entry      []frontend.Variable
	Cursor     [payableCursorSize]frontend.Variable
	Anchor     [payableAnchorSize]frontend.Variable
	Commitment [499]frontend.Variable
	Contract   [32]frontend.Variable
	Claims     [payableClaimCount]payableStateClaimCircuit
}

func assertPayableBytes(s smtCircuit, got, expected []uints.U8) {
	for i, value := range got {
		s.api.AssertIsEqual(s.b.Value(value), s.b.Value(expected[i]))
	}
}

func (c *payableJoinedCircuit) assertEntry(s smtCircuit, entry, commitment []uints.U8, summary, proof int) {
	word := func(offset int) frontend.Variable { return s.entryWord64(entry, offset/32) }
	assert := s.api.AssertIsEqual
	assert(word(0), 1)
	assert(word(32), s.unsigned(commitment[30:38]))
	assert(word(64), s.unsigned(commitment[38:46]))
	assertPayableBytes(s, entry[96:320], commitment[46:270])
	assert(word(320), s.b.Value(commitment[270]))
	assert(word(352), payableBatchHeadSize)
	assert(word(448), summary)
	assert(word(480), proof)
	assert(word(512), 0)
	assert(word(summary), payableSummarySize)
	assert(word(proof), 0)

	name := entry[payableBatchHeadSize+32 : summary]
	length := word(payableBatchHeadSize)
	s.api.AssertIsLessOrEqual(len(name)-31, length)
	s.api.AssertIsLessOrEqual(length, min(len(name), 40))
	var padding frontend.Variable = 0
	for i, value := range name {
		padding = s.api.Add(padding, s.api.IsZero(s.api.Sub(length, i)))
		assert(s.api.Mul(padding, s.b.Value(value)), 0)
	}

	submitted, finalizes := word(384), word(416)
	s.api.AssertIsDifferent(submitted, 0)
	assert(finalizes, s.api.Add(submitted, payableDelay))
	s.api.ToBinary(c.CutHeight, 64)
	assert(c.CutHeight, s.api.Add(finalizes, payableDelay))
	assert(s.unsigned(commitment[:2]), 1)
	assert(s.unsigned(commitment[18:22]), 1)
	assert(s.unsigned(commitment[22:30]), 4)
	assert(s.unsigned(commitment[495:]), 0)
	assertPayableBytes(s, entry[summary+32:summary+32+payableSummarySize], commitment[299:495])
	assertPayableBytes(s, entry[summary+32+payableSummarySize:proof],
		uints.NewU8Array(make([]byte, payableSummaryPadded-payableSummarySize)))
}

func (c *payableJoinedCircuit) assertCredits(s smtCircuit, commitment []uints.U8) {
	first, last := s.unsigned(commitment[30:38]), s.unsigned(commitment[38:46])
	s.api.AssertIsDifferent(first, 0)
	s.api.AssertIsLessOrEqual(s.api.Add(first, 6), last)
	s.api.AssertIsEqual(s.unsigned(commitment[299:303]), 2)
	rows := commitment[303:495]
	firstHigh, secondHigh := s.unsigned(rows[:16]), s.unsigned(rows[96:112])
	s.api.AssertIsLessOrEqual(firstHigh, secondHigh)
	sameHigh := s.api.IsZero(s.api.Sub(firstHigh, secondHigh))
	s.api.AssertIsLessOrEqual(s.api.Mul(sameHigh, s.api.Add(s.unsigned(rows[16:32]), 1)),
		s.api.Mul(sameHigh, s.unsigned(rows[112:128])))

	for _, claim := range c.Claims {
		index := s.unsigned(s.bytes(claim.Input[:]))
		s.api.AssertIsLessOrEqual(first, index)
		s.api.AssertIsLessOrEqual(index, last)
		asset, target := s.bytes(claim.Asset[:]), s.bytes(claim.Target[:])
		firstRow := sameBytes(s, asset, rows[:32])
		want := append(asset, uints.NewU8Array(make([]byte, 24))...)
		want = append(want, target[68:76]...)
		want = append(want, uints.NewU8Array(make([]byte, 32))...)
		for i, value := range want {
			actual := s.api.Select(firstRow, s.b.Value(rows[i]), s.b.Value(rows[96+i]))
			s.api.AssertIsEqual(actual, s.b.Value(value))
		}
	}
}

func (c *payableJoinedCircuit) Define(api frontend.API) error {
	s, err := newSMT(api)
	if err != nil {
		return err
	}
	root := s.bytes(c.Root[:])
	s.bind(root, c.StateRoot)
	paths, err := c.joinedPaths(s, root)
	if err != nil {
		return err
	}
	s.bind(hashPathSet(s, payableJoinedDomain, paths), c.PathDigest)
	return nil
}

func (c *payableJoinedCircuit) joinedPaths(s smtCircuit, root []uints.U8) ([]pathDigests, error) {
	summary, proof, err := payableEntryOffsets(len(c.Entry))
	if err != nil {
		return nil, err
	}
	api := s.api
	entry := s.bytes(c.Entry)
	cursor, anchor := s.bytes(c.Cursor[:]), s.bytes(c.Anchor[:])
	commitment := s.bytes(c.Commitment[:])
	c.assertEntry(s, entry, commitment, summary, proof)
	c.assertCredits(s, commitment)
	api.AssertIsEqual(s.entryWord64(cursor, 0), 11)
	api.AssertIsEqual(s.entryWord64(cursor, 1), 5)
	api.AssertIsEqual(s.unsigned(anchor[:8]), 5)
	api.AssertIsEqual(s.unsigned(anchor[8:16]), 11)
	assertDifferentBytes(s, anchor[16:], uints.NewU8Array(make([]byte, 32)))

	var paths []pathDigests
	values := [3][]uints.U8{entry, cursor, anchor}
	for i, key := range payableSettlementKeys() {
		path := sha3.Sum256(append(fixedHex(settlementPrefix), key...))
		pathBytes := uints.NewU8Array(path[:])
		paths = append(paths, pathDigests{pathBytes, s.sum(pathBytes, values[i]), root})
	}
	authorization := payableAuthorizationPaths(s, s.bytes(c.Contract[:]), entry[96:128], entry[128:160], c.Claims)
	return append(paths, authorization[:]...), nil
}

func payableJoinedAssignment(settlement payableSettlementSelection, authorization payableStateSelection) *payableJoinedCircuit {
	paths := append(settlement.paths[:], authorization.paths[:]...)
	assignment := &payableJoinedCircuit{
		PathDigest: digestLimbs(pathSetInstance(payableJoinedDomain, paths)),
		StateRoot:  digestLimbs(settlement.root),
		CutHeight:  settlement.height,
		Entry:      make([]frontend.Variable, len(settlement.paths[0].value)),
		Claims:     payableStateAssignment(authorization).Claims,
	}
	assignBytes(assignment.Root[:], settlement.root[:])
	assignBytes(assignment.Entry, settlement.paths[0].value)
	assignBytes(assignment.Cursor[:], settlement.paths[1].value)
	assignBytes(assignment.Anchor[:], settlement.paths[2].value)
	assignBytes(assignment.Commitment[:], settlement.commitment)
	assignBytes(assignment.Contract[:], authorization.contract[:])
	return assignment
}
