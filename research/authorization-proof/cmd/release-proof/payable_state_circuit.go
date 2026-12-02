package main

import (
	"encoding/binary"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/uints"
)

type payableStateClaimCircuit struct {
	Asset  [32]frontend.Variable
	Owner  [32]frontend.Variable
	Target [taprootTargetSize]frontend.Variable
	Input  [8]frontend.Variable
}

// The outer release circuit can supply its Settlement roots to this relation
// and match its digest to the authenticated path aggregation.
type payableStateCircuit struct {
	PathDigest [2]frontend.Variable `gnark:",public"`
	Contract   [32]frontend.Variable
	PreRoot    [32]frontend.Variable
	PostRoot   [32]frontend.Variable
	Claims     [payableClaimCount]payableStateClaimCircuit
}

func assertDifferentBytes(s smtCircuit, left, right []uints.U8) {
	s.api.AssertIsEqual(sameBytes(s, left, right), 0)
}

func sameBytes(s smtCircuit, left, right []uints.U8) frontend.Variable {
	var differences frontend.Variable = 0
	for i, value := range left {
		differences = s.api.Add(differences, s.api.Sub(1, s.api.IsZero(s.api.Sub(s.b.Value(value), s.b.Value(right[i])))))
	}
	return s.api.IsZero(differences)
}

func payableAuthorizationPaths(s smtCircuit, contract, pre, post []uints.U8,
	claims [payableClaimCount]payableStateClaimCircuit) [payableClaimCount * payableClaimPaths]pathDigests {
	var paths [payableClaimCount * payableClaimPaths]pathDigests
	var previousAsset, previousOwner, previousOutpoint []uints.U8
	var previousInput frontend.Variable
	zero := uints.NewU8Array(make([]byte, 32))
	for i, claim := range claims {
		asset, owner, target := s.bytes(claim.Asset[:]), s.bytes(claim.Owner[:]), s.bytes(claim.Target[:])
		input := s.bytes(claim.Input[:])
		outpoint := target[32:68]
		for j, value := range fixedHex(bitcoinGenesis) {
			s.api.AssertIsEqual(s.b.Value(target[j]), value)
		}
		for j, value := range [4]int{0, 34, 0x51, 0x20} {
			s.api.AssertIsEqual(s.b.Value(target[76+j]), value)
		}
		sats := s.unsigned(target[68:76])
		authorizingInput := s.unsigned(input)
		s.api.AssertIsLessOrEqual(330, sats)
		s.api.AssertIsLessOrEqual(sats, 21_000_000*100_000_000)
		s.api.AssertIsDifferent(authorizingInput, 0)
		assertDifferentBytes(s, asset, zero)
		assertDifferentBytes(s, owner, zero)
		if i > 0 {
			assertDifferentBytes(s, asset, previousAsset)
			assertDifferentBytes(s, owner, previousOwner)
			assertDifferentBytes(s, outpoint, previousOutpoint)
			s.api.AssertIsDifferent(authorizingInput, previousInput)
		}
		previousAsset, previousOwner, previousOutpoint, previousInput = asset, owner, outpoint, authorizingInput

		values := [...][]uints.U8{asset, target[68:76], target[80:], input}
		for j, value := range values {
			key := s.sum(uints.NewU8Array([]byte{byte(j + 1)}), owner, outpoint)
			path := s.sum(contract, key)
			position := i*payableClaimPaths + j
			if j == len(values)-1 {
				paths[position] = pathDigests{path, zero, pre}
				position++
			}
			paths[position] = pathDigests{path, s.sum(path, value), post}
		}
	}
	return paths
}

func (c *payableStateCircuit) Define(api frontend.API) error {
	s, err := newSMT(api)
	if err != nil {
		return err
	}
	paths := payableAuthorizationPaths(s, s.bytes(c.Contract[:]), s.bytes(c.PreRoot[:]), s.bytes(c.PostRoot[:]), c.Claims)
	s.bind(hashPathSet(s, payableStateDomain, paths[:]), c.PathDigest)
	return nil
}

func payableStateAssignment(selection payableStateSelection) *payableStateCircuit {
	assignment := &payableStateCircuit{PathDigest: digestLimbs(pathSetInstance(payableStateDomain, selection.paths[:]))}
	assignBytes(assignment.Contract[:], selection.contract[:])
	assignBytes(assignment.PreRoot[:], selection.pre[:])
	assignBytes(assignment.PostRoot[:], selection.post[:])
	for i, claim := range selection.claims {
		assignBytes(assignment.Claims[i].Asset[:], claim.asset[:])
		assignBytes(assignment.Claims[i].Owner[:], claim.owner[:])
		assignBytes(assignment.Claims[i].Target[:], claim.target)
		assignBytes(assignment.Claims[i].Input[:], binary.BigEndian.AppendUint64(nil, claim.input))
	}
	return assignment
}
