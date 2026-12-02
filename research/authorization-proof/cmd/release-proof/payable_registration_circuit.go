package main

import (
	"encoding/binary"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/uints"
)

type payableRegisteredClaimCircuit struct {
	Asset  [32]frontend.Variable
	Owner  [32]frontend.Variable
	Target [taprootTargetSize]frontend.Variable
	Parent [32]frontend.Variable
	Child  [32]frontend.Variable
}

type payableRegistrationCircuit struct {
	Instance      [2]frontend.Variable `gnark:",public"`
	Contract      [32]frontend.Variable
	FundingHeight [8]frontend.Variable
	FundingBlock  [32]frontend.Variable
	RefundHeight  [8]frontend.Variable
	Claims        [payableClaimCount]payableRegisteredClaimCircuit
	RosterDigest  digest `gnark:"-"`
}

func (c *payableRegistrationCircuit) hash(s smtCircuit) []uints.U8 {
	constant := uints.NewU8Array
	contract := s.bytes(c.Contract[:])
	height, block, refund := s.bytes(c.FundingHeight[:]), s.bytes(c.FundingBlock[:]), s.bytes(c.RefundHeight[:])
	zero := constant(make([]byte, 32))
	assertDifferentBytes(s, contract, zero)
	assertDifferentBytes(s, block, zero)
	s.api.AssertIsDifferent(s.unsigned(height), 0)
	s.api.AssertIsEqual(s.unsigned(refund), s.api.Add(s.unsigned(height), payableRefundDelay))
	parts := [][]uints.U8{
		constant([]byte(payableReleaseDomain)), constant(sourceContext), constant(fixedHex(sourceGenesis)),
		constant(fixedHex(settlementPrefix)), constant(binary.BigEndian.AppendUint64(nil, 4)), contract,
		constant(fixedHex(payableModuleHex)), constant(c.RosterDigest[:]), height, block, refund,
	}
	var previousAsset, previousOwner, previousOutpoint []uints.U8
	for i, claim := range c.Claims {
		asset, owner, target := s.bytes(claim.Asset[:]), s.bytes(claim.Owner[:]), s.bytes(claim.Target[:])
		parent, child := s.bytes(claim.Parent[:]), s.bytes(claim.Child[:])
		assertPayableBytes(s, target[:32], constant(fixedHex(bitcoinGenesis)))
		assertPayableBytes(s, target[76:80], constant([]byte{0, 34, 0x51, 0x20}))
		sats := s.unsigned(target[68:76])
		s.api.AssertIsLessOrEqual(330, sats)
		s.api.AssertIsLessOrEqual(sats, 21_000_000*100_000_000)
		assertDifferentBytes(s, asset, zero)
		assertDifferentBytes(s, owner, zero)
		assertDifferentBytes(s, parent, zero)
		assertDifferentBytes(s, child, zero)
		assertDifferentBytes(s, parent, child)
		if i > 0 {
			assertDifferentBytes(s, asset, previousAsset)
			assertDifferentBytes(s, owner, previousOwner)
			assertDifferentBytes(s, target[32:68], previousOutpoint)
		}
		previousAsset, previousOwner, previousOutpoint = asset, owner, target[32:68]
		parts = append(parts, asset, owner, target, parent, child)
	}
	return s.sum(parts...)
}

func (c *payableRegistrationCircuit) Define(api frontend.API) error {
	s, err := newSMT(api)
	if err != nil {
		return err
	}
	s.bind(c.hash(s), c.Instance)
	return nil
}

func payableRegistrationAssignment(registration payableReleaseRegistration, roster digest) *payableRegistrationCircuit {
	assignment := &payableRegistrationCircuit{Instance: digestLimbs(payableRegisteredInstance(registration, roster))}
	assignBytes(assignment.Contract[:], registration.contract[:])
	assignBytes(assignment.FundingHeight[:], binary.BigEndian.AppendUint64(nil, registration.fundingHeight))
	assignBytes(assignment.FundingBlock[:], registration.fundingBlock[:])
	assignBytes(assignment.RefundHeight[:], binary.BigEndian.AppendUint64(nil, registration.refundHeight))
	for i, claim := range registration.claims {
		assignBytes(assignment.Claims[i].Asset[:], claim.asset[:])
		assignBytes(assignment.Claims[i].Owner[:], claim.owner[:])
		assignBytes(assignment.Claims[i].Target[:], claim.target)
		assignBytes(assignment.Claims[i].Parent[:], claim.parent[:])
		assignBytes(assignment.Claims[i].Child[:], claim.child[:])
	}
	return assignment
}
