package main

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
)

const (
	payableReleaseDomain = "zenon-btc-vault/payable-registered-release\x00\x01"
	payableModuleHex     = "2533c865cc03771e99a7a5983c209bc36c863034226ba54eb4f3444b46d9e62e"
	payableRefundDelay   = 6
)

type payableRegistrationTarget struct {
	TxID      string
	Vout      uint32
	Sats      uint64
	Recipient string
}

type payableAuthorizationRecord struct {
	Schema        int
	ChainID       uint64
	Domain        uint32
	Batch         uint64
	Journal       string
	Contract      string
	Module        string
	PostStateRoot string
	Claims        []struct {
		Asset  string
		Owner  string
		Input  uint64
		Target payableRegistrationTarget
	}
}

type payableBitcoinRecord struct {
	Schema               string
	ReleaseCaptureSha256 string
	Journal              string
	Contract             string
	PostStateRoot        string
	Genesis              string
	FundingHeight        uint64
	FundingBlock         string
	RefundHeight         uint64
	Packages             []struct {
		Asset             string
		Input             uint64
		Target            payableRegistrationTarget
		TargetBytes       string
		SignedBytesSha256 string
		SignedChildSha256 string
	}
}

type payableRegisteredClaim struct {
	asset, owner, parent, child digest
	target                      []byte
}

type payableReleaseRegistration struct {
	contract, fundingBlock digest
	fundingHeight          uint64
	refundHeight           uint64
	claims                 [payableClaimCount]payableRegisteredClaim
}

func decodePayableRegistration(authorizationBytes, bitcoinBytes []byte) (payableReleaseRegistration, error) {
	var authorization payableAuthorizationRecord
	var bitcoin payableBitcoinRecord
	var registration payableReleaseRegistration
	if json.Unmarshal(authorizationBytes, &authorization) != nil || json.Unmarshal(bitcoinBytes, &bitcoin) != nil {
		return registration, errors.New("invalid payable registration input")
	}
	if authorization.Schema != 1 || authorization.ChainID != 69 || authorization.Domain != 1 || authorization.Batch != 4 ||
		authorization.Module != payableModuleHex || bitcoin.Schema != "paired-regtest-capture-v1" || bitcoin.Genesis != bitcoinGenesis ||
		bitcoin.Journal != authorization.Journal || bitcoin.Contract != authorization.Contract ||
		bitcoin.PostStateRoot != authorization.PostStateRoot || len(bitcoin.Packages) != payableClaimCount ||
		len(authorization.Claims) != payableClaimCount {
		return registration, errors.New("the payable authorization and Bitcoin capture differ")
	}
	for _, value := range []string{bitcoin.ReleaseCaptureSha256, bitcoin.Journal, bitcoin.PostStateRoot} {
		if _, err := decodeDigest(value); err != nil {
			return registration, err
		}
	}
	if bitcoin.FundingHeight == 0 || bitcoin.FundingHeight > math.MaxUint64-payableRefundDelay ||
		bitcoin.RefundHeight != bitcoin.FundingHeight+payableRefundDelay {
		return registration, errors.New("the payable registration has an invalid refund window")
	}
	registration.fundingHeight, registration.refundHeight = bitcoin.FundingHeight, bitcoin.RefundHeight
	var err error
	registration.contract, err = decodeDigest(bitcoin.Contract)
	if err != nil || registration.contract == (digest{}) {
		return registration, errors.New("expected the payable contract identifier")
	}
	registration.fundingBlock, err = decodeDigest(bitcoin.FundingBlock)
	if err != nil || registration.fundingBlock == (digest{}) {
		return registration, errors.New("expected the payable Bitcoin funding block")
	}
	for i, auth := range authorization.Claims {
		packageRecord := bitcoin.Packages[i]
		claim := &registration.claims[i]
		if auth.Target != packageRecord.Target || auth.Asset != packageRecord.Asset || auth.Input == 0 || auth.Input != packageRecord.Input {
			return registration, errors.New("a payable package differs from its authorization")
		}
		for target, value := range map[*digest]string{
			&claim.asset: auth.Asset, &claim.owner: auth.Owner,
			&claim.parent: packageRecord.SignedBytesSha256, &claim.child: packageRecord.SignedChildSha256,
		} {
			*target, err = decodeDigest(value)
			if err != nil || *target == (digest{}) {
				return registration, errors.New("invalid payable claim digest")
			}
		}
		claim.target, err = readTarget(packageRecord.TargetBytes, taprootTargetSize)
		if err != nil {
			return registration, err
		}
		if fmt.Sprintf("%x", claim.target[32:64]) != auth.Target.TxID || binary.BigEndian.Uint32(claim.target[64:68]) != auth.Target.Vout ||
			binary.BigEndian.Uint64(claim.target[68:76]) != auth.Target.Sats || fmt.Sprintf("%x", claim.target[80:]) != auth.Target.Recipient ||
			auth.Target.Sats < 330 || auth.Target.Sats > 21_000_000*100_000_000 || claim.parent == claim.child {
			return registration, errors.New("the payable Taproot target or signed package differs")
		}
	}
	first, second := registration.claims[0], registration.claims[1]
	if first.asset == second.asset || first.owner == second.owner || bytes.Equal(first.target[32:68], second.target[32:68]) ||
		authorization.Claims[0].Input == authorization.Claims[1].Input {
		return registration, errors.New("expected two distinct payable registrations")
	}
	return registration, nil
}

func payableRegisteredInstance(registration payableReleaseRegistration, roster digest) digest {
	parts := [][]byte{
		[]byte(payableReleaseDomain), sourceContext, fixedHex(sourceGenesis), fixedHex(settlementPrefix),
		binary.BigEndian.AppendUint64(nil, 4), registration.contract[:], fixedHex(payableModuleHex), roster[:],
		binary.BigEndian.AppendUint64(nil, registration.fundingHeight), registration.fundingBlock[:],
		binary.BigEndian.AppendUint64(nil, registration.refundHeight),
	}
	for _, claim := range registration.claims {
		parts = append(parts, claim.asset[:], claim.owner[:], claim.target, claim.parent[:], claim.child[:])
	}
	return sha3.Sum256(bytes.Join(parts, nil))
}

func printPayableRegisteredInstance(authorization, authorizationSHA, bitcoin, bitcoinSHA string) error {
	auth, err := readPinned(authorization, authorizationSHA, 49_152)
	if err != nil {
		return err
	}
	reg, err := readPinned(bitcoin, bitcoinSHA, 8192)
	if err != nil {
		return err
	}
	registration, err := decodePayableRegistration(auth, reg)
	if err != nil {
		return err
	}
	roster, err := testAuthorityRoster()
	if err != nil {
		return err
	}
	fmt.Printf("%x\n", payableRegisteredInstance(registration, roster.digest))
	return nil
}
