package main

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	payableClaimCount  = 2
	payableClaimPaths  = 5
	payableStateDomain = "zenon-btc-vault/payable-authorization-paths\x00\x01"
)

type payableStateLeaf struct {
	Path  string
	Value []byte
	Proof []byte
}

type payableStateClaim struct {
	Asset         string
	Owner         string
	Input         uint64
	TargetBytes   string
	Registration  []payableStateLeaf
	PriorAbsence  payableStateLeaf
	Authorization payableStateLeaf
}

type payableStateWitness struct {
	Schema     string
	Settlement payableSettlementCapture
	Contract   struct {
		Contract      string
		PreStateRoot  string
		PostStateRoot string
	}
	Claims []payableStateClaim
}

type payableClaimInputs struct {
	asset, owner digest
	target       []byte
	input        uint64
}

type payableStateSelection struct {
	contract, pre, post digest
	claims              [payableClaimCount]payableClaimInputs
	paths               [payableClaimCount * payableClaimPaths]membership
}

func payableStatePath(contract, owner digest, outpoint []byte, tag byte) digest {
	key := sha3.Sum256(bytes.Join([][]byte{{tag}, owner[:], outpoint}, nil))
	return sha3.Sum256(bytes.Join([][]byte{contract[:], key[:]}, nil))
}

func decodePayableLeaf(path, root digest, expected []byte, leaf payableStateLeaf) (membership, error) {
	claimedPath, err := decodeDigest(leaf.Path)
	if err != nil || claimedPath != path || !bytes.Equal(leaf.Value, expected) {
		return membership{}, errors.New("the payable leaf differs from the claim")
	}
	if expected == nil {
		if leaf.Value != nil {
			return membership{}, errors.New("expected a null payable absence leaf")
		}
		return decodeAbsence(path, root, leaf.Proof)
	}
	return decodeMembership(path, root, expected, leaf.Proof)
}

func (state *payableStateSelection) decodeClaim(index int, raw payableStateClaim) error {
	claim := &state.claims[index]
	var err error
	claim.asset, err = decodeDigest(raw.Asset)
	if err != nil || claim.asset == (digest{}) {
		return errors.New("expected a payable asset identifier")
	}
	claim.owner, err = decodeDigest(raw.Owner)
	if err != nil || claim.owner == (digest{}) {
		return errors.New("expected a payable owner identifier")
	}
	claim.target, err = readTarget(raw.TargetBytes, taprootTargetSize)
	if err != nil {
		return err
	}
	sats := binary.BigEndian.Uint64(claim.target[68:76])
	if sats < 330 || sats > 21_000_000*100_000_000 || raw.Input == 0 || len(raw.Registration) != 3 {
		return errors.New("unexpected payable registration or authorization")
	}
	claim.input = raw.Input
	outpoint := claim.target[32:68]
	leaves := [...]payableStateLeaf{raw.Registration[0], raw.Registration[1], raw.Registration[2], raw.PriorAbsence, raw.Authorization}
	values := [...][]byte{claim.asset[:], claim.target[68:76], claim.target[80:], nil, binary.BigEndian.AppendUint64(nil, claim.input)}
	roots := [...]digest{state.post, state.post, state.post, state.pre, state.post}
	tags := [...]byte{1, 2, 3, 4, 4}
	for i, leaf := range leaves {
		path := payableStatePath(state.contract, claim.owner, outpoint, tags[i])
		state.paths[index*payableClaimPaths+i], err = decodePayableLeaf(path, roots[i], values[i], leaf)
		if err != nil {
			return fmt.Errorf("payable claim %d path %d: %w", index, i, err)
		}
	}
	return nil
}

func decodePayableState(raw []byte) (payableStateSelection, error) {
	var witness payableStateWitness
	if err := json.Unmarshal(raw, &witness); err != nil {
		return payableStateSelection{}, errors.New("invalid payable release witness")
	}
	return witness.decodeAuthorizationPaths()
}

func (witness payableStateWitness) decodeAuthorizationPaths() (payableStateSelection, error) {
	var selection payableStateSelection
	if witness.Schema != "payable-release-witness-v1" || witness.Settlement.ChainID != 69 ||
		witness.Settlement.Genesis != sourceGenesis || witness.Settlement.Domain != 1 || witness.Settlement.Batch != 4 ||
		len(witness.Claims) != payableClaimCount {
		return selection, errors.New("unexpected payable release witness profile")
	}
	var err error
	selection.contract, err = decodeDigest(witness.Contract.Contract)
	if err != nil {
		return selection, err
	}
	selection.pre, err = decodeDigest(witness.Contract.PreStateRoot)
	if err != nil {
		return selection, err
	}
	selection.post, err = decodeDigest(witness.Contract.PostStateRoot)
	if err != nil {
		return selection, err
	}
	for i, claim := range witness.Claims {
		if err := selection.decodeClaim(i, claim); err != nil {
			return selection, err
		}
	}
	first, second := selection.claims[0], selection.claims[1]
	if first.owner == second.owner || first.asset == second.asset || first.input == second.input ||
		bytes.Equal(first.target[32:68], second.target[32:68]) {
		return selection, errors.New("expected distinct payable claims")
	}
	return selection, nil
}

func printPayableStatePaths(path, expectedSHA256 string) error {
	raw, err := readPinned(path, expectedSHA256, 128*1024)
	if err != nil {
		return err
	}
	selection, err := decodePayableState(raw)
	if err != nil {
		return err
	}
	fmt.Printf("PAYABLE_STATE_PATHS paths=%d digest=%x\n", len(selection.paths), pathSetInstance(payableStateDomain, selection.paths[:]))
	return nil
}
