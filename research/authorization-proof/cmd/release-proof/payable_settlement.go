package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
)

const (
	payableBatchHeadSize = 17 * 32
	payableSummarySize   = 4 + 2*96
	payableSummaryPadded = 7 * 32
	payableCursorSize    = 4 * 32
	payableAnchorSize    = 48
	payableDelay         = 30
	payableJoinedDomain  = "zenon-btc-vault/payable-settlement-paths\x00\x01"
)

type payableCheckpoint struct {
	Height    uint64
	Hash      string
	StateRoot string
}

type payableSettlementState struct {
	Root   string
	Batch  settlementLeaf
	Cursor settlementLeaf
	Anchor settlementLeaf
}

type payableSettlementCapture struct {
	ChainID    uint64
	Domain     uint32
	Batch      uint64
	Genesis    string
	Commitment []byte
	Checkpoint payableCheckpoint
	State      payableSettlementState
}

const payableSettlementPaths = 3

type payableSettlementSelection struct {
	height     uint64
	root       digest
	commitment []byte
	paths      [payableSettlementPaths]membership
}

func payableSettlementKeys() [3][]byte {
	return [3][]byte{
		batchKey(1, 4),
		binary.BigEndian.AppendUint32([]byte{3}, 1),
		append(binary.BigEndian.AppendUint32([]byte{0xf1}, 1), 2),
	}
}

func payableEntryOffsets(size int) (int, int, error) {
	namePadded := size - payableBatchHeadSize - 3*32 - payableSummaryPadded
	if namePadded != 32 && namePadded != 64 {
		return 0, 0, errors.New("unexpected payable BatchEntry size")
	}
	summary := payableBatchHeadSize + 32 + namePadded
	return summary, summary + 32 + payableSummaryPadded, nil
}

func abiUint64(word []byte) (uint64, bool) {
	return binary.BigEndian.Uint64(word[24:32]), bytes.Equal(word[:24], make([]byte, 24))
}

func verifyPayableEntry(entry, commitment []byte, cutHeight uint64) error {
	summary, proof, err := payableEntryOffsets(len(entry))
	if err != nil {
		return err
	}
	if len(commitment) != 499 || !bytes.Equal(commitment[:2], []byte{0, 1}) ||
		binary.BigEndian.Uint32(commitment[18:22]) != 1 || binary.BigEndian.Uint64(commitment[22:30]) != 4 ||
		!bytes.Equal(commitment[495:], make([]byte, 4)) || !bytes.Equal(entry[96:320], commitment[46:270]) {
		return errors.New("the payable entry differs from the batch commitment")
	}
	for offset, expected := range map[int]uint64{
		0: 1, 32: binary.BigEndian.Uint64(commitment[30:38]), 64: binary.BigEndian.Uint64(commitment[38:46]),
		320: uint64(commitment[270]), 352: payableBatchHeadSize, 448: uint64(summary),
		480: uint64(proof), 512: 0, summary: payableSummarySize, proof: 0,
	} {
		if value, canonical := abiUint64(entry[offset : offset+32]); !canonical || value != expected {
			return errors.New("the payable entry word differs from the selected ABI profile")
		}
	}
	nameLength, canonicalName := abiUint64(entry[payableBatchHeadSize : payableBatchHeadSize+32])
	name := entry[payableBatchHeadSize+32 : summary]
	if !canonicalName || nameLength == 0 || nameLength > 40 || ((nameLength+31)/32)*32 != uint64(len(name)) ||
		!bytes.Equal(name[nameLength:], make([]byte, uint64(len(name))-nameLength)) {
		return errors.New("the payable entry has a noncanonical executor name")
	}
	submitted, canonicalSubmitted := abiUint64(entry[384:416])
	finalizes, canonicalFinalizes := abiUint64(entry[416:448])
	if !canonicalSubmitted || !canonicalFinalizes || submitted == 0 || submitted > math.MaxUint64-2*payableDelay ||
		finalizes != submitted+payableDelay || cutHeight != finalizes+payableDelay {
		return errors.New("the payable entry is outside the selected checkpoint policy")
	}
	flow := entry[summary+32 : summary+32+payableSummarySize]
	if !bytes.Equal(flow, commitment[299:495]) || binary.BigEndian.Uint32(flow[:4]) != 2 ||
		bytes.Compare(flow[4:36], flow[100:132]) >= 0 ||
		!bytes.Equal(entry[summary+32+payableSummarySize:proof], make([]byte, payableSummaryPadded-payableSummarySize)) {
		return errors.New("the payable asset summary differs from the canonical batch")
	}
	return nil
}

func decodePayableSettlement(capture payableSettlementCapture) (payableSettlementSelection, error) {
	var selection payableSettlementSelection
	if capture.ChainID != 69 || capture.Domain != 1 || capture.Batch != 4 || capture.Genesis != sourceGenesis ||
		capture.State.Root != capture.Checkpoint.StateRoot {
		return selection, errors.New("unexpected payable Settlement checkpoint")
	}
	var err error
	selection.root, err = decodeDigest(capture.State.Root)
	if err != nil {
		return selection, err
	}
	if _, err := decodeDigest(capture.Checkpoint.Hash); err != nil {
		return selection, err
	}
	selection.height, selection.commitment = capture.Checkpoint.Height, capture.Commitment
	for i, leaf := range [3]settlementLeaf{capture.State.Batch, capture.State.Cursor, capture.State.Anchor} {
		selection.paths[i], err = decodeSettlementPath(payableSettlementKeys()[i], leaf, selection.root)
		if err != nil {
			return selection, err
		}
	}
	if err := verifyPayableEntry(selection.paths[0].value, selection.commitment, selection.height); err != nil {
		return selection, err
	}
	cursor, anchor := selection.paths[1].value, selection.paths[2].value
	if len(cursor) != payableCursorSize || len(anchor) != payableAnchorSize {
		return selection, errors.New("unexpected payable cursor or anchor size")
	}
	consumed, canonicalConsumed := abiUint64(cursor[:32])
	next, canonicalNext := abiUint64(cursor[32:64])
	if !canonicalConsumed || !canonicalNext || consumed != 11 || next != 5 ||
		binary.BigEndian.Uint64(anchor[:8]) != next || binary.BigEndian.Uint64(anchor[8:16]) != consumed ||
		bytes.Equal(anchor[16:], make([]byte, 32)) {
		return selection, errors.New("the payable cursor or successor anchor differs")
	}
	return selection, nil
}

func bindPayableClaims(settlement payableSettlementSelection, authorization payableStateSelection) error {
	entry := settlement.paths[0].value
	if !bytes.Equal(entry[96:128], authorization.pre[:]) || !bytes.Equal(entry[128:160], authorization.post[:]) {
		return errors.New("contract state roots differ from the accepted payable batch")
	}
	first := binary.BigEndian.Uint64(settlement.commitment[30:38])
	last := binary.BigEndian.Uint64(settlement.commitment[38:46])
	if first == 0 || last < first || last-first < 6 {
		return errors.New("unexpected payable input range")
	}
	for _, claim := range authorization.claims {
		if claim.input < first || claim.input > last {
			return errors.New("a payable claim lies outside the accepted input range")
		}
		flow := settlement.commitment[303:495]
		if !bytes.Equal(flow[:32], claim.asset[:]) {
			flow = flow[96:]
		}
		var credit [32]byte
		copy(credit[24:], claim.target[68:76])
		if !bytes.Equal(flow[:32], claim.asset[:]) || !bytes.Equal(flow[32:64], credit[:]) ||
			!bytes.Equal(flow[64:96], make([]byte, 32)) {
			return errors.New("a payable claim differs from the accepted asset credit")
		}
	}
	return nil
}

func printPayableJoinedPaths(path, expectedSHA256 string) error {
	raw, err := readPinned(path, expectedSHA256, 128*1024)
	if err != nil {
		return err
	}
	var witness payableStateWitness
	if err := json.Unmarshal(raw, &witness); err != nil {
		return errors.New("invalid payable release witness")
	}
	settlement, err := decodePayableSettlement(witness.Settlement)
	if err != nil {
		return err
	}
	authorization, err := witness.decodeAuthorizationPaths()
	if err != nil {
		return err
	}
	if err := bindPayableClaims(settlement, authorization); err != nil {
		return err
	}
	paths := append(settlement.paths[:], authorization.paths[:]...)
	fmt.Printf("PAYABLE_JOINED_PATHS paths=%d cut=%d digest=%x\n", len(paths), settlement.height, pathSetInstance(payableJoinedDomain, paths))
	return nil
}
