package main

import (
	"encoding/json"
	"errors"
	"fmt"
)

type acceptedRelease struct {
	Schema     int
	ChainID    uint64
	Domain     uint32
	Batch      uint64
	Genesis    string
	Checkpoint struct {
		Height uint64
		Hash   string
		Root   string
	}
	Settlement        settlementLeaf
	Authorization     contractAuthorization
	Target            string
	SignedBytesSHA256 string
}

// The external audit authenticates the run. The circuit commits to the
// exact checkpoint it receives and checks the retained membership paths.
func loadAcceptedRelease(path, pinned string) (releaseCase, error) {
	var c releaseCase
	raw, err := readPinned(path, pinned, 48*1024)
	if err != nil {
		return c, err
	}
	var evidence acceptedRelease
	if err := json.Unmarshal(raw, &evidence); err != nil {
		return c, errors.New("invalid accepted release input")
	}
	if evidence.Schema != 1 || evidence.ChainID != 69 || evidence.Domain != 1 ||
		evidence.Batch != 4 || evidence.Genesis != sourceGenesis || evidence.Checkpoint.Height == 0 {
		return c, errors.New("unexpected accepted release profile")
	}
	c.bindCheckpoint = true
	c.checkpoint.height = evidence.Checkpoint.Height
	c.checkpoint.hash, err = decodeDigest(evidence.Checkpoint.Hash)
	if err != nil {
		return c, err
	}
	c.checkpoint.root, err = decodeDigest(evidence.Checkpoint.Root)
	if err != nil {
		return c, err
	}
	c.paths[0], err = decodeSettlementLeaf(evidence.Settlement, c.checkpoint.root)
	if err != nil {
		return c, err
	}
	targetSize := legacyTargetSize
	if len(evidence.Target) == 2*taprootTargetSize {
		targetSize = taprootTargetSize
	}
	c.target, err = readTarget(evidence.Target, targetSize)
	if err != nil {
		return c, err
	}
	c.signed, err = decodeDigest(evidence.SignedBytesSHA256)
	if err != nil {
		return c, err
	}
	if err := c.bindAuthorization(evidence.Authorization); err != nil {
		return c, err
	}
	return c, nil
}

func printAcceptedInstance(path, pinned string) error {
	c, err := loadAcceptedRelease(path, pinned)
	if err != nil {
		return err
	}
	roster, err := testAuthorityRoster()
	if err != nil {
		return err
	}
	fmt.Printf("%x\n", releaseInstance(c, roster.digest))
	return nil
}
