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
	c.target, err = readAcceptedTarget(evidence.Target)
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

func readAcceptedTarget(target string) ([]byte, error) {
	targetSize := legacyTargetSize
	if len(target) == 2*taprootTargetSize {
		targetSize = taprootTargetSize
	}
	return readTarget(target, targetSize)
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

func printRegistrationInstance(contractHex, targetHex, signedHex string) error {
	instance, err := registrationInstance(contractHex, targetHex, signedHex)
	if err != nil {
		return err
	}
	fmt.Printf("%x\n", instance)
	return nil
}

func registrationInstance(contractHex, targetHex, signedHex string) (digest, error) {
	contract, err := decodeDigest(contractHex)
	if err != nil {
		return digest{}, err
	}
	target, err := readAcceptedTarget(targetHex)
	if err != nil {
		return digest{}, err
	}
	signed, err := decodeDigest(signedHex)
	if err != nil {
		return digest{}, err
	}
	roster, err := testAuthorityRoster()
	if err != nil {
		return digest{}, err
	}
	return releaseInstance(releaseCase{contract: contract, target: target, signed: signed}, roster.digest), nil
}

func writeRegisteredProof(directory, manifestSHA, input, inputSHA, expected, output string) error {
	c, err := loadAcceptedRelease(input, inputSHA)
	if err != nil {
		return err
	}
	c.bindCheckpoint = false
	instance, err := decodeDigest(expected)
	if err != nil {
		return err
	}
	roster, err := testAuthorityRoster()
	if err != nil {
		return err
	}
	if releaseInstance(c, roster.digest) != instance {
		return errors.New("the accepted release differs from the registered instance")
	}
	keys, err := preparedKeys(directory, manifestSHA)
	if err != nil {
		return err
	}
	return writeProofWithKeys(c, "registered-settlement", output, "", keys)
}
