package main

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
)

const (
	authorizationSHA256 = "63d57da47a3a25f77c1d1fe1929d72d364b74165aaa319c673afe2d72bd46d01"
	receiptSHA256       = "9c55b345fba3c395e92be21b794127536f680e0c931957e79d987ac43fdb4edb"
	moduleHex           = "b372ca2a5ba902364c07af2e2a2719acf4a524fcaed11b130588a77fa9ac73bd"
	bitcoinGenesis      = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
	authorizationDomain = "zenon-btc-vault/contract-authorization\x00\x01"
	checkpointDomain    = "zenon-btc-vault/test-checkpoint\x00\x01"
	releaseDomain       = "zenon-btc-vault/release-proof\x00\x01"
	replayReleaseDomain = "zenon-btc-vault/accepted-release-replay\x00\x01"
	pathSetDomain       = "zenon-btc-vault/smt-path-set\x00\x01"
	legacyTargetSize    = 100
	taprootTargetSize   = 112
	pathCount           = 4
)

var (
	contractKeys  = [3]string{"\x00\x02", "\x00\x03", "\x01"}
	sourceContext = fixedHex("000000000000004500000001") // chain 69 and domain 1
)

func fixedHex(text string) []byte {
	raw, err := hex.DecodeString(text)
	if err != nil {
		panic("invalid fixed hex constant")
	}
	return raw
}

type checkpoint struct {
	height uint64
	hash   digest
	root   digest
}

type releaseCase struct {
	checkpoint     checkpoint
	bindCheckpoint bool
	contract       digest
	target         []byte
	signed         digest
	paths          [pathCount]membership
}

type contractAuthorization struct {
	Contract  string
	PostState string
	Proofs    []struct{ Value, Proof []byte }
}

func authCommitment(contract digest, target []byte) digest {
	return sha3.Sum256(bytes.Join([][]byte{[]byte(authorizationDomain), sourceContext, contract[:], target}, nil))
}

func checkpointMessage(c checkpoint) digest {
	return sha3.Sum256(bytes.Join([][]byte{
		[]byte(checkpointDomain), sourceContext[:8], fixedHex(sourceGenesis),
		binary.BigEndian.AppendUint64(nil, c.height), c.hash[:], c.root[:],
	}, nil))
}

func releaseInstance(c releaseCase, roster digest) digest {
	parts := [][]byte{
		[]byte(releaseDomain), sourceContext, fixedHex(sourceGenesis), fixedHex(settlementPrefix),
		binary.BigEndian.AppendUint64(nil, 4), c.contract[:], fixedHex(moduleHex), roster[:],
	}
	if c.bindCheckpoint {
		parts[0] = []byte(replayReleaseDomain)
		point := checkpointMessage(c.checkpoint)
		parts = append(parts, point[:])
	}
	return sha3.Sum256(bytes.Join(append(parts, c.target, c.signed[:]), nil))
}

func pathsInstance(paths [pathCount]membership) digest {
	return pathSetInstance(pathSetDomain, paths[:])
}

func pathSetInstance(domain string, paths []membership) digest {
	parts := [][]byte{[]byte(domain)}
	for _, m := range paths {
		parts = append(parts, m.path[:], m.nodes[0][:], m.nodes[treeDepth][:])
	}
	return sha3.Sum256(bytes.Join(parts, nil))
}

func readTarget(text string, want int) ([]byte, error) {
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != want || hex.EncodeToString(raw) != text ||
		hex.EncodeToString(raw[:32]) != bitcoinGenesis {
		return nil, errors.New("invalid regtest target encoding")
	}
	if (want == legacyTargetSize && !bytes.Equal(raw[76:80], []byte{0, 22, 0, 20})) ||
		(want == taprootTargetSize && !bytes.Equal(raw[76:80], []byte{0, 34, 0x51, 0x20})) {
		return nil, errors.New("invalid payout script in the regtest target")
	}
	return raw, nil
}

func printTaprootInstance(directory, targetHex, signedSHA256 string) error {
	target, err := readTarget(targetHex, taprootTargetSize)
	if err != nil {
		return err
	}
	signed, err := decodeDigest(signedSHA256)
	if err != nil {
		return err
	}
	c, err := loadReleaseCase(directory)
	if err != nil {
		return err
	}
	roster, err := testAuthorityRoster()
	if err != nil {
		return err
	}
	c.target, c.signed = target, signed
	fmt.Printf("%x\n", releaseInstance(c, roster.digest))
	return nil
}

func loadReleaseCase(directory string) (releaseCase, error) {
	var c releaseCase
	a, settlement, err := loadSettlement(filepath.Join(directory, "acceptance.json"))
	if err != nil {
		return c, err
	}
	c.checkpoint = checkpoint{height: a.Eligible.Height, root: settlement.nodes[treeDepth]}
	c.checkpoint.hash, err = decodeDigest(a.Eligible.Hash)
	if err != nil {
		return c, err
	}
	c.paths[0] = settlement

	var receipt struct {
		Target                  string
		AuthorizationCommitment string
		Bitcoin                 struct{ SignedBytesSha256 string }
	}
	raw, err := readPinned(filepath.Join(directory, "release.json"), receiptSHA256, 4096)
	if err != nil || json.Unmarshal(raw, &receipt) != nil {
		return c, errors.New("the archived release receipt did not validate")
	}
	c.target, err = readTarget(receipt.Target, legacyTargetSize)
	if err != nil {
		return c, err
	}
	c.signed, err = decodeDigest(receipt.Bitcoin.SignedBytesSha256)
	if err != nil {
		return c, err
	}

	var contract contractAuthorization
	raw, err = readPinned(filepath.Join(directory, "authorization.json"), authorizationSHA256, 16_384)
	if err != nil || json.Unmarshal(raw, &contract) != nil {
		return c, errors.New("the archived authorization paths did not validate")
	}
	if err := c.bindAuthorization(contract); err != nil {
		return c, err
	}
	if receipt.AuthorizationCommitment != hex.EncodeToString(c.paths[3].value) {
		return c, errors.New("the archived receipt differs from the Bitcoin authorization")
	}
	return c, nil
}

func (c *releaseCase) bindAuthorization(contract contractAuthorization) error {
	if len(contract.Proofs) != len(contractKeys) {
		return errors.New("expected the module, immutable flag and Bitcoin authorization paths")
	}
	id, err := decodeDigest(contract.Contract)
	if err != nil {
		return err
	}
	c.contract = id
	post := digest(c.paths[0].value[128:160])
	auth := authCommitment(c.contract, c.target)
	if hex.EncodeToString(post[:]) != contract.PostState {
		return errors.New("the contract snapshot differs from the recorded batch")
	}
	values := [3][]byte{fixedHex(moduleHex), {0}, auth[:]}
	for i, leaf := range contract.Proofs {
		path := sha3.Sum256(append(bytes.Clone(c.contract[:]), []byte(contractKeys[i])...))
		if !bytes.Equal(leaf.Value, values[i]) {
			return errors.New("a contract leaf differs from the release policy")
		}
		c.paths[i+1], err = decodeMembership(path, post, leaf.Value, leaf.Proof)
		if err != nil {
			return err
		}
	}
	return nil
}

func (m *membership) rehash() {
	m.nodes[0] = sha3.Sum256(bytes.Join([][]byte{m.path[:], m.value}, nil))
	for level, sibling := range m.siblings {
		m.nodes[level+1] = memberParent(m.path, level, m.nodes[level], sibling)
	}
}

// taprootFixture uses a real regtest registration and a synthetic source
// checkpoint. It updates the recorded sibling paths and never submits a batch.
func taprootFixture(c releaseCase, directory string) (releaseCase, error) {
	var registration struct {
		Profile string
		Signed  string
	}
	raw, err := readInput(filepath.Join(directory, "registration.json"), 16_384)
	if err != nil || json.Unmarshal(raw, &registration) != nil || registration.Profile != "taproot-musig2" {
		return c, errors.New("expected an isolated Taproot registration")
	}
	signed, err := hex.DecodeString(registration.Signed)
	if err != nil || len(signed) == 0 || hex.EncodeToString(signed) != registration.Signed {
		return c, errors.New("invalid registered signed payout")
	}
	raw, err = readInput(filepath.Join(directory, "target.hex"), 2*taprootTargetSize+1)
	if err != nil || len(raw) != 2*taprootTargetSize+1 || raw[len(raw)-1] != '\n' {
		return c, errors.New("invalid registered target file")
	}
	c.target, err = readTarget(string(raw[:len(raw)-1]), taprootTargetSize)
	if err != nil {
		return c, err
	}
	c.signed, err = decodeDigest(shaHex(signed))
	if err != nil {
		return c, err
	}

	auth := authCommitment(c.contract, c.target)
	selected := &c.paths[3]
	oldNodes := selected.nodes
	selected.value = auth[:]
	selected.rehash()
	for i := 1; i < 3; i++ {
		m := &c.paths[i]
		level := treeDepth - 1
		for level >= 0 && direction(m.path, level) == direction(selected.path, level) {
			level--
		}
		if level < 0 || m.siblings[level] != oldNodes[level] {
			return c, errors.New("the archived contract paths do not share the expected branch")
		}
		m.siblings[level] = selected.nodes[level]
		m.rehash()
		if m.nodes[treeDepth] != selected.nodes[treeDepth] {
			return c, errors.New("the synthetic contract paths have different roots")
		}
	}
	settlement := &c.paths[0]
	settlement.value = bytes.Clone(settlement.value)
	copy(settlement.value[128:160], selected.nodes[treeDepth][:])
	settlement.rehash()
	c.checkpoint.root = settlement.nodes[treeDepth]
	c.checkpoint.hash = sha3.Sum256(append([]byte("zenon-btc-vault/synthetic-taproot-checkpoint\x00"), c.checkpoint.root[:]...))
	return c, nil
}
