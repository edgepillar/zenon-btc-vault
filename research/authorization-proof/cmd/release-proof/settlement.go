package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
)

const (
	treeDepth        = 256
	batchEntrySize   = 704
	acceptanceSHA256 = "4625b9db6284f24bb92ec1b2cab1c85c06acdc21d4928cd01014583b683513bb"
	sourceGenesis    = "fab7609bae7fd78eb7d2b0d4a5023832f1a6730921b862f2415da25524698dc9"
	settlementPrefix = "0301b3b6e5adcb4d0cad7fcef33598c6318c6318c004"
)

type digest [32]byte

type membership struct {
	path     digest
	value    []byte
	siblings [treeDepth]digest
	nodes    [treeDepth + 1]digest
}

func readInput(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("could not open the pinned fixture")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("the pinned fixture is not a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errors.New("the fixture exceeds its byte limit")
	}
	return raw, nil
}

func shaHex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func readPinned(path string, want string, limit int64) ([]byte, error) {
	raw, err := readInput(path, limit)
	if err != nil {
		return nil, err
	}
	if shaHex(raw) != want {
		return nil, errors.New("the fixture differs from its pinned SHA-256")
	}
	return raw, nil
}

func decodeDigest(text string) (digest, error) {
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != text {
		return digest{}, errors.New("expected a canonical 32-byte digest")
	}
	return digest(raw), nil
}

func direction(path digest, level int) byte {
	return path[31-level/8] >> (level % 8) & 1
}

func memberParent(path digest, level int, node, sibling digest) digest {
	if node == (digest{}) && sibling == (digest{}) {
		return digest{}
	}
	left, right := node, sibling
	if direction(path, level) == 1 {
		left, right = sibling, node
	}
	var preimage [64]byte
	copy(preimage[:32], left[:])
	copy(preimage[32:], right[:])
	return sha3.Sum256(preimage[:])
}

func decodeMembership(path, root digest, value, proof []byte) (membership, error) {
	return decodeStatePath(path, root, value, proof, true)
}

func decodeAbsence(path, root digest, proof []byte) (membership, error) {
	return decodeStatePath(path, root, nil, proof, false)
}

func decodeStatePath(path, root digest, value, proof []byte, present bool) (membership, error) {
	marker, tailSize := byte(0), 0
	if present {
		marker, tailSize = 1, 4+len(value)
	}
	if len(proof) < 99 || proof[0] != marker || !bytes.Equal(proof[1:33], path[:]) {
		return membership{}, errors.New("the selected proof has the wrong leaf type or path")
	}
	count := int(binary.BigEndian.Uint16(proof[97:99]))
	if count > treeDepth || len(proof) != 99+32*count+tailSize {
		return membership{}, errors.New("the selected proof has an invalid length")
	}
	m := membership{path: path, value: bytes.Clone(value)}
	if present {
		m.nodes[0] = sha3.Sum256(bytes.Join([][]byte{path[:], value}, nil))
	}
	if !bytes.Equal(proof[33:65], m.nodes[0][:]) {
		return membership{}, errors.New("the captured leaf hash differs")
	}
	siblings := proof[99 : 99+32*count]
	for level := 0; level < treeDepth; level++ {
		if (proof[65+level/8]>>(7-level%8))&1 != 0 {
			if len(siblings) < 32 {
				return membership{}, errors.New("the captured proof bitmap exceeds its sibling count")
			}
			m.siblings[level] = digest(siblings[:32])
			siblings = siblings[32:]
			if m.siblings[level] == (digest{}) {
				return membership{}, errors.New("the compressed proof contains an explicit zero sibling")
			}
		}
		m.nodes[level+1] = memberParent(path, level, m.nodes[level], m.siblings[level])
	}
	tail := proof[99+32*count:]
	if present && (binary.BigEndian.Uint32(tail) != uint32(len(value)) || !bytes.Equal(tail[4:], value)) {
		return membership{}, errors.New("the archived path does not reproduce its value")
	}
	if len(siblings) != 0 || m.nodes[treeDepth] != root {
		return membership{}, errors.New("the archived path does not reproduce its root and value")
	}
	return m, nil
}

type settlementCapture struct {
	Schema   int
	ChainID  uint64
	Domain   uint32
	Batch    uint64
	Genesis  string
	Eligible struct {
		Height uint64
		Hash   string
		Root   string
		Batch  settlementLeaf
	}
}

type settlementLeaf struct {
	Key     string
	TreeKey string
	Value   []byte
	Proof   []byte
}

func batchKey(domain uint32, batch uint64) []byte {
	key := make([]byte, 13)
	key[0] = 2
	binary.BigEndian.PutUint32(key[1:5], domain)
	binary.BigEndian.PutUint64(key[5:], batch)
	return key
}

func loadSettlement(path string) (settlementCapture, membership, error) {
	var capture settlementCapture
	raw, err := readPinned(path, acceptanceSHA256, 32*1024)
	if err != nil {
		return capture, membership{}, err
	}
	if err := json.Unmarshal(raw, &capture); err != nil {
		return capture, membership{}, errors.New("invalid Settlement capture")
	}
	if capture.Schema != 1 || capture.ChainID != 69 || capture.Domain != 1 || capture.Batch != 4 ||
		capture.Genesis != sourceGenesis || capture.Eligible.Height != 149 {
		return capture, membership{}, errors.New("unexpected Settlement capture profile")
	}
	root, err := decodeDigest(capture.Eligible.Root)
	if err != nil {
		return capture, membership{}, err
	}
	member, err := decodeSettlementLeaf(capture.Eligible.Batch, root)
	return capture, member, err
}

func decodeSettlementLeaf(leaf settlementLeaf, root digest) (membership, error) {
	if len(leaf.Value) != batchEntrySize {
		return membership{}, errors.New("unexpected Settlement entry size")
	}
	return decodeSettlementPath(batchKey(1, 4), leaf, root)
}

func decodeSettlementPath(key []byte, leaf settlementLeaf, root digest) (membership, error) {
	fullKey := append(fixedHex(settlementPrefix), key...)
	if leaf.Key != hex.EncodeToString(key) || leaf.TreeKey != hex.EncodeToString(fullKey) {
		return membership{}, errors.New("unexpected Settlement storage key")
	}
	return decodeMembership(sha3.Sum256(fullKey), root, leaf.Value, leaf.Proof)
}
