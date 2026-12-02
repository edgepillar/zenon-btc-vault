package main

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
)

type payablePathFixture [treeDepth + 1]map[digest]digest

func makePayablePathFixture(leaves map[digest][]byte) payablePathFixture {
	var tree payablePathFixture
	tree[0] = make(map[digest]digest)
	for path, value := range leaves {
		tree[0][path] = sha3.Sum256(bytes.Join([][]byte{path[:], value}, nil))
	}
	for level := 0; level < treeDepth; level++ {
		tree[level+1] = make(map[digest]digest)
		for path, node := range tree[level] {
			parent := path
			parent[31-level/8] &^= 1 << (level % 8)
			siblingPath := path
			siblingPath[31-level/8] ^= 1 << (level % 8)
			tree[level+1][parent] = memberParent(path, level, node, tree[level][siblingPath])
		}
	}
	return tree
}

func (tree payablePathFixture) leaf(path digest, value []byte) payableStateLeaf {
	proof := make([]byte, 99)
	copy(proof[1:33], path[:])
	leaf := tree[0][path]
	copy(proof[33:65], leaf[:])
	var count uint16
	position := path
	for level := 0; level < treeDepth; level++ {
		siblingPath := position
		siblingPath[31-level/8] ^= 1 << (level % 8)
		if sibling := tree[level][siblingPath]; sibling != (digest{}) {
			proof[65+level/8] |= 1 << (7 - level%8)
			proof = append(proof, sibling[:]...)
			count++
		}
		position[31-level/8] &^= 1 << (level % 8)
	}
	binary.BigEndian.PutUint16(proof[97:99], count)
	if value != nil {
		proof[0] = 1
		proof = binary.BigEndian.AppendUint32(proof, uint32(len(value)))
		proof = append(proof, value...)
	}
	return payableStateLeaf{Path: fmt.Sprintf("%x", path), Value: value, Proof: proof}
}

func payableStateFixture(t *testing.T) payableStateWitness {
	t.Helper()
	var witness payableStateWitness
	witness.Schema = "payable-release-witness-v1"
	witness.Settlement.ChainID, witness.Settlement.Genesis = 69, sourceGenesis
	witness.Settlement.Domain, witness.Settlement.Batch = 1, 4
	contract := sha3.Sum256([]byte("payable-state-contract"))
	witness.Contract.Contract = fmt.Sprintf("%x", contract)
	postLeaves := make(map[digest][]byte)
	var paths [payableClaimCount][4]digest
	for i := range paths {
		asset := sha3.Sum256([]byte{byte(i), 0})
		owner := sha3.Sum256([]byte{byte(i), 1})
		target := make([]byte, taprootTargetSize)
		copy(target, fixedHex(bitcoinGenesis))
		target[32] = byte(i + 1)
		binary.BigEndian.PutUint64(target[68:76], uint64(1_000_000+250_000*i))
		copy(target[76:80], []byte{0, 34, 0x51, 0x20})
		target[80] = byte(i + 1)
		input := uint64(8 + i)
		values := [...][]byte{asset[:], target[68:76], target[80:], binary.BigEndian.AppendUint64(nil, input)}
		for j, value := range values {
			paths[i][j] = payableStatePath(contract, owner, target[32:68], byte(j+1))
			postLeaves[paths[i][j]] = value
		}
		witness.Claims = append(witness.Claims, payableStateClaim{
			Asset: fmt.Sprintf("%x", asset), Owner: fmt.Sprintf("%x", owner), Input: input, TargetBytes: hex.EncodeToString(target),
		})
	}
	pre := makePayablePathFixture(map[digest][]byte{sha3.Sum256([]byte("existing unrelated state")): {1}})
	post := makePayablePathFixture(postLeaves)
	witness.Contract.PreStateRoot = fmt.Sprintf("%x", pre[treeDepth][digest{}])
	witness.Contract.PostStateRoot = fmt.Sprintf("%x", post[treeDepth][digest{}])
	for i, keys := range paths {
		claim := &witness.Claims[i]
		for _, key := range keys[:3] {
			claim.Registration = append(claim.Registration, post.leaf(key, postLeaves[key]))
		}
		claim.PriorAbsence = pre.leaf(keys[3], nil)
		claim.Authorization = post.leaf(keys[3], postLeaves[keys[3]])
	}
	return witness
}

func encodePayableFixture(t *testing.T, witness payableStateWitness) []byte {
	t.Helper()
	raw, err := json.Marshal(witness)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPayableStatePathInput(t *testing.T) {
	t.Run("archived Settlement membership", func(t *testing.T) {
		archive := filepath.Join("..", "..", "..", "zeno-release-audit", "fixture", "acceptance.json")
		if _, _, err := loadSettlement(archive); err != nil {
			t.Fatal(err)
		}
	})
	witness := payableStateFixture(t)
	raw := encodePayableFixture(t, witness)
	file := filepath.Join(t.TempDir(), "witness.json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"check-payable-paths", file, shaHex(raw)}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*payableStateWitness){
		"membership in place of absence": func(w *payableStateWitness) { w.Claims[0].PriorAbsence = w.Claims[0].Authorization },
		"wrong pre-state root":           func(w *payableStateWitness) { w.Contract.PreStateRoot = w.Contract.PostStateRoot },
		"trailing absence value": func(w *payableStateWitness) {
			w.Claims[0].PriorAbsence.Proof = append(w.Claims[0].PriorAbsence.Proof, 0)
		},
		"swapped payout": func(w *payableStateWitness) { w.Claims[0].TargetBytes = w.Claims[1].TargetBytes },
	} {
		t.Run(name, func(t *testing.T) {
			changed := payableStateFixture(t)
			change(&changed)
			if _, err := decodePayableState(encodePayableFixture(t, changed)); err == nil {
				t.Fatal("accepted the changed payable input")
			}
		})
	}
}

func TestPayableStatePathCircuit(t *testing.T) {
	selection, err := decodePayableState(encodePayableFixture(t, payableStateFixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := compilePath(ecc.BN254, "payable-state-paths", &payableStateCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	solve := func(t *testing.T, assignment *payableStateCircuit) error {
		t.Helper()
		witness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		return cs.IsSolved(witness)
	}
	if err := solve(t, payableStateAssignment(selection)); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*payableStateCircuit){
		"changed amount":       func(c *payableStateCircuit) { c.Claims[0].Target[75] = 0 },
		"wrong pre-state root": func(c *payableStateCircuit) { c.PreRoot = c.PostRoot },
		"duplicated claim":     func(c *payableStateCircuit) { c.Claims[1] = c.Claims[0] },
		"membership digest in place of absence": func(c *payableStateCircuit) {
			changed := selection.paths
			changed[3].nodes[0] = changed[4].nodes[0]
			c.PathDigest = digestLimbs(pathSetInstance(payableStateDomain, changed[:]))
		},
	} {
		t.Run(name, func(t *testing.T) {
			assignment := payableStateAssignment(selection)
			change(assignment)
			if err := solve(t, assignment); err == nil {
				t.Fatal("circuit accepted the changed payable path binding")
			}
		})
	}
}

func TestPayableStateAbsenceSegments(t *testing.T) {
	selection, err := decodePayableState(encodePayableFixture(t, payableStateFixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	cs, err := compilePath(ecc.BLS12_377, "payable-absence-segment", &pathSegmentCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	solve := func(t *testing.T, assignment *pathSegmentCircuit) error {
		t.Helper()
		witness, err := frontend.NewWitness(assignment, ecc.BLS12_377.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		return cs.IsSolved(witness)
	}
	for i := range payableClaimCount {
		absence := selection.paths[i*payableClaimPaths+3]
		if absence.nodes[0] != (digest{}) || absence.nodes[treeDepth] != selection.pre {
			t.Fatal("the absence segment must start at the empty leaf and end at the pre-state root")
		}
		for start := 0; start < treeDepth; start += segmentDepth {
			if err := solve(t, absence.segment(start)); err != nil {
				t.Fatalf("claim %d segment %d: %v", i, start, err)
			}
		}
		changed := absence.segment(0)
		changed.StartBytes[0] = 1
		if err := solve(t, changed); err == nil {
			t.Fatal("accepted a nonempty start for the bound absence segment")
		}
	}
}
