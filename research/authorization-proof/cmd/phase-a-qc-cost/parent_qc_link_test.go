package phaseaqccost

import (
	"crypto/sha3"
	"encoding/binary"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	circuitsha3 "github.com/consensys/gnark/std/hash/sha3"
	"github.com/consensys/gnark/std/math/uints"
)

const (
	momentumChainOffset    = 8
	momentumPreviousOffset = 16
)

// The synthetic QC signs the certified parent. The caller supplies the
// expected chain and the certifying header hash. The circuit measures two
// consecutive v3 headers and reuses the fixture's committee and signature
// relation. Consensus activation and QC decoding sit outside this fixture.
type parentQCLinkCircuit struct {
	Certified     committedCommitteeCircuit
	Chain         [8]uints.U8  `gnark:",public"`
	SuccessorHash [32]uints.U8 `gnark:",public"`
	Successor     [momentumPreimageBytes]uints.U8
}

func (c *parentQCLinkCircuit) Define(api frontend.API) error {
	if err := c.Certified.Define(api); err != nil {
		return err
	}
	bytes, err := uints.NewBytes(api)
	if err != nil {
		return err
	}
	var version [8]byte
	binary.BigEndian.PutUint64(version[:], 3)
	for i, v := range version {
		bytes.AssertIsEqual(c.Certified.Header.Preimage[i], uints.NewU8(v))
		bytes.AssertIsEqual(c.Successor[i], uints.NewU8(v))
	}
	for i, v := range c.Chain {
		bytes.AssertIsEqual(c.Certified.Header.Preimage[momentumChainOffset+i], v)
		bytes.AssertIsEqual(c.Successor[momentumChainOffset+i], v)
	}
	for i, v := range c.Certified.Header.MomentumHash {
		bytes.AssertIsEqual(c.Successor[momentumPreviousOffset+i], v)
	}
	var parentHeight, successorHeight frontend.Variable = 0, 0
	for i, v := range c.Certified.Header.Height {
		parentHeight = api.Add(api.Mul(parentHeight, 256), bytes.Value(v))
		successorHeight = api.Add(api.Mul(successorHeight, 256), bytes.Value(c.Successor[momentumHeightOffset+i]))
	}
	// The bytes bound both heights to 64 bits. The addition is performed
	// in the circuit field, so a successor of zero cannot wrap MaxUint64.
	api.AssertIsEqual(successorHeight, api.Add(parentHeight, 1))
	hasher, err := circuitsha3.New256(api)
	if err != nil {
		return err
	}
	hasher.Write(c.Successor[:])
	for i, digestByte := range hasher.Sum() {
		bytes.AssertIsEqual(c.SuccessorHash[i], digestByte)
	}
	return nil
}

func fixtureSuccessor(parent [momentumPreimageBytes]byte) [momentumPreimageBytes]byte {
	successor := fixtureMomentumPreimage()
	copy(successor[momentumChainOffset:momentumPreviousOffset], parent[momentumChainOffset:momentumPreviousOffset])
	parentHash := sha3.Sum256(parent[:])
	copy(successor[momentumPreviousOffset:momentumHeightOffset], parentHash[:])
	height := binary.BigEndian.Uint64(parent[momentumHeightOffset:])
	binary.BigEndian.PutUint64(successor[momentumHeightOffset:], height+1)
	stateRoot := sha3.Sum256([]byte("successor state"))
	copy(successor[momentumRootOffset:], stateRoot[:])
	return successor
}

func withSuccessor(witness parentQCLinkCircuit, successor [momentumPreimageBytes]byte) parentQCLinkCircuit {
	digest := sha3.Sum256(successor[:])
	copy(witness.Successor[:], uints.NewU8Array(successor[:]))
	copy(witness.SuccessorHash[:], uints.NewU8Array(digest[:]))
	return witness
}

func certifiedParentWitness(t *testing.T, parent [momentumPreimageBytes]byte, expectedChain uint64) parentQCLinkCircuit {
	t.Helper()
	witness := parentQCLinkCircuit{Certified: committedCommitteeWitness(t, 0b00010111, 0, parent)}
	var chain [8]byte
	binary.BigEndian.PutUint64(chain[:], expectedChain)
	copy(witness.Chain[:], uints.NewU8Array(chain[:]))
	return withSuccessor(witness, fixtureSuccessor(parent))
}

func TestPhaseAParentQCLinkCost(t *testing.T) {
	parent := fixtureMomentumPreimage()
	chain := binary.BigEndian.Uint64(parent[momentumChainOffset:])
	valid := certifiedParentWitness(t, parent, chain)
	successor := fixtureSuccessor(parent)

	wrongPrevious := successor
	wrongPrevious[momentumPreviousOffset+31] ^= 1
	wrongHeight := successor
	wrongHeight[momentumHeightOffset+7]++
	wrongHash := valid
	successorHash := sha3.Sum256(successor[:])
	wrongHash.SuccessorHash[31] = uints.NewU8(successorHash[31] ^ 1)
	wrongCertifiedRoot := valid
	copy(wrongCertifiedRoot.Certified.Header.Root[:], uints.NewU8Array(successor[momentumRootOffset:]))
	wrongSuccessorVersion := successor
	binary.BigEndian.PutUint64(wrongSuccessorVersion[:], 2)
	wrongParentVersion := parent
	binary.BigEndian.PutUint64(wrongParentVersion[:], 2)
	wrongChain := parent
	binary.BigEndian.PutUint64(wrongChain[momentumChainOffset:], chain+1)
	lastParent := parent
	binary.BigEndian.PutUint64(lastParent[momentumHeightOffset:], ^uint64(0)-1)
	overflow := parent
	binary.BigEndian.PutUint64(overflow[momentumHeightOffset:], ^uint64(0))

	start := time.Now()
	field := ecc.BN254.ScalarField()
	profile := parentQCLinkCircuit{Certified: newCommittedCommittee(len(fixtureCommittee))}
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, &profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_PARENT_LINK_COMPILE constraints=%d duration=%s", circuit.GetNbConstraints(), time.Since(start))
	for _, tc := range []struct {
		name       string
		assignment parentQCLinkCircuit
		want       bool
	}{
		{"consecutive_v3_headers", valid, true},
		{"successor_references_another_parent", withSuccessor(valid, wrongPrevious), false},
		{"successor_skips_height", withSuccessor(valid, wrongHeight), false},
		{"different_public_successor_hash", wrongHash, false},
		{"successor_root_substituted_for_certified_root", wrongCertifiedRoot, false},
		{"v2_successor", withSuccessor(valid, wrongSuccessorVersion), false},
		{"signed_v2_parent", certifiedParentWitness(t, wrongParentVersion, chain), false},
		{"signed_parent_and_successor_on_another_chain", certifiedParentWitness(t, wrongChain, chain), false},
		{"maximum_successor_height", certifiedParentWitness(t, lastParent, chain), true},
		{"successor_height_wraps", certifiedParentWitness(t, overflow, chain), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			witness, err := frontend.NewWitness(&tc.assignment, field)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if err := circuit.IsSolved(witness); (err == nil) != tc.want {
				t.Fatalf("BN254 parent link result %v, expected %v (error %v)", err == nil, tc.want, err)
			}
			t.Logf("PHASE_A_PARENT_LINK_SOLVE accepted=%t duration=%s", tc.want, time.Since(start))
		})
	}
}
