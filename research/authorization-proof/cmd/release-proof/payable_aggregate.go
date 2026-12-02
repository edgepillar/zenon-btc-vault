package main

import (
	"errors"
	"fmt"
	"runtime/debug"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bw6761"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
)

const payableGroupDomain = "zenon-btc-vault/payable-path-group\x00\x01"

type payablePathGroupCircuit struct {
	Digest [2]frontend.Variable `gnark:",public"`
	Paths  []aggregatedPath
	Key    segmentKey `gnark:"-"`
}

func (c *payablePathGroupCircuit) Define(api frontend.API) error {
	s, err := newSMT(api)
	if err != nil {
		return err
	}
	digests, err := authenticateSegments(s, c.Paths, c.Key, true)
	if err != nil {
		return err
	}
	s.bind(hashPathSet(s, payableGroupDomain, digests), c.Digest)
	return nil
}

type payableSegmentStatement struct {
	start, end digest
	route      uint64
}

func (p payableSegmentStatement) empty() bool {
	return p.start == (digest{}) && p.end == (digest{})
}

func segmentStatement(path membership, start int) payableSegmentStatement {
	statement := payableSegmentStatement{start: path.nodes[start], end: path.nodes[start+segmentDepth]}
	if !statement.empty() {
		for i := range segmentDepth {
			statement.route |= uint64(direction(path.path, start+i)) << i
		}
	}
	return statement
}

func payableSegmentAssignment(path membership, start int, statement payableSegmentStatement) *pathSegmentCircuit {
	assignment := path.segment(start)
	if statement.empty() {
		assignment.Route = uint64(0)
		zero := digest{}
		for i := range assignment.Siblings {
			assignBytes(assignment.Siblings[i][:], zero[:])
		}
	}
	return assignment
}

type payableSegmentCache struct {
	cs     constraint.ConstraintSystem
	pk     groth16.ProvingKey
	vk     groth16.VerifyingKey
	proofs map[payableSegmentStatement]segmentProof
}

func (c *payableSegmentCache) get(path membership, start int) (segmentProof, error) {
	statement := segmentStatement(path, start)
	if proof, found := c.proofs[statement]; found {
		return proof, nil
	}
	assignment := payableSegmentAssignment(path, start, statement)
	proof, err := proveAndVerify(ecc.BLS12_377, ecc.BW6_761, "payable-segment", c.cs, c.pk, c.vk, assignment)
	if err != nil {
		return segmentProof{}, err
	}
	witness, err := stdgroth16.ValueOfProof[sw_bls12377.G1Affine, sw_bls12377.G2Affine](proof)
	if err != nil {
		return segmentProof{}, err
	}
	c.proofs[statement] = witness
	return witness, nil
}

type payablePathGroup struct {
	shape, assignment *payablePathGroupCircuit
}

func assignPayablePathGroups(groups [][]membership, keys releaseKeySource) ([]payablePathGroup, error) {
	if len(groups) == 0 {
		return nil, errors.New("expected at least one payable path group")
	}
	for _, group := range groups {
		if len(group) == 0 || len(group) > payableClaimPaths {
			return nil, errors.New("invalid payable path group size")
		}
	}
	cs, err := compilePath(ecc.BLS12_377, "payable-segment", &pathSegmentCircuit{})
	if err != nil {
		return nil, err
	}
	pk, vk, err := keys("payable-segment", cs)
	if err != nil {
		return nil, err
	}
	fixedKey, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](vk)
	if err != nil {
		return nil, err
	}
	placeholder := stdgroth16.PlaceholderProof[sw_bls12377.G1Affine, sw_bls12377.G2Affine](cs)
	cache := payableSegmentCache{cs: cs, pk: pk, vk: vk, proofs: make(map[payableSegmentStatement]segmentProof)}
	result := make([]payablePathGroup, len(groups))
	var segments int
	for i, paths := range groups {
		shape := &payablePathGroupCircuit{Key: fixedKey, Paths: make([]aggregatedPath, len(paths))}
		assignment := &payablePathGroupCircuit{Digest: digestLimbs(pathSetInstance(payableGroupDomain, paths)),
			Paths: make([]aggregatedPath, len(paths))}
		for j, path := range paths {
			group := &assignment.Paths[j]
			assignBytes(group.Path[:], path.path[:])
			assignBytes(group.Leaf[:], path.nodes[0][:])
			assignBytes(group.Root[:], path.nodes[treeDepth][:])
			for k := range group.Proofs {
				shape.Paths[j].Proofs[k] = placeholder
				group.Proofs[k], err = cache.get(path, k*segmentDepth)
				if err != nil {
					return nil, err
				}
				if k < len(group.Intermediate) {
					group.Intermediate[k] = digestLimbs(path.nodes[(k+1)*segmentDepth])
				}
				segments++
			}
		}
		result[i] = payablePathGroup{shape: shape, assignment: assignment}
	}
	fmt.Printf("PAYABLE_SEGMENT_PROOFS segments=%d unique=%d reused=%d\n", segments, len(cache.proofs), segments-len(cache.proofs))
	return result, nil
}

func provePayablePathGroups(groups [][]membership, keys releaseKeySource) ([]provenPaths, error) {
	assignments, err := assignPayablePathGroups(groups, keys)
	if err != nil {
		return nil, err
	}
	result := make([]provenPaths, len(assignments))
	var cs constraint.ConstraintSystem
	var pk groth16.ProvingKey
	var vk groth16.VerifyingKey
	previousSize := 0
	for i, group := range assignments {
		size := len(group.shape.Paths)
		label := fmt.Sprintf("payable-path-group-%d", size)
		if size != previousSize {
			cs, pk, vk = nil, nil, nil
			debug.FreeOSMemory()
			cs, err = compilePath(ecc.BW6_761, label, group.shape)
			if err != nil {
				return nil, err
			}
			pk, vk, err = keys(label, cs)
			if err != nil {
				return nil, err
			}
			previousSize = size
		}
		proof, err := proveAndVerify(ecc.BW6_761, ecc.BN254, label, cs, pk, vk, group.assignment)
		if err != nil {
			return nil, err
		}
		material, err := pathVerifierMaterial(cs, vk)
		if err != nil {
			return nil, err
		}
		material.proof, err = stdgroth16.ValueOfProof[sw_bw6761.G1Affine, sw_bw6761.G2Affine](proof)
		if err != nil {
			return nil, err
		}
		result[i] = material
	}
	return result, nil
}
