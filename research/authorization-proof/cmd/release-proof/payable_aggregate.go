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

const (
	payableGroupDomain  = "zenon-btc-vault/payable-path-group\x00\x01"
	payableSegmentDepth = 64
)

type widePayableSegmentCircuit struct {
	Start      [2]frontend.Variable `gnark:",public"`
	End        [2]frontend.Variable `gnark:",public"`
	Route      frontend.Variable    `gnark:",public"`
	StartBytes [32]frontend.Variable
	Siblings   [payableSegmentDepth][32]frontend.Variable
}

func (c *widePayableSegmentCircuit) Define(api frontend.API) error {
	return constrainPathSegment(api, c.Start, c.End, c.Route, c.StartBytes[:], c.Siblings[:])
}

type payablePathGroupCircuit struct {
	Digest [2]frontend.Variable `gnark:",public"`
	Paths  []segmentPath

	Key          segmentKey `gnark:"-"`
	SegmentDepth int        `gnark:"-"`
}

func (c *payablePathGroupCircuit) Define(api frontend.API) error {
	s, err := newSMT(api)
	if err != nil {
		return err
	}
	digests, err := authenticateSegments(s, c.Paths, c.Key, c.SegmentDepth, true)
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

func segmentStatement(path membership, start, depth int) payableSegmentStatement {
	statement := payableSegmentStatement{start: path.nodes[start], end: path.nodes[start+depth]}
	if !statement.empty() {
		for i := range depth {
			statement.route |= uint64(direction(path.path, start+i)) << i
		}
	}
	return statement
}

func leadingEmptySegments(path membership, depth int) int {
	segments := treeDepth / depth
	for segment := 0; segment < segments-1; segment++ {
		start := segment * depth
		if !segmentStatement(path, start, depth).empty() {
			return segment
		}
		for _, sibling := range path.siblings[start : start+depth] {
			if sibling != (digest{}) {
				return segment
			}
		}
	}
	return segments - 1
}

func payableSegmentAssignment(path membership, start, depth int, statement payableSegmentStatement) frontend.Circuit {
	startLimbs, endLimbs := digestLimbs(statement.start), digestLimbs(statement.end)
	if depth == segmentDepth {
		segment := &pathSegmentCircuit{Start: startLimbs, End: endLimbs, Route: statement.route}
		assignPayableSegmentBytes(path, start, statement.empty(), segment.StartBytes[:], segment.Siblings[:])
		return segment
	}
	segment := &widePayableSegmentCircuit{Start: startLimbs, End: endLimbs, Route: statement.route}
	assignPayableSegmentBytes(path, start, statement.empty(), segment.StartBytes[:], segment.Siblings[:])
	return segment
}

func assignPayableSegmentBytes(path membership, start int, empty bool, startBytes []frontend.Variable, siblings [][32]frontend.Variable) {
	assignBytes(startBytes, path.nodes[start][:])
	for i := range siblings {
		value := path.siblings[start+i]
		if empty {
			value = digest{}
		}
		assignBytes(siblings[i][:], value[:])
	}
}

type payableSegmentCache struct {
	cs     constraint.ConstraintSystem
	pk     groth16.ProvingKey
	vk     groth16.VerifyingKey
	proofs map[payableSegmentStatement]segmentProof
	depth  int
	label  string
}

func (c *payableSegmentCache) get(path membership, start int) (segmentProof, error) {
	statement := segmentStatement(path, start, c.depth)
	if proof, found := c.proofs[statement]; found {
		return proof, nil
	}
	assignment := payableSegmentAssignment(path, start, c.depth, statement)
	proof, err := proveAndVerify(ecc.BLS12_377, ecc.BW6_761, c.label, c.cs, c.pk, c.vk, assignment)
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

func assignPayablePathGroups(groups [][]membership, depth int, keys releaseKeySource) ([]payablePathGroup, error) {
	if len(groups) == 0 {
		return nil, errors.New("expected at least one payable path group")
	}
	for _, group := range groups {
		if len(group) == 0 || len(group) > payableProofBPaths {
			return nil, errors.New("invalid payable path group size")
		}
	}
	var segmentCircuit frontend.Circuit
	switch depth {
	case segmentDepth:
		segmentCircuit = &pathSegmentCircuit{}
	case payableSegmentDepth:
		segmentCircuit = &widePayableSegmentCircuit{}
	default:
		return nil, errors.New("unsupported payable path segment depth")
	}
	label := fmt.Sprintf("payable-segment-%d", depth)
	cs, err := compilePath(ecc.BLS12_377, label, segmentCircuit)
	if err != nil {
		return nil, err
	}
	pk, vk, err := keys(label, cs)
	if err != nil {
		return nil, err
	}
	fixedKey, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](vk)
	if err != nil {
		return nil, err
	}
	placeholder := stdgroth16.PlaceholderProof[sw_bls12377.G1Affine, sw_bls12377.G2Affine](cs)
	cache := payableSegmentCache{cs: cs, pk: pk, vk: vk, proofs: make(map[payableSegmentStatement]segmentProof),
		depth: depth, label: label}
	result := make([]payablePathGroup, len(groups))
	var segments, omitted int
	for i, paths := range groups {
		shape := &payablePathGroupCircuit{Key: fixedKey, Paths: make([]segmentPath, len(paths)), SegmentDepth: depth}
		assignment := &payablePathGroupCircuit{Digest: digestLimbs(pathSetInstance(payableGroupDomain, paths)),
			Paths: make([]segmentPath, len(paths))}
		for j, path := range paths {
			skip := leadingEmptySegments(path, depth)
			proofCount := treeDepth/depth - skip
			shape.Paths[j] = segmentPath{Proofs: make([]segmentProof, proofCount), Intermediate: make([][2]frontend.Variable, proofCount-1)}
			group := &assignment.Paths[j]
			group.Proofs = make([]segmentProof, proofCount)
			group.Intermediate = make([][2]frontend.Variable, proofCount-1)
			omitted += skip
			assignBytes(group.Path[:], path.path[:])
			assignBytes(group.Leaf[:], path.nodes[0][:])
			assignBytes(group.Root[:], path.nodes[treeDepth][:])
			for k := range group.Proofs {
				shape.Paths[j].Proofs[k] = placeholder
				start := (skip + k) * depth
				group.Proofs[k], err = cache.get(path, start)
				if err != nil {
					return nil, err
				}
				if k < len(group.Intermediate) {
					group.Intermediate[k] = digestLimbs(path.nodes[start+depth])
				}
				segments++
			}
		}
		result[i] = payablePathGroup{shape: shape, assignment: assignment}
	}
	fmt.Printf("PAYABLE_SEGMENT_PROOFS segments=%d omitted_empty=%d slots=%d unique=%d reused=%d\n",
		segments+omitted, omitted, segments, len(cache.proofs), segments-len(cache.proofs))
	return result, nil
}

func provePayablePathGroups(groups [][]membership, depth int, keys releaseKeySource) ([]provenPaths, error) {
	assignments, err := assignPayablePathGroups(groups, depth, keys)
	if err != nil {
		return nil, err
	}
	result := make([]provenPaths, len(assignments))
	var cs constraint.ConstraintSystem
	var pk groth16.ProvingKey
	var vk groth16.VerifyingKey
	previousLabel := ""
	for i, group := range assignments {
		label := fmt.Sprintf("payable-path-group-d%d", depth)
		for _, path := range group.shape.Paths {
			label += fmt.Sprintf("-%d", len(path.Proofs))
		}
		if label != previousLabel {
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
			previousLabel = label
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
