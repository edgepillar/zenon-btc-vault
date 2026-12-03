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
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/math/uints"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
)

const segmentsPerPath = treeDepth / segmentDepth

type segmentProof = stdgroth16.Proof[sw_bls12377.G1Affine, sw_bls12377.G2Affine]
type segmentKey = stdgroth16.VerifyingKey[sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT]
type pathsProof = stdgroth16.Proof[sw_bw6761.G1Affine, sw_bw6761.G2Affine]
type pathsKey = stdgroth16.VerifyingKey[sw_bw6761.G1Affine, sw_bw6761.G2Affine, sw_bw6761.GTEl]

type pathDigests struct {
	path, leaf, root []uints.U8
}

func pathSetHash(s smtCircuit, paths [pathCount]pathDigests) []uints.U8 {
	return hashPathSet(s, pathSetDomain, paths[:])
}

func hashPathSet(s smtCircuit, domain string, paths []pathDigests) []uints.U8 {
	parts := [][]uints.U8{uints.NewU8Array([]byte(domain))}
	for _, path := range paths {
		parts = append(parts, path.path, path.leaf, path.root)
	}
	return s.sum(parts...)
}

type aggregatedPath struct {
	Path, Leaf, Root [32]frontend.Variable
	Intermediate     [segmentsPerPath - 1][2]frontend.Variable
	Proofs           [segmentsPerPath]segmentProof
}

type segmentPath struct {
	Path, Leaf, Root [32]frontend.Variable
	Intermediate     [][2]frontend.Variable
	Proofs           []segmentProof
}

type aggregateCircuit struct {
	Digest [2]frontend.Variable `gnark:",public"`
	Paths  [pathCount]aggregatedPath
	Key    segmentKey `gnark:"-"`
}

func (c *aggregateCircuit) Define(api frontend.API) error {
	s, err := newSMT(api)
	if err != nil {
		return err
	}
	paths := make([]segmentPath, len(c.Paths))
	for i, path := range c.Paths {
		paths[i] = segmentPath{Path: path.Path, Leaf: path.Leaf, Root: path.Root,
			Intermediate: path.Intermediate[:], Proofs: path.Proofs[:]}
	}
	digests, err := authenticateSegments(s, paths, c.Key, segmentDepth, false)
	if err != nil {
		return err
	}
	s.bind(hashPathSet(s, pathSetDomain, digests), c.Digest)
	return nil
}

func authenticateSegments(s smtCircuit, paths []segmentPath, key segmentKey, depth int, compactEmpty bool) ([]pathDigests, error) {
	if depth <= 0 || depth > 64 || treeDepth%depth != 0 {
		return nil, errors.New("invalid recursive state path segment depth")
	}
	api := s.api
	field, err := emulated.NewField[sw_bls12377.ScalarField](api)
	if err != nil {
		return nil, err
	}
	verifier, err := stdgroth16.NewVerifier[sw_bls12377.ScalarField, sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](api)
	if err != nil {
		return nil, err
	}
	scalar := func(v frontend.Variable, width int) emulated.Element[sw_bls12377.ScalarField] {
		return *field.FromBits(api.ToBinary(v, width)...)
	}
	digests := make([]pathDigests, len(paths))
	for i, p := range paths {
		omitted := treeDepth/depth - len(p.Proofs)
		if len(p.Proofs) == 0 || omitted < 0 || len(p.Intermediate) != len(p.Proofs)-1 || (!compactEmpty && omitted != 0) {
			return nil, errors.New("invalid recursive state path shape")
		}
		path, leaf, root := s.bytes(p.Path[:]), s.bytes(p.Leaf[:]), s.bytes(p.Root[:])
		digests[i] = pathDigests{path, leaf, root}
		var route []frontend.Variable
		for j := len(path) - 1; j >= 0; j-- {
			route = append(route, s.b.ToBits(path[j])...)
		}
		start, rootLimbs := s.limbs(leaf), s.limbs(root)
		if omitted > 0 {
			// An empty subtree starts from zero on any discarded route.
			// Omission is available only for paths with a bound zero leaf.
			api.AssertIsEqual(start[0], 0)
			api.AssertIsEqual(start[1], 0)
		}
		for j, proof := range p.Proofs {
			end := rootLimbs
			if j < len(p.Intermediate) {
				end = p.Intermediate[j]
			}
			startBit := (omitted + j) * depth
			bits := route[startBit : startBit+depth]
			if compactEmpty {
				// All-zero siblings map a zero leaf to a zero end on any route.
				// The shared proof uses route zero for that transition.
				empty := api.Mul(api.IsZero(start[0]), api.IsZero(start[1]), api.IsZero(end[0]), api.IsZero(end[1]))
				normalized := make([]frontend.Variable, depth)
				for i, bit := range bits {
					normalized[i] = api.Mul(api.Sub(1, empty), bit)
				}
				bits = normalized
			}
			witness := stdgroth16.Witness[sw_bls12377.ScalarField]{
				Public: []emulated.Element[sw_bls12377.ScalarField]{
					scalar(start[0], 128), scalar(start[1], 128),
					scalar(end[0], 128), scalar(end[1], 128),
					*field.FromBits(bits...),
				},
			}
			if err := verifier.AssertProof(key, proof, witness, stdgroth16.WithSubgroupCheck()); err != nil {
				return nil, err
			}
			start = end
		}
	}
	return digests, nil
}

func proveAndVerify(curve, outer ecc.ID, label string, cs constraint.ConstraintSystem,
	pk groth16.ProvingKey, vk groth16.VerifyingKey, assignment frontend.Circuit) (groth16.Proof, error) {
	field := curve.ScalarField()
	w, err := frontend.NewWitness(assignment, field)
	if err != nil {
		return nil, err
	}
	pub, err := w.Public()
	if err != nil {
		return nil, err
	}
	done := timer(label + "-prove")
	var p groth16.Proof
	if outer == ecc.UNKNOWN {
		p, err = groth16.Prove(cs, pk, w)
	} else {
		p, err = groth16.Prove(cs, pk, w, stdgroth16.GetNativeProverOptions(outer.ScalarField(), field))
	}
	done()
	if err != nil {
		return nil, err
	}
	done = timer(label + "-verify")
	if outer == ecc.UNKNOWN {
		err = groth16.Verify(p, vk, pub)
	} else {
		err = groth16.Verify(p, vk, pub, stdgroth16.GetNativeVerifierOptions(outer.ScalarField(), field))
	}
	done()
	return p, err
}

func pathAggregationShape(cs constraint.ConstraintSystem, vk groth16.VerifyingKey) (*aggregateCircuit, error) {
	key, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](vk)
	if err != nil {
		return nil, err
	}
	shape := &aggregateCircuit{Key: key}
	placeholder := stdgroth16.PlaceholderProof[sw_bls12377.G1Affine, sw_bls12377.G2Affine](cs)
	for i := range shape.Paths {
		for j := range shape.Paths[i].Proofs {
			shape.Paths[i].Proofs[j] = placeholder
		}
	}
	return shape, nil
}

func proveSegments(paths [pathCount]membership, keys releaseKeySource) (*aggregateCircuit, *aggregateCircuit, error) {
	cs, err := compilePath(ecc.BLS12_377, "release-segment", &pathSegmentCircuit{})
	if err != nil {
		return nil, nil, err
	}
	pk, vk, err := keys("release-segment", cs)
	if err != nil {
		return nil, nil, err
	}
	shape, err := pathAggregationShape(cs, vk)
	if err != nil {
		return nil, nil, err
	}
	assignment := &aggregateCircuit{Digest: digestLimbs(pathsInstance(paths))}
	for i, m := range paths {
		group := &assignment.Paths[i]
		assignBytes(group.Path[:], m.path[:])
		assignBytes(group.Leaf[:], m.nodes[0][:])
		assignBytes(group.Root[:], m.nodes[treeDepth][:])
		for j := range group.Proofs {
			start := j * segmentDepth
			a := m.segment(start)
			proof, err := proveAndVerify(ecc.BLS12_377, ecc.BW6_761, fmt.Sprintf("path-%d-segment-%02d", i, j),
				cs, pk, vk, a)
			if err != nil {
				return nil, nil, err
			}
			group.Proofs[j], err = stdgroth16.ValueOfProof[sw_bls12377.G1Affine, sw_bls12377.G2Affine](proof)
			if err != nil {
				return nil, nil, err
			}
			if j < len(group.Intermediate) {
				group.Intermediate[j] = a.End
			}
		}
	}
	fmt.Printf("RELEASE_PROOF_SEGMENTS paths=%d depth=%d proofs=%d\n", pathCount, treeDepth, pathCount*segmentsPerPath)
	return shape, assignment, nil
}

type provenPaths struct {
	proof       pathsProof
	placeholder pathsProof
	key         pathsKey
}

func provePaths(paths [pathCount]membership, keys releaseKeySource) (provenPaths, error) {
	shape, assignment, err := proveSegments(paths, keys)
	if err != nil {
		return provenPaths{}, err
	}
	debug.FreeOSMemory()
	cs, err := compilePath(ecc.BW6_761, "release-paths", shape)
	if err != nil {
		return provenPaths{}, err
	}
	pk, vk, err := keys("release-paths", cs)
	if err != nil {
		return provenPaths{}, err
	}
	proof, err := proveAndVerify(ecc.BW6_761, ecc.BN254, "release-paths", cs, pk, vk, assignment)
	if err != nil {
		return provenPaths{}, err
	}
	material, err := pathVerifierMaterial(cs, vk)
	if err != nil {
		return provenPaths{}, err
	}
	witness, err := stdgroth16.ValueOfProof[sw_bw6761.G1Affine, sw_bw6761.G2Affine](proof)
	material.proof = witness
	return material, err
}

func pathVerifierMaterial(cs constraint.ConstraintSystem, vk groth16.VerifyingKey) (provenPaths, error) {
	key, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bw6761.G1Affine, sw_bw6761.G2Affine, sw_bw6761.GTEl](vk)
	if err != nil {
		return provenPaths{}, err
	}
	return provenPaths{key: key, placeholder: stdgroth16.PlaceholderProof[sw_bw6761.G1Affine, sw_bw6761.G2Affine](cs)}, nil
}
