package main

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/uints"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bitsha3"
)

const segmentDepth = 16

type smtCircuit struct {
	api frontend.API
	b   *uints.Bytes
	u   *uints.BinaryField[uints.U64]
}

func newSMT(api frontend.API) (smtCircuit, error) {
	b, err := uints.NewBytes(api)
	if err != nil {
		return smtCircuit{}, err
	}
	u, err := uints.New[uints.U64](api)
	return smtCircuit{api, b, u}, err
}

func (s smtCircuit) bytes(values []frontend.Variable) []uints.U8 {
	return bitsha3.Bytes(s.api, s.b, values)
}

func (s smtCircuit) sum(parts ...[]uints.U8) []uints.U8 {
	return bitsha3.Sum256(s.api, s.b, s.u, parts...)
}

func (s smtCircuit) unsigned(value []uints.U8) frontend.Variable {
	var n frontend.Variable = 0
	for _, b := range value {
		n = s.api.Add(s.api.Mul(n, 256), s.b.Value(b))
	}
	return n
}

func (s smtCircuit) limbs(value []uints.U8) [2]frontend.Variable {
	return [2]frontend.Variable{s.unsigned(value[:16]), s.unsigned(value[16:])}
}

func (s smtCircuit) bind(value []uints.U8, expected [2]frontend.Variable) {
	got := s.limbs(value)
	for half := range got {
		s.api.AssertIsEqual(got[half], expected[half])
	}
}

func (s smtCircuit) selectedByte(choice, whenTrue, whenFalse frontend.Variable) uints.U8 {
	return s.b.FromBits(s.api.ToBinary(s.api.Select(choice, whenTrue, whenFalse), 8)...)
}

func (s smtCircuit) ascend(node []uints.U8, siblings [][32]frontend.Variable, route []frontend.Variable) []uints.U8 {
	for i, raw := range siblings {
		sibling := s.bytes(raw[:])
		left, right := make([]uints.U8, 32), make([]uints.U8, 32)
		var sum frontend.Variable = 0
		for j := range left {
			a, b := s.b.Value(node[j]), s.b.Value(sibling[j])
			left[j] = s.selectedByte(route[i], b, a)
			right[j] = s.selectedByte(route[i], a, b)
			sum = s.api.Add(sum, a, b)
		}
		empty := s.api.IsZero(sum)
		node = s.sum(left, right)
		for j := range node {
			node[j] = s.selectedByte(empty, 0, s.b.Value(node[j]))
		}
	}
	return node
}

type pathSegmentCircuit struct {
	Start      [2]frontend.Variable `gnark:",public"`
	End        [2]frontend.Variable `gnark:",public"`
	Route      frontend.Variable    `gnark:",public"`
	StartBytes [32]frontend.Variable
	Siblings   [segmentDepth][32]frontend.Variable
}

func (c *pathSegmentCircuit) Define(api frontend.API) error {
	return constrainPathSegment(api, c.Start, c.End, c.Route, c.StartBytes[:], c.Siblings[:])
}

func constrainPathSegment(api frontend.API, startLimbs, endLimbs [2]frontend.Variable, route frontend.Variable,
	startBytes []frontend.Variable, siblings [][32]frontend.Variable) error {
	s, err := newSMT(api)
	if err != nil {
		return err
	}
	start := s.bytes(startBytes)
	s.bind(start, startLimbs)
	end := s.ascend(start, siblings, api.ToBinary(route, len(siblings)))
	s.bind(end, endLimbs)
	return nil
}

type leafCircuit struct {
	Path      [2]frontend.Variable `gnark:",public"`
	Leaf      [2]frontend.Variable `gnark:",public"`
	PathBytes [32]frontend.Variable
	Value     [batchEntrySize]frontend.Variable
}

func (c *leafCircuit) Define(api frontend.API) error {
	s, err := newSMT(api)
	if err != nil {
		return err
	}
	path := s.bytes(c.PathBytes[:])
	s.bind(path, c.Path)
	s.bind(s.sum(path, s.bytes(c.Value[:])), c.Leaf)
	return nil
}

type fullPathCircuit struct {
	Root      [2]frontend.Variable `gnark:",public"`
	Path      [2]frontend.Variable `gnark:",public"`
	PathBytes [32]frontend.Variable
	Value     [batchEntrySize]frontend.Variable
	Siblings  [treeDepth][32]frontend.Variable
}

func (c *fullPathCircuit) Define(api frontend.API) error {
	s, err := newSMT(api)
	if err != nil {
		return err
	}
	path := s.bytes(c.PathBytes[:])
	s.bind(path, c.Path)
	route := append(api.ToBinary(c.Path[1], 128), api.ToBinary(c.Path[0], 128)...)
	leaf := s.sum(path, s.bytes(c.Value[:]))
	s.bind(s.ascend(leaf, c.Siblings[:], route), c.Root)
	return nil
}

func digestLimbs(value digest) [2]frontend.Variable {
	return [2]frontend.Variable{new(big.Int).SetBytes(value[:16]), new(big.Int).SetBytes(value[16:])}
}

func assignBytes(dst []frontend.Variable, raw []byte) {
	for i, value := range raw {
		dst[i] = value
	}
}

func (m membership) segment(start int) *pathSegmentCircuit {
	c := &pathSegmentCircuit{
		Start: digestLimbs(m.nodes[start]),
		End:   digestLimbs(m.nodes[start+segmentDepth]),
	}
	c.Route = m.assignSegmentRoute(start, c.StartBytes[:], c.Siblings[:])
	return c
}

func (m membership) assignSegmentRoute(start int, startBytes []frontend.Variable, siblings [][32]frontend.Variable) uint64 {
	assignBytes(startBytes, m.nodes[start][:])
	var route uint64
	for i := range siblings {
		assignBytes(siblings[i][:], m.siblings[start+i][:])
		route |= uint64(direction(m.path, start+i)) << i
	}
	return route
}
