package phaseaqccost

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"math/bits"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	nativeposeidon2 "github.com/consensys/gnark-crypto/ecc/bn254/fr/poseidon2"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/hash/poseidon2"
	"github.com/consensys/gnark/std/math/uints"
	"github.com/consensys/gnark/std/permutation/keccakf"
)

// A segmented epoch proof divides the ordered roster among several circuits.
// Each segment applies the epoch circuit's member checks to a contiguous run
// of members. It continues the SHA3-256 sponge and the Poseidon2 roster
// commitment from the state the previous segment left. The state between two
// segments is public only as one Poseidon2 digest.
const (
	segmentBoundaryTag  = "zenon-btc-vault/phase-a-segment"
	epochSegmentMembers = 25
	keccakLanes         = 25
	sha3Rate            = 136
	sha3DomainByte      = 0x06
	rosterPrefixBytes   = len(committeeDomain) + 16
	rosterMemberBytes   = 96 + 32
)

// rosterSegment selects members [start, end) of a roster of total members.
// Every position has its own circuit and keys. A verifier checks each segment
// proof with the key of its position and requires each incoming boundary to
// equal the outgoing boundary of the previous segment.
type rosterSegment struct{ start, end, total int }

func rosterSegments(total, size int) []rosterSegment {
	var segments []rosterSegment
	for start := 0; start < total; start += size {
		segments = append(segments, rosterSegment{start, min(start+size, total), total})
	}
	return segments
}

func (s rosterSegment) first() bool { return s.start == 0 }
func (s rosterSegment) last() bool  { return s.end == s.total }

// spongeOffset is the number of input bytes XORed into the Keccak state
// since its last permutation, once the prefix and members have been written.
func spongeOffset(members int) int {
	return (rosterPrefixBytes + members*rosterMemberBytes) % sha3Rate
}

// The public inputs depend on the position. The first segment takes the chain
// and epoch, each later segment its incoming boundary, each earlier segment
// its outgoing boundary, and the last segment the SHA3-256 root and the
// Poseidon2 commitment that checkpoint proofs recompute. A segment covering
// the whole roster has the public inputs of the epoch circuit.
type epochSegmentCircuit struct {
	Chain      []uints.U8          `gnark:",public"`
	Epoch      []uints.U8          `gnark:",public"`
	Incoming   []frontend.Variable `gnark:",public"`
	Outgoing   []frontend.Variable `gnark:",public"`
	Root       []uints.U8          `gnark:",public"`
	Commitment []frontend.Variable `gnark:",public"`
	Carried    []carriedState
	Members    []committedMember
	segment    rosterSegment `gnark:"-"`
}

// carriedState opens an incoming boundary. The lanes hold the Keccak state
// with the bytes written since its last permutation already XORed in, as the
// sponge absorbs them. Roster is the Poseidon2 chaining state.
type carriedState struct {
	Lanes  [keccakLanes]frontend.Variable
	Roster frontend.Variable
}

func sized[T any](present bool, length int) []T {
	if !present {
		return nil
	}
	return make([]T, length)
}

func newEpochSegment(segment rosterSegment) epochSegmentCircuit {
	return epochSegmentCircuit{
		Chain:      sized[uints.U8](segment.first(), 8),
		Epoch:      sized[uints.U8](segment.first(), 8),
		Incoming:   sized[frontend.Variable](!segment.first(), 1),
		Outgoing:   sized[frontend.Variable](!segment.last(), 1),
		Root:       sized[uints.U8](segment.last(), 32),
		Commitment: sized[frontend.Variable](segment.last(), 1),
		Carried:    sized[carriedState](!segment.first(), 1),
		Members:    make([]committedMember, segment.end-segment.start),
		segment:    segment,
	}
}

func (c *epochSegmentCircuit) Define(api frontend.API) error {
	segment := c.segment
	if segment.start < 0 || segment.start >= segment.end || segment.end > segment.total ||
		segment.total > maximumCommitteeSize || len(c.Members) != segment.end-segment.start {
		return fmt.Errorf("unexpected roster segment %+v with %d members", segment, len(c.Members))
	}
	checks, err := newRosterChecks(api)
	if err != nil {
		return err
	}
	lanes, err := uints.New[uints.U64](api)
	if err != nil {
		return err
	}
	var sponge *keccakSponge
	var commitment *rosterCommitment
	if segment.first() {
		sponge = newKeccakSponge(lanes)
		sponge.write(uints.NewU8Array([]byte(committeeDomain)))
		sponge.write(c.Chain)
		sponge.write(c.Epoch)
		commitment, err = newRosterCommitment(api, checks.bytes, c.Chain, c.Epoch, segment.total)
	} else {
		carried := &c.Carried[0]
		incoming, digestErr := boundaryDigest(api, segment.start, carried.Lanes[:], carried.Roster)
		if digestErr != nil {
			return digestErr
		}
		api.AssertIsEqual(incoming, c.Incoming[0])
		sponge = resumeKeccakSponge(lanes, carried.Lanes, spongeOffset(segment.start))
		commitment, err = resumeRosterCommitment(api, carried.Roster)
	}
	if err != nil {
		return err
	}
	for i := range c.Members {
		if err := checks.member(&c.Members[i], sponge.write, commitment); err != nil {
			return err
		}
	}
	if !segment.last() {
		outgoing, err := boundaryDigest(api, segment.end, sponge.values(), commitment.hasher.Sum())
		if err != nil {
			return err
		}
		api.AssertIsEqual(outgoing, c.Outgoing[0])
		return nil
	}
	for i, digestByte := range sponge.sum() {
		checks.bytes.AssertIsEqual(c.Root[i], digestByte)
	}
	api.AssertIsEqual(commitment.hasher.Sum(), c.Commitment[0])
	return nil
}

// boundaryDigest hashes a tag, the number of members absorbed, the 25 Keccak
// lanes and the Poseidon2 chaining state. The member count also fixes the
// number of buffered bytes, so the digest describes the whole sponge state.
func boundaryDigest(api frontend.API, members int, lanes []frontend.Variable, roster frontend.Variable) (frontend.Variable, error) {
	hasher, err := poseidon2.New(api)
	if err != nil {
		return nil, err
	}
	hasher.Write(new(big.Int).SetBytes([]byte(segmentBoundaryTag)), members)
	hasher.Write(lanes...)
	hasher.Write(roster)
	return hasher.Sum(), nil
}

// keccakSponge absorbs SHA3-256 input byte by byte. It XORs each byte into
// the state at the current offset and permutes after a full block, which is
// the absorption order of the epoch circuit's hasher.
type keccakSponge struct {
	lanes  *uints.BinaryField[uints.U64]
	state  [keccakLanes]uints.U64
	offset int
}

func newKeccakSponge(lanes *uints.BinaryField[uints.U64]) *keccakSponge {
	sponge := &keccakSponge{lanes: lanes}
	for i := range sponge.state {
		sponge.state[i] = uints.NewU64(0)
	}
	return sponge
}

// resumeKeccakSponge decomposes each carried lane into range-checked bytes,
// which requires the lane to be below 2^64.
func resumeKeccakSponge(lanes *uints.BinaryField[uints.U64], carried [keccakLanes]frontend.Variable, offset int) *keccakSponge {
	sponge := &keccakSponge{lanes: lanes, offset: offset}
	for i, lane := range carried {
		sponge.state[i] = lanes.ValueOf(lane)
	}
	return sponge
}

func (s *keccakSponge) xor(position int, value uints.U8) {
	lane := &s.state[position/8]
	lane[position%8] = s.lanes.Bytes.Xor(lane[position%8], value)
}

func (s *keccakSponge) write(data []uints.U8) {
	for _, value := range data {
		s.xor(s.offset, value)
		if s.offset++; s.offset == sha3Rate {
			s.state = keccakf.Permute(s.lanes, s.state)
			s.offset = 0
		}
	}
}

func (s *keccakSponge) values() []frontend.Variable {
	values := make([]frontend.Variable, keccakLanes)
	for i, lane := range s.state {
		values[i] = s.lanes.ToValue(lane)
	}
	return values
}

// sum applies the SHA3 padding to the final block, permutes and returns the
// first 32 bytes. It ends the absorption.
func (s *keccakSponge) sum() []uints.U8 {
	s.xor(s.offset, uints.NewU8(sha3DomainByte))
	s.xor(sha3Rate-1, uints.NewU8(0x80))
	s.state = keccakf.Permute(s.lanes, s.state)
	digest := make([]uints.U8, 0, 32)
	for _, lane := range s.state[:4] {
		digest = append(digest, lane[:]...)
	}
	return digest
}

// nativeSponge computes the same sponge outside the circuit. Its final digest
// is compared with the standard library's SHA3-256 root.
type nativeSponge struct {
	lanes  [keccakLanes]uint64
	offset int
}

func (s *nativeSponge) write(data []byte) {
	for _, value := range data {
		s.lanes[s.offset/8] ^= uint64(value) << (8 * (s.offset % 8))
		if s.offset++; s.offset == sha3Rate {
			keccakF1600(&s.lanes)
			s.offset = 0
		}
	}
}

func (s nativeSponge) sum() [32]byte {
	s.lanes[s.offset/8] ^= uint64(sha3DomainByte) << (8 * (s.offset % 8))
	s.lanes[(sha3Rate-1)/8] ^= uint64(0x80) << (8 * ((sha3Rate - 1) % 8))
	keccakF1600(&s.lanes)
	var digest [32]byte
	for i := range 4 {
		binary.LittleEndian.PutUint64(digest[8*i:], s.lanes[i])
	}
	return digest
}

var keccakRoundConstants = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
	0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
	0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

// keccakRotations is indexed by x + 5y.
var keccakRotations = [keccakLanes]int{
	0, 1, 62, 28, 27,
	36, 44, 6, 55, 20,
	3, 10, 43, 25, 39,
	41, 45, 15, 21, 8,
	18, 2, 61, 56, 14,
}

func keccakF1600(a *[keccakLanes]uint64) {
	for _, roundConstant := range keccakRoundConstants {
		var column [5]uint64
		for x := range 5 {
			column[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20]
		}
		for x := range 5 {
			d := column[(x+4)%5] ^ bits.RotateLeft64(column[(x+1)%5], 1)
			for y := 0; y < keccakLanes; y += 5 {
				a[x+y] ^= d
			}
		}
		var b [keccakLanes]uint64
		for x := range 5 {
			for y := range 5 {
				b[y+5*((2*x+3*y)%5)] = bits.RotateLeft64(a[x+5*y], keccakRotations[x+5*y])
			}
		}
		for y := 0; y < keccakLanes; y += 5 {
			for x := range 5 {
				a[x+y] = b[x+y] ^ (^b[(x+1)%5+y] & b[(x+2)%5+y])
			}
		}
		a[0] ^= roundConstant
	}
}

// nativeBoundary is the state between two segments.
type nativeBoundary struct {
	members int
	lanes   [keccakLanes]uint64
	roster  fr.Element
}

func (b nativeBoundary) digest() *big.Int {
	return carriedDigest(b.members, b.carried())
}

func (b nativeBoundary) carried() carriedState {
	var carried carriedState
	for i, lane := range b.lanes {
		carried.Lanes[i] = new(big.Int).SetUint64(lane)
	}
	carried.Roster = b.roster.BigInt(new(big.Int))
	return carried
}

// segmentChain runs the sponge and the commitment across the roster. It
// records their state after every segment but the last, and returns the final
// SHA3-256 digest and Poseidon2 commitment.
func (r nativeRoster) segmentChain(segments []rosterSegment) ([]nativeBoundary, [32]byte, *big.Int) {
	var sponge nativeSponge
	sponge.write(r.prefixBytes())
	hasher := nativeposeidon2.NewHasher()
	writeElements(hasher, r.prefixElements()...)
	var boundaries []nativeBoundary
	for _, segment := range segments {
		for i := segment.start; i < segment.end; i++ {
			sponge.write(r.memberBytes(i))
			writeElements(hasher, r.memberElements(i)...)
		}
		if !segment.last() {
			boundaries = append(boundaries, nativeBoundary{members: segment.end, lanes: sponge.lanes, roster: hasher.SumDigest()})
		}
	}
	commitment := hasher.SumDigest()
	return boundaries, sponge.sum(), commitment.BigInt(new(big.Int))
}

// segmentWitness assigns one segment. Incoming opens the boundary before it,
// outgoing is the boundary after it, and the last segment claims the root and
// commitment.
func (r nativeRoster) segmentWitness(segment rosterSegment, incoming, outgoing *nativeBoundary, root [32]byte, commitment *big.Int) epochSegmentCircuit {
	witness := newEpochSegment(segment)
	if segment.first() {
		copy(witness.Chain, uints.NewU8Array(r.chain[:]))
		copy(witness.Epoch, uints.NewU8Array(r.epoch[:]))
	} else {
		witness.Incoming[0] = incoming.digest()
		witness.Carried[0] = incoming.carried()
	}
	if segment.last() {
		copy(witness.Root, uints.NewU8Array(root[:]))
		witness.Commitment[0] = commitment
	} else {
		witness.Outgoing[0] = outgoing.digest()
	}
	for i := range witness.Members {
		witness.Members[i] = r.committedMember(segment.start + i)
	}
	return witness
}

func (r nativeRoster) segmentWitnesses(segments []rosterSegment) []epochSegmentCircuit {
	boundaries, root, commitment := r.segmentChain(segments)
	witnesses := make([]epochSegmentCircuit, len(segments))
	for j, segment := range segments {
		var incoming, outgoing *nativeBoundary
		if j > 0 {
			incoming = &boundaries[j-1]
		}
		if j < len(boundaries) {
			outgoing = &boundaries[j]
		}
		witnesses[j] = r.segmentWitness(segment, incoming, outgoing, root, commitment)
	}
	return witnesses
}

func (c epochSegmentCircuit) clone() epochSegmentCircuit {
	c.Chain = slices.Clone(c.Chain)
	c.Epoch = slices.Clone(c.Epoch)
	c.Incoming = slices.Clone(c.Incoming)
	c.Outgoing = slices.Clone(c.Outgoing)
	c.Root = slices.Clone(c.Root)
	c.Commitment = slices.Clone(c.Commitment)
	c.Carried = slices.Clone(c.Carried)
	c.Members = slices.Clone(c.Members)
	return c
}

// withCarried replaces the incoming state and, unless keepDigest is set, the
// public incoming digest with the digest of the replacement.
func (c epochSegmentCircuit) withCarried(boundary nativeBoundary, keepDigest bool) epochSegmentCircuit {
	changed := c.clone()
	changed.Carried[0] = boundary.carried()
	if !keepDigest {
		changed.Incoming[0] = boundary.digest()
	}
	return changed
}

// assertSegmentChain requires the chained segments to reach the epoch
// circuit's SHA3-256 root and Poseidon2 commitment, and each outgoing
// boundary to be the next segment's incoming boundary.
func assertSegmentChain(t *testing.T, roster nativeRoster, segments []rosterSegment, witnesses []epochSegmentCircuit) {
	t.Helper()
	boundaries, root, commitment := roster.segmentChain(segments)
	if root != roster.root() {
		t.Fatal("the chained sponge must reach the SHA3-256 root")
	}
	if commitment.Cmp(roster.commitment()) != 0 {
		t.Fatal("the chained Poseidon2 state must reach the roster commitment")
	}
	for j, boundary := range boundaries {
		var sponge nativeSponge
		sponge.write(roster.prefixBytes())
		for i := range boundary.members {
			sponge.write(roster.memberBytes(i))
		}
		if sponge.offset != spongeOffset(boundary.members) {
			t.Fatalf("boundary %d has offset %d", j, sponge.offset)
		}
		if witnesses[j].Outgoing[0].(*big.Int).Cmp(witnesses[j+1].Incoming[0].(*big.Int)) != 0 {
			t.Fatalf("segment %d does not continue from segment %d", j+1, j)
		}
	}
	last := witnesses[len(witnesses)-1]
	epoch := roster.epochWitness()
	for i := range last.Root {
		if last.Root[i].Val != epoch.Root[i].Val {
			t.Fatal("the last segment must claim the epoch circuit's root")
		}
	}
	if last.Commitment[0].(*big.Int).Cmp(epoch.Commitment.(*big.Int)) != 0 {
		t.Fatal("the last segment must claim the epoch circuit's commitment")
	}
}

func compileSegment(t *testing.T, segment rosterSegment) constraint.ConstraintSystem {
	t.Helper()
	profile := newEpochSegment(segment)
	circuit, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &profile)
	if err != nil {
		t.Fatal(err)
	}
	return circuit
}

func solveSegment(t *testing.T, circuit constraint.ConstraintSystem, assignment *epochSegmentCircuit, options ...solver.Option) error {
	t.Helper()
	witness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	return circuit.IsSolved(witness, options...)
}

// truncatingByteHint replaces the byte decomposition hint of the uints
// package with one that keeps the low bytes of a wider input. The honest hint
// fails on such an input, so with this one the refusal must come from the
// constraint that recomposes the lane from its range-checked bytes.
func truncatingByteHint(t *testing.T) solver.Option {
	t.Helper()
	for _, hint := range uints.GetHints() {
		if strings.HasSuffix(solver.GetHintName(hint), ".toBytes") {
			return solver.OverrideHint(solver.GetHintID(hint), func(_ *big.Int, inputs, outputs []*big.Int) error {
				value := new(big.Int).Set(inputs[1])
				for i := range outputs {
					outputs[i].And(value, big.NewInt(0xff))
					value.Rsh(value, 8)
				}
				return nil
			})
		}
	}
	t.Fatal("the uints package has no byte decomposition hint")
	return nil
}

func TestPhaseAEpochSegmentCost(t *testing.T) {
	// Two members per segment divide the eight-member fixture into a first
	// segment, two middle segments with the same public inputs and a last one.
	const segmentMembers = 2
	preimage := fixtureMomentumPreimage()
	roster := committeeRoster(fixtureCommitteeMembers(0, 0), preimage)
	segments := rosterSegments(len(roster.keys), segmentMembers)
	if len(segments) != 4 {
		t.Fatalf("expected four segments, got %d", len(segments))
	}
	valid := roster.segmentWitnesses(segments)
	assertSegmentChain(t, roster, segments, valid)
	boundaries, _, _ := roster.segmentChain(segments)

	changedRoster := func(mutate func(*nativeRoster)) []epochSegmentCircuit {
		changed := roster.clone()
		mutate(&changed)
		return changed.segmentWitnesses(segments)
	}
	underOriginalRoot := func(witnesses []epochSegmentCircuit) epochSegmentCircuit {
		last := witnesses[3].clone()
		copy(last.Root, valid[3].Root)
		return last
	}
	underOriginalOutgoing := func(witness epochSegmentCircuit, position int) epochSegmentCircuit {
		changed := witness.clone()
		changed.Outgoing[0] = valid[position].Outgoing[0]
		return changed
	}

	reordered := changedRoster(func(r *nativeRoster) {
		for i := 2; i < 4; i++ {
			r.keys[i], r.keys[i+2] = r.keys[i+2], r.keys[i]
			r.weights[i], r.weights[i+2] = r.weights[i+2], r.weights[i]
		}
	})
	if reordered[3].Commitment[0].(*big.Int).Cmp(valid[3].Commitment[0].(*big.Int)) == 0 {
		t.Fatal("reordering two segments must change the roster commitment")
	}
	changedWeight := changedRoster(func(r *nativeRoster) { r.weights[3] = new(big.Int).Add(r.weights[3], big.NewInt(1)) })
	changedChain := valid[0].clone()
	changedChain.Chain[7] = uints.NewU8(roster.chain[7] + 1)

	forgedLanes := boundaries[1]
	forgedLanes.lanes[3] ^= 1
	forgedRoster := boundaries[1]
	forgedRoster.roster.SetOne()
	forgedFinalLanes := boundaries[2]
	forgedFinalLanes.lanes[0] ^= 1
	forgedFinalRoster := boundaries[2]
	forgedFinalRoster.roster.SetOne()
	// The carried lane exceeds 64 bits while its low 64 bits are unchanged.
	wideLane := valid[2].clone()
	wideLane.Carried[0].Lanes[5] = new(big.Int).Add(wideLane.Carried[0].Lanes[5].(*big.Int), new(big.Int).Lsh(big.NewInt(1), 64))
	wideLane.Incoming[0] = carriedDigest(boundaries[1].members, wideLane.Carried[0])
	forgedOutgoing := valid[1].clone()
	forgedOutgoing.Outgoing[0] = new(big.Int).Add(valid[1].Outgoing[0].(*big.Int), big.NewInt(1))
	options := map[string][]solver.Option{"carried_lane_above_64_bits_under_its_digest": {truncatingByteHint(t)}}

	circuits := make([]constraint.ConstraintSystem, len(segments))
	for j, segment := range segments {
		start := time.Now()
		circuits[j] = compileSegment(t, segment)
		t.Logf("PHASE_A_SEGMENT_COMPILE segment=%d members=%d constraints=%d duration=%s",
			j, segment.end-segment.start, circuits[j].GetNbConstraints(), time.Since(start))
	}
	for _, tc := range []struct {
		name       string
		position   int
		assignment epochSegmentCircuit
		want       bool
	}{
		{"first_segment", 0, valid[0], true},
		{"second_segment_continues_the_first", 1, valid[1], true},
		{"third_segment_continues_the_second", 2, valid[2], true},
		{"last_segment_reaches_the_epoch_root_and_commitment", 3, valid[3], true},
		{"reordered_segments_with_their_own_root", 3, reordered[3], true},
		{"third_segment_at_the_second_position", 1, valid[2], false},
		{"reordered_segments_under_original_root", 3, underOriginalRoot(reordered), false},
		{"changed_chain_under_original_outgoing", 0, changedChain, false},
		{"forged_sponge_state_under_original_incoming", 2, valid[2].withCarried(forgedLanes, true), false},
		{"forged_commitment_state_under_original_incoming", 2, valid[2].withCarried(forgedRoster, true), false},
		{"forged_sponge_state_under_its_digest", 3, valid[3].withCarried(forgedFinalLanes, false), false},
		{"forged_commitment_state_under_its_digest", 3, valid[3].withCarried(forgedFinalRoster, false), false},
		{"carried_lane_above_64_bits_under_its_digest", 2, wideLane, false},
		{"forged_outgoing_boundary", 1, forgedOutgoing, false},
		{"changed_member_under_original_outgoing", 1, underOriginalOutgoing(changedWeight[1], 1), false},
		{"changed_member_under_original_root", 3, underOriginalRoot(changedWeight), false},
		{"key_outside_g1_subgroup", 1, changedRoster(func(r *nativeRoster) { r.keys[3] = pointOutsideG1(t) })[1], false},
		{"identity_key", 1, changedRoster(func(r *nativeRoster) { r.keys[3] = bls.G1Affine{} })[1], false},
		{"zero_weight", 1, changedRoster(func(r *nativeRoster) { r.weights[3] = new(big.Int) })[1], false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			if err := solveSegment(t, circuits[tc.position], &tc.assignment, options[tc.name]...); (err == nil) != tc.want {
				t.Fatalf("segment %d result %v, expected %v (error %v)", tc.position, err == nil, tc.want, err)
			}
			t.Logf("PHASE_A_SEGMENT_SOLVE segment=%d accepted=%t duration=%s", tc.position, tc.want, time.Since(start))
		})
	}
}

// carriedDigest is the boundary digest of carried values, including values
// that a native boundary cannot hold.
func carriedDigest(members int, carried carriedState) *big.Int {
	hasher := nativeposeidon2.NewHasher()
	writeElements(hasher, new(big.Int).SetBytes([]byte(segmentBoundaryTag)), big.NewInt(int64(members)))
	for _, lane := range carried.Lanes {
		writeElements(hasher, lane.(*big.Int))
	}
	writeElements(hasher, carried.Roster.(*big.Int))
	digest := hasher.SumDigest()
	return digest.BigInt(new(big.Int))
}

// segmentPosition reads the measured segment of a scaled roster.
func segmentPosition(t *testing.T, count int) int {
	t.Helper()
	position, err := strconv.Atoi(os.Getenv("PHASE_A_SEGMENT"))
	if err != nil || position < 0 || position >= count {
		t.Fatalf("select one segment position below %d", count)
	}
	return position
}

func TestPhaseAEpochSegmentScale(t *testing.T) {
	size := scaleCommitteeSize(t)
	segments := rosterSegments(size, epochSegmentMembers)
	position := segmentPosition(t, len(segments))
	segment := segments[position]
	roster := committeeRoster(fullWidthCommittee(size), fixtureMomentumPreimage())
	valid := roster.segmentWitnesses(segments)
	assertSegmentChain(t, roster, segments, valid)
	changedRoster := roster.clone()
	changedRoster.weights[segment.end-1] = new(big.Int).Add(changedRoster.weights[segment.end-1], big.NewInt(1))
	changed := changedRoster.segmentWitnesses(segments)[position]
	if segment.last() {
		copy(changed.Root, valid[position].Root)
	} else {
		changed.Outgoing[0] = valid[position].Outgoing[0]
	}

	start := time.Now()
	circuit := compileSegment(t, segment)
	t.Logf("PHASE_A_SEGMENT_SCALE_COMPILE size=%d segment=%d members=%d constraints=%d duration=%s",
		size, position, segment.end-segment.start, circuit.GetNbConstraints(), time.Since(start))
	for _, tc := range []struct {
		assignment *epochSegmentCircuit
		accept     bool
	}{{&valid[position], true}, {&changed, false}} {
		start := time.Now()
		if err := solveSegment(t, circuit, tc.assignment); (err == nil) != tc.accept {
			t.Fatalf("segment %d of %d solve result %v, expected acceptance %t", position, size, err, tc.accept)
		}
		t.Logf("PHASE_A_SEGMENT_SCALE_SOLVE size=%d segment=%d accepted=%t duration=%s", size, position, tc.accept, time.Since(start))
	}
}
