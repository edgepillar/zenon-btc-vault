package phaseaqccost

import (
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	nativeposeidon2 "github.com/consensys/gnark-crypto/ecc/bn254/fr/poseidon2"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	sw "github.com/consensys/gnark/std/algebra/emulated/sw_bls12381"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
	gnarkhash "github.com/consensys/gnark/std/hash"
	"github.com/consensys/gnark/std/hash/poseidon2"
	circuitsha3 "github.com/consensys/gnark/std/hash/sha3"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/math/uints"
)

// The epoch proof checks the SHA3-256 fixture root and every key once. It
// exposes a Poseidon2 digest of the same chain, epoch and ordered roster,
// which each checkpoint proof of that epoch recomputes in BN254.
const rosterCommitmentTag = "zenon-btc-vault/phase-a-roster"

// Each base-field coordinate has six 64-bit limbs. The digest absorbs them
// in two blocks of three limbs: the low 192 bits and the high 189 bits.
const (
	coordinateLimbs = 6
	limbsPerBlock   = 3
	limbBits        = 64
)

const fixtureEpoch = 9

type epochRosterCircuit struct {
	Chain      [8]uints.U8       `gnark:",public"`
	Epoch      [8]uints.U8       `gnark:",public"`
	Root       [32]uints.U8      `gnark:",public"`
	Commitment frontend.Variable `gnark:",public"`
	Members    []committedMember
}

func newEpochRoster(size int) epochRosterCircuit {
	return epochRosterCircuit{Members: make([]committedMember, size)}
}

func (c *epochRosterCircuit) Define(api frontend.API) error {
	size := len(c.Members)
	if size == 0 || size > maximumCommitteeSize {
		return fmt.Errorf("unexpected epoch roster size %d", size)
	}
	checks, err := newRosterChecks(api)
	if err != nil {
		return err
	}
	hasher, err := circuitsha3.New256(api)
	if err != nil {
		return err
	}
	commitment, err := newRosterCommitment(api, checks.bytes, c.Chain[:], c.Epoch[:], size)
	if err != nil {
		return err
	}
	hasher.Write(uints.NewU8Array([]byte(committeeDomain)))
	hasher.Write(c.Chain[:])
	hasher.Write(c.Epoch[:])
	for i := range c.Members {
		if err := checks.member(&c.Members[i], hasher.Write, commitment); err != nil {
			return err
		}
	}
	for i, digestByte := range hasher.Sum() {
		checks.bytes.AssertIsEqual(c.Root[i], digestByte)
	}
	api.AssertIsEqual(commitment.hasher.Sum(), c.Commitment)
	return nil
}

// rosterChecks applies the per-member checks shared by the epoch circuit and
// its segments.
type rosterChecks struct {
	api   frontend.API
	curve *sw_emulated.Curve[sw.BaseField, sw.ScalarField]
	g1    *sw.G1
	bytes *uints.Bytes
}

func newRosterChecks(api frontend.API) (*rosterChecks, error) {
	curve, err := sw_emulated.New[sw.BaseField, sw.ScalarField](api, sw_emulated.GetBLS12381Params())
	if err != nil {
		return nil, err
	}
	g1, err := sw.NewG1(api)
	if err != nil {
		return nil, err
	}
	bytes, err := uints.NewBytes(api)
	if err != nil {
		return nil, err
	}
	return &rosterChecks{api: api, curve: curve, g1: g1, bytes: bytes}, nil
}

// member checks curve and subgroup membership of the key, rejects the
// infinity encoding and a zero weight, passes the 96 key bytes and 32 weight
// bytes to absorb and adds the member to the commitment.
func (r *rosterChecks) member(member *committedMember, absorb func([]uints.U8), commitment *rosterCommitment) error {
	r.g1.AssertIsOnG1(&member.Key)
	absorb(canonicalKeyBytes(r.api, r.curve, r.bytes, member.Key))
	absorb(member.Weight[:])
	weight := weightHalves(r.api, r.bytes, &member.Weight)
	r.api.AssertIsEqual(r.api.Mul(r.api.IsZero(weight[0]), r.api.IsZero(weight[1])), 0)
	return commitment.writeMember(&member.Key, weight)
}

// rosterCommitment hashes one BN254 scalar per block with Poseidon2 in
// Merkle-Damgard mode. The input length is fixed by the roster size, which
// is also absorbed after the tag, chain and epoch.
type rosterCommitment struct {
	api    frontend.API
	hasher gnarkhash.StateStorer
}

func newRosterCommitment(api frontend.API, bytes *uints.Bytes, chain, epoch []uints.U8, size int) (*rosterCommitment, error) {
	hasher, err := poseidon2.New(api)
	if err != nil {
		return nil, err
	}
	tag := new(big.Int).SetBytes([]byte(rosterCommitmentTag))
	hasher.Write(tag, bigEndianValue(api, bytes, chain), bigEndianValue(api, bytes, epoch), size)
	return &rosterCommitment{api: api, hasher: hasher}, nil
}

// resumeRosterCommitment continues the commitment from the chaining state
// after some members. It is the hasher state itself, since the Merkle-Damgard
// construction has no finalization step.
func resumeRosterCommitment(api frontend.API, state frontend.Variable) (*rosterCommitment, error) {
	hasher, err := poseidon2.New(api)
	if err != nil {
		return nil, err
	}
	if err := hasher.SetState([]frontend.Variable{state}); err != nil {
		return nil, err
	}
	return &rosterCommitment{api: api, hasher: hasher}, nil
}

func bigEndianValue(api frontend.API, bytes *uints.Bytes, encoded []uints.U8) frontend.Variable {
	var value frontend.Variable = 0
	for _, b := range encoded {
		value = api.Add(api.Mul(value, 256), bytes.Value(b))
	}
	return value
}

// The emulated field range-checks each limb of a witness coordinate on its
// first use, so a block of three limbs determines the limbs themselves.
func (r *rosterCommitment) writeMember(key *sw.G1Affine, weight stakeHalves) error {
	shift := new(big.Int).Lsh(big.NewInt(1), limbBits)
	for _, coordinate := range []*emulated.Element[sw.BaseField]{&key.X, &key.Y} {
		if len(coordinate.Limbs) != coordinateLimbs {
			return fmt.Errorf("unexpected coordinate with %d limbs", len(coordinate.Limbs))
		}
		for block := 0; block < coordinateLimbs; block += limbsPerBlock {
			var value frontend.Variable = 0
			for i := block + limbsPerBlock - 1; i >= block; i-- {
				value = r.api.Add(r.api.Mul(value, shift), coordinate.Limbs[i])
			}
			r.hasher.Write(value)
		}
	}
	r.hasher.Write(weight[0], weight[1])
	return nil
}

// nativeRoster holds the fixture roster outside the circuit. Its root is the
// SHA3-256 commitment used by the monolithic circuit.
type nativeRoster struct {
	chain, epoch [8]byte
	keys         []bls.G1Affine
	weights      []*big.Int
}

func committeeRoster(members []nativeCommitteeMember, preimage [momentumPreimageBytes]byte) nativeRoster {
	roster := nativeRoster{
		chain:   [8]byte(preimage[momentumChainOffset:momentumPreviousOffset]),
		keys:    make([]bls.G1Affine, len(members)),
		weights: make([]*big.Int, len(members)),
	}
	binary.BigEndian.PutUint64(roster.epoch[:], fixtureEpoch)
	_, _, generator, _ := bls.Generators()
	for i, member := range members {
		roster.keys[i].ScalarMultiplication(&generator, big.NewInt(member.secret))
		roster.weights[i] = member.weight
	}
	return roster
}

func (r nativeRoster) clone() nativeRoster {
	r.keys = slices.Clone(r.keys)
	r.weights = slices.Clone(r.weights)
	return r
}

// prefixBytes and memberBytes are the SHA3-256 input: the domain, chain and
// epoch, then the uncompressed key and big-endian weight of each member.
func (r nativeRoster) prefixBytes() []byte {
	return slices.Concat([]byte(committeeDomain), r.chain[:], r.epoch[:])
}

func (r nativeRoster) memberBytes(i int) []byte {
	encodedKey := r.keys[i].RawBytes()
	var encodedWeight [32]byte
	r.weights[i].FillBytes(encodedWeight[:])
	return slices.Concat(encodedKey[:], encodedWeight[:])
}

func (r nativeRoster) root() [32]byte {
	hasher := sha3.New256()
	hasher.Write(r.prefixBytes())
	for i := range r.keys {
		hasher.Write(r.memberBytes(i))
	}
	return [32]byte(hasher.Sum(nil))
}

// prefixElements and memberElements are the Poseidon2 commitment input.
func (r nativeRoster) prefixElements() []*big.Int {
	return []*big.Int{new(big.Int).SetBytes([]byte(rosterCommitmentTag)), new(big.Int).SetBytes(r.chain[:]),
		new(big.Int).SetBytes(r.epoch[:]), big.NewInt(int64(len(r.keys)))}
}

func (r nativeRoster) memberElements(i int) []*big.Int {
	blockBits := uint(limbsPerBlock * limbBits)
	blockMask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), blockBits), big.NewInt(1))
	halfMask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	var elements []*big.Int
	for _, coordinate := range []*fp.Element{&r.keys[i].X, &r.keys[i].Y} {
		value := coordinate.BigInt(new(big.Int))
		elements = append(elements, new(big.Int).And(value, blockMask), new(big.Int).Rsh(value, blockBits))
	}
	return append(elements, new(big.Int).And(r.weights[i], halfMask), new(big.Int).Rsh(r.weights[i], 128))
}

func writeElements(hasher *nativeposeidon2.Hasher, values ...*big.Int) {
	for _, value := range values {
		var element fr.Element
		element.SetBigInt(value)
		hasher.WriteElement(element)
	}
}

func (r nativeRoster) commitment() *big.Int {
	hasher := nativeposeidon2.NewHasher()
	writeElements(hasher, r.prefixElements()...)
	for i := range r.keys {
		writeElements(hasher, r.memberElements(i)...)
	}
	digest := hasher.SumDigest()
	return digest.BigInt(new(big.Int))
}

func (r nativeRoster) committedMember(i int) committedMember {
	member := committedMember{Key: sw.NewG1Affine(r.keys[i])}
	var encodedWeight [32]byte
	r.weights[i].FillBytes(encodedWeight[:])
	copy(member.Weight[:], uints.NewU8Array(encodedWeight[:]))
	return member
}

func (r nativeRoster) epochWitness() epochRosterCircuit {
	witness := newEpochRoster(len(r.keys))
	copy(witness.Chain[:], uints.NewU8Array(r.chain[:]))
	copy(witness.Epoch[:], uints.NewU8Array(r.epoch[:]))
	root := r.root()
	copy(witness.Root[:], uints.NewU8Array(root[:]))
	witness.Commitment = r.commitment()
	for i := range r.keys {
		witness.Members[i] = r.committedMember(i)
	}
	return witness
}

func fixtureCommitteeMembers(bitmap uint8, extraWeight int64) []nativeCommitteeMember {
	members := make([]nativeCommitteeMember, len(fixtureCommittee))
	for i, signer := range fixtureCommittee {
		weight := new(big.Int).Lsh(big.NewInt(int64(signer.weight)), 253)
		if i == 0 {
			weight.Add(weight, big.NewInt(extraWeight))
		}
		members[i] = nativeCommitteeMember{secret: signer.scalar, weight: weight, signed: (bitmap>>i)&1 == 1}
	}
	return members
}

// pointOutsideG1 returns the first curve point with a small x coordinate
// that lies outside the prime-order subgroup.
func pointOutsideG1(t *testing.T) bls.G1Affine {
	t.Helper()
	var four fp.Element
	four.SetUint64(4)
	for x := uint64(1); x < 1000; x++ {
		var point bls.G1Affine
		var right fp.Element
		point.X.SetUint64(x)
		right.Square(&point.X).Mul(&right, &point.X).Add(&right, &four)
		if point.Y.Sqrt(&right) != nil && point.IsOnCurve() && !point.IsInSubGroup() {
			return point
		}
	}
	t.Fatal("no small curve point outside G1")
	return bls.G1Affine{}
}

func TestPhaseAEpochRosterCost(t *testing.T) {
	preimage := fixtureMomentumPreimage()
	roster := committeeRoster(fixtureCommitteeMembers(0, 0), preimage)
	valid := roster.epochWitness()
	other := committeeRoster(fixtureCommitteeMembers(0, 1), preimage).epochWitness()
	if valid.Commitment.(*big.Int).Cmp(other.Commitment.(*big.Int)) == 0 {
		t.Fatal("distinct weights must change the roster commitment")
	}

	otherCommitment := valid
	otherCommitment.Commitment = other.Commitment
	changedWeight := other
	changedWeight.Root = valid.Root
	underOriginalRoot := func(mutate func(*nativeRoster)) epochRosterCircuit {
		changed := roster.clone()
		mutate(&changed)
		witness := changed.epochWitness()
		witness.Root = valid.Root
		return witness
	}
	withValidRoot := func(mutate func(*nativeRoster)) epochRosterCircuit {
		changed := roster.clone()
		mutate(&changed)
		return changed.epochWitness()
	}

	start := time.Now()
	field := ecc.BN254.ScalarField()
	profile := newEpochRoster(len(fixtureCommittee))
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, &profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_EPOCH_COMPILE constraints=%d duration=%s", circuit.GetNbConstraints(), time.Since(start))
	for _, tc := range []struct {
		name       string
		assignment epochRosterCircuit
		want       bool
	}{
		{"authenticated_roster", valid, true},
		{"distinct_roster_and_commitment", other, true},
		{"commitment_of_another_roster", otherCommitment, false},
		{"changed_weight_under_original_root", changedWeight, false},
		{"changed_epoch_under_original_root", underOriginalRoot(func(r *nativeRoster) { r.epoch[7]++ }), false},
		{"changed_chain_under_original_root", underOriginalRoot(func(r *nativeRoster) { r.chain[7]++ }), false},
		{"reordered_keys_under_original_root", underOriginalRoot(func(r *nativeRoster) {
			r.keys[5], r.keys[6] = r.keys[6], r.keys[5]
		}), false},
		{"key_outside_g1_subgroup", withValidRoot(func(r *nativeRoster) { r.keys[3] = pointOutsideG1(t) }), false},
		{"key_off_curve", withValidRoot(func(r *nativeRoster) {
			var one fp.Element
			one.SetOne()
			r.keys[3].Y.Add(&r.keys[3].Y, &one)
		}), false},
		{"identity_key", withValidRoot(func(r *nativeRoster) { r.keys[3] = bls.G1Affine{} }), false},
		{"zero_weight", withValidRoot(func(r *nativeRoster) { r.weights[3] = new(big.Int) }), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			witness, err := frontend.NewWitness(&tc.assignment, field)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if err := circuit.IsSolved(witness); (err == nil) != tc.want {
				t.Fatalf("BN254 epoch roster result %v, expected %v (error %v)", err == nil, tc.want, err)
			}
			t.Logf("PHASE_A_EPOCH_SOLVE accepted=%t duration=%s", tc.want, time.Since(start))
		})
	}
}

func TestPhaseAEpochRosterScale(t *testing.T) {
	size := scaleCommitteeSize(t)
	preimage := fixtureMomentumPreimage()
	roster := committeeRoster(fullWidthCommittee(size), preimage)
	valid := roster.epochWitness()
	changed := roster.clone()
	changed.weights[size-1] = new(big.Int).Add(changed.weights[size-1], big.NewInt(1))
	changedWeight := changed.epochWitness()
	changedWeight.Root = valid.Root

	field := ecc.BN254.ScalarField()
	profile := newEpochRoster(size)
	start := time.Now()
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, &profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_EPOCH_SCALE_COMPILE size=%d constraints=%d duration=%s", size, circuit.GetNbConstraints(), time.Since(start))
	for _, tc := range []struct {
		assignment *epochRosterCircuit
		accept     bool
	}{{&valid, true}, {&changedWeight, false}} {
		witness, err := frontend.NewWitness(tc.assignment, field)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := circuit.IsSolved(witness); (err == nil) != tc.accept {
			t.Fatalf("epoch roster %d solve result %v, expected acceptance %t", size, err, tc.accept)
		}
		t.Logf("PHASE_A_EPOCH_SCALE_SOLVE size=%d accepted=%t duration=%s", size, tc.accept, time.Since(start))
	}
}
