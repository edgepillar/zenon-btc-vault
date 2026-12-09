package phaseaqccost

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	sw "github.com/consensys/gnark/std/algebra/emulated/sw_bls12381"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
	"github.com/consensys/gnark/std/math/cmp"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/math/uints"
)

// A checkpoint member carries its key limbs and the 128-bit halves of its
// weight. The epoch proof checked both before exposing the commitment.
type checkpointMember struct {
	Key    sw.G1Affine
	Weight [2]frontend.Variable
}

// The verifier supplies the commitment exposed by a verified epoch proof for
// the same chain and epoch. The circuit takes the chain from the signed
// header, so a commitment for another chain or epoch fails to recompute.
type checkpointQuorumCircuit struct {
	Header     headerBinding
	Epoch      [8]uints.U8         `gnark:",public"`
	Commitment frontend.Variable   `gnark:",public"`
	Signers    []frontend.Variable `gnark:",public"`
	Members    []checkpointMember
}

func newCheckpointQuorum(size int) checkpointQuorumCircuit {
	return checkpointQuorumCircuit{
		Signers: make([]frontend.Variable, size),
		Members: make([]checkpointMember, size),
	}
}

func (c *checkpointQuorumCircuit) Define(api frontend.API) error {
	size := len(c.Members)
	if size == 0 || size > maximumCommitteeSize || size != len(c.Signers) {
		return fmt.Errorf("unexpected checkpoint committee size %d", size)
	}
	curve, err := sw_emulated.New[sw.BaseField, sw.ScalarField](api, sw_emulated.GetBLS12381Params())
	if err != nil {
		return err
	}
	bytes, err := uints.NewBytes(api)
	if err != nil {
		return err
	}
	chain := c.Header.Preimage[momentumChainOffset:momentumPreviousOffset]
	commitment, err := newRosterCommitment(api, bytes, chain, c.Epoch[:], size)
	if err != nil {
		return err
	}
	identity := sw.NewG1Affine(bls.G1Affine{})
	aggregate := &identity
	total, selected := stakeHalves{0, 0}, stakeHalves{0, 0}
	for i := range c.Members {
		member := &c.Members[i]
		bit := c.Signers[i]
		api.AssertIsBoolean(bit)
		if err := commitment.writeMember(&member.Key, member.Weight); err != nil {
			return err
		}
		for j := range member.Weight {
			total[j] = api.Add(total[j], member.Weight[j])
			selected[j] = api.Add(selected[j], api.Mul(bit, member.Weight[j]))
		}
		aggregate = curve.Select(bit, curve.AddUnified(aggregate, &member.Key), aggregate)
	}
	api.AssertIsEqual(commitment.hasher.Sum(), c.Commitment)
	api.AssertIsEqual(cmp.IsLessBinary(api, scaledStakeBits(api, total, 2, size), scaledStakeBits(api, selected, 3, size)), 1)
	return c.Header.assertSigned(api, aggregate)
}

func (r nativeRoster) checkpointMember(i int) checkpointMember {
	low := new(big.Int).And(r.weights[i], new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1)))
	return checkpointMember{
		Key:    sw.NewG1Affine(r.keys[i]),
		Weight: [2]frontend.Variable{low, new(big.Int).Rsh(r.weights[i], 128)},
	}
}

func checkpointWitness(t *testing.T, members []nativeCommitteeMember, preimage [momentumPreimageBytes]byte) checkpointQuorumCircuit {
	t.Helper()
	roster := committeeRoster(members, preimage)
	witness := newCheckpointQuorum(len(members))
	copy(witness.Epoch[:], uints.NewU8Array(roster.epoch[:]))
	witness.Commitment = roster.commitment()
	for i, member := range members {
		witness.Signers[i] = signerBit(member)
		witness.Members[i] = roster.checkpointMember(i)
	}
	witness.Header = signedFixtureHeader(t, members, preimage)
	return witness
}

// carriedLimbKey moves one unit from the second limb of the x coordinate
// into the first. The integer and the packed digest block are unchanged,
// while the first limb exceeds 64 bits.
func carriedLimbKey(t *testing.T, key bls.G1Affine) sw.G1Affine {
	t.Helper()
	value := key.X.BigInt(new(big.Int))
	limbs := make([]frontend.Variable, coordinateLimbs)
	mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), limbBits), big.NewInt(1))
	for i := range limbs {
		limbs[i] = new(big.Int).And(new(big.Int).Rsh(value, uint(i*limbBits)), mask)
	}
	if limbs[1].(*big.Int).Sign() == 0 {
		t.Fatal("the fixture key needs a nonzero second limb")
	}
	limbs[0] = new(big.Int).Add(limbs[0].(*big.Int), new(big.Int).Lsh(big.NewInt(1), limbBits))
	limbs[1] = new(big.Int).Sub(limbs[1].(*big.Int), big.NewInt(1))
	carried := sw.NewG1Affine(key)
	carried.X = emulated.Element[sw.BaseField]{Limbs: limbs}
	return carried
}

func TestPhaseACheckpointQuorumCost(t *testing.T) {
	preimage := fixtureMomentumPreimage()
	valid := checkpointWitness(t, fixtureCommitteeMembers(0b00010111, 0), preimage)
	otherRoster := checkpointWitness(t, fixtureCommitteeMembers(0b00010111, 1), preimage)
	belowQuorum := checkpointWitness(t, fixtureCommitteeMembers(0b00000111, 0), preimage)
	epochProof := committeeRoster(fixtureCommitteeMembers(0, 0), preimage).epochWitness()
	if valid.Commitment.(*big.Int).Cmp(epochProof.Commitment.(*big.Int)) != 0 {
		t.Fatal("the checkpoint witness must use the commitment exposed by the epoch witness")
	}

	otherCommitment := valid
	otherCommitment.Commitment = otherRoster.Commitment
	changedWeight := otherRoster
	changedWeight.Commitment = valid.Commitment
	changedEpoch := valid
	changedEpoch.Epoch[7] = uints.NewU8(fixtureEpoch + 1)
	changedKeys := valid
	changedKeys.Members = slices.Clone(valid.Members)
	// Both keys are unsigned. Their exchange leaves the signature and
	// selected weight intact, while changing the committed ordering.
	changedKeys.Members[5].Key, changedKeys.Members[6].Key = changedKeys.Members[6].Key, changedKeys.Members[5].Key
	otherChain := preimage
	binary.BigEndian.PutUint64(otherChain[momentumChainOffset:], binary.BigEndian.Uint64(preimage[momentumChainOffset:])+1)
	otherChainHeader := checkpointWitness(t, fixtureCommitteeMembers(0b00010111, 0), otherChain)
	otherChainHeader.Commitment = valid.Commitment
	carriedLimb := valid
	carriedLimb.Members = slices.Clone(valid.Members)
	carriedLimb.Members[0].Key = carriedLimbKey(t, committeeRoster(fixtureCommitteeMembers(0, 0), preimage).keys[0])

	start := time.Now()
	field := ecc.BN254.ScalarField()
	profile := newCheckpointQuorum(len(fixtureCommittee))
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, &profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_CHECKPOINT_COMPILE constraints=%d duration=%s", circuit.GetNbConstraints(), time.Since(start))
	for _, tc := range []struct {
		name       string
		assignment checkpointQuorumCircuit
		want       bool
	}{
		{"weighted_quorum_under_epoch_commitment", valid, true},
		{"distinct_roster_under_its_commitment", otherRoster, true},
		{"commitment_of_another_roster", otherCommitment, false},
		{"valid_signature_at_exactly_two_thirds", belowQuorum, false},
		{"changed_weight_under_original_commitment", changedWeight, false},
		{"changed_epoch_under_original_commitment", changedEpoch, false},
		{"reordered_unsigned_keys_under_original_commitment", changedKeys, false},
		{"signed_header_on_another_chain", otherChainHeader, false},
		{"carried_key_limb_under_original_commitment", carriedLimb, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			witness, err := frontend.NewWitness(&tc.assignment, field)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if err := circuit.IsSolved(witness); (err == nil) != tc.want {
				t.Fatalf("BN254 checkpoint quorum result %v, expected %v (error %v)", err == nil, tc.want, err)
			}
			t.Logf("PHASE_A_CHECKPOINT_SOLVE accepted=%t duration=%s", tc.want, time.Since(start))
		})
	}
}

func TestPhaseACheckpointQuorumScale(t *testing.T) {
	size := scaleCommitteeSize(t)
	preimage := fixtureMomentumPreimage()
	members := fullWidthCommittee(size)
	valid := checkpointWitness(t, members, preimage)
	members[size*2/3].signed = false
	insufficient := checkpointWitness(t, members, preimage)
	if valid.Commitment.(*big.Int).Cmp(insufficient.Commitment.(*big.Int)) != 0 {
		t.Fatal("changing the signer set must preserve the roster commitment")
	}

	field := ecc.BN254.ScalarField()
	profile := newCheckpointQuorum(size)
	start := time.Now()
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, &profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_CHECKPOINT_SCALE_COMPILE size=%d constraints=%d duration=%s", size, circuit.GetNbConstraints(), time.Since(start))
	for _, tc := range []struct {
		assignment *checkpointQuorumCircuit
		accept     bool
	}{{&valid, true}, {&insufficient, false}} {
		witness, err := frontend.NewWitness(tc.assignment, field)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := circuit.IsSolved(witness); (err == nil) != tc.accept {
			t.Fatalf("checkpoint quorum %d solve result %v, expected acceptance %t", size, err, tc.accept)
		}
		t.Logf("PHASE_A_CHECKPOINT_SCALE_SOLVE size=%d accepted=%t duration=%s", size, tc.accept, time.Since(start))
	}
}
