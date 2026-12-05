package phaseaqccost

import (
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/bits"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/algebra/algopts"
	sw "github.com/consensys/gnark/std/algebra/emulated/sw_bls12381"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
	circuitsha3 "github.com/consensys/gnark/std/hash/sha3"
	"github.com/consensys/gnark/std/math/cmp"
	"github.com/consensys/gnark/std/math/uints"
)

// This commitment is specific to the cost fixture. The public root is
// selected by the verifier for the given epoch and source chain.
const committeeDomain = "zenon-btc-vault/phase-a-committee-fixture\x00\x01"
const maximumCommitteeSize = 100

type committedMember struct {
	Key    sw.G1Affine
	Weight [32]uints.U8
}

type committedCommitteeCircuit struct {
	Header  headerBinding
	Epoch   [8]uints.U8         `gnark:",public"`
	Root    [32]uints.U8        `gnark:",public"`
	Signers []frontend.Variable `gnark:",public"`
	Members []committedMember
}

type stakeHalves [2]frontend.Variable

func newCommittedCommittee(size int) committedCommitteeCircuit {
	return committedCommitteeCircuit{
		Signers: make([]frontend.Variable, size),
		Members: make([]committedMember, size),
	}
}

// At most 3*N 128-bit limbs contribute to either scaled half and its carry.
// The bit bound keeps both halves below the BN254 field modulus.
func scaledStakeBits(api frontend.API, sum stakeHalves, scale, size int) []frontend.Variable {
	const halfBits = 128
	scaledHalfBits := halfBits + bits.Len(uint(3*size-1))
	low := api.ToBinary(api.Mul(sum[0], scale), scaledHalfBits)
	high := api.ToBinary(api.Add(api.Mul(sum[1], scale), api.FromBinary(low[halfBits:]...)), scaledHalfBits)
	return append(low[:halfBits:halfBits], high...)
}

func (c *committedCommitteeCircuit) Define(api frontend.API) error {
	size := len(c.Members)
	if size == 0 || size > maximumCommitteeSize || size != len(c.Signers) {
		return fmt.Errorf("unexpected committed committee size %d", size)
	}
	curve, err := sw_emulated.New[sw.BaseField, sw.ScalarField](api, sw_emulated.GetBLS12381Params())
	if err != nil {
		return err
	}
	g1, err := sw.NewG1(api)
	if err != nil {
		return err
	}
	bytes, err := uints.NewBytes(api)
	if err != nil {
		return err
	}
	hasher, err := circuitsha3.New256(api)
	if err != nil {
		return err
	}
	hasher.Write(uints.NewU8Array([]byte(committeeDomain)))
	hasher.Write(c.Header.Preimage[8:16])
	hasher.Write(c.Epoch[:])
	identity := sw.NewG1Affine(bls.G1Affine{})
	aggregate := &identity
	total, selected := stakeHalves{0, 0}, stakeHalves{0, 0}
	for i := range c.Members {
		member := &c.Members[i]
		bit := c.Signers[i]
		api.AssertIsBoolean(bit)
		g1.AssertIsOnG1(&member.Key)
		encodedKey := curve.MarshalG1(member.Key, algopts.WithCanonicalBitRepresentation())
		api.AssertIsEqual(encodedKey[1], 0) // Reject the infinity encoding.
		keyBytes := make([]uints.U8, len(encodedKey)/8)
		for j := range keyBytes {
			var value frontend.Variable = 0
			for _, keyBit := range encodedKey[j*8 : (j+1)*8] {
				value = api.Add(api.Mul(value, 2), keyBit)
			}
			keyBytes[j] = bytes.ValueOf(value)
		}
		hasher.Write(keyBytes)
		hasher.Write(member.Weight[:])
		weight := stakeHalves{0, 0}
		for j := 0; j < 16; j++ {
			weight[0] = api.Add(api.Mul(weight[0], 256), bytes.Value(member.Weight[16+j]))
			weight[1] = api.Add(api.Mul(weight[1], 256), bytes.Value(member.Weight[j]))
		}
		api.AssertIsEqual(api.Mul(api.IsZero(weight[0]), api.IsZero(weight[1])), 0)
		for j := range weight {
			total[j] = api.Add(total[j], weight[j])
			selected[j] = api.Add(selected[j], api.Mul(bit, weight[j]))
		}
		aggregate = curve.Select(bit, curve.AddUnified(aggregate, &member.Key), aggregate)
	}
	for i, digestByte := range hasher.Sum() {
		bytes.AssertIsEqual(c.Root[i], digestByte)
	}
	api.AssertIsEqual(cmp.IsLessBinary(api, scaledStakeBits(api, total, 2, size), scaledStakeBits(api, selected, 3, size)), 1)
	return c.Header.assertSigned(api, aggregate)
}

type nativeCommitteeMember struct {
	secret int64
	weight *big.Int
	signed bool
}

func committedWitness(t *testing.T, members []nativeCommitteeMember, preimage [momentumPreimageBytes]byte) committedCommitteeCircuit {
	t.Helper()
	witness := newCommittedCommittee(len(members))
	var epoch [8]byte
	binary.BigEndian.PutUint64(epoch[:], 9)
	copy(witness.Epoch[:], uints.NewU8Array(epoch[:]))
	hasher := sha3.New256()
	hasher.Write([]byte(committeeDomain))
	hasher.Write(preimage[8:16])
	hasher.Write(epoch[:])
	_, _, generator, _ := bls.Generators()
	var aggregate bls.G1Affine
	var totalSecret big.Int
	for i, member := range members {
		var key bls.G1Affine
		secret := big.NewInt(member.secret)
		key.ScalarMultiplication(&generator, secret)
		witness.Signers[i] = 0
		if member.signed {
			witness.Signers[i] = 1
			totalSecret.Add(&totalSecret, secret)
			aggregate.Add(&aggregate, &key)
		}
		encodedKey := key.RawBytes()
		hasher.Write(encodedKey[:])
		var encodedWeight [32]byte
		member.weight.FillBytes(encodedWeight[:])
		hasher.Write(encodedWeight[:])
		witness.Members[i].Key = sw.NewG1Affine(key)
		copy(witness.Members[i].Weight[:], uints.NewU8Array(encodedWeight[:]))
	}
	copy(witness.Root[:], uints.NewU8Array(hasher.Sum(nil)))
	digest := sha3.Sum256(preimage[:])
	message, err := bls.HashToG2(digest[:], []byte(blsSignatureDomain))
	if err != nil {
		t.Fatal(err)
	}
	var signature bls.G2Affine
	signature.ScalarMultiplication(&message, &totalSecret)
	generator.Neg(&generator)
	ok, err := bls.PairingCheck([]bls.G1Affine{aggregate, generator}, []bls.G2Affine{message, signature})
	if err != nil || !ok {
		t.Fatalf("unexpected native committee signature result %v, error %v", ok, err)
	}
	witness.Header = fixtureHeader(preimage, digest, signature)
	return witness
}

func committedCommitteeWitness(t *testing.T, bitmap uint8, extraWeight int64, preimage [momentumPreimageBytes]byte) committedCommitteeCircuit {
	t.Helper()
	members := make([]nativeCommitteeMember, len(fixtureCommittee))
	for i, signer := range fixtureCommittee {
		weight := new(big.Int).Lsh(big.NewInt(int64(signer.weight)), 253)
		if i == 0 {
			weight.Add(weight, big.NewInt(extraWeight))
		}
		members[i] = nativeCommitteeMember{secret: signer.scalar, weight: weight, signed: (bitmap>>i)&1 == 1}
	}
	return committedWitness(t, members, preimage)
}

func TestPhaseACommittedCommitteeCost(t *testing.T) {
	preimage := fixtureMomentumPreimage()
	valid := committedCommitteeWitness(t, 0b00010111, 0, preimage)
	otherProfile := committedCommitteeWitness(t, 0b00010111, 1, preimage)
	belowQuorum := committedCommitteeWitness(t, 0b00000111, 0, preimage)
	changedWeight := otherProfile
	changedWeight.Root = valid.Root
	changedEpoch := valid
	changedEpoch.Epoch[7] = uints.NewU8(10)
	changedKeys := valid
	changedKeys.Members = slices.Clone(valid.Members)
	// Both keys are unsigned. Their exchange leaves the signature and
	// selected weight intact, while changing the committed ordering.
	changedKeys.Members[5].Key, changedKeys.Members[6].Key = changedKeys.Members[6].Key, changedKeys.Members[5].Key

	start := time.Now()
	field := ecc.BN254.ScalarField()
	profile := newCommittedCommittee(len(fixtureCommittee))
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, &profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_COMMITTED_COMPILE constraints=%d duration=%s", circuit.GetNbConstraints(), time.Since(start))
	for _, tc := range []struct {
		name       string
		assignment committedCommitteeCircuit
		want       bool
	}{
		{"committed_weighted_quorum", valid, true},
		{"distinct_commitment_and_weights", otherProfile, true},
		{"valid_signature_at_exactly_two_thirds", belowQuorum, false},
		{"changed_weight_under_original_root", changedWeight, false},
		{"changed_epoch_under_original_root", changedEpoch, false},
		{"reordered_unsigned_keys_under_original_root", changedKeys, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			witness, err := frontend.NewWitness(&tc.assignment, field)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if err := circuit.IsSolved(witness); (err == nil) != tc.want {
				t.Fatalf("BN254 committed committee result %v, expected %v (error %v)", err == nil, tc.want, err)
			}
			t.Logf("PHASE_A_COMMITTED_SOLVE accepted=%t duration=%s", tc.want, time.Since(start))
		})
	}
}

func fullWidthCommittee(size int) []nativeCommitteeMember {
	members := make([]nativeCommitteeMember, size)
	signed := size * 2 / 3
	for i := range members {
		// All stakes occupy the full 256-bit range. An extra signer crosses
		// the threshold for these weights, whose low bits vary by member.
		weight := new(big.Int).Lsh(big.NewInt(1), 255)
		weight.Add(weight, big.NewInt(int64(i+1)))
		members[i] = nativeCommitteeMember{secret: int64(11 + i), weight: weight, signed: i <= signed}
	}
	return members
}

func TestPhaseACommittedCommitteeScale(t *testing.T) {
	value, selected := os.LookupEnv("PHASE_A_COMMITTEE_SIZE")
	if !selected {
		t.Skip("select a committee size for the independent measurement process")
	}
	size, err := strconv.Atoi(value)
	if err != nil || (size != 8 && size != 32 && size != 64 && size != 100) {
		t.Fatal("select one measured committee size: 8, 32, 64 or 100")
	}
	preimage := fixtureMomentumPreimage()
	members := fullWidthCommittee(size)
	valid := committedWitness(t, members, preimage)
	members[size*2/3].signed = false
	insufficient := committedWitness(t, members, preimage)
	if valid.Root != insufficient.Root {
		t.Fatal("changing the signer set must preserve the ordered committee commitment")
	}

	field := ecc.BN254.ScalarField()
	profile := newCommittedCommittee(size)
	start := time.Now()
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, &profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_SCALE_COMPILE size=%d constraints=%d duration=%s", size, circuit.GetNbConstraints(), time.Since(start))
	for _, tc := range []struct {
		assignment *committedCommitteeCircuit
		accept     bool
	}{{&valid, true}, {&insufficient, false}} {
		witness, err := frontend.NewWitness(tc.assignment, field)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := circuit.IsSolved(witness); (err == nil) != tc.accept {
			t.Fatalf("committee %d solve result %v, expected acceptance %t", size, err, tc.accept)
		}
		t.Logf("PHASE_A_SCALE_SOLVE size=%d accepted=%t duration=%s", size, tc.accept, time.Since(start))
	}
}
