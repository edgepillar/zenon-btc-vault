package main

import (
	"errors"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/algopts"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
	"github.com/consensys/gnark/std/commitments/pedersen"
	"github.com/consensys/gnark/std/hash/sha2"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/math/uints"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"
)

type retainedProof = stdgroth16.Proof[sw_bn254.G1Affine, sw_bn254.G2Affine]
type retainedKey = stdgroth16.VerifyingKey[sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl]

type releaseRelationCircuit struct {
	Instance [2]frontend.Variable `gnark:",public"`
	Proof    retainedProof
	Key      retainedKey `gnark:"-"`
}

func releaseTranscriptHash(api frontend.API, parts ...[]uints.U8) ([]uints.U8, error) {
	hasher, err := sha2.New(api)
	if err != nil {
		return nil, err
	}
	for _, part := range parts {
		hasher.Write(part)
	}
	return hasher.Sum(), nil
}

// The retained key commits no public witness scalars into its transcript.
// Hash the two uncompressed coordinates with RFC 9380 SHA-256 XMD as used
// by the pinned BN254 backend. Reduce in the BN254 scalar field.
func releaseCommitmentScalar(api frontend.API, scalar *emulated.Field[sw_bn254.ScalarField],
	bits []frontend.Variable) (*sw_bn254.Scalar, error) {
	if len(bits) != 512 {
		return nil, errors.New("the transcript requires a 512-bit BN254 G1 encoding")
	}
	bytesAPI, err := uints.NewBytes(api)
	if err != nil {
		return nil, err
	}
	var message [64]uints.U8
	for i := range message {
		var value frontend.Variable = 0
		for _, bit := range bits[8*i : 8*(i+1)] {
			value = api.Add(api.Mul(value, 2), bit)
		}
		message[i] = bytesAPI.ValueOf(value)
	}
	dst := uints.NewU8Array(append([]byte(constraint.CommitmentDst), byte(len(constraint.CommitmentDst))))
	const expandedBytes = 48
	b0, err := releaseTranscriptHash(api, uints.NewU8Array(make([]byte, 64)), message[:],
		uints.NewU8Array([]byte{0, expandedBytes, 0}), dst)
	if err != nil {
		return nil, err
	}
	b1, err := releaseTranscriptHash(api, b0, uints.NewU8Array([]byte{1}), dst)
	if err != nil {
		return nil, err
	}
	var mixed [32]uints.U8
	for i := range mixed {
		mixed[i] = bytesAPI.Xor(b0[i], b1[i])
	}
	b2, err := releaseTranscriptHash(api, mixed[:], uints.NewU8Array([]byte{2}), dst)
	if err != nil {
		return nil, err
	}
	uniform := append(b1, b2[:expandedBytes-len(b1)]...)
	if api.Compiler().Field().Cmp(ecc.BN254.ScalarField()) == 0 {
		var reduced frontend.Variable = 0
		for _, octet := range uniform {
			reduced = api.Add(api.Mul(reduced, 256), bytesAPI.Value(octet))
		}
		return scalar.FromBits(api.ToBinary(reduced)...), nil
	}
	littleEndian := make([]frontend.Variable, 0, 8*len(uniform))
	for i := len(uniform) - 1; i >= 0; i-- {
		littleEndian = append(littleEndian, api.ToBinary(bytesAPI.Value(uniform[i]), 8)...)
	}
	return scalar.ReduceStrict(scalar.FromBits(littleEndian...)), nil
}

func (c *releaseRelationCircuit) Define(api frontend.API) error {
	curve, err := sw_emulated.New[sw_bn254.BaseField, sw_bn254.ScalarField](api, sw_emulated.GetBN254Params())
	if err != nil {
		return err
	}
	pairing, err := sw_bn254.NewPairing(api)
	if err != nil {
		return err
	}
	scalar, err := emulated.NewField[sw_bn254.ScalarField](api)
	if err != nil {
		return err
	}
	proof, key := &c.Proof, &c.Key
	commitment := &proof.Commitments[0].G1El
	knowledge := &proof.CommitmentPok.G1El
	for _, point := range []*sw_bn254.G1Affine{&proof.Ar, &proof.Krs, commitment, knowledge} {
		pairing.AssertIsOnG1(point)
	}
	pairing.AssertIsOnG2(&proof.Bs)
	pedersen := &key.CommitmentKeys[0]
	if err := pairing.PairingCheck([]*sw_bn254.G1Affine{commitment, knowledge},
		[]*sw_bn254.G2Affine{&pedersen.GSigmaNeg, &pedersen.G}); err != nil {
		return err
	}
	raw := curve.MarshalG1(*commitment, algopts.WithCanonicalBitRepresentation())
	commitmentScalar, err := releaseCommitmentScalar(api, scalar, raw)
	if err != nil {
		return err
	}
	points := []*sw_bn254.G1Affine{&key.G1.K[1], &key.G1.K[2], &key.G1.K[3]}
	inputs := []*sw_bn254.Scalar{
		scalar.FromBits(api.ToBinary(c.Instance[0], 128)...),
		scalar.FromBits(api.ToBinary(c.Instance[1], 128)...),
		commitmentScalar,
	}
	linear, err := curve.MultiScalarMul(points, inputs, algopts.WithNoSubgroupMembershipCheck())
	if err != nil {
		return err
	}
	linear = curve.AddUnified(curve.AddUnified(linear, &key.G1.K[0]), commitment)
	pairings, err := pairing.Pair([]*sw_bn254.G1Affine{&proof.Ar, &proof.Krs, linear},
		[]*sw_bn254.G2Affine{&proof.Bs, &key.G2.DeltaNeg, &key.G2.GammaNeg})
	if err != nil {
		return err
	}
	pairing.AssertIsEqual(pairings, &key.E)
	return nil
}

func TestRetainedReleaseProofCircuit(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	key, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl](&cert.key)
	if err != nil {
		t.Fatal(err)
	}
	shape := &releaseRelationCircuit{Key: key, Proof: retainedProof{Commitments: make([]pedersen.Commitment[sw_bn254.G1Affine], 1)}}
	cs, err := compilePath(ecc.BN254, "release-verifier-relation", shape)
	if err != nil {
		t.Fatal(err)
	}
	converted, err := stdgroth16.ValueOfProof[sw_bn254.G1Affine, sw_bn254.G2Affine](&cert.proof)
	if err != nil {
		t.Fatal(err)
	}
	newWitness := func(t *testing.T, instance digest, proof retainedProof) witness.Witness {
		t.Helper()
		w, err := frontend.NewWitness(&releaseRelationCircuit{Instance: digestLimbs(instance), Proof: proof}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	solved, err := cs.Solve(newWitness(t, cert.instance, converted))
	if err != nil {
		t.Fatalf("retained proof circuit rejected: %v", err)
	}
	t.Run("Boolean relation", func(t *testing.T) {
		checkRetainedBooleanRelation(t, cs, solved, cert.instance)
	})
	reject := func(t *testing.T, instance digest, proof retainedProof) {
		t.Helper()
		if _, err := cs.Solve(newWitness(t, instance, proof)); err == nil {
			t.Fatal("retained proof circuit accepted a changed witness or instance")
		}
	}
	t.Run("changed instance", func(t *testing.T) {
		different := cert.instance
		different[31] ^= 1
		reject(t, different, converted)
	})
	t.Run("changed commitment opening", func(t *testing.T) {
		different := cert.proof
		different.CommitmentPok.Neg(&different.CommitmentPok)
		proof, err := stdgroth16.ValueOfProof[sw_bn254.G1Affine, sw_bn254.G2Affine](&different)
		if err != nil {
			t.Fatal(err)
		}
		reject(t, cert.instance, proof)
	})
}
