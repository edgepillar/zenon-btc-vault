package main

import (
	"errors"
	"math/big"

	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	groth377 "github.com/consensys/gnark/backend/groth16/bls12-377"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/algopts"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	"github.com/consensys/gnark/std/commitments/pedersen"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/recursion"
)

// The native verifier needs ordinary rank-one equations for Praxis.
// Range checks use bit decomposition when the API exposes no committer.
type binaryRangeAPI struct{ frontend.API }

type wrappedReleaseCircuit struct {
	Proof                   segmentProof
	Key                     segmentKey           `gnark:"-"`
	Instance                digest               `gnark:"-"`
	InstancePoint, AlphaNeg sw_bls12377.G1Affine `gnark:"-"`
	Beta                    sw_bls12377.G2Affine `gnark:"-"`
}

func (c *wrappedReleaseCircuit) Define(api frontend.API) error {
	api = binaryRangeAPI{api}
	curve, challenge, err := c.commitmentChallenge(api, c.checkPedersen)
	if err != nil {
		return err
	}
	key, proof := &c.Key, &c.Proof
	linear := curve.ScalarMul(&key.G1.K[3], challenge, algopts.WithNoSubgroupMembershipCheck())
	linear = curve.AddUnified(curve.AddUnified(linear, &c.InstancePoint), &proof.Commitments[0].G1El)
	pairing := c.proofPairing(api)
	return pairing.PairingCheck(
		[]*sw_bls12377.G1Affine{&proof.Ar, &proof.Krs, linear, &c.AlphaNeg},
		[]*sw_bls12377.G2Affine{&proof.Bs, &key.G2.DeltaNeg, &key.G2.GammaNeg, &c.Beta},
	)
}

func (c *wrappedReleaseCircuit) commitmentChallenge(api frontend.API, checkCommitment func(frontend.API) error) (*sw_bls12377.Curve, *sw_bls12377.Scalar, error) {
	curve, err := sw_bls12377.NewCurve(api)
	if err != nil {
		return nil, nil, err
	}
	field, err := emulated.NewField[sw_bls12377.ScalarField](api)
	if err != nil {
		return nil, nil, err
	}
	key, proof := &c.Key, &c.Proof
	if len(key.G1.K) != 4 || len(proof.Commitments) != 1 || len(key.CommitmentKeys) != 1 ||
		len(key.PublicAndCommitmentCommitted) != 1 {
		return nil, nil, errors.New("the native wrapper requires two public scalars and one commitment")
	}
	if err := checkCommitment(api); err != nil {
		return nil, nil, err
	}

	var params sw_bls12377.ScalarField
	hash, err := recursion.NewHash(api, params.Modulus(), true)
	if err != nil {
		return nil, nil, err
	}
	hash.Write(curve.MarshalG1(proof.Commitments[0].G1El)...)
	for _, wire := range key.PublicAndCommitmentCommitted[0] {
		if wire < 1 || wire > 2 {
			return nil, nil, errors.New("the wrapper commitment transcript selects an unexpected public input")
		}
		limb := new(big.Int).SetBytes(c.Instance[16*(wire-1) : 16*wire])
		hash.Write(curve.MarshalScalar(*field.NewElement(limb))...)
	}
	return curve, field.FromBits(api.ToBinary(hash.Sum())...), nil
}

func (c *wrappedReleaseCircuit) checkPedersen(api frontend.API) error {
	commitment, err := pedersen.NewVerifier[sw_bls12377.ScalarField, sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](api)
	if err != nil {
		return err
	}
	proof := &c.Proof
	return commitment.AssertCommitment(proof.Commitments[0], proof.CommitmentPok, c.Key.CommitmentKeys[0], pedersen.WithSubgroupCheck())
}

func (c *wrappedReleaseCircuit) proofPairing(api frontend.API) *sw_bls12377.Pairing {
	proof := &c.Proof
	pairing := sw_bls12377.NewPairing(api)
	pairing.AssertIsOnG1(&proof.Ar)
	pairing.AssertIsOnG1(&proof.Krs)
	pairing.AssertIsOnG2(&proof.Bs)
	return pairing
}

func wrapperInstancePoint(instance digest, vk *groth377.VerifyingKey) bls12377.G1Affine {
	input := vk.G1.K[0]
	for i := range 2 {
		var term bls12377.G1Affine
		term.ScalarMultiplication(&vk.G1.K[i+1], new(big.Int).SetBytes(instance[16*i:16*(i+1)]))
		input.Add(&input, &term)
	}
	return input
}

func wrapperShape(instance digest, vk *groth377.VerifyingKey, key segmentKey, placeholder segmentProof) *wrappedReleaseCircuit {
	input := wrapperInstancePoint(instance, vk)
	var alphaNeg bls12377.G1Affine
	alphaNeg.Neg(&vk.G1.Alpha)
	return &wrappedReleaseCircuit{
		Proof: placeholder, Key: key, Instance: instance, InstancePoint: sw_bls12377.NewG1Affine(input),
		AlphaNeg: sw_bls12377.NewG1Affine(alphaNeg), Beta: sw_bls12377.NewG2AffineFixed(vk.G2.Beta),
	}
}
