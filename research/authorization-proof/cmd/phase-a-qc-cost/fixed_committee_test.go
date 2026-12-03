package phaseaqccost

import (
	"crypto/sha3"
	"math/big"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	sw "github.com/consensys/gnark/std/algebra/emulated/sw_bls12381"
	"github.com/consensys/gnark/std/algebra/emulated/sw_emulated"
)

// Synthetic keys and weights embedded in this circuit. Real committee
// authentication and the consensus bitmap encoding sit outside this profile.
var fixtureCommittee = [...]struct {
	scalar int64
	weight int
}{
	{11, 5}, {17, 4}, {23, 3}, {31, 2},
	{37, 1}, {41, 1}, {47, 1}, {53, 1},
}

type fixedCommitteeCircuit struct {
	Header  headerBinding
	Signers [len(fixtureCommittee)]frontend.Variable `gnark:",public"`
}

func (c *fixedCommitteeCircuit) Define(api frontend.API) error {
	curve, err := sw_emulated.New[sw.BaseField, sw.ScalarField](api, sw_emulated.GetBLS12381Params())
	if err != nil {
		return err
	}
	_, _, generator, _ := bls.Generators()
	identity := sw.NewG1Affine(bls.G1Affine{})
	aggregate := &identity
	var signedWeight frontend.Variable = 0
	totalWeight := 0
	for i, signer := range fixtureCommittee {
		bit := c.Signers[i]
		api.AssertIsBoolean(bit)
		var nativeKey bls.G1Affine
		nativeKey.ScalarMultiplication(&generator, big.NewInt(signer.scalar))
		key := sw.NewG1Affine(nativeKey)
		aggregate = curve.Select(bit, curve.AddUnified(aggregate, &key), aggregate)
		signedWeight = api.Add(signedWeight, api.Mul(bit, signer.weight))
		totalWeight += signer.weight
	}
	api.AssertIsLessOrEqual(2*totalWeight/3+1, signedWeight)
	return c.Header.assertSigned(api, aggregate)
}

func committeeWitness(t *testing.T, bitmap uint8, preimage [momentumPreimageBytes]byte) fixedCommitteeCircuit {
	t.Helper()
	digest := sha3.Sum256(preimage[:])
	message, err := bls.HashToG2(digest[:], []byte(blsSignatureDomain))
	if err != nil {
		t.Fatal(err)
	}
	_, _, generator, _ := bls.Generators()
	var witness fixedCommitteeCircuit
	var aggregate bls.G1Affine
	var signature bls.G2Affine
	for i, signer := range fixtureCommittee {
		bit := (bitmap >> i) & 1
		witness.Signers[i] = bit
		if bit == 1 {
			secret := big.NewInt(signer.scalar)
			var key bls.G1Affine
			var share bls.G2Affine
			key.ScalarMultiplication(&generator, secret)
			share.ScalarMultiplication(&message, secret)
			aggregate.Add(&aggregate, &key)
			signature.Add(&signature, &share)
		}
	}
	generator.Neg(&generator)
	ok, err := bls.PairingCheck([]bls.G1Affine{aggregate, generator}, []bls.G2Affine{message, signature})
	if err != nil || !ok {
		t.Fatalf("unexpected native signature result %v, error %v", ok, err)
	}
	witness.Header = fixtureHeader(preimage, digest, signature)
	return witness
}

func TestPhaseAFixedCommitteeCost(t *testing.T) {
	preimage := fixtureMomentumPreimage()
	valid := committeeWitness(t, 0b00010111, preimage)       // 13 of 18 weight
	belowQuorum := committeeWitness(t, 0b00000111, preimage) // 12 of 18, with its own valid signature
	changedSigners := valid
	changedSigners.Signers[4], changedSigners.Signers[5] = 0, 1 // Same weight, different key
	nonBoolean := valid
	nonBoolean.Signers[4] = 2

	start := time.Now()
	field := ecc.BN254.ScalarField()
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, &fixedCommitteeCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_COMMITTEE_COMPILE constraints=%d duration=%s", circuit.GetNbConstraints(), time.Since(start))
	for _, tc := range []struct {
		name       string
		assignment fixedCommitteeCircuit
		want       bool
	}{
		{"weighted_quorum", valid, true},
		{"valid_signature_below_quorum", belowQuorum, false},
		{"equal_weight_with_different_signer", changedSigners, false},
		{"non_boolean_signer", nonBoolean, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			witness, err := frontend.NewWitness(&tc.assignment, field)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if err := circuit.IsSolved(witness); (err == nil) != tc.want {
				t.Fatalf("BN254 committee result %v, expected %v (error %v)", err == nil, tc.want, err)
			}
			t.Logf("PHASE_A_COMMITTEE_SOLVE accepted=%t duration=%s", tc.want, time.Since(start))
		})
	}
}
