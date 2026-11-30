package main

import (
	"crypto/sha256"
	"errors"
	"io"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	bw6fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	groth377 "github.com/consensys/gnark/backend/groth16/bls12-377"
	bw6cs "github.com/consensys/gnark/constraint/bw6-761"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/algopts"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	"github.com/consensys/gnark/std/commitments/pedersen"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/recursion"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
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
	curve, err := sw_bls12377.NewCurve(api)
	if err != nil {
		return err
	}
	field, err := emulated.NewField[sw_bls12377.ScalarField](api)
	if err != nil {
		return err
	}
	key, proof := &c.Key, &c.Proof
	if len(key.G1.K) != 4 || len(proof.Commitments) != 1 || len(key.CommitmentKeys) != 1 ||
		len(key.PublicAndCommitmentCommitted) != 1 {
		return errors.New("the native wrapper requires two public scalars and one commitment")
	}
	commitment, err := pedersen.NewVerifier[sw_bls12377.ScalarField, sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](api)
	if err != nil {
		return err
	}
	if err := commitment.AssertCommitment(proof.Commitments[0], proof.CommitmentPok, key.CommitmentKeys[0], pedersen.WithSubgroupCheck()); err != nil {
		return err
	}

	var params sw_bls12377.ScalarField
	hash, err := recursion.NewHash(api, params.Modulus(), true)
	if err != nil {
		return err
	}
	hash.Write(curve.MarshalG1(proof.Commitments[0].G1El)...)
	for _, wire := range key.PublicAndCommitmentCommitted[0] {
		if wire < 1 || wire > 2 {
			return errors.New("the wrapper commitment transcript selects an unexpected public input")
		}
		limb := new(big.Int).SetBytes(c.Instance[16*(wire-1) : 16*wire])
		hash.Write(curve.MarshalScalar(*field.NewElement(limb))...)
	}
	challenge := field.FromBits(api.ToBinary(hash.Sum())...)
	linear := curve.ScalarMul(&key.G1.K[3], challenge, algopts.WithNoSubgroupMembershipCheck())
	linear = curve.AddUnified(curve.AddUnified(linear, &c.InstancePoint), &proof.Commitments[0].G1El)
	pairing := sw_bls12377.NewPairing(api)
	pairing.AssertIsOnG1(&proof.Ar)
	pairing.AssertIsOnG1(&proof.Krs)
	pairing.AssertIsOnG2(&proof.Bs)
	return pairing.PairingCheck(
		[]*sw_bls12377.G1Affine{&proof.Ar, &proof.Krs, linear, &c.AlphaNeg},
		[]*sw_bls12377.G2Affine{&proof.Bs, &key.G2.DeltaNeg, &key.G2.GammaNeg, &c.Beta},
	)
}

func wrapperShape(instance digest, vk *groth377.VerifyingKey, key segmentKey, placeholder segmentProof) *wrappedReleaseCircuit {
	input := vk.G1.K[0]
	for i := range 2 {
		var term bls12377.G1Affine
		term.ScalarMultiplication(&vk.G1.K[i+1], new(big.Int).SetBytes(instance[16*i:16*(i+1)]))
		input.Add(&input, &term)
	}
	var alphaNeg bls12377.G1Affine
	alphaNeg.Neg(&vk.G1.Alpha)
	return &wrappedReleaseCircuit{
		Proof: placeholder, Key: key, Instance: instance, InstancePoint: sw_bls12377.NewG1Affine(input),
		AlphaNeg: sw_bls12377.NewG1Affine(alphaNeg), Beta: sw_bls12377.NewG2AffineFixed(vk.G2.Beta),
	}
}

func TestRetainedReleaseProofBLSWrapper(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	innerKey, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl](&cert.key)
	if err != nil {
		t.Fatal(err)
	}
	shape := &releaseRelationCircuit{
		Key: innerKey, Proof: retainedProof{Commitments: make([]pedersen.Commitment[sw_bn254.G1Affine], 1)},
	}
	inner, err := compilePath(ecc.BLS12_377, "praxis-release-wrapper", shape)
	if err != nil {
		t.Fatal(err)
	}
	pk, vk, err := setupPath("praxis-release-wrapper", inner)
	if err != nil {
		t.Fatal(err)
	}
	proofB, err := stdgroth16.ValueOfProof[sw_bn254.G1Affine, sw_bn254.G2Affine](&cert.proof)
	if err != nil {
		t.Fatal(err)
	}
	assignment := &releaseRelationCircuit{Instance: digestLimbs(cert.instance), Proof: proofB}
	wrapper, err := proveAndVerify(ecc.BLS12_377, ecc.BW6_761, "praxis-release-wrapper", inner, pk, vk, assignment)
	if err != nil {
		t.Fatal(err)
	}
	changed := cert.instance
	changed[31] ^= 1
	wrong, err := frontend.NewWitness(&releaseRelationCircuit{Instance: digestLimbs(changed), Proof: proofB}, ecc.BLS12_377.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if err := inner.IsSolved(wrong); err == nil {
		t.Fatal("the wrapper relation accepted Proof B for a different instance")
	}
	badOpening := cert.proof
	badOpening.CommitmentPok.Neg(&badOpening.CommitmentPok)
	rejectedProof, err := stdgroth16.ValueOfProof[sw_bn254.G1Affine, sw_bn254.G2Affine](&badOpening)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err = frontend.NewWitness(&releaseRelationCircuit{Instance: digestLimbs(cert.instance), Proof: rejectedProof}, ecc.BLS12_377.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if err := inner.IsSolved(wrong); err == nil {
		t.Fatal("the wrapper relation accepted a changed commitment opening")
	}
	proofBytes, err := wrapper.WriteTo(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PRAXIS_RELEASE_WRAPPER constraints=%d proof_bytes=%d commitments=%d verified=true changed_instance=rejected changed_opening=rejected",
		inner.GetNbConstraints(), proofBytes, len(inner.GetCommitments().CommitmentIndexes()))
	wrapperKey, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](vk)
	if err != nil {
		t.Fatal(err)
	}
	placeholder := stdgroth16.PlaceholderProof[sw_bls12377.G1Affine, sw_bls12377.G2Affine](inner)
	nativeKey := vk.(*groth377.VerifyingKey)
	native, err := compilePath(ecc.BW6_761, "praxis-native-wrapper-verifier", wrapperShape(cert.instance, nativeKey, wrapperKey, placeholder))
	if err != nil {
		t.Fatal(err)
	}
	converted, err := stdgroth16.ValueOfProof[sw_bls12377.G1Affine, sw_bls12377.G2Affine](wrapper)
	if err != nil {
		t.Fatal(err)
	}
	witness, err := frontend.NewWitness(&wrappedReleaseCircuit{Proof: converted}, bw6fr.Modulus())
	if err != nil {
		t.Fatal(err)
	}
	values := witness.Vector().(bw6fr.Vector)
	other, err := compilePath(ecc.BW6_761, "praxis-other-wrapper-instance", wrapperShape(changed, nativeKey, wrapperKey, placeholder))
	if err != nil {
		t.Fatal(err)
	}
	if err := other.IsSolved(witness); err == nil {
		t.Fatal("the fixed wrapper verifier accepted a proof for a different instance")
	}
	inputs := make([]bqs.WideLinkedInput, len(values))
	for i := range inputs {
		inputs[i].Shared = i
	}
	base, err := bqs.NewWideLinkedSystem(len(values),
		[]bqs.WideLinkedBlock{{Source: native.(*bw6cs.R1CS), Inputs: inputs}})
	if err != nil {
		t.Fatal(err)
	}
	var statement *bqs.WideLinkedSystem
	var projected int64
	for _, productBudget := range []int{wideReleaseProductBudget, 256, 512, 1024} {
		candidate, err := base.SubstituteProducts(productBudget)
		if err != nil {
			t.Fatal(err)
		}
		size, err := praxis.CiphertextSize(releasePraxisParameters(), candidate, 35)
		if err != nil {
			t.Logf("PRAXIS_WRAPPER_LAYOUT coset=%d refused=%v", candidate.CosetSize(), err)
			continue
		}
		t.Logf("PRAXIS_WRAPPER_LAYOUT coset=%d retained_rows=%d witness_bits=%d ciphertext_bytes=%d",
			candidate.CosetSize(), candidate.Constraints(), candidate.WitnessBits(), size)
		if statement == nil || size < projected {
			statement, projected = candidate, size
		}
	}
	if statement == nil {
		t.Fatal("no fixed wrapper layout fits the ciphertext domain")
	}
	bits, err := statement.Pack(values)
	if err != nil {
		t.Fatal(err)
	}
	if err := statement.CheckRows(bits); err != nil {
		t.Fatal(err)
	}
	t.Logf("PRAXIS_NATIVE_WRAPPER_VERIFIER raw_rows=%d retained_rows=%d witness_bits=%d coset=%d ciphertext_bytes=%d external_commitments=0 fixed_instance=true changed_instance=rejected",
		native.GetNbConstraints(), statement.Constraints(), statement.WitnessBits(), statement.CosetSize(), projected)
	binding := sha256.New()
	binding.Write(cert.instance[:])
	if _, err := vk.WriteTo(binding); err != nil {
		t.Fatal(err)
	}
	checkWidePraxisCiphertext(t, statement, [32]byte(binding.Sum(nil)), 0)
}
