package main

import (
	"crypto/sha256"
	"io"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bw6fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	bw6cs "github.com/consensys/gnark/constraint/bw6-761"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	"github.com/consensys/gnark/std/commitments/pedersen"
	"github.com/consensys/gnark/std/math/emulated"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

// The native verifier needs ordinary rank-one equations for Praxis.
// Range checks use bit decomposition when the API exposes no committer.
type binaryRangeAPI struct{ frontend.API }

type wrappedReleaseCircuit struct {
	Instance [2]frontend.Variable `gnark:",public"`
	Proof    segmentProof
	Key      segmentKey `gnark:"-"`
}

func (c *wrappedReleaseCircuit) Define(api frontend.API) error {
	api = binaryRangeAPI{api}
	field, err := emulated.NewField[sw_bls12377.ScalarField](api)
	if err != nil {
		return err
	}
	public := stdgroth16.Witness[sw_bls12377.ScalarField]{
		Public: []emulated.Element[sw_bls12377.ScalarField]{
			*field.FromBits(api.ToBinary(c.Instance[0], 128)...),
			*field.FromBits(api.ToBinary(c.Instance[1], 128)...),
		},
	}
	verifier, err := stdgroth16.NewVerifier[sw_bls12377.ScalarField, sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](api)
	if err != nil {
		return err
	}
	return verifier.AssertProof(c.Key, c.Proof, public, stdgroth16.WithSubgroupCheck())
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
	native, err := compilePath(ecc.BW6_761, "praxis-native-wrapper-verifier", &wrappedReleaseCircuit{
		Key: wrapperKey, Proof: stdgroth16.PlaceholderProof[sw_bls12377.G1Affine, sw_bls12377.G2Affine](inner),
	})
	if err != nil {
		t.Fatal(err)
	}
	converted, err := stdgroth16.ValueOfProof[sw_bls12377.G1Affine, sw_bls12377.G2Affine](wrapper)
	if err != nil {
		t.Fatal(err)
	}
	witness, err := frontend.NewWitness(&wrappedReleaseCircuit{
		Instance: digestLimbs(cert.instance), Proof: converted,
	}, bw6fr.Modulus())
	if err != nil {
		t.Fatal(err)
	}
	values := witness.Vector().(bw6fr.Vector)
	inputs := make([]bqs.WideLinkedInput, len(values))
	for i := range inputs {
		if i < 2 {
			inputs[i] = bqs.WideLinkedInput{Shared: -1, Fixed: values[i]}
		} else {
			inputs[i].Shared = i - 2
		}
	}
	statement, err := bqs.NewWideLinkedSystem(len(values)-2,
		[]bqs.WideLinkedBlock{{Source: native.(*bw6cs.R1CS), Inputs: inputs}})
	if err != nil {
		t.Fatal(err)
	}
	statement, err = statement.SubstituteProducts(wideReleaseProductBudget)
	if err != nil {
		t.Fatal(err)
	}
	bits, err := statement.Pack(values[2:])
	if err != nil {
		t.Fatal(err)
	}
	if err := statement.CheckRows(bits); err != nil {
		t.Fatal(err)
	}
	projected, err := praxis.CiphertextSize(releasePraxisParameters(), statement, 35)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PRAXIS_NATIVE_WRAPPER_VERIFIER raw_rows=%d retained_rows=%d witness_bits=%d ciphertext_bytes=%d external_commitments=0",
		native.GetNbConstraints(), statement.Constraints(), statement.WitnessBits(), projected)
	binding := sha256.New()
	binding.Write(cert.instance[:])
	if _, err := vk.WriteTo(binding); err != nil {
		t.Fatal(err)
	}
	checkWidePraxisCiphertext(t, statement, [32]byte(binding.Sum(nil)), 0)
}
