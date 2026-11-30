package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/consensys/gnark-crypto/ecc"
	bw6fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth377 "github.com/consensys/gnark/backend/groth16/bls12-377"
	groth254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	bw6cs "github.com/consensys/gnark/constraint/bw6-761"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
	"github.com/consensys/gnark/std/commitments/pedersen"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

const (
	praxisWrapperSchema    = "zenon-btc-vault/praxis-wrapper-setup-v1"
	praxisWrapperDirectory = "praxis-wrapper"
	praxisWrapperStage     = "praxis-release-wrapper"
)

type praxisWrapperManifest struct {
	Schema                   string
	SourceVerifyingKeySHA256 string
	Program                  setupFilePin
	Stage                    setupStage
}

type praxisWrapper struct {
	directory string
	manifest  praxisWrapperManifest
	key       groth377.VerifyingKey
}

func compilePraxisWrapper(key *groth254.VerifyingKey) (constraint.ConstraintSystem, error) {
	if !acceptsReleaseKey(key) {
		return nil, errors.New("the source verifying key requires a different release relation")
	}
	innerKey, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bn254.G1Affine, sw_bn254.G2Affine, sw_bn254.GTEl](key)
	if err != nil {
		return nil, err
	}
	shape := &releaseRelationCircuit{
		Key: innerKey, Proof: retainedProof{Commitments: make([]pedersen.Commitment[sw_bn254.G1Affine], 1)},
	}
	return compilePath(ecc.BLS12_377, praxisWrapperStage, shape)
}

func preparePraxisWrapper(keyPath, keySHA, directory string) error {
	raw, err := readPinned(keyPath, keySHA, setupVerifyingLimit)
	if err != nil {
		return err
	}
	var key groth254.VerifyingKey
	reader := bytes.NewReader(raw)
	if _, err := key.ReadFrom(reader); err != nil || reader.Len() != 0 {
		return errors.New("invalid source release verifying key encoding")
	}
	program, err := setupProgramPin()
	if err != nil {
		return err
	}
	cs, err := compilePraxisWrapper(&key)
	if err != nil {
		return err
	}
	if err := os.Mkdir(directory, 0o700); err != nil {
		return errors.New("the Praxis wrapper setup requires a new private directory")
	}
	stage, _, err := savePreparedStage(directory, praxisWrapperStage, cs)
	if err != nil {
		return err
	}
	manifest := praxisWrapperManifest{
		Schema: praxisWrapperSchema, SourceVerifyingKeySHA256: keySHA, Program: program, Stage: stage,
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	if err := writeProofArtifact(filepath.Join(directory, preparedSetupFile), encoded); err != nil {
		return err
	}
	fmt.Printf("PRAXIS_WRAPPER_PREPARED manifest_sha256=%s source_key_sha256=%s wrapper_key_sha256=%s\n",
		shaHex(encoded), keySHA, stage.VerifyKey.SHA256)
	return nil
}

func loadPraxisWrapper(directory, manifestSHA, keySHA string) (*praxisWrapper, error) {
	raw, err := readPinned(filepath.Join(directory, preparedSetupFile), manifestSHA, 8192)
	if err != nil {
		return nil, err
	}
	w := &praxisWrapper{directory: directory}
	if err := json.Unmarshal(raw, &w.manifest); err != nil || w.manifest.Schema != praxisWrapperSchema ||
		w.manifest.SourceVerifyingKeySHA256 != keySHA || w.manifest.Stage.Constraints <= 0 {
		return nil, errors.New("the Praxis wrapper setup differs from the registered Proof B key")
	}
	if err := readSetupKey(filepath.Join(directory, praxisWrapperStage+".vk"), w.manifest.Stage.VerifyKey,
		setupVerifyingLimit, &w.key); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *praxisWrapper) prove(cert *releaseCertificate) (groth16.Proof, error) {
	program, err := setupProgramPin()
	if err != nil || program != w.manifest.Program {
		return nil, errors.New("the Praxis wrapper setup requires the selected prover executable")
	}
	cs, err := compilePraxisWrapper(&cert.key)
	if err != nil {
		return nil, err
	}
	if cs.GetNbConstraints() != w.manifest.Stage.Constraints {
		return nil, errors.New("the compiled circuit differs from the prepared Praxis wrapper setup")
	}
	var pk groth377.ProvingKey
	if err := readSetupKey(filepath.Join(w.directory, praxisWrapperStage+".pk"), w.manifest.Stage.ProvingKey,
		setupProvingLimit, &pk); err != nil {
		return nil, err
	}
	proofB, err := stdgroth16.ValueOfProof[sw_bn254.G1Affine, sw_bn254.G2Affine](&cert.proof)
	if err != nil {
		return nil, err
	}
	return proveAndVerify(ecc.BLS12_377, ecc.BW6_761, praxisWrapperStage, cs, &pk, &w.key,
		&releaseRelationCircuit{Instance: digestLimbs(cert.instance), Proof: proofB})
}

func wrappedReleaseShape(instance digest, key *groth377.VerifyingKey) (*wrappedReleaseCircuit, error) {
	if len(key.G1.K) != 4 || len(key.CommitmentKeys) != 1 || len(key.PublicAndCommitmentCommitted) != 1 {
		return nil, errors.New("the native wrapper requires two public scalars and one commitment")
	}
	fixed, err := stdgroth16.ValueOfVerifyingKeyFixed[sw_bls12377.G1Affine, sw_bls12377.G2Affine, sw_bls12377.GT](key)
	if err != nil {
		return nil, err
	}
	placeholder := segmentProof{Commitments: make([]pedersen.Commitment[sw_bls12377.G1Affine], 1)}
	return wrapperShape(instance, key, fixed, placeholder), nil
}

func compileWrappedRelease(instance digest, key *groth377.VerifyingKey, options ...frontend.CompileOption) (*bw6cs.R1CS, error) {
	shape, err := wrappedReleaseShape(instance, key)
	if err != nil {
		return nil, err
	}
	cs, err := compilePath(ecc.BW6_761, "praxis-native-wrapper-verifier", shape, options...)
	if err != nil {
		return nil, err
	}
	return cs.(*bw6cs.R1CS), nil
}

func wrappedPraxisBase(cs *bw6cs.R1CS) (*bqs.WideLinkedSystem, error) {
	inputs := make([]bqs.WideLinkedInput, cs.GetNbSecretVariables())
	for i := range inputs {
		inputs[i].Shared = i
	}
	return bqs.NewWideLinkedSystem(len(inputs), []bqs.WideLinkedBlock{{Source: cs, Inputs: inputs}})
}

func (w *praxisWrapper) publicStatement(instance digest, registrationSchema int) (*bqs.WideLinkedSystem, error) {
	var cs *bw6cs.R1CS
	var err error
	switch registrationSchema {
	case compactPraxisRegistration:
		cs, err = compileCompactWrappedRelease(instance, &w.key, compactPairingOptions{})
	case optimizedPraxisRegistration:
		cs, err = compileCompactWrappedRelease(instance, &w.key, compactPairingOptions{groupFixedLines: true, compressedSquares: true})
	case fusedPraxisRegistration:
		cs, err = compileCompactWrappedRelease(instance, &w.key, compactPairingOptions{
			groupFixedLines: true, seededMiller: true, reuseMillerG2: true, fuseMillerSquare: true,
		})
	case wrappedPraxisRegistration:
		cs, err = compileWrappedRelease(instance, &w.key)
	default:
		return nil, errors.New("invalid Praxis wrapper registration schema")
	}
	if err != nil {
		return nil, err
	}
	base, err := wrappedPraxisBase(cs)
	if err != nil {
		return nil, err
	}
	return base.SubstituteProducts(wideReleaseProductBudget)
}

func wrappedPraxisWitness(proof groth16.Proof) (witness.Witness, error) {
	converted, err := stdgroth16.ValueOfProof[sw_bls12377.G1Affine, sw_bls12377.G2Affine](proof)
	if err != nil {
		return nil, err
	}
	return frontend.NewWitness(&wrappedReleaseCircuit{Proof: converted}, bw6fr.Modulus())
}
