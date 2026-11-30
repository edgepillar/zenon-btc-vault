package main

import (
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bw6fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	groth254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	bw6cs "github.com/consensys/gnark/constraint/bw6-761"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

func linkReleaseProofInputs(link *linkedRelease, cert *releaseCertificate, challenge fr.Element) error {
	point := directG1Assignment(cert.proof.Commitments[0])
	transcript, err := link.compileStage("linked-release-transcript", &directReleaseTranscript{})
	if err != nil {
		return err
	}
	if err := link.addStage("transcript", transcript, &directReleaseTranscript{
		X: point.X, Y: point.Y, Curve: point.Curve, Challenge: challenge,
	}, sharedReleasePort("X", "proof.commitment_X"), sharedReleasePort("Y", "proof.commitment_Y"),
		sharedReleasePort("Curve", "transcript.curve"), sharedReleasePort("Challenge", "transcript.challenge")); err != nil {
		return err
	}
	membership, err := link.compileStage("linked-release-g2-membership", &directG2Membership{})
	if err != nil {
		return err
	}
	return link.addStage("g2-membership", membership, &directG2Membership{directG2Point(cert.proof.Bs)},
		sharedReleasePort("Point", "proof.B"))
}

func acceptsReleaseKey(key *groth254.VerifyingKey) bool {
	return len(key.G1.K) == 4 && len(key.CommitmentKeys) == 1 &&
		len(key.PublicAndCommitmentCommitted) == 1 && len(key.PublicAndCommitmentCommitted[0]) == 0
}

func assembleLinkedRelease(cert *releaseCertificate, keepShapes, publicOnly bool) (*linkedRelease, error) {
	if !acceptsReleaseKey(&cert.key) || len(cert.proof.Commitments) != 1 {
		return nil, errors.New("the certificate requires a different release verifier")
	}
	scalars, err := commitmentScalars(cert)
	if err != nil {
		return nil, err
	}
	link := &linkedRelease{wires: make(map[string]int), instanceKey: [3]bn254.G1Affine(cert.key.G1.K[:3]), publicOnly: publicOnly}
	if keepShapes {
		link.shapes = make(map[*bn254cs.R1CS]frontend.Circuit)
	}
	if err := linkReleaseProofInputs(link, cert, scalars[2]); err != nil {
		return nil, err
	}
	if err := bindDirectGroth16(cert, scalars, link); err != nil {
		return nil, err
	}
	if err := bindDirectPedersen(cert, link); err != nil {
		return nil, err
	}
	return link, nil
}

// Only the key and instance enter the registration-side assembler. The
// generator placeholders provide typed frontend assignments and do not
// supply any of the shared wires to the public statement.
func assemblePublicRelease(key groth254.VerifyingKey, instance digest) (*linkedRelease, error) {
	_, _, g1, g2 := bn254.Generators()
	placeholder := releaseCertificate{key: key, instance: instance}
	placeholder.proof.Ar = g1
	placeholder.proof.Krs = g1
	placeholder.proof.Bs = g2
	placeholder.proof.Commitments = []bn254.G1Affine{g1}
	placeholder.proof.CommitmentPok = g1
	return assembleLinkedRelease(&placeholder, true, true)
}

func compileWideStages(link *linkedRelease) (map[*bn254cs.R1CS]constraint.ConstraintSystem, int, error) {
	wider := make(map[*bn254cs.R1CS]constraint.ConstraintSystem, len(link.shapes))
	rows := 0
	for _, stage := range link.stages {
		source, found := wider[stage.source]
		if !found {
			shape := link.shapes[stage.source]
			if shape == nil {
				return nil, 0, fmt.Errorf("missing circuit shape for %s", stage.name)
			}
			cs, err := compilePath(ecc.BW6_761, "wide-"+stage.name, shape)
			if err != nil {
				return nil, 0, err
			}
			wide, ok := cs.(*bw6cs.R1CS)
			if !ok || len(wide.GetCommitments().CommitmentIndexes()) != 0 {
				return nil, 0, fmt.Errorf("%s requires a BW6-761 R1CS without backend commitments", stage.name)
			}
			if !slices.Equal(stage.source.Public, wide.Public) || !slices.Equal(stage.source.Secret, wide.Secret) {
				return nil, 0, fmt.Errorf("%s changed its original wire bindings", stage.name)
			}
			source, wider[stage.source] = wide, wide
		}
		rows += source.GetNbConstraints()
	}
	return wider, rows, nil
}

func newWideBooleanRelease(link *linkedRelease, instance [32]byte,
	wider map[*bn254cs.R1CS]constraint.ConstraintSystem) (*bqs.WideLinkedSystem, bw6fr.Vector, []int, error) {
	blocks, values, indices, err := link.booleanBlocks(instance)
	if err != nil {
		return nil, nil, nil, err
	}
	wideBlocks := make([]bqs.WideLinkedBlock, len(blocks))
	var integer big.Int
	for i, block := range blocks {
		inputs := make([]bqs.WideLinkedInput, len(block.Inputs))
		for j, input := range block.Inputs {
			inputs[j].Shared = input.Shared
			if input.Shared == -1 {
				inputs[j].Fixed.SetBigInt(input.Fixed.BigInt(&integer))
			}
		}
		source, ok := wider[block.Source].(*bw6cs.R1CS)
		if !ok {
			return nil, nil, nil, errors.New("the compiled release stage is missing from the wider field")
		}
		wideBlocks[i] = bqs.WideLinkedBlock{Source: source, Inputs: inputs}
	}
	shared := make(bw6fr.Vector, len(values))
	for i, value := range values {
		shared[i].SetBigInt(value.BigInt(&integer))
	}
	system, err := bqs.NewWideLinkedSystem(len(shared), wideBlocks)
	if err != nil {
		return nil, nil, nil, err
	}
	return system, shared, indices, nil
}

const wideReleaseProductBudget = 128
