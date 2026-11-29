package main

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

type directScalarDigits struct {
	Scalar frontend.Variable
	Digits []frontend.Variable
}

func (c *directScalarDigits) Define(api frontend.API) error {
	bits := api.ToBinary(c.Scalar, len(c.Digits))
	for i, bit := range bits {
		api.AssertIsEqual(bit, c.Digits[i])
	}
	return nil
}

type directG1ScalarStep struct {
	Before, Base, After directfp.G1Point
	Digit               frontend.Variable `gnark:",public"`
}

func (c *directG1ScalarStep) Define(api frontend.API) error {
	return directfp.AssertG1ScalarStep(api, c.Before, c.Base, c.After, c.Digit)
}

type directG1Sum struct{ A, B, Result directfp.G1Point }

func (c *directG1Sum) Define(api frontend.API) error {
	return directfp.AssertG1Sum(api, c.A, c.B, c.Result)
}

func directG1Point(p bn254.G1Affine) directfp.G1Point {
	return directfp.G1Point{X: baseFieldLimbs(p.X.BigInt(new(big.Int))), Y: baseFieldLimbs(p.Y.BigInt(new(big.Int)))}
}

func qualifyDirectReleaseLinear(t *testing.T, cert *releaseCertificate, scalars [3]fr.Element, expected bn254.G1Affine, link *linkedRelease) {
	t.Helper()
	digest := compileDirectRelation(t, "release-g1-instance-digits", &directScalarDigits{Digits: make([]frontend.Variable, 128)})
	challenge := compileDirectRelation(t, "release-g1-challenge-digits", &directScalarDigits{Digits: make([]frontend.Variable, fr.Bits)})
	step := compileDirectRelation(t, "release-g1-scalar-step", &directG1ScalarStep{})
	add := compileDirectRelation(t, "release-g1-input-addition", &directG1Sum{})

	var terms [4]bn254.G1Affine
	var termWires [4]string
	scalarWires := [3]string{"instance.high", "instance.low", "transcript.challenge"}
	transitions := 0
	for i, scalar := range scalars {
		scalarWire := scalarWires[i]
		digitWires := scalarWire + ".digits"
		width, decomposition := 128, digest
		if i == 2 {
			width, decomposition = fr.Bits, challenge
		}
		digits := make([]frontend.Variable, width)
		integer := scalar.BigInt(new(big.Int))
		for j := range digits {
			digits[j] = integer.Bit(j)
		}
		if err := solveOrLinkReleaseStage(t, link, scalarWire+"-digits", decomposition, &directScalarDigits{Scalar: scalar, Digits: digits},
			sharedReleasePort("Scalar", scalarWire), sharedReleasePort("Digits", digitWires)); err != nil {
			t.Fatalf("scalar %d decomposition: %v", i, err)
		}
		if i == 1 {
			var changed fr.Element
			one := fr.One()
			changed.Add(&scalar, &one)
			if err := solveDirectRelation(t, decomposition, &directScalarDigits{Scalar: changed, Digits: digits}); err == nil {
				t.Fatal("retained digits accepted a changed instance scalar")
			}
		}
		base := cert.key.G1.K[i+1]
		var accumulator bn254.G1Affine
		beforePort := fixedReleasePort("Before")
		for j := width - 1; j >= 0; j-- {
			before := directG1Point(accumulator)
			accumulator.Double(&accumulator)
			if integer.Bit(j) != 0 {
				accumulator.Add(&accumulator, &base)
			}
			afterWire := fmt.Sprintf("%s.point.%d", scalarWire, j)
			if err := solveOrLinkReleaseStage(t, link, afterWire, step, &directG1ScalarStep{
				Before: before, Base: directG1Point(base), After: directG1Point(accumulator), Digit: digits[j],
			}, beforePort, fixedReleasePort("Base"), sharedReleasePort("After", afterWire),
				sharedReleasePort("Digit", fmt.Sprintf("%s_%d", digitWires, j))); err != nil {
				t.Fatalf("scalar %d transition at digit %d: %v", i, j, err)
			}
			beforePort = sharedReleasePort("Before", afterWire)
			transitions++
		}
		terms[i] = accumulator
		termWires[i] = beforePort.shared
	}
	terms[3] = cert.proof.Commitments[0]
	termWires[3] = "proof.commitment"
	linear := cert.key.G1.K[0]
	beforePort := fixedReleasePort("A")
	for i, term := range terms {
		before := directG1Point(linear)
		linear.Add(&linear, &term)
		assignment := &directG1Sum{A: before, B: directG1Point(term), Result: directG1Point(linear)}
		resultWire := fmt.Sprintf("groth16.linear.%d", i)
		if i == len(terms)-1 {
			resultWire = "groth16.linear"
		}
		if err := solveOrLinkReleaseStage(t, link, resultWire, add, assignment, beforePort,
			sharedReleasePort("B", termWires[i]), sharedReleasePort("Result", resultWire)); err != nil {
			t.Fatalf("G1 input combination at term %d: %v", i, err)
		}
		beforePort = sharedReleasePort("A", resultWire)
		if i == len(terms)-1 {
			var wrong bn254.G1Affine
			wrong.Neg(&linear)
			assignment.Result = directG1Point(wrong)
			if err := solveDirectRelation(t, add, assignment); err == nil {
				t.Fatal("the G1 input combination accepted a changed result")
			}
		}
	}
	if !linear.Equal(&expected) {
		t.Fatal("the constrained G1 combination differs from the pairing input")
	}
	identity := directG1Point(bn254.G1Affine{})
	base := cert.key.G1.K[1]
	if err := solveDirectRelation(t, step, &directG1ScalarStep{Before: identity, Base: directG1Point(base), After: identity, Digit: 0}); err != nil {
		t.Fatalf("zero-bit transition from the identity: %v", err)
	}
	var neg bn254.G1Affine
	neg.Neg(&base)
	if err := solveDirectRelation(t, add, &directG1Sum{A: directG1Point(base), B: directG1Point(neg), Result: identity}); err != nil {
		t.Fatalf("addition with the inverse: %v", err)
	}
	t.Logf("DIRECT_GROTH16_LINEAR scalar_steps=%d additions=%d scalar_step_constraints=%d addition_constraints=%d backend_commitments=0 changed_instance=rejected changed_result=rejected identity=verified",
		transitions, len(terms), step.GetNbConstraints(), add.GetNbConstraints())
}
