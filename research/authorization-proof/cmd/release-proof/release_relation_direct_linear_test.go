package main

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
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

type directG1WindowStep struct {
	Before, After directfp.G1Point
	Digits        [directfp.G1WindowBits]frontend.Variable
	Table         [1 << directfp.G1WindowBits]directfp.G1Point `gnark:"-"`
}

func (c *directG1WindowStep) Define(api frontend.API) error {
	return directfp.AssertG1WindowAdd(api, c.Before, c.After, c.Table, c.Digits)
}

type directG1Sum struct{ A, B, Result directfp.G1Point }

func (c *directG1Sum) Define(api frontend.API) error {
	return directfp.AssertG1Sum(api, c.A, c.B, c.Result)
}

func directG1Point(p bn254.G1Affine) directfp.G1Point {
	return directfp.G1Point{X: baseFieldLimbs(p.X.BigInt(new(big.Int))), Y: baseFieldLimbs(p.Y.BigInt(new(big.Int)))}
}

// releaseInstancePoint fixes the public contribution to the G1 combination
// from the selected verifying key and the exact 32-byte instance.
func releaseInstancePoint(key [3]bn254.G1Affine, instance [32]byte) bn254.G1Affine {
	result := key[0]
	var term bn254.G1Affine
	for i := range 2 {
		scalar := new(big.Int).SetBytes(instance[16*i : 16*(i+1)])
		term.ScalarMultiplication(&key[i+1], scalar)
		result.Add(&result, &term)
	}
	return result
}

func qualifyDirectReleaseLinear(t *testing.T, cert *releaseCertificate, challenge fr.Element, expected bn254.G1Affine, link *linkedRelease) {
	t.Helper()
	digits := &directScalarDigits{Scalar: challenge, Digits: make([]frontend.Variable, fr.Bits)}
	decompose := link.compileStage(t, "release-g1-challenge-digits", &directScalarDigits{Digits: make([]frontend.Variable, fr.Bits)})
	add := link.compileStage(t, "release-g1-input-addition", &directG1Sum{})

	const digitWires = "transcript.challenge.digits"
	integer := challenge.BigInt(new(big.Int))
	for j := range digits.Digits {
		digits.Digits[j] = integer.Bit(j)
	}
	if err := solveOrLinkReleaseStage(t, link, "challenge-digits", decompose, digits,
		sharedReleasePort("Scalar", "transcript.challenge"), sharedReleasePort("Digits", digitWires)); err != nil {
		t.Fatal(err)
	}

	accumulator := releaseInstancePoint([3]bn254.G1Affine(cert.key.G1.K[:3]), cert.instance)
	base := cert.key.G1.K[3]
	beforeWire := "instance.point"
	const size = directfp.G1WindowBits
	var assignment directG1WindowStep
	var window constraint.ConstraintSystem
	windowRows := 0
	for offset := 0; offset < fr.Bits; offset += size {
		assignment.Before = directG1Point(accumulator)
		var multiples [1 << size]bn254.G1Affine
		for j := range multiples {
			if j != 0 {
				multiples[j].Add(&multiples[j-1], &base)
			}
			assignment.Table[j] = directG1Point(multiples[j])
		}
		stage := fmt.Sprintf("challenge-window-%d", offset/size)
		// The fixed key table is part of the circuit coefficients. The
		// witness supplies the digits and the linked accumulator points.
		window = link.compileStage(t, stage, &directG1WindowStep{Table: assignment.Table})
		windowRows += window.GetNbConstraints()
		ports := []releasePort{sharedReleasePort("Before", beforeWire), sharedReleasePort("After", stage)}
		multiple := 0
		for bit := range size {
			index := offset + bit
			value := integer.Bit(index)
			assignment.Digits[bit] = value
			multiple |= int(value) << bit
			field := fmt.Sprintf("Digits_%d", bit)
			if index < fr.Bits {
				ports = append(ports, sharedReleasePort(field, fmt.Sprintf("%s_%d", digitWires, index)))
			} else {
				ports = append(ports, fixedReleasePort(field))
			}
			base.Double(&base)
		}
		accumulator.Add(&accumulator, &multiples[multiple])
		assignment.After = directG1Point(accumulator)
		if err := solveOrLinkReleaseStage(t, link, stage, window, &assignment, ports...); err != nil {
			t.Fatalf("G1 challenge window %d: %v", offset/size, err)
		}
		beforeWire = stage
	}
	commitment := cert.proof.Commitments[0]
	var linear bn254.G1Affine
	linear.Add(&accumulator, &commitment)
	if !linear.Equal(&expected) {
		t.Fatal("the constrained G1 combination differs from the pairing input")
	}
	last := &directG1Sum{A: directG1Point(accumulator), B: directG1Point(commitment), Result: directG1Point(linear)}
	if err := solveOrLinkReleaseStage(t, link, "groth16-linear", add, last, sharedReleasePort("A", beforeWire),
		sharedReleasePort("B", "proof.commitment"), sharedReleasePort("Result", "groth16.linear")); err != nil {
		t.Fatal(err)
	}
	if link != nil && link.publicOnly {
		return
	}
	var neg bn254.G1Affine
	neg.Neg(&linear)
	last.Result = directG1Point(neg)
	if err := solveDirectRelation(t, add, last); err == nil {
		t.Fatal("the G1 input combination accepted a changed result")
	}
	identity := directG1Point(bn254.G1Affine{})
	assignment.Before, assignment.After = identity, identity
	assignment.Digits = [size]frontend.Variable{0, 0, 0, 0}
	if err := solveDirectRelation(t, window, &assignment); err != nil {
		t.Fatalf("zero window from the identity: %v", err)
	}
	assignment.Digits[0] = 2
	if err := solveDirectRelation(t, window, &assignment); err == nil {
		t.Fatal("the G1 window accepted a non-Boolean digit")
	}
	neg.Neg(&commitment)
	if err := solveDirectRelation(t, add, &directG1Sum{A: directG1Point(commitment), B: directG1Point(neg), Result: identity}); err != nil {
		t.Fatalf("addition with the inverse: %v", err)
	}
	t.Logf("DIRECT_GROTH16_LINEAR public_terms=2 challenge_windows=%d total_window_constraints=%d addition_constraints=%d backend_commitments=0 changed_result=rejected invalid_digit=rejected identity=verified",
		(fr.Bits+size-1)/size, windowRows, add.GetNbConstraints())
}
