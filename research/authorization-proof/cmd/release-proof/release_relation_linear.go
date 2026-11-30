package main

import (
	"errors"
	"fmt"
	"math/big"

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

func bindReleaseLinear(cert *releaseCertificate, challenge fr.Element, expected bn254.G1Affine, link *linkedRelease) error {
	digits := &directScalarDigits{Scalar: challenge, Digits: make([]frontend.Variable, fr.Bits)}
	decompose, err := link.compileStage("release-g1-challenge-digits", &directScalarDigits{Digits: make([]frontend.Variable, fr.Bits)})
	if err != nil {
		return err
	}
	add, err := link.compileStage("release-g1-input-addition", &directG1Sum{})
	if err != nil {
		return err
	}

	const digitWires = "transcript.challenge.digits"
	integer := challenge.BigInt(new(big.Int))
	for j := range digits.Digits {
		digits.Digits[j] = integer.Bit(j)
	}
	if err := link.bindStage("challenge-digits", decompose, digits,
		sharedReleasePort("Scalar", "transcript.challenge"), sharedReleasePort("Digits", digitWires)); err != nil {
		return err
	}

	accumulator := releaseInstancePoint([3]bn254.G1Affine(cert.key.G1.K[:3]), cert.instance)
	base := cert.key.G1.K[3]
	beforeWire := "instance.point"
	const size = directfp.G1WindowBits
	var assignment directG1WindowStep
	var window constraint.ConstraintSystem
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
		window, err = link.compileStage(stage, &directG1WindowStep{Table: assignment.Table})
		if err != nil {
			return err
		}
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
		if err := link.bindStage(stage, window, &assignment, ports...); err != nil {
			return fmt.Errorf("G1 challenge window %d: %v", offset/size, err)
		}
		beforeWire = stage
	}
	commitment := cert.proof.Commitments[0]
	var linear bn254.G1Affine
	linear.Add(&accumulator, &commitment)
	if !linear.Equal(&expected) {
		return errors.New("the constrained G1 combination differs from the pairing input")
	}
	last := &directG1Sum{A: directG1Point(accumulator), B: directG1Point(commitment), Result: directG1Point(linear)}
	if err := link.bindStage("groth16-linear", add, last, sharedReleasePort("A", beforeWire),
		sharedReleasePort("B", "proof.commitment"), sharedReleasePort("Result", "groth16.linear")); err != nil {
		return err
	}
	if link != nil && link.publicOnly {
		return nil
	}
	var neg bn254.G1Affine
	neg.Neg(&linear)
	last.Result = directG1Point(neg)
	if err := solveReleaseRelation(add, last); err == nil {
		return errors.New("the G1 input combination accepted a changed result")
	}
	identity := directG1Point(bn254.G1Affine{})
	assignment.Before, assignment.After = identity, identity
	assignment.Digits = [size]frontend.Variable{0, 0, 0, 0}
	if err := solveReleaseRelation(window, &assignment); err != nil {
		return fmt.Errorf("zero window from the identity: %v", err)
	}
	assignment.Digits[0] = 2
	if err := solveReleaseRelation(window, &assignment); err == nil {
		return errors.New("the G1 window accepted a non-Boolean digit")
	}
	neg.Neg(&commitment)
	if err := solveReleaseRelation(add, &directG1Sum{A: directG1Point(commitment), B: directG1Point(neg), Result: identity}); err != nil {
		return fmt.Errorf("addition with the inverse: %v", err)
	}
	return nil
}
