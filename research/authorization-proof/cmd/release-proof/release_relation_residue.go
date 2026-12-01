package main

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

type directMillerResidue struct {
	Accumulator, Inverse directfp.Fp12
	Correction           directfp.Fp6
	FoldFixed            bool       `gnark:"-"`
	FixedInverse         bn254.E12  `gnark:"-"`
}

func (c *directMillerResidue) Define(api frontend.API) error {
	if c.FoldFixed {
		return directfp.AssertFoldedMillerResidue(api, c.Accumulator, c.Inverse, &c.Correction, c.FixedInverse)
	}
	return directfp.AssertMillerResidue(api, c.Accumulator, c.Inverse, c.Correction)
}

type directMillerUnitResidue struct {
	Accumulator, Inverse directfp.Fp12
	FixedInverse         bn254.E12 `gnark:"-"`
}

func (c *directMillerUnitResidue) Define(api frontend.API) error {
	return directfp.AssertFoldedMillerResidue(api, c.Accumulator, c.Inverse, nil, c.FixedInverse)
}

func bindMillerUnitResidue(kind, millerWire string, accumulator, inverse, fixedInverse bn254.E12, link *linkedRelease) error {
	shape := &directMillerUnitResidue{FixedInverse: fixedInverse}
	terminal, err := link.compileStage("release-"+kind+"-residue-terminal", shape)
	if err != nil {
		return err
	}
	finish := *shape
	finish.Accumulator = directfp.ValueOfFp12(accumulator)
	finish.Inverse = directfp.ValueOfFp12(inverse)
	if err := link.bindStage(kind+"-residue-terminal", terminal, &finish,
		sharedReleasePort("Accumulator", millerWire), sharedReleasePort("Inverse", kind+".residue.inverse")); err != nil {
		return err
	}
	if link.publicOnly {
		return nil
	}
	var one fp.Element
	one.SetOne()
	accumulator.C0.B0.A0.Add(&accumulator.C0.B0.A0, &one)
	if accumulator.IsZero() {
		accumulator.C0.B0.A0.SetOne()
	}
	finish.Accumulator = directfp.ValueOfFp12(accumulator)
	err = solveReleaseRelation(terminal, &finish)
	var failure *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &failure) {
		return fmt.Errorf("the unit residue equation must reject a changed accumulator: %v", err)
	}
	return nil
}

func millerResidueCorrection(accumulator, inverse, fixed bn254.E12) bn254.E12 {
	var squared, factor, correction bn254.E12
	squared.FrobeniusSquare(&inverse)
	factor.Mul(&inverse, &squared).Frobenius(&factor)
	squared.Inverse(&squared)
	correction.Mul(&accumulator, &factor).Mul(&correction, &squared).Mul(&correction, &fixed)
	return correction
}

type millerResidueWitness struct {
	inverse, root, correction bn254.E12
	loopExponent              big.Int
}

// Section 4 of https://eprint.iacr.org/2024/640 combines the root exponent
// with the Miller loop. The correction can be any nonzero Fp6 element.
// Fp6* consists of r-th powers since r is coprime to p^6-1.
func prepareMillerResidueWitness(miller bn254.E12) (result millerResidueWitness, err error) {
	p, r := fp.Modulus(), fr.Modulus()
	quotientOrder := new(big.Int).Exp(p, big.NewInt(6), nil)
	quotientOrder.Add(quotientOrder, big.NewInt(1))
	subfieldOrder := new(big.Int).Sub(quotientOrder, big.NewInt(2))
	var cofactor, remainder big.Int
	cofactor.QuoRem(quotientOrder, r, &remainder)
	one := big.NewInt(1)
	if miller.IsZero() || remainder.Sign() != 0 || new(big.Int).GCD(nil, nil, subfieldOrder, r).Cmp(one) != 0 {
		return result, errors.New("the Miller value and BN254 subfield orders do not match the residue relation")
	}

	var digit big.Int
	for i := len(bn254.LoopCounter) - 1; i >= 0; i-- {
		result.loopExponent.Lsh(&result.loopExponent, 1).Add(&result.loopExponent, digit.SetInt64(int64(bn254.LoopCounter[i])))
	}
	lambda := new(big.Int).Exp(p, big.NewInt(3), nil)
	lambda.Sub(lambda, new(big.Int).Mul(p, p)).Add(lambda, p).Add(lambda, &result.loopExponent)
	if new(big.Int).GCD(nil, nil, lambda, quotientOrder).Cmp(r) != 0 {
		return result, errors.New("the Frobenius exponent must have gcd r with the quotient group order")
	}
	// In the quotient by Fp6*, the Miller value belongs to the subgroup of
	// order (p^6+1)/r. This power cancels it there and leaves the correction.
	inversePower := new(big.Int).ModInverse(lambda, &cofactor)
	if inversePower == nil {
		return result, errors.New("the Frobenius exponent has no inverse modulo the quotient cofactor")
	}
	inversePower.Neg(inversePower).Mod(inversePower, &cofactor)
	result.inverse.Exp(miller, inversePower)
	result.root.Inverse(&result.inverse)
	result.correction.Exp(result.inverse, lambda).Mul(&result.correction, &miller)
	if !result.correction.C1.IsZero() || result.correction.IsZero() {
		return result, errors.New("the retained Miller correction is outside Fp6*")
	}
	return result, nil
}

func bindMillerResidue(kind, millerWire string, accumulator bn254.E12, residue millerResidueWitness,
	fixedInverse *bn254.E12, link *linkedRelease) error {
	shape := &directMillerResidue{}
	if fixedInverse != nil {
		shape.FoldFixed = true
		shape.FixedInverse = *fixedInverse
	}
	terminal, err := link.compileStage("release-"+kind+"-residue-terminal", shape)
	if err != nil {
		return err
	}
	finish := *shape
	finish.Accumulator = directfp.ValueOfFp12(accumulator)
	finish.Inverse = directfp.ValueOfFp12(residue.inverse)
	finish.Correction = directfp.ValueOfFp12(residue.correction).C0
	if err := link.bindStage(kind+"-residue-terminal", terminal, &finish,
		sharedReleasePort("Accumulator", millerWire), sharedReleasePort("Inverse", kind+".residue.inverse"),
		sharedReleasePort("Correction", kind+".residue.correction")); err != nil {
		return err
	}
	if link != nil && link.publicOnly {
		return nil
	}

	var one fp.Element
	one.SetOne()
	accumulator.C0.B0.A0.Add(&accumulator.C0.B0.A0, &one)
	if accumulator.IsZero() {
		accumulator.C0.B0.A0.SetOne()
	}
	finish.Accumulator = directfp.ValueOfFp12(accumulator)
	err = solveReleaseRelation(terminal, &finish)
	var failure *bn254cs.UnsatisfiedConstraintError
	// The changed accumulator is canonical and nonzero. Its only use
	// after those checks is in the fused residue equation.
	if !errors.As(err, &failure) {
		return fmt.Errorf("the residue equation must reject a changed accumulator: %v", err)
	}
	finish.Accumulator = directfp.ValueOfFp12(bn254.E12{})
	finish.Correction = finish.Accumulator.C0
	if err := solveReleaseRelation(terminal, &finish); err == nil {
		return errors.New("the residue equation accepted a zero accumulator and correction")
	}
	return nil
}
