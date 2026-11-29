package main

import (
	"errors"
	"math/big"
	"strings"
	"testing"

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
}

func (c *directMillerResidue) Define(api frontend.API) error {
	return directfp.AssertMillerResidue(api, c.Accumulator, c.Inverse, c.Correction)
}

type millerResidueWitness struct {
	inverse, root, correction bn254.E12
	loopExponent              big.Int
}

// Section 4 of https://eprint.iacr.org/2024/640 combines the root exponent
// with the Miller loop. The correction can be any nonzero Fp6 element.
// Fp6* consists of r-th powers since r is coprime to p^6-1.
func prepareMillerResidueWitness(t *testing.T, miller bn254.E12) (result millerResidueWitness) {
	t.Helper()
	p, r := fp.Modulus(), fr.Modulus()
	quotientOrder := new(big.Int).Exp(p, big.NewInt(6), nil)
	quotientOrder.Add(quotientOrder, big.NewInt(1))
	subfieldOrder := new(big.Int).Sub(quotientOrder, big.NewInt(2))
	var cofactor, remainder big.Int
	cofactor.QuoRem(quotientOrder, r, &remainder)
	one := big.NewInt(1)
	if miller.IsZero() || remainder.Sign() != 0 || new(big.Int).GCD(nil, nil, subfieldOrder, r).Cmp(one) != 0 {
		t.Fatal("the Miller value and BN254 subfield orders do not match the residue relation")
	}

	var digit big.Int
	for i := len(bn254.LoopCounter) - 1; i >= 0; i-- {
		result.loopExponent.Lsh(&result.loopExponent, 1).Add(&result.loopExponent, digit.SetInt64(int64(bn254.LoopCounter[i])))
	}
	lambda := new(big.Int).Exp(p, big.NewInt(3), nil)
	lambda.Sub(lambda, new(big.Int).Mul(p, p)).Add(lambda, p).Add(lambda, &result.loopExponent)
	if new(big.Int).GCD(nil, nil, lambda, quotientOrder).Cmp(r) != 0 {
		t.Fatal("the Frobenius exponent must have gcd r with the quotient group order")
	}
	// In the quotient by Fp6*, the Miller value belongs to the subgroup of
	// order (p^6+1)/r. This power cancels it there and leaves the correction.
	inversePower := new(big.Int).ModInverse(lambda, &cofactor)
	if inversePower == nil {
		t.Fatal("the Frobenius exponent has no inverse modulo the quotient cofactor")
	}
	inversePower.Neg(inversePower).Mod(inversePower, &cofactor)
	result.inverse.Exp(miller, inversePower)
	result.root.Inverse(&result.inverse)
	result.correction.Exp(result.inverse, lambda).Mul(&result.correction, &miller)
	if !result.correction.C1.IsZero() || result.correction.IsZero() {
		t.Fatal("the retained Miller correction is outside Fp6*")
	}
	return result
}

func checkRetainedMillerResidue(t *testing.T, kind, millerWire string, accumulator bn254.E12, residue millerResidueWitness, link *linkedRelease) {
	t.Helper()
	terminal := link.compileStage(t, "release-"+kind+"-residue-terminal", &directMillerResidue{})
	finish := directMillerResidue{
		Accumulator: directfp.ValueOfFp12(accumulator), Inverse: directfp.ValueOfFp12(residue.inverse),
		Correction: directfp.ValueOfFp12(residue.correction).C0,
	}
	if err := solveOrLinkReleaseStage(t, link, kind+"-residue-terminal", terminal, &finish,
		sharedReleasePort("Accumulator", millerWire), sharedReleasePort("Inverse", kind+".residue.inverse"),
		sharedReleasePort("Correction", kind+".residue.correction")); err != nil {
		t.Fatal(err)
	}
	if link != nil && link.publicOnly {
		return
	}

	var one fp.Element
	one.SetOne()
	accumulator.C0.B0.A0.Add(&accumulator.C0.B0.A0, &one)
	finish.Accumulator = directfp.ValueOfFp12(accumulator)
	err := solveDirectRelation(t, terminal, &finish)
	var failure *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &failure) || failure.CID < terminal.GetNbConstraints()-48 {
		t.Fatalf("the residue equation must reject a changed accumulator: %v", err)
	}
	finish.Accumulator = directfp.ValueOfFp12(bn254.E12{})
	finish.Correction = finish.Accumulator.C0
	if err := solveDirectRelation(t, terminal, &finish); err == nil {
		t.Fatal("the residue equation accepted a zero accumulator and correction")
	}
	t.Logf("DIRECT_%s_RESIDUE terminal_constraints=%d correction_field=Fp6 independent_power_steps=0 zero_accumulator=rejected changed_terminal=rejected",
		strings.ToUpper(kind), terminal.GetNbConstraints())
}
