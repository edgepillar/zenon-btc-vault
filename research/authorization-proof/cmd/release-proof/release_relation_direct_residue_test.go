package main

import (
	"errors"
	"fmt"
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

type directResidueSquare struct{ Before, After directfp.Fp12 }

func (c *directResidueSquare) Define(api frontend.API) error {
	return directfp.AssertResidueSquare(api, c.Before, c.After)
}

type directResidueSquareMultiply struct{ Before, After, Root directfp.Fp12 }

func (c *directResidueSquareMultiply) Define(api frontend.API) error {
	return directfp.AssertResidueSquareMultiply(api, c.Before, c.After, c.Root)
}

type directResidueTerminal struct{ Miller, Root, Power directfp.Fp12 }

func (c *directResidueTerminal) Define(api frontend.API) error {
	return directfp.AssertResidueTerminal(api, c.Miller, c.Root, c.Power)
}

// In the cyclic group Fp12*, the image of taking an r-th power is the
// kernel of exponentiation by (p^12-1)/r. Check the former using a root
// witness, exponentiation by p-r, and a Frobenius multiplication check.
func checkRetainedPairingResidue(t *testing.T, kind, millerWire string, miller bn254.E12, link *linkedRelease) {
	t.Helper()
	r := fr.Modulus()
	p := fp.Modulus()
	groupOrder := new(big.Int).Exp(p, big.NewInt(12), nil)
	groupOrder.Sub(groupOrder, big.NewInt(1))
	var exponent, remainder big.Int
	exponent.QuoRem(groupOrder, r, &remainder)
	if remainder.Sign() != 0 || miller.IsZero() {
		t.Fatal("the residue check requires a nonzero Miller value and the BN254 subgroup order")
	}
	rootExponent := new(big.Int).ModInverse(r, &exponent)
	if rootExponent == nil {
		t.Fatal("BN254 target-field cofactor has no inverse for root selection")
	}
	var root bn254.E12
	root.Exp(miller, rootExponent)
	square := compileDirectRelation(t, "release-"+kind+"-residue-square", &directResidueSquare{})
	squareMultiply := compileDirectRelation(t, "release-"+kind+"-residue-square-multiply", &directResidueSquareMultiply{})
	terminal := compileDirectRelation(t, "release-"+kind+"-residue-terminal", &directResidueTerminal{})
	smallExponent := new(big.Int).Sub(p, r)
	var accumulator bn254.E12
	accumulator.SetOne()
	rootValue := directfp.ValueOfFp12(root)
	rootWire := kind + ".residue.root"
	beforePort := fixedReleasePort("Before")
	multiplies := 0
	for i := smallExponent.BitLen() - 1; i >= 0; i-- {
		before := directfp.ValueOfFp12(accumulator)
		accumulator.Square(&accumulator)
		nextWire := fmt.Sprintf("%s.residue.%d", kind, i)
		afterPort := sharedReleasePort("After", nextWire)
		var err error
		if smallExponent.Bit(i) != 0 {
			multiplies++
			accumulator.Mul(&accumulator, &root)
			err = solveOrLinkReleaseStage(t, link, nextWire, squareMultiply, &directResidueSquareMultiply{
				Before: before, After: directfp.ValueOfFp12(accumulator), Root: rootValue,
			}, beforePort, afterPort, sharedReleasePort("Root", rootWire))
		} else {
			err = solveOrLinkReleaseStage(t, link, nextWire, square, &directResidueSquare{
				Before: before, After: directfp.ValueOfFp12(accumulator),
			}, beforePort, afterPort)
		}
		if err != nil {
			t.Fatalf("residue step %d: %v", i, err)
		}
		beforePort = sharedReleasePort("Before", nextWire)
	}
	var image, combined bn254.E12
	image.Exp(root, p)
	if !combined.Mul(&miller, &accumulator).Equal(&image) {
		t.Fatal("the residue trace differs from the native p-power relation")
	}
	finish := directResidueTerminal{Miller: directfp.ValueOfFp12(miller), Root: rootValue, Power: directfp.ValueOfFp12(accumulator)}
	if err := solveOrLinkReleaseStage(t, link, kind+"-residue-terminal", terminal, &finish,
		sharedReleasePort("Miller", millerWire), sharedReleasePort("Root", rootWire),
		sharedReleasePort("Power", beforePort.shared)); err != nil {
		t.Fatal(err)
	}

	var one fp.Element
	one.SetOne()
	miller.C0.B0.A0.Add(&miller.C0.B0.A0, &one)
	finish.Miller = directfp.ValueOfFp12(miller)
	err := solveDirectRelation(t, terminal, &finish)
	var failure *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &failure) || failure.CID < terminal.GetNbConstraints()-48 {
		t.Fatalf("the residue step must reject a changed terminal value: %v", err)
	}
	var unit bn254.E12
	unit.SetOne()
	zero := directfp.ValueOfFp12(bn254.E12{})
	if err := solveDirectRelation(t, squareMultiply, &directResidueSquareMultiply{Before: directfp.ValueOfFp12(unit), After: zero, Root: zero}); err == nil {
		t.Fatal("the residue step accepted a zero root")
	}
	t.Logf("DIRECT_%s_RESIDUE square_only=%d square_multiply=%d square_constraints=%d square_multiply_constraints=%d terminal_constraints=%d external_commitments=0 zero_root=rejected changed_terminal=rejected",
		strings.ToUpper(kind), smallExponent.BitLen()-multiplies, multiplies, square.GetNbConstraints(), squareMultiply.GetNbConstraints(), terminal.GetNbConstraints())
}
