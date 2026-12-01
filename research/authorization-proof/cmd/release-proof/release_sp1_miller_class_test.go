package main

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

func TestSP1MillerClassControls(t *testing.T) {
	classOf := func(value bn254.E12) directfp.MillerClass {
		t.Helper()
		class, err := directfp.ValueOfMillerClass(value)
		if err != nil {
			t.Fatal(err)
		}
		return class
	}
	bind := compileDirectRelation(t, "miller-class-representative", &directMillerClassOf{})
	var one, w, rescaled bn254.E12
	one.SetOne()
	w.C1.SetOne()
	rescaled.C1.B0.A0.SetUint64(37)
	infinity := classOf(w)
	identity := classOf(one)
	if err := solveDirectRelation(t, bind, &directMillerClassOf{directfp.ValueOfFp12(rescaled), infinity}); err != nil {
		t.Fatalf("the rescaled infinite chart: %v", err)
	}
	if err := solveDirectRelation(t, bind, &directMillerClassOf{directfp.ValueOfFp12(rescaled), identity}); err == nil {
		t.Fatal("a different projective chart was accepted")
	}
	if err := solveDirectRelation(t, bind, &directMillerClassOf{directfp.ValueOfFp12(bn254.E12{}), identity}); err == nil {
		t.Fatal("zero was accepted as a class representative")
	}

	scales := []directfp.MillerScale{{NegXOverY: directfp.Limbs{1, 0, 0, 0}, YInverse: directfp.Limbs{1, 0, 0, 0}}}
	lines := []directfp.MillerLine{{R0: directfp.ValueOfFp2(bn254.E2{}), R1: directfp.ValueOfFp2(bn254.E2{})}}
	step := compileDirectRelation(t, "miller-class-infinite-square", &directMillerClassStep{
		Square: true, Lines: make([]directfp.MillerLine, len(lines)), Scales: make([]directfp.MillerScale, len(scales)),
	})
	assignment := &directMillerClassStep{Before: infinity, After: identity, Lines: lines, Scales: scales}
	if err := solveDirectRelation(t, step, assignment); err != nil {
		t.Fatalf("the square of the infinite chart must be the identity class: %v", err)
	}
	assignment.After = infinity
	if err := solveDirectRelation(t, step, assignment); err == nil {
		t.Fatal("the square accepted a changed output class")
	}

	t.Run("archived native proof pairing", func(t *testing.T) {
		cert := retainedReleaseCertificate(t)
		scalars := releasePairingScalars(t, &cert)
		link := &linkedRelease{wires: make(map[string]int), millerClass: true}
		if err := bindDirectGroth16(&cert, scalars, link); err != nil {
			t.Fatal(err)
		}
		blocks, shared, _ := link.blocksWithFixedWires(link.values, make([]bool, len(link.values)))
		system, err := bqs.NewLinkedSystem(len(shared), blocks)
		if err != nil {
			t.Fatal(err)
		}
		compact, err := system.SubstituteProducts(2047)
		if err != nil {
			t.Fatal(err)
		}
		witness, err := compact.Pack(shared)
		if err != nil {
			t.Fatal(err)
		}
		if err := compact.CheckRows(witness); err != nil {
			t.Fatal(err)
		}
		t.Logf("MILLER_CLASS_RETAINED_PAIRING witness_bits=%d zero=refused altered_chart=refused", compact.WitnessBits())
	})
}
