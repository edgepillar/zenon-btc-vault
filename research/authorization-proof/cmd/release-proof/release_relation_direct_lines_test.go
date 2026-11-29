package main

import (
	"errors"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

type directG2DoubleLine struct {
	Before, After directfp.G2Point
	Line          directfp.MillerLine
}

func (c *directG2DoubleLine) Define(api frontend.API) error {
	return directfp.AssertG2DoubleLine(api, c.Before, c.After, c.Line)
}

type directG2DoubleAddLines struct {
	Before, Addend, After directfp.G2Point
	Lines                 [2]directfp.MillerLine
}

func (c *directG2DoubleAddLines) Define(api frontend.API) error {
	return directfp.AssertG2DoubleAddLines(api, c.Before, c.Addend, c.After, c.Lines)
}

type directG2FrobeniusLines struct {
	Base, Before, After directfp.G2Point
	Lines               [2]directfp.MillerLine
}

func (c *directG2FrobeniusLines) Define(api frontend.API) error {
	return directfp.AssertG2FrobeniusLines(api, c.Base, c.Before, c.After, c.Lines)
}

func directG2Point(p bn254.G2Affine) directfp.G2Point {
	return directfp.G2Point{X: directfp.ValueOfFp2(p.X), Y: directfp.ValueOfFp2(p.Y)}
}

func directMillerLine(line bn254.LineEvaluationAff) directfp.MillerLine {
	return directfp.MillerLine{R0: directfp.ValueOfFp2(line.R0), R1: directfp.ValueOfFp2(line.R1)}
}

func compileDirectRelation(t *testing.T, label string, circuit frontend.Circuit) constraint.ConstraintSystem {
	t.Helper()
	cs, err := compilePath(ecc.BN254, label, circuit)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs.GetCommitments().CommitmentIndexes()) != 0 {
		t.Fatalf("%s introduced a backend commitment", label)
	}
	return cs
}

func solveDirectRelation(t *testing.T, cs constraint.ConstraintSystem, value frontend.Circuit) error {
	t.Helper()
	w, err := frontend.NewWitness(value, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	_, err = cs.Solve(w)
	return err
}

func TestRetainedReleaseProofDirectVariableLines(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	qualifyVariableMillerLines(t, cert.proof.Bs)
}

func qualifyVariableMillerLines(t *testing.T, base bn254.G2Affine) [2][len(bn254.LoopCounter)]bn254.LineEvaluationAff {
	t.Helper()
	if base.IsInfinity() || !base.IsInSubGroup() {
		t.Fatal("expected the retained finite Groth16 G2 point")
	}
	double := compileDirectRelation(t, "release-g2-miller-double-line", &directG2DoubleLine{})
	doubleAdd := compileDirectRelation(t, "release-g2-miller-double-add-lines", &directG2DoubleAddLines{})
	tail := compileDirectRelation(t, "release-g2-miller-frobenius-lines", &directG2FrobeniusLines{})
	table := bn254.PrecomputeLines(base)
	var negBase bn254.G2Affine
	negBase.Neg(&base)
	state := base
	doubles, doubleAdds := 0, 0
	last := len(bn254.LoopCounter) - 1
	for i := last - 1; i >= 0; i-- {
		before := directG2Point(state)
		state.Double(&state)
		digit := bn254.LoopCounter[i]
		if digit == 0 {
			doubles++
			if err := solveDirectRelation(t, double, &directG2DoubleLine{
				Before: before, After: directG2Point(state), Line: directMillerLine(table[0][i]),
			}); err != nil {
				t.Fatalf("variable G2 doubling at digit %d: %v", i, err)
			}
			continue
		}
		addend := base
		if digit == -1 {
			addend = negBase
		}
		state.Add(&state, &addend)
		doubleAdds++
		if err := solveDirectRelation(t, doubleAdd, &directG2DoubleAddLines{
			Before: before, Addend: directG2Point(addend), After: directG2Point(state),
			Lines: [2]directfp.MillerLine{directMillerLine(table[0][i]), directMillerLine(table[1][i])},
		}); err != nil {
			t.Fatalf("variable G2 double and add at digit %d: %v", i, err)
		}
	}
	var psi, negPsiSquared bn254.G2Affine
	psi.X.Conjugate(&base.X).MulByNonResidue1Power2(&psi.X)
	psi.Y.Conjugate(&base.Y).MulByNonResidue1Power3(&psi.Y)
	negPsiSquared.X.MulByNonResidue2Power2(&base.X)
	negPsiSquared.Y.MulByNonResidue2Power3(&base.Y).Neg(&negPsiSquared.Y)
	var end bn254.G2Affine
	end.Add(&state, &psi).Add(&end, &negPsiSquared)
	tailAssignment := directG2FrobeniusLines{
		Base: directG2Point(base), Before: directG2Point(state), After: directG2Point(end),
		Lines: [2]directfp.MillerLine{directMillerLine(table[0][last]), directMillerLine(table[1][last])},
	}
	if err := solveDirectRelation(t, tail, &tailAssignment); err != nil {
		t.Fatal(err)
	}
	var one fp.Element
	one.SetOne()
	changed := table[0][last]
	changed.R1.A0.Add(&changed.R1.A0, &one)
	tailAssignment.Lines[0] = directMillerLine(changed)
	err := solveDirectRelation(t, tail, &tailAssignment)
	var rejected *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &rejected) {
		t.Fatalf("the variable G2 trace must refuse a changed line: %v", err)
	}
	t.Logf("DIRECT_VARIABLE_G2 doubles=%d double_adds=%d frobenius_transitions=1 lines=%d double_constraints=%d double_add_constraints=%d frobenius_constraints=%d backend_commitments=0 changed_line=rejected",
		doubles, doubleAdds, doubles+2*doubleAdds+2, double.GetNbConstraints(), doubleAdd.GetNbConstraints(), tail.GetNbConstraints())
	return table
}
