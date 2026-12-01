package main

import (
	"errors"
	"fmt"
	"math/big"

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
	Evaluation    directfp.MillerEvaluation
}

func (c *directG2DoubleLine) Define(api frontend.API) error {
	return directfp.AssertG2DoubleLine(api, c.Before, c.After, c.Line, c.Evaluation)
}

type directG2DoubleAddLines struct {
	Before, Addend, After directfp.G2Point
	Lines                 [2]directfp.MillerLine
	Evaluation            directfp.MillerEvaluation
}

func (c *directG2DoubleAddLines) Define(api frontend.API) error {
	return directfp.AssertG2DoubleAddLines(api, c.Before, c.Addend, c.After, c.Lines, c.Evaluation)
}

type directG2FrobeniusLines struct {
	Base, Before, After directfp.G2Point
	Lines               [2]directfp.MillerLine
	Evaluation          directfp.MillerEvaluation
}

func (c *directG2FrobeniusLines) Define(api frontend.API) error {
	return directfp.AssertG2FrobeniusLines(api, c.Base, c.Before, c.After, c.Lines, c.Evaluation)
}

type directG2Negation struct{ Base, Negative directfp.G2Point }

func (c *directG2Negation) Define(api frontend.API) error {
	return directfp.AssertG2Negation(api, c.Base, c.Negative)
}

type directG2MillerMembership struct{ Base, Loop directfp.G2Point }

func (c *directG2MillerMembership) Define(api frontend.API) error {
	return directfp.AssertG2SubgroupFromMillerLoop(api, c.Base, c.Loop)
}

func variableLineWire(position, line int) string {
	return fmt.Sprintf("g2.line.%d.%d", position, line)
}

func bindVariableMillerLines(base bn254.G2Affine, point bn254.G1Affine, link *linkedRelease) (millerLineTable, error) {
	if base.IsInfinity() || !base.IsInSubGroup() {
		return millerLineTable{}, errors.New("expected the retained finite Groth16 G2 point")
	}
	if point.Y.IsZero() {
		return millerLineTable{}, errors.New("expected a nonzero G1 Y coordinate for Miller evaluation")
	}
	scale := millerScaleOf(point)
	evaluation := directfp.MillerEvaluation{
		NegXOverY: baseFieldLimbs(scale.negXOverY.BigInt(new(big.Int))),
		Y:         baseFieldLimbs(point.Y.BigInt(new(big.Int))),
	}
	evaluate := func(line bn254.LineEvaluationAff) directfp.MillerLine {
		return directMillerLine(scale.evaluate(line))
	}
	bindLineStage := func(name string, cs constraint.ConstraintSystem, assignment frontend.Circuit, ports ...releasePort) error {
		return link.bindStage(name, cs, assignment, append(ports,
			sharedReleasePort("Evaluation_NegXOverY", "groth16.scale.0_NegXOverY"),
			sharedReleasePort("Evaluation_Y", "proof.A_Y"))...)
	}
	double, err := link.compileStage("release-g2-miller-double-line", &directG2DoubleLine{})
	if err != nil {
		return millerLineTable{}, err
	}
	doubleAdd, err := link.compileStage("release-g2-miller-double-add-lines", &directG2DoubleAddLines{})
	if err != nil {
		return millerLineTable{}, err
	}
	tail, err := link.compileStage("release-g2-miller-frobenius-lines", &directG2FrobeniusLines{})
	if err != nil {
		return millerLineTable{}, err
	}
	table := bn254.PrecomputeLines(base)
	var negBase bn254.G2Affine
	negBase.Neg(&base)
	if link != nil {
		negate, err := link.compileStage("release-g2-negation", &directG2Negation{})
		if err != nil {
			return millerLineTable{}, err
		}
		if err := link.addStage("g2-negation", negate, &directG2Negation{directG2Point(base), directG2Point(negBase)},
			sharedReleasePort("Base", "proof.B"), sharedReleasePort("Negative", "proof.negB")); err != nil {
			return millerLineTable{}, err
		}
	}
	state := base
	last := len(bn254.LoopCounter) - 1
	beforeWire := "proof.B"
	for i := last - 1; i >= 0; i-- {
		name := fmt.Sprintf("variable-line-%d", i)
		beforePort := sharedReleasePort("Before", beforeWire)
		beforeWire = fmt.Sprintf("g2.state.%d", i)
		afterPort := sharedReleasePort("After", beforeWire)
		before := directG2Point(state)
		state.Double(&state)
		digit := bn254.LoopCounter[i]
		if digit == 0 {
			if err := bindLineStage(name, double, &directG2DoubleLine{
				Before: before, After: directG2Point(state), Line: evaluate(table[0][i]), Evaluation: evaluation,
			}, beforePort, afterPort, sharedReleasePort("Line", variableLineWire(i, 0))); err != nil {
				return millerLineTable{}, fmt.Errorf("variable G2 doubling at digit %d: %v", i, err)
			}
			continue
		}
		addend := base
		addendWire := "proof.B"
		if digit == -1 {
			addend = negBase
			addendWire = "proof.negB"
		}
		state.Add(&state, &addend)
		if err := bindLineStage(name, doubleAdd, &directG2DoubleAddLines{
			Before: before, Addend: directG2Point(addend), After: directG2Point(state),
			Lines: [2]directfp.MillerLine{evaluate(table[0][i]), evaluate(table[1][i])}, Evaluation: evaluation,
		}, beforePort, afterPort, sharedReleasePort("Addend", addendWire),
			sharedReleasePort("Lines_0", variableLineWire(i, 0)), sharedReleasePort("Lines_1", variableLineWire(i, 1))); err != nil {
			return millerLineTable{}, fmt.Errorf("variable G2 double and add at digit %d: %v", i, err)
		}
	}
	if link != nil {
		membership, err := link.compileStage("linked-miller-g2-membership", &directG2MillerMembership{})
		if err != nil {
			return millerLineTable{}, err
		}
		if err := link.addStage("g2-membership", membership, &directG2MillerMembership{
			Base: directG2Point(base), Loop: directG2Point(state),
		}, sharedReleasePort("Base", "proof.B"), sharedReleasePort("Loop", beforeWire)); err != nil {
			return millerLineTable{}, err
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
		Lines: [2]directfp.MillerLine{evaluate(table[0][last]), evaluate(table[1][last])}, Evaluation: evaluation,
	}
	if err := bindLineStage("variable-line-tail", tail, &tailAssignment,
		sharedReleasePort("Base", "proof.B"), sharedReleasePort("Before", beforeWire), sharedReleasePort("After", "g2.state.tail"),
		sharedReleasePort("Lines_0", variableLineWire(last, 0)), sharedReleasePort("Lines_1", variableLineWire(last, 1))); err != nil {
		return millerLineTable{}, err
	}
	if link != nil && link.publicOnly {
		return table, nil
	}
	var one fp.Element
	one.SetOne()
	changed := table[0][last]
	changed.R1.A0.Add(&changed.R1.A0, &one)
	tailAssignment.Lines[0] = evaluate(changed)
	err = solveReleaseRelation(tail, &tailAssignment)
	var rejected *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &rejected) {
		return millerLineTable{}, fmt.Errorf("the variable G2 trace must refuse a changed line: %v", err)
	}
	tailAssignment.Lines[0] = evaluate(table[0][last])
	end.Y.A0.Add(&end.Y.A0, &one)
	tailAssignment.After = directG2Point(end)
	if err := solveReleaseRelation(tail, &tailAssignment); !errors.As(err, &rejected) {
		return millerLineTable{}, fmt.Errorf("the variable G2 trace must refuse a changed output Y: %v", err)
	}
	return table, nil
}
