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
	Before, After  directfp.G2Point
	Line           directfp.MillerLine
	InterceptScale directfp.Limbs
	LinkedInputs   bool `gnark:"-"`
}

func (c *directG2DoubleLine) Define(api frontend.API) error {
	return directfp.AssertG2DoubleLine(api, c.Before, c.After, c.Line, c.InterceptScale, c.LinkedInputs)
}

type directG2DoubleAddLines struct {
	Before, Addend, After directfp.G2Point
	Lines                 [2]directfp.MillerLine
	InterceptScale        directfp.Limbs
	LinkedInputs          bool `gnark:"-"`
}

func (c *directG2DoubleAddLines) Define(api frontend.API) error {
	return directfp.AssertG2DoubleAddLines(api, c.Before, c.Addend, c.After, c.Lines, c.InterceptScale, c.LinkedInputs)
}

type directG2DoubleThenAddLines struct {
	Before, Addend, After directfp.G2Point
	Lines                 [3]directfp.MillerLine
	InterceptScale        directfp.Limbs
	LinkedInputs          bool `gnark:"-"`
}

func (c *directG2DoubleThenAddLines) Define(api frontend.API) error {
	return directfp.AssertG2DoubleThenAddLines(api, c.Before, c.Addend, c.After, c.Lines, c.InterceptScale, c.LinkedInputs)
}

type directG2FrobeniusLines struct {
	Base, Before   directfp.G2Point
	Lines          [2]directfp.MillerLine
	InterceptScale directfp.Limbs
	LinkedInputs   bool `gnark:"-"`
}

func (c *directG2FrobeniusLines) Define(api frontend.API) error {
	return directfp.AssertG2FrobeniusLines(api, c.Base, c.Before, c.Lines, c.InterceptScale, c.LinkedInputs)
}

type directG2MillerScaling struct {
	SlopeScale, G1Y, InterceptScale directfp.Limbs
	Points, Scaled                 [2]directfp.G2Point
}

func (c *directG2MillerScaling) Define(api frontend.API) error {
	return directfp.AssertMillerG2Scaling(api, c.SlopeScale, c.G1Y, c.InterceptScale, c.Points, c.Scaled)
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
	if point.X.IsZero() || point.Y.IsZero() {
		// The BN254 base field has p = 7 mod 12, so 3 is a
		// nonsquare and a finite G1 point cannot have X = 0.
		return millerLineTable{}, errors.New("expected nonzero G1 coordinates for the scaled Miller trajectory")
	}
	if link != nil {
		if err := directfp.ValidateMillerG2Trajectory(bn254.LoopCounter); err != nil {
			return millerLineTable{}, err
		}
	}
	scale := millerScaleOf(point)
	var xScale, yScale, intercept fp.Element
	xScale.Square(&scale.negXOverY)
	yScale.Mul(&xScale, &scale.negXOverY)
	intercept.Mul(&yScale, &point.Y)
	interceptScale := baseFieldLimbs(intercept.BigInt(new(big.Int)))
	scalePoint := func(q bn254.G2Affine) directfp.G2Point {
		q.X.MulByElement(&q.X, &xScale)
		q.Y.MulByElement(&q.Y, &yScale)
		return directG2Point(q)
	}
	evaluate := func(line bn254.LineEvaluationAff) directfp.MillerLine {
		return directMillerLine(scale.evaluate(line))
	}
	table := bn254.PrecomputeLines(base)
	last := len(bn254.LoopCounter) - 1
	finish := func(state bn254.G2Affine, endWire string) (millerLineTable, error) {
		assignment := directG2MillerScaling{
			SlopeScale: baseFieldLimbs(scale.negXOverY.BigInt(new(big.Int))), G1Y: baseFieldLimbs(point.Y.BigInt(new(big.Int))),
			InterceptScale: interceptScale,
			Points:         [2]directfp.G2Point{directG2Point(base), directG2Point(state)},
			Scaled:         [2]directfp.G2Point{scalePoint(base), scalePoint(state)},
		}
		lines := [2]directfp.MillerLine{evaluate(table[0][last]), evaluate(table[1][last])}
		return table, bindVariableMillerTail(link, &assignment, lines, endWire)
	}
	if link != nil && link.foldFixedLines {
		state, err := bindCompactVariableMillerPrefix(base, scale, xScale, yScale, intercept, table, link)
		if err != nil {
			return millerLineTable{}, err
		}
		return finish(state, "g2.scaled-loop")
	}
	bindLineStage := func(name string, cs constraint.ConstraintSystem, assignment frontend.Circuit, ports ...releasePort) error {
		return link.bindStage(name, cs, assignment, append(ports,
			sharedReleasePort("InterceptScale", "g2.intercept-scale"))...)
	}
	// The membership stage constrains the unscaled base to the twist.
	// Scaling anchors the linked trajectory there, and each line stage
	// constrains its output point for the next.
	double, err := link.compileStage("release-g2-miller-double-line", &directG2DoubleLine{LinkedInputs: link != nil})
	if err != nil {
		return millerLineTable{}, err
	}
	doubleAdd, err := link.compileStage("release-g2-miller-double-add-lines", &directG2DoubleAddLines{LinkedInputs: link != nil})
	if err != nil {
		return millerLineTable{}, err
	}
	doubleThenAdd, err := link.compileStage("release-g2-miller-double-then-add-lines", &directG2DoubleThenAddLines{LinkedInputs: link != nil})
	if err != nil {
		return millerLineTable{}, err
	}
	var negBase bn254.G2Affine
	negBase.Neg(&base)
	if link != nil {
		negate, err := link.compileStage("release-g2-negation", &directG2Negation{})
		if err != nil {
			return millerLineTable{}, err
		}
		if err := link.addStage("g2-negation", negate, &directG2Negation{scalePoint(base), scalePoint(negBase)},
			sharedReleasePort("Base", "g2.scaled-base"), sharedReleasePort("Negative", "g2.scaled-negative")); err != nil {
			return millerLineTable{}, err
		}
	}
	state := base
	beforeWire := "g2.scaled-base"
	checkedFusedLine := false
	for i := last - 1; i >= 0; i-- {
		name := fmt.Sprintf("variable-line-%d", i)
		beforePort := sharedReleasePort("Before", beforeWire)
		beforeWire = fmt.Sprintf("g2.state.%d", i)
		afterPort := sharedReleasePort("After", beforeWire)
		before := scalePoint(state)
		state.Double(&state)
		digit := bn254.LoopCounter[i]
		if digit == 0 && i > 0 && bn254.LoopCounter[i-1] != 0 {
			doubleRound := i
			i--
			beforeWire = fmt.Sprintf("g2.state.%d", i)
			addend, addendWire := base, "g2.scaled-base"
			if bn254.LoopCounter[i] == -1 {
				addend, addendWire = negBase, "g2.scaled-negative"
			}
			state.Double(&state).Add(&state, &addend)
			assignment := directG2DoubleThenAddLines{
				Before: before, Addend: scalePoint(addend), After: scalePoint(state), InterceptScale: interceptScale,
				Lines: [3]directfp.MillerLine{evaluate(table[0][doubleRound]), evaluate(table[0][i]), evaluate(table[1][i])},
			}
			if err := bindLineStage(name, doubleThenAdd, &assignment,
				beforePort, sharedReleasePort("After", beforeWire), sharedReleasePort("Addend", addendWire),
				sharedReleasePort("Lines_0", variableLineWire(doubleRound, 0)),
				sharedReleasePort("Lines_1", variableLineWire(i, 0)),
				sharedReleasePort("Lines_2", variableLineWire(i, 1))); err != nil {
				return millerLineTable{}, fmt.Errorf("variable G2 fused double and double-add at digit %d: %v", i, err)
			}
			if !checkedFusedLine && (link == nil || !link.publicOnly) {
				one := fp.One()
				changed := table[0][doubleRound]
				changed.R1.A0.Add(&changed.R1.A0, &one)
				assignment.Lines[0] = evaluate(changed)
				var rejected *bn254cs.UnsatisfiedConstraintError
				if err := solveReleaseRelation(doubleThenAdd, &assignment); !errors.As(err, &rejected) {
					return millerLineTable{}, fmt.Errorf("the fused G2 steps must refuse a changed doubling intercept: %v", err)
				}
				checkedFusedLine = true
			}
			continue
		}
		if digit == 0 {
			if err := bindLineStage(name, double, &directG2DoubleLine{
				Before: before, After: scalePoint(state), Line: evaluate(table[0][i]), InterceptScale: interceptScale,
			}, beforePort, afterPort, sharedReleasePort("Line", variableLineWire(i, 0))); err != nil {
				return millerLineTable{}, fmt.Errorf("variable G2 doubling at digit %d: %v", i, err)
			}
			continue
		}
		addend := base
		addendWire := "g2.scaled-base"
		if digit == -1 {
			addend = negBase
			addendWire = "g2.scaled-negative"
		}
		state.Add(&state, &addend)
		if err := bindLineStage(name, doubleAdd, &directG2DoubleAddLines{
			Before: before, Addend: scalePoint(addend), After: scalePoint(state),
			Lines: [2]directfp.MillerLine{evaluate(table[0][i]), evaluate(table[1][i])}, InterceptScale: interceptScale,
		}, beforePort, afterPort, sharedReleasePort("Addend", addendWire),
			sharedReleasePort("Lines_0", variableLineWire(i, 0)), sharedReleasePort("Lines_1", variableLineWire(i, 1))); err != nil {
			return millerLineTable{}, fmt.Errorf("variable G2 double and add at digit %d: %v", i, err)
		}
	}
	return finish(state, beforeWire)
}

func bindVariableMillerTail(link *linkedRelease, assignment *directG2MillerScaling, lines [2]directfp.MillerLine, beforeWire string) error {
	scaling, err := link.compileStage("release-g2-miller-scaling", &directG2MillerScaling{})
	if err != nil {
		return err
	}
	if err := link.bindStage("g2-scaling", scaling, assignment,
		sharedReleasePort("SlopeScale", "groth16.scale.0_NegXOverY"), sharedReleasePort("G1Y", "proof.A_Y"),
		sharedReleasePort("InterceptScale", "g2.intercept-scale"),
		sharedReleasePort("Points_0", "proof.B"), sharedReleasePort("Points_1", "g2.unscaled-loop"),
		sharedReleasePort("Scaled_0", "g2.scaled-base"), sharedReleasePort("Scaled_1", beforeWire)); err != nil {
		return err
	}
	if link != nil {
		membership, err := link.compileStage("linked-miller-g2-membership", &directG2MillerMembership{})
		if err != nil {
			return err
		}
		if err := link.addStage("g2-membership", membership, &directG2MillerMembership{
			Base: assignment.Points[0], Loop: assignment.Points[1],
		}, sharedReleasePort("Base", "proof.B"), sharedReleasePort("Loop", "g2.unscaled-loop")); err != nil {
			return err
		}
	}
	tail, err := link.compileStage("release-g2-miller-frobenius-lines", &directG2FrobeniusLines{LinkedInputs: link != nil})
	if err != nil {
		return err
	}
	tailAssignment := directG2FrobeniusLines{
		Base: assignment.Scaled[0], Before: assignment.Scaled[1],
		Lines: lines, InterceptScale: assignment.InterceptScale,
	}
	last := len(bn254.LoopCounter) - 1
	if err := link.bindStage("variable-line-tail", tail, &tailAssignment,
		sharedReleasePort("Base", "g2.scaled-base"), sharedReleasePort("Before", beforeWire),
		sharedReleasePort("Lines_0", variableLineWire(last, 0)), sharedReleasePort("Lines_1", variableLineWire(last, 1)),
		sharedReleasePort("InterceptScale", "g2.intercept-scale")); err != nil {
		return err
	}
	if link != nil && link.publicOnly {
		return nil
	}
	var rejected *bn254cs.UnsatisfiedConstraintError
	for i, line := range tailAssignment.Lines {
		changedSlope, changedIntercept := line, line
		changedSlope.C3.A0[0] = changedSlope.C3.A0[0].(uint64) ^ 1
		changedIntercept.C4.A0[0] = changedIntercept.C4.A0[0].(uint64) ^ 1
		for _, changed := range [2]directfp.MillerLine{changedSlope, changedIntercept} {
			tailAssignment.Lines[i] = changed
			if err := solveReleaseRelation(tail, &tailAssignment); !errors.As(err, &rejected) {
				return fmt.Errorf("the variable G2 trace must refuse a changed Frobenius line %d: %v", i, err)
			}
		}
		tailAssignment.Lines[i] = line
	}
	return nil
}
