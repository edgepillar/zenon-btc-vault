package main

import (
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

type directMillerNormalization struct {
	Points []directG1Membership
	Scales []directfp.MillerScale
}

func (c *directMillerNormalization) Define(api frontend.API) error {
	for i, point := range c.Points {
		if err := directfp.AssertFiniteG1(api, point.X, point.Y, point.Curve); err != nil {
			return err
		}
		if err := directfp.AssertMillerNormalization(api, point.X, point.Y, c.Scales[i]); err != nil {
			return err
		}
	}
	return nil
}

type directMillerStep struct {
	Before, After directfp.Fp12
	Square        bool                  `gnark:"-"`
	Lines         []directfp.MillerLine `gnark:",public"`
	FixedLines    []directfp.MillerLine `gnark:"-"`
	Scales        []directfp.MillerScale
	ResidueFactor []directfp.Fp12
}

func (c *directMillerStep) Define(api frontend.API) error {
	var residue *directfp.Fp12
	if len(c.ResidueFactor) > 0 {
		residue = &c.ResidueFactor[0]
	}
	return directfp.AssertMillerStep(api, c.Before, c.After, c.Square, c.Scales, slices.Concat(c.Lines, c.FixedLines), residue)
}

type millerLineTable = [2][len(bn254.LoopCounter)]bn254.LineEvaluationAff

func bindDirectPedersen(cert *releaseCertificate, link *linkedRelease) error {
	points := []bn254.G1Affine{cert.proof.Commitments[0], cert.proof.CommitmentPok}
	pedersen := cert.key.CommitmentKeys[0]
	tables := []millerLineTable{bn254.PrecomputeLines(pedersen.GSigmaNeg), bn254.PrecomputeLines(pedersen.G)}
	return bindMillerProduct("pedersen", points, tables, nil, []string{"proof.commitment", "proof.commitmentPok"}, link, false)
}

func bindDirectGroth16(cert *releaseCertificate, scalars [3]fr.Element, link *linkedRelease) error {
	points, twists, err := releasePairingPoints(cert, scalars)
	if err != nil {
		return err
	}
	if err := bindReleaseLinear(cert, scalars[2], points[2], link); err != nil {
		return err
	}
	// Both inputs to the fourth term come from the pinned verifying key.
	fixed, err := bn254.MillerLoopFixedQ(points[3:], []millerLineTable{bn254.PrecomputeLines(twists[3])})
	if err != nil {
		return err
	}
	variable, err := bindVariableMillerLines(twists[0], link)
	if err != nil {
		return err
	}
	tables := []millerLineTable{variable, bn254.PrecomputeLines(twists[1]), bn254.PrecomputeLines(twists[2])}
	return bindMillerProduct("groth16", points[:3], tables, &fixed, []string{"proof.A", "proof.Krs", "groth16.linear"}, link, false)
}

func bindMillerProduct(kind string, points []bn254.G1Affine, tables []millerLineTable, fixed *bn254.E12,
	pointWires []string, link *linkedRelease, specializeFixedLines bool) error {
	if len(points) != len(pointWires) {
		return errors.New("missing Miller normalization point bindings")
	}
	if specializeFixedLines && kind != "groth16" {
		return errors.New("fixed line specialization requires the Groth16 pair layout")
	}
	publicOnly := link != nil && link.publicOnly
	// The native fixed-Q implementation modifies the line tables in place.
	native, err := bn254.MillerLoopFixedQ(points, slices.Clone(tables))
	if err != nil {
		return err
	}
	unshiftedProduct := native
	if fixed != nil {
		unshiftedProduct.Mul(&unshiftedProduct, fixed)
	}
	var residue millerResidueWitness
	if publicOnly {
		residue.inverse.SetOne()
		residue.root.SetOne()
		residue.correction.SetOne()
	} else {
		gt := bn254.FinalExponentiation(&unshiftedProduct)
		if !gt.IsOne() {
			return fmt.Errorf("the retained %s pairing did not verify", kind)
		}
		residue, err = prepareMillerResidueWitness(unshiftedProduct)
		if err != nil {
			return err
		}
	}
	inverseWire, rootWire := kind+".residue.inverse", kind+".residue.root"
	inverse, err := link.compileStage("release-"+kind+"-residue-inverse", &directTargetMultiplication{})
	if err != nil {
		return err
	}
	var unit bn254.E12
	unit.SetOne()
	if err := link.bindStage(kind+"-residue-inverse", inverse, &directTargetMultiplication{
		Left: directfp.ValueOfFp12(residue.inverse), Right: directfp.ValueOfFp12(residue.root), Product: directfp.ValueOfFp12(unit),
	}, sharedReleasePort("Left", inverseWire), sharedReleasePort("Right", rootWire), fixedReleasePort("Product")); err != nil {
		return err
	}
	scales := make([]struct{ negXOverY, yInverse fp.Element }, len(points))
	normalization := directMillerNormalization{
		Points: make([]directG1Membership, len(points)), Scales: make([]directfp.MillerScale, len(points)),
	}
	for i, point := range points {
		scale := &scales[i]
		scale.yInverse.Inverse(&point.Y)
		scale.negXOverY.Mul(&scale.yInverse, &point.X).Neg(&scale.negXOverY)
		normalization.Points[i] = *directG1Assignment(point)
		normalization.Scales[i] = directfp.MillerScale{
			NegXOverY: baseFieldLimbs(scale.negXOverY.BigInt(new(big.Int))),
			YInverse:  baseFieldLimbs(scale.yInverse.BigInt(new(big.Int))),
		}
	}
	normalize, err := link.compileStage("release-"+kind+"-line-normalization", &directMillerNormalization{
		Points: make([]directG1Membership, len(points)), Scales: make([]directfp.MillerScale, len(points)),
	})
	if err != nil {
		return err
	}
	normalizationPorts := make([]releasePort, 0, 4*len(pointWires))
	for i, pointWire := range pointWires {
		local := fmt.Sprintf("Points_%d", i)
		normalizationPorts = append(normalizationPorts,
			sharedReleasePort(local+"_X", pointWire+"_X"), sharedReleasePort(local+"_Y", pointWire+"_Y"),
			sharedReleasePort(local+"_Curve", kind+".curve."+local),
			sharedReleasePort(fmt.Sprintf("Scales_%d", i), fmt.Sprintf("%s.scale.%d", kind, i)))
	}
	if err := link.bindStage(kind+"-normalization", normalize, &normalization, normalizationPorts...); err != nil {
		return err
	}
	if !publicOnly {
		changedScale := normalization
		changedScale.Scales = slices.Clone(normalization.Scales)
		changedScale.Scales[0].YInverse[0] = changedScale.Scales[0].YInverse[0].(uint64) ^ 1
		if err := solveReleaseRelation(normalize, &changedScale); err == nil {
			return errors.New("the normalization circuit accepted a changed inverse")
		}
	}

	compileStep := func(name string, square bool, lineCount, residueFactors int, fixedLines []directfp.MillerLine) (constraint.ConstraintSystem, error) {
		return link.compileStage("release-"+kind+"-miller-"+name, &directMillerStep{
			Square: square, ResidueFactor: make([]directfp.Fp12, residueFactors),
			Lines: make([]directfp.MillerLine, lineCount), FixedLines: fixedLines,
			Scales: make([]directfp.MillerScale, len(points)),
		})
	}
	var double, doubleAdd, tail constraint.ConstraintSystem
	if !specializeFixedLines {
		double, err = compileStep("double", true, len(points), 0, nil)
		if err != nil {
			return err
		}
		doubleAdd, err = compileStep("double-add", true, 2*len(points), 1, nil)
		if err != nil {
			return err
		}
		tail, err = compileStep("tail", false, 2*len(points), 0, nil)
		if err != nil {
			return err
		}
	}
	solveStep := func(cs constraint.ConstraintSystem, step *directMillerStep) (witness.Witness, any, error) {
		w, err := frontend.NewWitness(step, ecc.BN254.ScalarField())
		if err != nil {
			return nil, nil, err
		}
		result, err := cs.Solve(w)
		return w, result, err
	}

	last := len(bn254.LoopCounter) - 1
	if bn254.LoopCounter[last] != 1 {
		return errors.New("the Miller loop must start with one inverse-root factor")
	}
	accumulator := residue.inverse
	var finalStep directMillerStep
	beforePort := sharedReleasePort("Before", inverseWire)
	for round := last - 1; round >= -1; round-- {
		cs, lineCount := doubleAdd, 2
		var digit int8
		if round == -1 {
			cs = tail
		} else {
			digit = bn254.LoopCounter[round]
			if digit == 0 {
				cs, lineCount = double, 1
			}
		}
		step := directMillerStep{
			Before: directfp.ValueOfFp12(accumulator),
			Lines:  make([]directfp.MillerLine, len(points)*lineCount), Scales: normalization.Scales,
		}
		if round >= 0 {
			accumulator.Square(&accumulator)
		}
		resultWire := fmt.Sprintf("%s.miller.%d", kind, round)
		if round == -1 {
			resultWire = kind + ".miller.result"
		}
		ports := []releasePort{beforePort, sharedReleasePort("After", resultWire)}
		if digit != 0 {
			factor, factorWire := residue.inverse, inverseWire
			if digit == -1 {
				factor, factorWire = residue.root, rootWire
			}
			step.ResidueFactor = []directfp.Fp12{directfp.ValueOfFp12(factor)}
			ports = append(ports, sharedReleasePort("ResidueFactor_0", factorWire))
			accumulator.Mul(&accumulator, &factor)
		}
		var fixedLines []directfp.MillerLine
		for pair := range tables {
			ports = append(ports, sharedReleasePort(fmt.Sprintf("Scales_%d", pair), fmt.Sprintf("%s.scale.%d", kind, pair)))
			for i := range lineCount {
				position, index := round, i
				if round == -1 {
					position, index = last, 1-i
				}
				line := tables[pair][index][position]
				slot := pair*lineCount + i
				field := fmt.Sprintf("Lines_%d", slot)
				switch {
				case kind == "groth16" && pair == 0:
					ports = append(ports, sharedReleasePort(field, variableLineWire(position, index)))
					step.Lines[slot] = directMillerLine(line)
				case specializeFixedLines:
					fixedLines = append(fixedLines, directMillerLine(line))
				default:
					ports = append(ports, fixedReleasePort(field))
					step.Lines[slot] = directMillerLine(line)
				}
				var c3, c4 bn254.E2
				c3.MulByElement(&line.R0, &scales[pair].negXOverY)
				c4.MulByElement(&line.R1, &scales[pair].yInverse)
				accumulator.MulBy34(&c3, &c4)
			}
		}
		step.After = directfp.ValueOfFp12(accumulator)
		if specializeFixedLines {
			step.Lines = step.Lines[:lineCount]
			cs, err = compileStep(fmt.Sprintf("round-%d", round), round >= 0, lineCount, len(step.ResidueFactor), fixedLines)
			if err != nil {
				return err
			}
		}
		if link != nil {
			if err := link.addStage(fmt.Sprintf("%s-miller-%d", kind, round), cs, &step, ports...); err != nil {
				return err
			}
		}
		if !publicOnly && (link == nil || round == -1) {
			w, solved, err := solveStep(cs, &step)
			if err != nil {
				return fmt.Errorf("retained Miller accumulator transition %d: %v", round, err)
			}
			if round == -1 {
				if err := checkFinalMillerRows(cs.(*bn254cs.R1CS), w, solved.(*bn254cs.R1CSSolution).W); err != nil {
					return err
				}
				finalStep = step
			}
		}
		beforePort = sharedReleasePort("Before", resultWire)
	}
	var power, shiftedNative bn254.E12
	power.Exp(residue.inverse, &residue.loopExponent)
	shiftedNative.Mul(&native, &power)
	if !publicOnly && !accumulator.Equal(&shiftedNative) {
		return errors.New("direct trace differs from the native Miller loop and inverse-root power")
	}
	product := accumulator
	millerWire := kind + ".miller.result"
	if fixed != nil {
		product.Mul(&product, fixed)
		combinedWire := kind + ".miller.combined"
		multiply, err := link.compileStage("release-fixed-miller-product", &directTargetMultiplication{})
		if err != nil {
			return err
		}
		if err := link.bindStage(kind+"-fixed-pairing", multiply, &directTargetMultiplication{
			Left: directfp.ValueOfFp12(accumulator), Right: directfp.ValueOfFp12(*fixed), Product: directfp.ValueOfFp12(product),
		}, sharedReleasePort("Left", millerWire), fixedReleasePort("Right"), sharedReleasePort("Product", combinedWire)); err != nil {
			return err
		}
		millerWire = combinedWire
	}
	if err := bindMillerResidue(kind, millerWire, product, residue, link); err != nil {
		return err
	}
	if publicOnly {
		return nil
	}
	var one fp.Element
	one.SetOne()
	accumulator.C1.B2.A1.Add(&accumulator.C1.B2.A1, &one)
	finalStep.After = directfp.ValueOfFp12(accumulator)
	_, _, err = solveStep(tail, &finalStep)
	var rejected *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &rejected) || rejected.CID < tail.GetNbConstraints()-48 {
		return fmt.Errorf("final accumulator equality must refuse the changed value: %v", err)
	}
	return nil
}

func checkFinalMillerRows(cs *bn254cs.R1CS, w witness.Witness, assignment fr.Vector) error {
	public, err := w.Public()
	if err != nil {
		return err
	}
	fixed := append([]fr.Element{fr.One()}, public.Vector().(fr.Vector)...)
	rows, err := bqs.NewRowMeasurement(cs, fixed)
	if err != nil {
		return err
	}
	if err := rows.RequireNoExternalCommitments(); err != nil {
		return err
	}
	packed, err := rows.Pack(assignment)
	if err != nil {
		return err
	}
	return rows.CheckRows(packed)
}
