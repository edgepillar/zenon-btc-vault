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
	LinkedInputs  bool                  `gnark:"-"`
	Lines         []directfp.MillerLine `gnark:",public"`
	Scales        []directfp.MillerScale
	ResidueFactor []directfp.Fp12
}

func (c *directMillerStep) Define(api frontend.API) error {
	var residue *directfp.Fp12
	if len(c.ResidueFactor) > 0 {
		residue = &c.ResidueFactor[0]
	}
	return directfp.AssertMillerStep(api, c.Before, c.After, c.Square, c.Scales, c.Lines, residue, c.LinkedInputs)
}

type directMillerClassStep struct {
	Before, After directfp.MillerClass
	Square        bool                  `gnark:"-"`
	LinkedInputs  bool                  `gnark:"-"`
	Lines         []directfp.MillerLine `gnark:",public"`
	Scales        []directfp.MillerScale
	ResidueFactor []directfp.MillerClass
}

func (c *directMillerClassStep) Define(api frontend.API) error {
	var residue *directfp.MillerClass
	if len(c.ResidueFactor) > 0 {
		residue = &c.ResidueFactor[0]
	}
	return directfp.AssertMillerClassStep(api, c.Before, c.After, c.Square, c.Scales, c.Lines, residue, c.LinkedInputs)
}

type directMillerClassOf struct {
	Value directfp.Fp12
	Class directfp.MillerClass
}

func (c *directMillerClassOf) Define(api frontend.API) error {
	return directfp.AssertMillerClassOf(api, c.Value, c.Class)
}

func bindMillerClass(link *linkedRelease, name string, value bn254.E12, valueWire, classWire string) error {
	source, err := link.compileStage(name, &directMillerClassOf{})
	if err != nil {
		return err
	}
	class, err := directfp.ValueOfMillerClass(value)
	if err != nil {
		return err
	}
	return link.addStage(name, source, &directMillerClassOf{Value: directfp.ValueOfFp12(value), Class: class},
		sharedReleasePort("Value", valueWire), sharedReleasePort("Class", classWire))
}

type millerLineTable = [2][len(bn254.LoopCounter)]bn254.LineEvaluationAff

func bindDirectPedersen(cert *releaseCertificate, link *linkedRelease) error {
	points := []bn254.G1Affine{cert.proof.Commitments[0], cert.proof.CommitmentPok}
	pedersen := cert.key.CommitmentKeys[0]
	tables := []millerLineTable{bn254.PrecomputeLines(pedersen.GSigmaNeg), bn254.PrecomputeLines(pedersen.G)}
	return bindMillerProduct("pedersen", points, tables, nil, []string{"proof.commitment", "proof.commitmentPok"}, link)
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
	return bindMillerProduct("groth16", points[:3], tables, &fixed, []string{"proof.A", "proof.Krs", "groth16.linear"}, link)
}

func bindMillerProduct(kind string, points []bn254.G1Affine, tables []millerLineTable, fixed *bn254.E12,
	pointWires []string, link *linkedRelease) error {
	if len(points) != len(pointWires) {
		return errors.New("missing Miller normalization point bindings")
	}
	publicOnly := link != nil && link.publicOnly
	useClass := link != nil && link.millerClass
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
	if useClass {
		if err := bindMillerClass(link, kind+"-inverse-class", residue.inverse, inverseWire, inverseWire+".class"); err != nil {
			return err
		}
		if err := bindMillerClass(link, kind+"-root-class", residue.root, rootWire, rootWire+".class"); err != nil {
			return err
		}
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

	// The links use the checked inverse/root for the initial accumulator
	// and residue factors, previous canonical outputs for later rounds,
	// checked G1 scales and G2 line outputs, or fixed key line constants.
	compileStep := func(name string, square bool, linesPerPair, residueFactors int) (constraint.ConstraintSystem, error) {
		if useClass {
			return link.compileStage("release-"+kind+"-miller-"+name, &directMillerClassStep{
				Square: square, LinkedInputs: true, ResidueFactor: make([]directfp.MillerClass, residueFactors),
				Lines: make([]directfp.MillerLine, linesPerPair*len(points)), Scales: make([]directfp.MillerScale, len(points)),
			})
		}
		return link.compileStage("release-"+kind+"-miller-"+name, &directMillerStep{
			Square: square, LinkedInputs: link != nil, ResidueFactor: make([]directfp.Fp12, residueFactors),
			Lines: make([]directfp.MillerLine, linesPerPair*len(points)), Scales: make([]directfp.MillerScale, len(points)),
		})
	}
	double, err := compileStep("double", true, 1, 0)
	if err != nil {
		return err
	}
	doubleAdd, err := compileStep("double-add", true, 2, 1)
	if err != nil {
		return err
	}
	tail, err := compileStep("tail", false, 2, 0)
	if err != nil {
		return err
	}
	solveStep := func(cs constraint.ConstraintSystem, step frontend.Circuit) (witness.Witness, any, error) {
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
	var finalStep frontend.Circuit
	beforePort := sharedReleasePort("Before", inverseWire)
	if useClass {
		beforePort = sharedReleasePort("Before", inverseWire+".class")
	}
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
		before := accumulator
		step := directMillerStep{
			Before: directfp.ValueOfFp12(before),
			Lines:  make([]directfp.MillerLine, len(points)*lineCount), Scales: normalization.Scales,
		}
		if round >= 0 {
			accumulator.Square(&accumulator)
		}
		resultWire := fmt.Sprintf("%s.miller.%d", kind, round)
		if round == -1 {
			resultWire = kind + ".miller.result"
		}
		if useClass {
			resultWire += ".class"
		}
		ports := []releasePort{beforePort, sharedReleasePort("After", resultWire)}
		var factor bn254.E12
		if digit != 0 {
			var factorWire string
			factor, factorWire = residue.inverse, inverseWire
			if digit == -1 {
				factor, factorWire = residue.root, rootWire
			}
			step.ResidueFactor = []directfp.Fp12{directfp.ValueOfFp12(factor)}
			if useClass {
				factorWire += ".class"
			}
			ports = append(ports, sharedReleasePort("ResidueFactor_0", factorWire))
			accumulator.Mul(&accumulator, &factor)
		}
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
				port := fixedReleasePort(field)
				if kind == "groth16" && pair == 0 {
					port = sharedReleasePort(field, variableLineWire(position, index))
				}
				ports = append(ports, port)
				step.Lines[slot] = directMillerLine(line)
				var c3, c4 bn254.E2
				c3.MulByElement(&line.R0, &scales[pair].negXOverY)
				c4.MulByElement(&line.R1, &scales[pair].yInverse)
				accumulator.MulBy34(&c3, &c4)
			}
		}
		step.After = directfp.ValueOfFp12(accumulator)
		var assignment frontend.Circuit = &step
		if useClass {
			classBefore, err := directfp.ValueOfMillerClass(before)
			if err != nil {
				return err
			}
			classAfter, err := directfp.ValueOfMillerClass(accumulator)
			if err != nil {
				return err
			}
			classStep := &directMillerClassStep{Before: classBefore, After: classAfter, Lines: step.Lines, Scales: step.Scales}
			if digit != 0 {
				classFactor, err := directfp.ValueOfMillerClass(factor)
				if err != nil {
					return err
				}
				classStep.ResidueFactor = []directfp.MillerClass{classFactor}
			}
			assignment = classStep
		}
		if link != nil {
			if err := link.addStage(fmt.Sprintf("%s-miller-%d", kind, round), cs, assignment, ports...); err != nil {
				return err
			}
		}
		if !publicOnly && (link == nil || round == -1) {
			w, solved, err := solveStep(cs, assignment)
			if err != nil {
				return fmt.Errorf("retained Miller accumulator transition %d: %v", round, err)
			}
			if round == -1 {
				if err := checkFinalMillerRows(cs.(*bn254cs.R1CS), w, solved.(*bn254cs.R1CSSolution).W); err != nil {
					return err
				}
				finalStep = assignment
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
	if useClass {
		if err := bindMillerClass(link, kind+"-accumulator-class", accumulator, millerWire, millerWire+".class"); err != nil {
			return err
		}
	}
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
	switch step := finalStep.(type) {
	case *directMillerClassStep:
		if step.After.Infinity == 0 {
			step.After.Infinity = 1
		} else {
			step.After.Infinity = 0
		}
	case *directMillerStep:
		accumulator.C1.B2.A1.Add(&accumulator.C1.B2.A1, &one)
		step.After = directfp.ValueOfFp12(accumulator)
	}
	_, _, err = solveStep(tail, finalStep)
	var rejected *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &rejected) {
		return fmt.Errorf("final accumulator constraints must refuse the changed value: %v", err)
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
