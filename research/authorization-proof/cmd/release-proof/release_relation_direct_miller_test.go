package main

import (
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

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
	Scales        []directfp.MillerScale
	ResidueFactor []directfp.Fp12
}

func (c *directMillerStep) Define(api frontend.API) error {
	var residue *directfp.Fp12
	if len(c.ResidueFactor) > 0 {
		residue = &c.ResidueFactor[0]
	}
	return directfp.AssertMillerStep(api, c.Before, c.After, c.Square, c.Scales, c.Lines, residue)
}

type millerLineTable = [2][len(bn254.LoopCounter)]bn254.LineEvaluationAff

func TestRetainedReleaseProofDirectMiller(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	qualifyDirectPedersen(t, &cert, nil)
}

func qualifyDirectPedersen(t *testing.T, cert *releaseCertificate, link *linkedRelease) {
	t.Helper()
	points := []bn254.G1Affine{cert.proof.Commitments[0], cert.proof.CommitmentPok}
	pedersen := cert.key.CommitmentKeys[0]
	tables := []millerLineTable{bn254.PrecomputeLines(pedersen.GSigmaNeg), bn254.PrecomputeLines(pedersen.G)}
	qualifyDirectMillerProduct(t, "pedersen", points, tables, nil, link)
}

func TestRetainedReleaseProofDirectGroth16(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	scalars := releasePairingScalars(t, &cert)
	qualifyDirectGroth16(t, &cert, scalars, nil)
}

func qualifyDirectGroth16(t *testing.T, cert *releaseCertificate, scalars [3]fr.Element, link *linkedRelease) {
	t.Helper()
	points, twists := releasePairingInputs(t, cert, scalars)
	qualifyDirectReleaseLinear(t, cert, scalars[2], points[2], link)
	// Both inputs to the fourth term come from the pinned verifying key.
	fixed, err := bn254.MillerLoopFixedQ(points[3:], []millerLineTable{bn254.PrecomputeLines(twists[3])})
	if err != nil {
		t.Fatal(err)
	}
	tables := []millerLineTable{
		qualifyVariableMillerLines(t, twists[0], link),
		bn254.PrecomputeLines(twists[1]), bn254.PrecomputeLines(twists[2]),
	}
	qualifyDirectMillerProduct(t, "groth16", points[:3], tables, &fixed, link)
}

func qualifyDirectMillerProduct(t *testing.T, kind string, points []bn254.G1Affine, tables []millerLineTable, fixed *bn254.E12, link *linkedRelease) {
	t.Helper()
	publicOnly := link != nil && link.publicOnly
	// The native fixed-Q implementation modifies the line tables in place.
	native, err := bn254.MillerLoopFixedQ(points, slices.Clone(tables))
	if err != nil {
		t.Fatal(err)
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
			t.Fatalf("the retained %s pairing did not verify", kind)
		}
		residue = prepareMillerResidueWitness(t, unshiftedProduct)
	}
	inverseWire, rootWire := kind+".residue.inverse", kind+".residue.root"
	inverse := link.compileStage(t, "release-"+kind+"-residue-inverse", &directTargetMultiplication{})
	var unit bn254.E12
	unit.SetOne()
	if err := solveOrLinkReleaseStage(t, link, kind+"-residue-inverse", inverse, &directTargetMultiplication{
		Left: directfp.ValueOfFp12(residue.inverse), Right: directfp.ValueOfFp12(residue.root), Product: directfp.ValueOfFp12(unit),
	}, sharedReleasePort("Left", inverseWire), sharedReleasePort("Right", rootWire), fixedReleasePort("Product")); err != nil {
		t.Fatal(err)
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
	normalize := link.compileStage(t, "release-"+kind+"-line-normalization", &directMillerNormalization{
		Points: make([]directG1Membership, len(points)), Scales: make([]directfp.MillerScale, len(points)),
	})
	pointWires := []string{"proof.commitment", "proof.commitmentPok"}
	if kind == "groth16" {
		pointWires = []string{"proof.A", "proof.Krs", "groth16.linear"}
	}
	normalizationPorts := make([]releasePort, 0, 4*len(pointWires))
	for i, pointWire := range pointWires {
		local := fmt.Sprintf("Points_%d", i)
		normalizationPorts = append(normalizationPorts,
			sharedReleasePort(local+"_X", pointWire+"_X"), sharedReleasePort(local+"_Y", pointWire+"_Y"),
			sharedReleasePort(local+"_Curve", kind+".curve."+local),
			sharedReleasePort(fmt.Sprintf("Scales_%d", i), fmt.Sprintf("%s.scale.%d", kind, i)))
	}
	if err := solveOrLinkReleaseStage(t, link, kind+"-normalization", normalize, &normalization, normalizationPorts...); err != nil {
		t.Fatal(err)
	}
	if !publicOnly {
		changedScale := normalization
		changedScale.Scales = slices.Clone(normalization.Scales)
		changedScale.Scales[0].YInverse[0] = changedScale.Scales[0].YInverse[0].(uint64) ^ 1
		if err := solveDirectRelation(t, normalize, &changedScale); err == nil {
			t.Fatal("the normalization circuit accepted a changed inverse")
		}
	}

	compileStep := func(name string, square bool, linesPerPair, residueFactors int) constraint.ConstraintSystem {
		t.Helper()
		return link.compileStage(t, "release-"+kind+"-miller-"+name, &directMillerStep{
			Square: square, ResidueFactor: make([]directfp.Fp12, residueFactors),
			Lines: make([]directfp.MillerLine, linesPerPair*len(points)), Scales: make([]directfp.MillerScale, len(points)),
		})
	}
	double := compileStep("double", true, 1, 0)
	doubleAdd := compileStep("double-add", true, 2, 1)
	tail := compileStep("tail", false, 2, 0)
	solveStep := func(cs constraint.ConstraintSystem, step *directMillerStep) (witness.Witness, any, error) {
		t.Helper()
		w, err := frontend.NewWitness(step, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		result, err := cs.Solve(w)
		return w, result, err
	}

	last := len(bn254.LoopCounter) - 1
	if bn254.LoopCounter[last] != 1 {
		t.Fatal("the Miller loop must start with one inverse-root factor")
	}
	accumulator := residue.inverse
	var finalStep directMillerStep
	stepCount := 0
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
		if link != nil {
			link.addStage(t, fmt.Sprintf("%s-miller-%d", kind, round), cs, &step, ports...)
		}
		if !publicOnly && (link == nil || round == -1) {
			w, solved, err := solveStep(cs, &step)
			if err != nil {
				t.Fatalf("retained Miller accumulator transition %d: %v", round, err)
			}
			if round == -1 {
				checkFinalMillerRows(t, cs.(*bn254cs.R1CS), w, solved.(*bn254cs.R1CSSolution).W)
				finalStep = step
			}
		}
		beforePort = sharedReleasePort("Before", resultWire)
		stepCount++
	}
	var power, shiftedNative bn254.E12
	power.Exp(residue.inverse, &residue.loopExponent)
	shiftedNative.Mul(&native, &power)
	if !publicOnly && !accumulator.Equal(&shiftedNative) {
		t.Fatal("direct trace differs from the native Miller loop and inverse-root power")
	}
	product := accumulator
	millerWire := kind + ".miller.result"
	if fixed != nil {
		product.Mul(&product, fixed)
		combinedWire := kind + ".miller.combined"
		multiply := link.compileStage(t, "release-fixed-miller-product", &directTargetMultiplication{})
		if err := solveOrLinkReleaseStage(t, link, kind+"-fixed-pairing", multiply, &directTargetMultiplication{
			Left: directfp.ValueOfFp12(accumulator), Right: directfp.ValueOfFp12(*fixed), Product: directfp.ValueOfFp12(product),
		}, sharedReleasePort("Left", millerWire), fixedReleasePort("Right"), sharedReleasePort("Product", combinedWire)); err != nil {
			t.Fatal(err)
		}
		millerWire = combinedWire
	}
	if publicOnly {
		checkRetainedMillerResidue(t, kind, millerWire, product, residue, link)
		return
	}
	t.Run("pairing residue", func(t *testing.T) {
		checkRetainedMillerResidue(t, kind, millerWire, product, residue, link)
	})
	var one fp.Element
	one.SetOne()
	accumulator.C1.B2.A1.Add(&accumulator.C1.B2.A1, &one)
	finalStep.After = directfp.ValueOfFp12(accumulator)
	_, _, err = solveStep(tail, &finalStep)
	var rejected *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &rejected) || rejected.CID < tail.GetNbConstraints()-48 {
		t.Fatalf("final accumulator equality must refuse the changed value: %v", err)
	}
	t.Logf("DIRECT_%s_MILLER transitions=%d double_constraints=%d double_add_constraints=%d tail_constraints=%d normalization_constraints=%d external_commitments=0 changed_inverse=rejected changed_accumulator=rejected native_final_pairing=verified",
		strings.ToUpper(kind), stepCount, double.GetNbConstraints(), doubleAdd.GetNbConstraints(), tail.GetNbConstraints(), normalize.GetNbConstraints())
}

func checkFinalMillerRows(t *testing.T, cs *bn254cs.R1CS, w witness.Witness, assignment fr.Vector) {
	t.Helper()
	public, err := w.Public()
	if err != nil {
		t.Fatal(err)
	}
	fixed := append([]fr.Element{fr.One()}, public.Vector().(fr.Vector)...)
	rows, err := bqs.NewRowMeasurement(cs, fixed)
	if err != nil {
		t.Fatal(err)
	}
	if err := rows.RequireNoExternalCommitments(); err != nil {
		t.Fatal(err)
	}
	packed, err := rows.Pack(assignment)
	if err != nil {
		t.Fatal(err)
	}
	if err := rows.CheckRows(packed); err != nil {
		t.Fatal(err)
	}
}
