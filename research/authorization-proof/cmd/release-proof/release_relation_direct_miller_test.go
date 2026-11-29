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
	Square        frontend.Variable        `gnark:",public"`
	Lines         [][2]directfp.MillerLine `gnark:",public"`
	Scales        []directfp.MillerScale
}

func (c *directMillerStep) Define(api frontend.API) error {
	return directfp.AssertMillerStep(api, c.Before, c.After, c.Square, c.Scales, c.Lines)
}

type millerLineTable = [2][len(bn254.LoopCounter)]bn254.LineEvaluationAff

func TestRetainedReleaseProofDirectMiller(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	points := []bn254.G1Affine{cert.proof.Commitments[0], cert.proof.CommitmentPok}
	pedersen := cert.key.CommitmentKeys[0]
	tables := []millerLineTable{bn254.PrecomputeLines(pedersen.GSigmaNeg), bn254.PrecomputeLines(pedersen.G)}
	qualifyDirectMillerProduct(t, "pedersen", points, tables, nil)
}

func TestRetainedReleaseProofDirectGroth16(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	scalars := releasePairingScalars(t, &cert)
	points, twists := releasePairingInputs(t, &cert, scalars)
	qualifyDirectReleaseLinear(t, &cert, scalars, points[2], nil)
	tables := []millerLineTable{
		qualifyVariableMillerLines(t, twists[0], nil),
		bn254.PrecomputeLines(twists[1]), bn254.PrecomputeLines(twists[2]), bn254.PrecomputeLines(twists[3]),
	}
	qualifyDirectMillerProduct(t, "groth16", points[:], tables, nil)
}

func qualifyDirectMillerProduct(t *testing.T, kind string, points []bn254.G1Affine, tables []millerLineTable, link *linkedRelease) {
	t.Helper()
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
	normalize := compileDirectRelation(t, "release-"+kind+"-line-normalization", &directMillerNormalization{
		Points: make([]directG1Membership, len(points)), Scales: make([]directfp.MillerScale, len(points)),
	})
	pointWires := []string{"proof.commitment", "proof.commitmentPok"}
	if kind == "groth16" {
		pointWires = []string{"proof.A", "proof.Krs", "groth16.linear", ""}
	}
	normalizationPorts := make([]releasePort, 0, 4*len(pointWires))
	for i, pointWire := range pointWires {
		local := fmt.Sprintf("Points_%d", i)
		if pointWire == "" {
			normalizationPorts = append(normalizationPorts, fixedReleasePort(local+"_X"), fixedReleasePort(local+"_Y"))
		} else {
			normalizationPorts = append(normalizationPorts, sharedReleasePort(local+"_X", pointWire+"_X"), sharedReleasePort(local+"_Y", pointWire+"_Y"))
		}
		normalizationPorts = append(normalizationPorts, sharedReleasePort(local+"_Curve", kind+".curve."+local),
			sharedReleasePort(fmt.Sprintf("Scales_%d", i), fmt.Sprintf("%s.scale.%d", kind, i)))
	}
	if err := solveOrLinkReleaseStage(t, link, kind+"-normalization", normalize, &normalization, normalizationPorts...); err != nil {
		t.Fatal(err)
	}
	changedScale := normalization
	changedScale.Scales = slices.Clone(normalization.Scales)
	changedScale.Scales[0].YInverse[0] = changedScale.Scales[0].YInverse[0].(uint64) ^ 1
	if err := solveDirectRelation(t, normalize, &changedScale); err == nil {
		t.Fatal("the normalization circuit accepted a changed inverse")
	}

	cs := compileDirectRelation(t, "release-"+kind+"-miller-transition", &directMillerStep{
		Lines: make([][2]directfp.MillerLine, len(points)), Scales: make([]directfp.MillerScale, len(points)),
	})
	source, ok := cs.(*bn254cs.R1CS)
	if !ok {
		t.Fatal("expected a BN254 R1CS")
	}
	solveStep := func(step *directMillerStep) (witness.Witness, any, error) {
		t.Helper()
		w, err := frontend.NewWitness(step, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		result, err := cs.Solve(w)
		return w, result, err
	}

	last := len(bn254.LoopCounter) - 1
	var accumulator bn254.E12
	accumulator.SetOne()
	var finalStep directMillerStep
	stepCount := 0
	beforePort := fixedReleasePort("Before")
	for round := last - 1; round >= -1; round-- {
		step := directMillerStep{
			Before: directfp.ValueOfFp12(accumulator), Square: 0,
			Lines: make([][2]directfp.MillerLine, len(points)), Scales: normalization.Scales,
		}
		if round >= 0 {
			step.Square = 1
			accumulator.Square(&accumulator)
		}
		resultWire := fmt.Sprintf("%s.miller.%d", kind, round)
		if round == -1 {
			resultWire = kind + ".miller.result"
		}
		ports := []releasePort{beforePort, sharedReleasePort("After", resultWire), fixedReleasePort("Square")}
		for pair := range tables {
			ports = append(ports, sharedReleasePort(fmt.Sprintf("Scales_%d", pair), fmt.Sprintf("%s.scale.%d", kind, pair)))
			var lines [2]bn254.LineEvaluationAff
			if round == -1 {
				lines = [2]bn254.LineEvaluationAff{tables[pair][1][last], tables[pair][0][last]}
			} else {
				lines[0] = tables[pair][0][round]
				if bn254.LoopCounter[round] != 0 {
					lines[1] = tables[pair][1][round]
				}
			}
			for i, line := range lines {
				field := fmt.Sprintf("Lines_%d_%d", pair, i)
				port := fixedReleasePort(field)
				if kind == "groth16" && pair == 0 {
					if round == -1 {
						port = sharedReleasePort(field, variableLineWire(last, 1-i))
					} else if i == 0 || bn254.LoopCounter[round] != 0 {
						port = sharedReleasePort(field, variableLineWire(round, i))
					}
				}
				ports = append(ports, port)
				step.Lines[pair][i] = directMillerLine(line)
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
		if link == nil || round == -1 {
			w, solved, err := solveStep(&step)
			if err != nil {
				t.Fatalf("retained Miller accumulator transition %d: %v", round, err)
			}
			if round == -1 {
				checkFinalMillerRows(t, source, w, solved.(*bn254cs.R1CSSolution).W)
				finalStep = step
			}
		}
		beforePort = sharedReleasePort("Before", resultWire)
		stepCount++
	}
	// The native fixed-Q function consumes its line tables. Give it a copy
	// after validating the trace against the original fixed coefficients.
	native, err := bn254.MillerLoopFixedQ(points, slices.Clone(tables))
	if err != nil || !accumulator.Equal(&native) {
		t.Fatalf("direct trace does not end at the fixed-key Miller-loop value: %v", err)
	}
	gt := bn254.FinalExponentiation(&accumulator)
	if !gt.IsOne() {
		t.Fatalf("the retained %s pairing did not verify", kind)
	}
	t.Run("pairing residue", func(t *testing.T) {
		checkRetainedPairingResidue(t, kind, accumulator, link)
	})
	var one fp.Element
	one.SetOne()
	accumulator.C1.B2.A1.Add(&accumulator.C1.B2.A1, &one)
	finalStep.After = directfp.ValueOfFp12(accumulator)
	_, _, err = solveStep(&finalStep)
	var rejected *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &rejected) || rejected.CID < cs.GetNbConstraints()-48 {
		t.Fatalf("final accumulator equality must refuse the changed value: %v", err)
	}
	t.Logf("DIRECT_%s_MILLER transitions=%d constraints_per_transition=%d normalization_constraints=%d external_commitments=0 changed_inverse=rejected changed_accumulator=rejected native_final_pairing=verified",
		strings.ToUpper(kind), stepCount, cs.GetNbConstraints(), normalize.GetNbConstraints())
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
