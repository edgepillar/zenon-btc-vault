package main

import (
	"errors"
	"math/big"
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
	Points [2]directG1Membership
	Scales [2]directfp.MillerScale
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
	Square        frontend.Variable         `gnark:",public"`
	Lines         [2][2]directfp.MillerLine `gnark:",public"`
	Scales        [2]directfp.MillerScale
}

func (c *directMillerStep) Define(api frontend.API) error {
	return directfp.AssertMillerStep(api, c.Before, c.After, c.Square, c.Scales, c.Lines)
}

func TestRetainedReleaseProofDirectMiller(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	points := [2]bn254.G1Affine{cert.proof.Commitments[0], cert.proof.CommitmentPok}
	pedersen := cert.key.CommitmentKeys[0]
	var scales [2]struct{ negXOverY, yInverse fp.Element }
	var normalization directMillerNormalization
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
	normalize, err := compilePath(ecc.BN254, "release-pedersen-line-normalization", &directMillerNormalization{})
	if err != nil {
		t.Fatal(err)
	}
	if len(normalize.GetCommitments().CommitmentIndexes()) != 0 {
		t.Fatal("normalizing the retained points introduced a backend commitment")
	}
	solveNormalization := func(value *directMillerNormalization) error {
		t.Helper()
		w, err := frontend.NewWitness(value, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		_, err = normalize.Solve(w)
		return err
	}
	if err := solveNormalization(&normalization); err != nil {
		t.Fatal(err)
	}
	changedScale := normalization
	changedScale.Scales[0].YInverse[0] = changedScale.Scales[0].YInverse[0].(uint64) ^ 1
	if err := solveNormalization(&changedScale); err == nil {
		t.Fatal("the normalization circuit accepted a changed inverse")
	}

	cs, err := compilePath(ecc.BN254, "release-pedersen-miller-transition", &directMillerStep{})
	if err != nil {
		t.Fatal(err)
	}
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
	tables := [2][2][len(bn254.LoopCounter)]bn254.LineEvaluationAff{
		bn254.PrecomputeLines(pedersen.GSigmaNeg), bn254.PrecomputeLines(pedersen.G),
	}
	var accumulator bn254.E12
	accumulator.SetOne()
	var finalStep directMillerStep
	stepCount := 0
	for round := last - 1; round >= -1; round-- {
		step := directMillerStep{Before: directfp.ValueOfFp12(accumulator), Square: 0, Scales: normalization.Scales}
		if round >= 0 {
			step.Square = 1
			accumulator.Square(&accumulator)
		}
		for pair := range tables {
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
				step.Lines[pair][i] = directfp.MillerLine{R0: directfp.ValueOfFp2(line.R0), R1: directfp.ValueOfFp2(line.R1)}
				var c3, c4 bn254.E2
				c3.MulByElement(&line.R0, &scales[pair].negXOverY)
				c4.MulByElement(&line.R1, &scales[pair].yInverse)
				accumulator.MulBy34(&c3, &c4)
			}
		}
		step.After = directfp.ValueOfFp12(accumulator)
		w, solved, err := solveStep(&step)
		if err != nil {
			t.Fatalf("retained Miller accumulator transition %d: %v", round, err)
		}
		stepCount++
		if round == -1 {
			checkFinalMillerRows(t, source, w, solved.(*bn254cs.R1CSSolution).W)
			finalStep = step
		}
	}
	// The native fixed-Q function consumes its line tables. Give it a copy
	// after validating the trace against the original fixed coefficients.
	nativeTables := tables
	native, err := bn254.MillerLoopFixedQ(points[:], nativeTables[:])
	if err != nil || !accumulator.Equal(&native) {
		t.Fatalf("direct trace does not end at the fixed-key Miller-loop value: %v", err)
	}
	gt := bn254.FinalExponentiation(&accumulator)
	if !gt.IsOne() {
		t.Fatal("the retained Pedersen pairing did not verify")
	}
	t.Run("pairing residue", func(t *testing.T) {
		checkRetainedPairingResidue(t, accumulator)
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
	t.Logf("DIRECT_PEDERSEN_MILLER transitions=%d constraints_per_transition=%d normalization_constraints=%d external_commitments=0 changed_inverse=rejected changed_accumulator=rejected native_final_pairing=verified",
		stepCount, cs.GetNbConstraints(), normalize.GetNbConstraints())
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
