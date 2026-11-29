package main

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

type directG1Membership struct {
	X, Y  directfp.Limbs
	Curve directfp.G1Witness
}

func (c *directG1Membership) Define(api frontend.API) error {
	return directfp.AssertFiniteG1(api, c.X, c.Y, c.Curve)
}

func directG1Assignment(point bn254.G1Affine) *directG1Membership {
	var square, cube, ySquare fp.Element
	square.Square(&point.X)
	cube.Mul(&square, &point.X)
	ySquare.Square(&point.Y)
	cubeInteger := cube.BigInt(new(big.Int))
	wrap := 0
	if new(big.Int).Add(cubeInteger, big.NewInt(3)).Cmp(fp.Modulus()) >= 0 {
		wrap = 1
	}
	return &directG1Membership{
		X: baseFieldLimbs(point.X.BigInt(new(big.Int))),
		Y: baseFieldLimbs(point.Y.BigInt(new(big.Int))),
		Curve: directfp.G1Witness{
			XSquare: baseFieldLimbs(square.BigInt(new(big.Int))),
			XCube:   baseFieldLimbs(cubeInteger),
			YSquare: baseFieldLimbs(ySquare.BigInt(new(big.Int))),
			Wrap:    wrap,
		},
	}
}

func TestRetainedReleaseProofDirectG1(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	cs, err := compilePath(ecc.BN254, "release-finite-g1-membership", &directG1Membership{})
	if err != nil {
		t.Fatal(err)
	}
	source, ok := cs.(*bn254cs.R1CS)
	if !ok {
		t.Fatal("expected a BN254 R1CS")
	}
	rows, err := bqs.NewRowMeasurement(source, []fr.Element{fr.One()})
	if err != nil {
		t.Fatal(err)
	}
	if err := rows.RequireNoExternalCommitments(); err != nil {
		t.Fatal(err)
	}
	solve := func(t *testing.T, point *directG1Membership) (any, error) {
		t.Helper()
		w, err := frontend.NewWitness(point, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		return cs.Solve(w)
	}
	points := []bn254.G1Affine{cert.proof.Ar, cert.proof.Krs, cert.proof.Commitments[0], cert.proof.CommitmentPok}
	for i, point := range points {
		assignment, err := solve(t, directG1Assignment(point))
		if err != nil {
			t.Fatalf("retained point %d: %v", i, err)
		}
		packed, err := rows.Pack(assignment.(*bn254cs.R1CSSolution).W)
		if err != nil {
			t.Fatal(err)
		}
		if err := rows.CheckRows(packed); err != nil {
			t.Fatalf("retained point %d: %v", i, err)
		}
		if i == 0 {
			t.Run("rank-one QAP", func(t *testing.T) {
				checkRetainedG1QAP(t, rows, assignment.(*bn254cs.R1CSSolution).W)
			})
		}
	}
	changed := cert.proof.Ar
	var one fp.Element
	one.SetOne()
	var wrapPoint bn254.G1Affine
	var two fp.Element
	two.SetUint64(2)
	wrapPoint.X.Neg(&one)
	if wrapPoint.Y.Sqrt(&two) == nil || !wrapPoint.IsOnCurve() {
		t.Fatal("expected an on-curve point exercising base-field wraparound")
	}
	if _, err := solve(t, directG1Assignment(wrapPoint)); err != nil {
		t.Fatalf("direct G1 circuit rejected base-field wraparound: %v", err)
	}
	changed.Y.Add(&changed.Y, &one)
	if changed.IsOnCurve() {
		t.Fatal("changed point remained on the curve")
	}
	if _, err := solve(t, directG1Assignment(changed)); err == nil {
		t.Fatal("direct G1 circuit accepted an off-curve point")
	}
	if _, err := solve(t, directG1Assignment(bn254.G1Affine{})); err == nil {
		t.Fatal("direct G1 circuit accepted the infinity representation")
	}
	generator := bn254.G1Affine{X: one, Y: two}
	noncanonical := directG1Assignment(generator)
	noncanonical.X = baseFieldLimbs(new(big.Int).Add(fp.Modulus(), big.NewInt(1)))
	if _, err := solve(t, noncanonical); err == nil {
		t.Fatal("direct G1 circuit accepted a noncanonical coordinate")
	}
	t.Logf("DIRECT_G1 constraints=%d external_commitments=0 real_points=%d wraparound=accepted off_curve=rejected infinity=rejected noncanonical=rejected", cs.GetNbConstraints(), len(points))
}
