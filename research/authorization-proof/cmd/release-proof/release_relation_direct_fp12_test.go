package main

import (
	"errors"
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

type directTargetMultiplication struct{ Left, Right, Product directfp.Fp12 }

func (c *directTargetMultiplication) Define(api frontend.API) error {
	return directfp.AssertTargetMul(api, c.Left, c.Right, c.Product)
}

func TestRetainedReleaseProofDirectFp12(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	key := cert.key.CommitmentKeys[0]
	g1 := []bn254.G1Affine{cert.proof.Commitments[0], cert.proof.CommitmentPok}
	g2 := []bn254.G2Affine{key.GSigmaNeg, key.G}
	left, err := bn254.MillerLoop(g1[:1], g2[:1])
	if err != nil {
		t.Fatal(err)
	}
	right, err := bn254.MillerLoop(g1[1:], g2[1:])
	if err != nil {
		t.Fatal(err)
	}
	product, err := bn254.MillerLoop(g1, g2)
	if err != nil {
		t.Fatal(err)
	}
	var nativeProduct bn254.E12
	if !nativeProduct.Mul(&left, &right).Equal(&product) {
		t.Fatal("native Miller-loop terms do not match the joint loop")
	}
	final := bn254.FinalExponentiation(&product)
	if !final.IsOne() {
		t.Fatal("retained commitment pairing did not verify")
	}

	cs, err := compilePath(ecc.BN254, "release-target-field-multiplication", &directTargetMultiplication{})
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
	narrowed, err := rows.WithDerivedBooleanWidths()
	if err != nil {
		t.Fatal(err)
	}
	narrowed, err = narrowed.WithoutRedundantBooleanRows()
	if err != nil {
		t.Fatal(err)
	}

	solve := func(t *testing.T, result bn254.E12) (any, error) {
		t.Helper()
		w, err := frontend.NewWitness(&directTargetMultiplication{
			Left:    directfp.ValueOfFp12(left),
			Right:   directfp.ValueOfFp12(right),
			Product: directfp.ValueOfFp12(result),
		}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		return cs.Solve(w)
	}
	solved, err := solve(t, product)
	if err != nil {
		t.Fatal(err)
	}
	packed, err := narrowed.Pack(solved.(*bn254cs.R1CSSolution).W)
	if err != nil {
		t.Fatal(err)
	}
	if err := narrowed.CheckRows(packed); err != nil {
		t.Fatal(err)
	}
	t.Run("rank-one QAP", func(t *testing.T) {
		qap := qualifyRankOneQAP(t, narrowed, packed)
		t.Logf("DIRECT_FP12_QAP input_bits=%d padded_bits=%d padded_rows=%d domain=%d changed_witness=rejected",
			narrowed.WitnessBits(), len(qap.A)-len(qap.Remainder)-2, len(qap.Remainder)/2, len(qap.A))
	})
	var one fp.Element
	one.SetOne()
	product.C1.B2.A1.Add(&product.C1.B2.A1, &one)
	_, err = solve(t, product)
	var rejected *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &rejected) {
		t.Fatalf("a changed coefficient must fail the target multiplication equation: %v", err)
	}
	t.Logf("DIRECT_FP12_MUL constraints=%d witness_bits=%d external_commitments=0 retained_pairing_terms=2 changed_product=rejected",
		cs.GetNbConstraints(), narrowed.WitnessBits())
}
