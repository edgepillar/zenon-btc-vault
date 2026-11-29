package main

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

type directFpMultiplication struct {
	Left, Right, Product directfp.Limbs
}

func (c *directFpMultiplication) Define(api frontend.API) error {
	return directfp.AssertMul(api, c.Left, c.Right, c.Product)
}

func baseFieldLimbs(value *big.Int) (limbs directfp.Limbs) {
	word := new(big.Int).Set(value)
	for i := range limbs {
		limbs[i] = word.Uint64()
		word.Rsh(word, 64)
	}
	return limbs
}

func TestRetainedReleaseProofDirectFp(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	cs, err := compilePath(ecc.BN254, "release-base-field-multiplication", &directFpMultiplication{})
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
	solve := func(t *testing.T, c *directFpMultiplication) (any, error) {
		t.Helper()
		w, err := frontend.NewWitness(c, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		return cs.Solve(w)
	}
	point := cert.proof.Ar
	var product fp.Element
	product.Mul(&point.X, &point.Y)
	good := &directFpMultiplication{
		Left:    baseFieldLimbs(point.X.BigInt(new(big.Int))),
		Right:   baseFieldLimbs(point.Y.BigInt(new(big.Int))),
		Product: baseFieldLimbs(product.BigInt(new(big.Int))),
	}
	solved, err := solve(t, good)
	if err != nil {
		t.Fatal(err)
	}
	packed, err := rows.Pack(solved.(*bn254cs.R1CSSolution).W)
	if err != nil {
		t.Fatal(err)
	}
	if err := rows.CheckRows(packed); err != nil {
		t.Fatal(err)
	}

	bad := *good
	bad.Product[0] = bad.Product[0].(uint64) ^ 1
	if _, err := solve(t, &bad); err == nil {
		t.Fatal("direct multiplication accepted an incorrect product")
	}
	minusOne := new(big.Int).Sub(fp.Modulus(), big.NewInt(1))
	boundary := &directFpMultiplication{
		Left:    baseFieldLimbs(minusOne),
		Right:   baseFieldLimbs(minusOne),
		Product: baseFieldLimbs(big.NewInt(1)),
	}
	if _, err := solve(t, boundary); err != nil {
		t.Fatalf("direct multiplication rejected the boundary vector: %v", err)
	}
	boundary.Product = baseFieldLimbs(new(big.Int).Add(fp.Modulus(), big.NewInt(1)))
	if _, err := solve(t, boundary); err == nil {
		t.Fatal("direct multiplication accepted a noncanonical result")
	}
	for limb := range len(directfp.Limbs{}) {
		delta := new(big.Int).Lsh(big.NewInt(1), uint(64*limb))
		below := baseFieldLimbs(new(big.Int).Sub(minusOne, delta))
		unitProduct := &directFpMultiplication{Left: directfp.Limbs{1, 0, 0, 0}, Right: below, Product: below}
		if _, err := solve(t, unitProduct); err != nil {
			t.Fatalf("direct multiplication rejected a canonical operand at limb %d: %v", limb, err)
		}
		unitProduct.Right = baseFieldLimbs(new(big.Int).Add(minusOne, delta))
		unitProduct.Product = baseFieldLimbs(new(big.Int).Sub(delta, big.NewInt(1)))
		if _, err := solve(t, unitProduct); err == nil {
			t.Fatalf("direct multiplication accepted a noncanonical operand at limb %d", limb)
		}
	}
	t.Logf("DIRECT_FP_MUL constraints=%d external_commitments=0 real_coordinates=true changed_product=rejected noncanonical_result=rejected canonical_limb_controls=4", cs.GetNbConstraints())
}
