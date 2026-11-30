package main

import (
	"crypto/sha256"
	"os"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	bw6fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	groth377 "github.com/consensys/gnark/backend/groth16/bls12-377"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

func TestPraxisCompactWrapperPairing(t *testing.T) {
	instance, key, proof := wrapperLayoutProof(t)
	t.Run("separate_lines", func(t *testing.T) {
		checkPraxisCompactWrapper(t, instance, key, proof, false)
	})
	t.Run("grouped_fixed_lines", func(t *testing.T) {
		checkPraxisCompactWrapper(t, instance, key, proof, true)
	})
}

func TestPraxisCompactWrapperQuotients(t *testing.T) {
	if os.Getenv("RELEASE_PRAXIS_COMPACT_QAP") != "true" {
		t.Skip("The hosted quotient qualification allocates the full interpolation domain")
	}
	instance, key, proof := wrapperLayoutProof(t)
	groupFixedLines := os.Getenv("RELEASE_PRAXIS_GROUP_FIXED_LINES") == "true"
	statement, packed := checkPraxisCompactWrapper(t, instance, key, proof, groupFixedLines)
	start := time.Now()
	point := *new(bw6fr.Element).SetUint64(5)
	qap, err := statement.BuildUnpaddedKeyQuotient(packed, point)
	if err != nil {
		t.Fatal(err)
	}
	interpolation := time.Since(start)
	domain, rowPoints := bqs.QuadraticDomainSize(statement.Constraints(), statement.WitnessBits(), statement.CosetSize())
	selectedPoints := rowPoints + statement.WitnessBits() + 2
	if len(qap.Coefficients) != selectedPoints-1 || len(qap.Remainder) != rowPoints {
		t.Fatal("the compact verifier quotients differ from the selected domain")
	}
	hash := sha256.New()
	for _, coefficient := range qap.Coefficients {
		encoded := coefficient.Bytes()
		hash.Write(encoded[:])
	}
	changed := instance
	changed[15] ^= 1
	cs, err := compileCompactWrappedRelease(changed, key, groupFixedLines)
	if err != nil {
		t.Fatal(err)
	}
	base, err := wrappedPraxisBase(cs)
	if err != nil {
		t.Fatal(err)
	}
	alternate, err := base.SubstituteProducts(wideReleaseProductBudget)
	if err != nil {
		t.Fatal(err)
	}
	checkWideQAPFactors(t, statement, alternate, packed, point, qap.Left, qap.Right)
	t.Logf("PRAXIS_COMPACT_QUOTIENTS ambient=%d selected_points=%d key_coefficients=%d other_coefficients=%d remainder_coefficients=%d interpolate_ms=%d direct_evaluation=matched sha256=%x",
		domain, selectedPoints, len(qap.Coefficients), len(qap.Coefficients)+1, len(qap.Remainder), interpolation.Milliseconds(), hash.Sum(nil))
}

type bls377ResidueCircuit struct{ Miller sw_bls12377.GT }

func (c *bls377ResidueCircuit) Define(api frontend.API) error {
	return assertBLS377MillerResidue(api, c.Miller)
}

func TestPraxisBLS377MillerResidue(t *testing.T) {
	_, _, g1, g2 := bls12377.Generators()
	var negative, doubled bls12377.G1Affine
	var doubledG2 bls12377.G2Affine
	negative.Neg(&g1)
	doubled.Add(&g1, &g1)
	doubledG2.Add(&g2, &g2)
	valid, err := bls12377.MillerLoop([]bls12377.G1Affine{doubled, negative}, []bls12377.G2Affine{g2, doubledG2})
	if err != nil {
		t.Fatal(err)
	}
	invalid, err := bls12377.MillerLoop([]bls12377.G1Affine{g1}, []bls12377.G2Affine{g2})
	if err != nil {
		t.Fatal(err)
	}
	cs, err := compilePath(ecc.BW6_761, "praxis-bls377-residue", &bls377ResidueCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []bls12377.GT{valid, invalid, {}} {
		native := value
		pairing := bls12377.FinalExponentiation(&native)
		witness, err := frontend.NewWitness(&bls377ResidueCircuit{Miller: sw_bls12377.NewGTEl(value)}, ecc.BW6_761.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		if err := cs.IsSolved(witness); (err == nil) != pairing.IsOne() {
			t.Fatalf("the residue check disagreed with final exponentiation: %v", err)
		}
	}
}

func checkPraxisCompactWrapper(t *testing.T, instance digest, key *groth377.VerifyingKey, proof *groth377.Proof,
	groupFixedLines bool,
) (*bqs.WideLinkedSystem, []byte) {
	t.Helper()
	witness, err := wrappedPraxisWitness(proof)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := compileCompactWrappedRelease(instance, key, groupFixedLines)
	if err != nil {
		t.Fatal(err)
	}
	base, err := wrappedPraxisBase(cs)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := base.SubstituteProducts(wideReleaseProductBudget)
	if err != nil {
		t.Fatal(err)
	}
	packed, err := statement.Pack(witness.Vector().(bw6fr.Vector))
	if err != nil {
		t.Fatal(err)
	}
	if err := statement.CheckRows(packed); err != nil {
		t.Fatal(err)
	}
	size, err := praxis.CiphertextSize(releasePraxisParameters(), statement, 35)
	if err != nil {
		t.Fatal(err)
	}
	changed := instance
	changed[31] ^= 1
	wrong, err := compileCompactWrappedRelease(changed, key, groupFixedLines)
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong.IsSolved(witness); err == nil {
		t.Fatal("the compact verifier accepted a changed public instance")
	}
	badProof := *proof
	badProof.CommitmentPok.Neg(&badProof.CommitmentPok)
	bad, err := wrappedPraxisWitness(&badProof)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.IsSolved(bad); err == nil {
		t.Fatal("the compact verifier accepted a changed commitment opening")
	}
	t.Logf("PRAXIS_COMPACT_WRAPPER grouped_fixed_lines=%t raw_rows=%d retained_rows=%d witness_bits=%d ciphertext_bytes=%d changed_instance=rejected changed_opening=rejected",
		groupFixedLines, cs.GetNbConstraints(), statement.Constraints(), statement.WitnessBits(), size)
	return statement, packed
}
