package main

import (
	"crypto/sha256"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	bw6fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	groth377 "github.com/consensys/gnark/backend/groth16/bls12-377"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

func TestPraxisCompactWrapperPairing(t *testing.T) {
	instance, key, proof := wrapperLayoutProof(t)
	t.Run("separate_lines", func(t *testing.T) {
		checkPraxisCompactWrapper(t, instance, key, proof, compactPairingOptions{})
	})
	t.Run("grouped_fixed_lines", func(t *testing.T) {
		checkPraxisCompactWrapper(t, instance, key, proof, compactPairingOptions{groupFixedLines: true})
	})
	t.Run("compressed_squares", func(t *testing.T) {
		checkPraxisCompactWrapper(t, instance, key, proof, compactPairingOptions{groupFixedLines: true, compressedSquares: true})
	})
	t.Run("seeded_miller", func(t *testing.T) {
		checkPraxisCompactWrapper(t, instance, key, proof, compactPairingOptions{groupFixedLines: true, seededMiller: true})
	})
	t.Run("shared_g2", func(t *testing.T) {
		checkPraxisCompactWrapper(t, instance, key, proof,
			compactPairingOptions{groupFixedLines: true, seededMiller: true, reuseMillerG2: true})
	})
	t.Run("fused_square", func(t *testing.T) {
		options := compactPairingOptions{groupFixedLines: true, seededMiller: true, reuseMillerG2: true, fuseMillerSquare: true}
		statement, packed := checkPraxisCompactWrapper(t, instance, key, proof, options)
		if os.Getenv("RELEASE_PRAXIS_COMPACT_QAP") == "true" {
			checkPraxisCompactQuotients(t, instance, key, options, statement, packed)
		}
	})
}

func compactPairingTestOptions() compactPairingOptions {
	return compactPairingOptions{
		groupFixedLines:   os.Getenv("RELEASE_PRAXIS_GROUP_FIXED_LINES") == "true",
		compressedSquares: os.Getenv("RELEASE_PRAXIS_COMPRESSED_SQUARES") == "true",
	}
}

func TestPraxisCompactWrapperQuotients(t *testing.T) {
	if os.Getenv("RELEASE_PRAXIS_COMPACT_QAP") != "true" {
		t.Skip("The hosted quotient qualification allocates the full interpolation domain")
	}
	instance, key, proof := wrapperLayoutProof(t)
	options := compactPairingTestOptions()
	statement, packed := checkPraxisCompactWrapper(t, instance, key, proof, options)
	checkPraxisCompactQuotients(t, instance, key, options, statement, packed)
}

func checkPraxisCompactQuotients(t *testing.T, instance digest, key *groth377.VerifyingKey, options compactPairingOptions,
	statement *bqs.WideLinkedSystem, packed []byte) {
	t.Helper()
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
	cs, err := compileCompactWrappedRelease(changed, key, options)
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

type bls377ResidueCircuit struct {
	Miller            sw_bls12377.GT
	CompressedSquares bool `gnark:"-"`
}

func (c *bls377ResidueCircuit) Define(api frontend.API) error {
	return assertBLS377MillerResidue(api, c.Miller, c.CompressedSquares)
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
	var identity bls12377.GT
	identity.SetOne()
	for _, compressed := range []bool{false, true} {
		cs, err := compilePath(ecc.BW6_761, "praxis-bls377-residue", &bls377ResidueCircuit{CompressedSquares: compressed})
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range []bls12377.GT{valid, invalid, identity, {}} {
			native := value
			pairing := bls12377.FinalExponentiation(&native)
			witness, err := frontend.NewWitness(&bls377ResidueCircuit{Miller: sw_bls12377.NewGTEl(value)}, ecc.BW6_761.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if err := cs.IsSolved(witness); (err == nil) != pairing.IsOne() {
				t.Fatalf("the residue check disagreed with final exponentiation with compressed squares %t: %v", compressed, err)
			}
		}
	}
}

func checkPraxisCompactWrapper(t *testing.T, instance digest, key *groth377.VerifyingKey, proof *groth377.Proof,
	options compactPairingOptions,
) (*bqs.WideLinkedSystem, []byte) {
	t.Helper()
	witness, err := wrappedPraxisWitness(proof)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := compileCompactWrappedRelease(instance, key, options)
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
	if options.seededMiller {
		zeroSeed := solver.OverrideHint(solver.GetHintID(bls377MillerSeedHint), func(_ *big.Int, _, outputs []*big.Int) error {
			for _, value := range outputs {
				value.SetInt64(0)
			}
			return nil
		})
		if err := cs.IsSolved(witness, zeroSeed); err == nil {
			t.Fatal("the seeded Miller verifier accepted a zero seed")
		}
		t.Log("PRAXIS_MILLER_ZERO_SEED rejected=true")
	}
	size, err := praxis.CiphertextSize(releasePraxisParameters(), statement, 35)
	if err != nil {
		t.Fatal(err)
	}
	changed := instance
	changed[31] ^= 1
	wrong, err := compileCompactWrappedRelease(changed, key, options)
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
	t.Logf("PRAXIS_COMPACT_WRAPPER grouped_fixed_lines=%t compressed_squares=%t seeded_miller=%t shared_g2=%t fused_square=%t raw_rows=%d retained_rows=%d witness_bits=%d ciphertext_bytes=%d changed_instance=rejected changed_opening=rejected",
		options.groupFixedLines, options.compressedSquares, options.seededMiller, options.reuseMillerG2, options.fuseMillerSquare,
		cs.GetNbConstraints(), statement.Constraints(), statement.WitnessBits(), size)
	return statement, packed
}
