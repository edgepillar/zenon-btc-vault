// Measure a two-pair BLS12-381 signature equation inside a BN254 circuit.
package phaseaqccost

import (
	"math/big"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	sw "github.com/consensys/gnark/std/algebra/emulated/sw_bls12381"
)

type pairingCircuit struct {
	AggregateKey sw.G1Affine
	MessagePoint sw.G2Affine
	Signature    sw.G2Affine
}

func (c *pairingCircuit) Define(api frontend.API) error {
	return assertFixturePairing(api, &c.AggregateKey, &c.MessagePoint, &c.Signature)
}

func assertFixturePairing(api frontend.API, aggregate *sw.G1Affine, message, signature *sw.G2Affine) error {
	pairing, err := sw.NewPairing(api)
	if err != nil {
		return err
	}
	_, _, g1, _ := bls.Generators()
	g1.Neg(&g1)
	negativeGenerator := sw.NewG1Affine(g1)
	pairing.AssertIsOnG1(aggregate)
	// Unprepared G2 points use the library's in-circuit subgroup checks.
	return pairing.PairingCheck(
		[]*sw.G1Affine{aggregate, &negativeGenerator},
		[]*sw.G2Affine{message, signature},
	)
}

func signFixtureMessage(message *bls.G2Affine) (bls.G1Affine, bls.G2Affine) {
	_, _, generator, _ := bls.Generators()
	var keys [2]bls.G1Affine
	var signatures [2]bls.G2Affine
	for i, scalar := range []int64{11, 17} {
		keys[i].ScalarMultiplication(&generator, big.NewInt(scalar))
		signatures[i].ScalarMultiplication(message, big.NewInt(scalar))
	}
	var aggregateKey bls.G1Affine
	var aggregateSignature bls.G2Affine
	aggregateKey.Add(&keys[0], &keys[1])
	aggregateSignature.Add(&signatures[0], &signatures[1])
	return aggregateKey, aggregateSignature
}

func TestPhaseAPairingCost(t *testing.T) {
	// Both signers and messages are synthetic. The fixture supplies the
	// aggregate key and hash-to-curve result as private circuit inputs.
	domain := []byte("ZENON_BTC_VAULT_PHASE_A_COST_V1")
	message, err := bls.HashToG2([]byte("fixture momentum"), domain)
	if err != nil {
		t.Fatal(err)
	}
	other, err := bls.HashToG2([]byte("another fixture momentum"), domain)
	if err != nil {
		t.Fatal(err)
	}
	_, _, generator, _ := bls.Generators()
	aggregateKey, aggregateSignature := signFixtureMessage(&message)
	generator.Neg(&generator)

	start := time.Now()
	field := ecc.BN254.ScalarField()
	circuit, err := frontend.Compile(field, r1cs.NewBuilder, &pairingCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE_A_QC_COMPILE constraints=%d duration=%s", circuit.GetNbConstraints(), time.Since(start))

	for _, tc := range []struct {
		name  string
		point bls.G2Affine
		want  bool
	}{
		{"aggregate_signature", message, true},
		{"different_message", other, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			valid, err := bls.PairingCheck(
				[]bls.G1Affine{aggregateKey, generator},
				[]bls.G2Affine{tc.point, aggregateSignature},
			)
			if err != nil || valid != tc.want {
				t.Fatalf("native pairing result %v, expected %v (error %v)", valid, tc.want, err)
			}
			witness, err := frontend.NewWitness(&pairingCircuit{
				AggregateKey: sw.NewG1Affine(aggregateKey),
				MessagePoint: sw.NewG2Affine(tc.point),
				Signature:    sw.NewG2Affine(aggregateSignature),
			}, field)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if err := circuit.IsSolved(witness); (err == nil) != tc.want {
				t.Fatalf("BN254 pairing result %v, expected %v (error %v)", err == nil, tc.want, err)
			}
			t.Logf("PHASE_A_QC_SOLVE accepted=%t duration=%s", tc.want, time.Since(start))
		})
	}
}
