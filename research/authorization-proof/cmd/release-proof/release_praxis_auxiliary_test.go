//go:build praxis_measurement

package main

import (
	"crypto/sha256"
	"testing"

	bw6fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

func TestRetainedPraxisAuxiliaryOpening(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	prepared, manifest := prepareRetainedPraxisWrapper(t, &cert)
	selection := praxisRegistration{
		record:   publicProofRegistration{Schema: optimizedPraxisRegistration},
		instance: cert.instance,
		wrapper:  prepared,
	}
	statement, err := selection.publicStatement()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := prepared.prove(&cert)
	if err != nil {
		t.Fatal(err)
	}
	witness, err := wrappedPraxisWitness(proof)
	if err != nil {
		t.Fatal(err)
	}
	packed, err := statement.Pack(witness.Vector().(bw6fr.Vector))
	if err != nil {
		t.Fatal(err)
	}
	binding := sha256.New()
	binding.Write(cert.instance[:])
	binding.Write(manifest)
	payload := []byte("retained Proof B auxiliary fixture")
	report, err := praxis.MeasureAuxiliaryOpening(t.Context(), selection.parameters(), statement, [32]byte(binding.Sum(nil)), packed, payload)
	if err != nil {
		t.Fatal(err)
	}
	if statement.WitnessBits() != 5_151_213 || report.Bytes != 141_276_192 {
		t.Fatalf("the schema 4 auxiliary fixture dimensions changed: bits=%d bytes=%d", statement.WitnessBits(), report.Bytes)
	}
	t.Logf("PRAXIS_AUXILIARY_COST rows=%d witness_bits=%d auxiliary_bytes=%d witness_ms=%d fold_ms=%d encode_ms=%d quotient_ms=%d combination_ms=%d fixture_authenticated=true coordinate_stream=false signed_search=false",
		statement.Constraints(), statement.WitnessBits(), report.Bytes, report.WitnessPreparation.Milliseconds(),
		report.Fold.Milliseconds(), report.Encode.Milliseconds(), report.Quotient.Milliseconds(), report.Combination.Milliseconds())
}
