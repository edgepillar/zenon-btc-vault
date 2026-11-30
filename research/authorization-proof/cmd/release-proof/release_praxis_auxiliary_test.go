//go:build praxis_measurement

package main

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	bw6fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

func retainedPraxisOpeningFixture(t *testing.T, schema int) (praxis.Parameters, *bqs.WideLinkedSystem, [32]byte, []byte) {
	t.Helper()
	cert := retainedReleaseCertificate(t)
	prepared, manifest := prepareRetainedPraxisWrapper(t, &cert)
	selection := praxisRegistration{
		record:   publicProofRegistration{Schema: schema},
		instance: cert.instance,
		wrapper:  prepared,
	}
	if schema == fusedPraxisRegistration {
		selection = loadRetainedFusedPraxisRegistration(t, prepared, manifest)
		if selection.instance != cert.instance {
			t.Fatal("the registered opening instance differs from the retained Proof B")
		}
	} else {
		binding := sha256.New()
		binding.Write(cert.instance[:])
		binding.Write(manifest)
		selection.binding = digest(binding.Sum(nil))
	}
	statement, err := selection.publicStatement()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := selection.wrapper.prove(&cert)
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
	return selection.parameters(), statement, [32]byte(selection.binding), packed
}

func loadRetainedFusedPraxisRegistration(t *testing.T, prepared *praxisWrapper, wrapperManifest []byte) praxisRegistration {
	t.Helper()
	const recordName = "native-proof-registration.json"
	const archivedPin = "d6738a18c89a50ed1d91d8bdd1ebe83d96b2ee333f65e5dac0a6a1d22110f976"
	source := filepath.Dir(os.Getenv("RELEASE_RELATION_BUNDLE"))
	raw, err := readPinned(filepath.Join(source, recordName), archivedPin, 4096)
	if err != nil {
		t.Fatal(err)
	}
	var record publicProofRegistration
	if err := json.Unmarshal(raw, &record); err != nil || record.Schema != directPraxisRegistration {
		t.Fatalf("expected the retained native registration: %v", err)
	}
	directory := filepath.Dir(prepared.directory)
	setup, err := readPinned(filepath.Join(source, "setup", preparedSetupFile), record.SetupSHA256, 8192)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeProofArtifact(filepath.Join(directory, "setup", preparedSetupFile), setup); err != nil {
		t.Fatal(err)
	}
	record.Schema = fusedPraxisRegistration
	record.PraxisWrapperSetupSHA256 = shaHex(wrapperManifest)
	raw, err = json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeProofArtifact(filepath.Join(directory, recordName), raw); err != nil {
		t.Fatal(err)
	}
	selection, err := loadPraxisRegistration(directory, shaHex(raw))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PRAXIS_OPENING_REGISTRATION schema=%d archived_registration_sha256=%s registration_sha256=%x wrapper_setup_sha256=%s",
		record.Schema, archivedPin, selection.binding, record.PraxisWrapperSetupSHA256)
	return selection
}

func retainedPraxisOpeningSchema(t *testing.T) int {
	t.Helper()
	switch os.Getenv("RELEASE_PRAXIS_OPENING_SCHEMA") {
	case "", "4":
		return optimizedPraxisRegistration
	case "5":
		return fusedPraxisRegistration
	default:
		t.Fatal("invalid retained Praxis opening schema")
		return 0
	}
}

func TestRetainedPraxisCoordinateOpening(t *testing.T) {
	schema := retainedPraxisOpeningSchema(t)
	expectedBits, expectedBytes := 5_151_213, int64(281_521_190_475)
	if schema == fusedPraxisRegistration {
		expectedBits, expectedBytes = 3_502_969, 191_473_125_579
	}
	parameters, statement, binding, packed := retainedPraxisOpeningFixture(t, schema)
	const records = 1024
	payload := []byte("retained Proof B ciphertext fixture")
	report, err := praxis.MeasureCoordinateOpening(t.Context(), parameters, statement, binding, packed, payload, records)
	if err != nil {
		t.Fatal(err)
	}
	if statement.WitnessBits() != expectedBits || report.PlannedBytes != expectedBytes {
		t.Fatalf("the schema %d coordinate fixture dimensions changed: bits=%d bytes=%d", schema, statement.WitnessBits(), report.PlannedBytes)
	}
	t.Logf("PRAXIS_COORDINATE_COST schema=%d rows=%d witness_bits=%d records=%d prefix_selected=%d full_selected=%d prefix_bytes=%d full_bytes=%d prefix_sha256=%x encode_ms=%d gnark_g2_read_ms=%d windowed_read_ms=%d per_record_check_ms=%d complete=false",
		schema, statement.Constraints(), statement.WitnessBits(), records, report.SelectedPrefix, report.SelectedFull,
		report.PrefixBytes, report.PlannedBytes, report.PrefixSHA256, report.Encode.Milliseconds(),
		report.GnarkG2Read.Milliseconds(), report.WindowedRead.Milliseconds(),
		report.PerRecordCheck.Milliseconds())
}

func TestRetainedPraxisAuxiliaryOpening(t *testing.T) {
	schema := retainedPraxisOpeningSchema(t)
	expectedBits, expectedBytes := 5_151_213, int64(141_276_192)
	if schema == fusedPraxisRegistration {
		expectedBits, expectedBytes = 3_502_969, 126_891_552
	}
	parameters, statement, binding, packed := retainedPraxisOpeningFixture(t, schema)
	payload := []byte("retained Proof B auxiliary fixture")
	var search *praxis.SearchBudget
	if os.Getenv("RELEASE_PRAXIS_MEASURE_NATIVE_SEARCH") == "true" {
		if strconv.IntSize < 64 {
			t.Fatal("the production search interval requires a 64-bit runner")
		}
		giantSteps := int64(1 << 35)
		search = &praxis.SearchBudget{BabySteps: 1 << 28, GiantSteps: int(giantSteps)}
		t.Logf("PRAXIS_NATIVE_SEARCH_BUDGET baby_steps=%d giant_steps=%d", search.BabySteps, search.GiantSteps)
	}
	report, err := praxis.MeasureAuxiliaryOpening(t.Context(), parameters, statement, binding, packed, payload, search)
	if err != nil {
		t.Fatal(err)
	}
	if statement.WitnessBits() != expectedBits || report.Bytes != expectedBytes ||
		report.PrefixRecords != 16 || report.PrefixBytes != 874_730 {
		t.Fatalf("the schema %d opening fixture dimensions changed: bits=%d auxiliary=%d prefix=%d",
			schema, statement.WitnessBits(), report.Bytes, report.PrefixBytes)
	}
	t.Logf("PRAXIS_AUXILIARY_COST schema=%d rows=%d witness_bits=%d auxiliary_bytes=%d prefix_records=%d prefix_bytes=%d prefix_sha256=%x prefix_read_ms=%d witness_ms=%d fold_ms=%d encode_ms=%d quotient_ms=%d combination_ms=%d search_ms=%d fixture_authenticated=true complete_stream=false signed_search=%t",
		schema, statement.Constraints(), statement.WitnessBits(), report.Bytes, report.PrefixRecords,
		report.PrefixBytes, report.PrefixSHA256, report.ReadPrefix.Milliseconds(), report.WitnessPreparation.Milliseconds(),
		report.Fold.Milliseconds(), report.Encode.Milliseconds(), report.Quotient.Milliseconds(), report.Combination.Milliseconds(),
		report.Search.Milliseconds(), search != nil)
}
