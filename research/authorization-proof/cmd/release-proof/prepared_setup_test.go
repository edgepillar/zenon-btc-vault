package main

import (
	"encoding/json"
	"io"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
)

type setupTestCircuit struct {
	Input  frontend.Variable
	Result frontend.Variable `gnark:",public"`
}

func (c *setupTestCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Input, c.Input), c.Result)
	return nil
}

func TestPreparedSetupKeys(t *testing.T) {
	directory := t.TempDir()
	program, err := setupProgramPin()
	if err != nil {
		t.Fatal(err)
	}
	manifest := setupManifest{Schema: preparedSetupSchema, Program: program, Stages: make(map[string]setupStage)}
	for _, label := range []string{"release-segment", "release-paths", "release-bn254"} {
		if _, _, err := manifest.prepareStage(directory, label, &setupTestCircuit{}); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeProofArtifact(filepath.Join(directory, preparedSetupFile), raw); err != nil {
		t.Fatal(err)
	}
	keys, err := preparedKeys(directory, shaHex(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"release-segment", "release-paths", "release-bn254"} {
		t.Run(label, func(t *testing.T) {
			curve := setupCurves[label]
			cs, err := compilePath(curve, label, &setupTestCircuit{})
			if err != nil {
				t.Fatal(err)
			}
			pk, vk, err := keys(label, cs)
			if err != nil {
				t.Fatal(err)
			}
			compressedSize, err := pk.WriteTo(io.Discard)
			if err != nil || compressedSize >= manifest.Stages[label].ProvingKey.Bytes {
				t.Fatalf("expected uncompressed proving coordinates: compressed bytes %d, error %v", compressedSize, err)
			}
			assignment := &setupTestCircuit{Input: 7, Result: 49}
			if _, err := proveAndVerify(curve, ecc.UNKNOWN, label, cs, pk, vk, assignment); err != nil {
				t.Fatal(err)
			}
			badPin := manifest.Stages[label].VerifyKey
			badPin.SHA256 = shaHex([]byte("another verifying key"))
			if err := readSetupKey(filepath.Join(directory, label+".vk"), badPin, setupVerifyingLimit,
				groth16.NewVerifyingKey(curve)); err == nil {
				t.Fatal("the loader accepted a changed key pin")
			}
			badPin = manifest.Stages[label].ProvingKey
			badPin.Bytes--
			if err := readSetupKey(filepath.Join(directory, label+".pk"), badPin, setupProvingLimit,
				groth16.NewProvingKey(curve)); err == nil {
				t.Fatal("the loader accepted a different proving-key length")
			}
		})
	}
}
