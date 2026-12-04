package main

import (
	"encoding/json"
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
		})
	}
}
