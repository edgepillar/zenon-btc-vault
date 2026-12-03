package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	groth254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/frontend"
)

type payableSP1Fixture struct {
	Instance [2]frontend.Variable `gnark:",public"`
	Secret   frontend.Variable
}

func (c *payableSP1Fixture) Define(api frontend.API) error {
	commitment, err := api.(frontend.Committer).Commit(c.Secret)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(commitment, 0)
	api.AssertIsEqual(api.Mul(c.Secret, c.Secret), c.Instance[0])
	api.AssertIsEqual(api.Add(c.Secret, 1), c.Instance[1])
	return nil
}

func TestStagePayableSP1(t *testing.T) {
	const label = "payable-sp1-format-fixture"
	cs, err := compilePath(ecc.BN254, label, &payableSP1Fixture{})
	if err != nil {
		t.Fatal(err)
	}
	pk, vk, err := setupPath(label, cs)
	if err != nil {
		t.Fatal(err)
	}
	var instance digest
	instance[15], instance[31] = 4, 3
	assignment := &payableSP1Fixture{Instance: digestLimbs(instance), Secret: 2}
	proof, err := proveAndVerify(ecc.BN254, ecc.UNKNOWN, label, cs, pk, vk, assignment)
	if err != nil {
		t.Fatal(err)
	}
	var keyBytes, proofBytes bytes.Buffer
	if _, err := vk.WriteTo(&keyBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := proof.WriteTo(&proofBytes); err != nil {
		t.Fatal(err)
	}
	bundle := releaseBundle{Schema: payableProofBSchema, Instance: fmt.Sprintf("%x", instance),
		VerifyingKey: keyBytes.Bytes(), Proof: proofBytes.Bytes()}
	dir := t.TempDir()
	writeBundle := func(name string, selected releaseBundle) (string, string) {
		t.Helper()
		raw, err := json.Marshal(selected)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := writeProofArtifact(path, raw); err != nil {
			t.Fatal(err)
		}
		return path, shaHex(raw)
	}
	path, bundleSHA := writeBundle("payable-proof-b.json", bundle)
	keySHA := shaHex(bundle.VerifyingKey)
	output := filepath.Join(dir, "sp1-input.bin")
	stage := func(path, pin, key, expected, output string) error {
		return run([]string{"stage-payable-sp1", path, pin, key, expected, output})
	}
	if err := stage(path, bundleSHA, keySHA, bundle.Instance, output); err != nil {
		t.Fatal(err)
	}
	packet, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(packet, bytes.Join([][]byte{instance[:], bundle.VerifyingKey, bundle.Proof}, nil)) {
		t.Fatalf("unexpected SP1 guest packet: %v", err)
	}
	if err := stage(path, bundleSHA, keySHA, bundle.Instance, output); err == nil {
		t.Fatal("the staging command overwrote an existing packet")
	}
	legacy := bundle
	legacy.Schema = releaseBundleSchema
	legacyPath, legacySHA := writeBundle("legacy.json", legacy)
	substitute := *proof.(*groth254.Proof)
	substitute.Ar = substitute.Krs
	var substitutedBytes bytes.Buffer
	if _, err := substitute.WriteTo(&substitutedBytes); err != nil {
		t.Fatal(err)
	}
	invalid := bundle
	invalid.Proof = substitutedBytes.Bytes()
	invalidPath, invalidSHA := writeBundle("invalid-proof.json", invalid)
	refused := filepath.Join(dir, "refused.bin")
	controls := []struct {
		name, path, pin, key, expected string
	}{
		{"wrong archive", path, legacySHA, keySHA, bundle.Instance},
		{"wrong key", path, bundleSHA, bundleSHA, bundle.Instance},
		{"wrong instance", path, bundleSHA, keySHA, bundleSHA},
		{"legacy schema", legacyPath, legacySHA, keySHA, bundle.Instance},
		{"invalid proof", invalidPath, invalidSHA, keySHA, bundle.Instance},
	}
	for _, control := range controls {
		t.Run(control.name, func(t *testing.T) {
			if err := stage(control.path, control.pin, control.key, control.expected, refused); err == nil {
				t.Fatal("the staging command accepted a substituted input")
			}
			if _, err := os.Stat(refused); !os.IsNotExist(err) {
				t.Fatalf("staging a refused proof created an output: %v", err)
			}
		})
	}
}
