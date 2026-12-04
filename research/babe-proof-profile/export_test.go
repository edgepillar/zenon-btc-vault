package main

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
)

type g16Fixture struct {
	Alpha        [2]string    `json:"alpha"`
	Beta         [2][2]string `json:"beta"`
	Gamma        [2][2]string `json:"gamma"`
	Delta        [2][2]string `json:"delta"`
	Coefficients [][2]string  `json:"coefficients"`
	A            [2]string    `json:"a"`
	B            [2][2]string `json:"b"`
	C            [2]string    `json:"c"`
	Inputs       []string     `json:"inputs"`
}

func g16G1(p bn254.G1Affine) [2]string {
	return [2]string{p.X.BigInt(new(big.Int)).String(), p.Y.BigInt(new(big.Int)).String()}
}

func g16G2(p bn254.G2Affine) [2][2]string {
	return [2][2]string{
		{p.X.A0.BigInt(new(big.Int)).String(), p.X.A1.BigInt(new(big.Int)).String()},
		{p.Y.A0.BigInt(new(big.Int)).String(), p.Y.A1.BigInt(new(big.Int)).String()},
	}
}

func TestExportG16ReleaseStatement(t *testing.T) {
	work := os.Getenv("VAULT_BABE_INPUT")
	key := filepath.Join(work, "sp1-groth16.vk")
	instance := os.Getenv("REGISTERED_INSTANCE")
	nativeKey := os.Getenv("PROOF_B_KEY_SHA256")
	statement, err := loadPayableSP1Statement(key, instance, nativeKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := readPinned(filepath.Join(work, "sp1-groth16-proof.bin"), os.Getenv("SP1_PROOF_SHA256"), sp1ProofBytes)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := statement.verifyOuterProof(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(statement.inputs) != 5 || !statement.inputs[2].IsZero() || !statement.inputs[4].IsZero() {
		t.Fatal("expected the five-input SP1 statement with zero exit code and nonce")
	}
	for _, offset := range []int{35, 99} {
		changed := bytes.Clone(raw)
		changed[offset] = 1
		if _, err := statement.verifyOuterProof(changed); err == nil {
			t.Fatal("accepted a changed fixed SP1 header field")
		}
	}
	changedInstance, err := loadPayableSP1Statement(key, "00"+instance[2:], nativeKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := changedInstance.verifyOuterProof(raw); err == nil {
		t.Fatal("accepted a different release instance")
	}
	changedKey, err := loadPayableSP1Statement(key, instance, "00"+nativeKey[2:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := changedKey.verifyOuterProof(raw); err == nil {
		t.Fatal("accepted a different Proof B key digest")
	}

	vk := statement.key
	out := g16Fixture{
		Alpha: g16G1(vk.G1.Alpha), Beta: g16G2(vk.G2.Beta), Gamma: g16G2(vk.G2.Gamma), Delta: g16G2(vk.G2.Delta),
		A: g16G1(proof.Ar), B: g16G2(proof.Bs), C: g16G1(proof.Krs),
	}
	for _, point := range vk.G1.K {
		out.Coefficients = append(out.Coefficients, g16G1(point))
	}
	for _, input := range statement.inputs {
		out.Inputs = append(out.Inputs, input.BigInt(new(big.Int)).String())
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeProofArtifact(filepath.Join(work, "g16-statement.json"), encoded); err != nil {
		t.Fatal(err)
	}
}
