package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	groth254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

type publicProofRegistration struct {
	Schema             int    `json:"schema"`
	Instance           string `json:"instance"`
	Contract           string `json:"contract"`
	Target             string `json:"target"`
	SignedBytesSHA256  string `json:"signedBytesSha256"`
	SetupSHA256        string `json:"setupSha256"`
	VerifyingKeySHA256 string `json:"verifyingKeySha256"`
}

func TestRegisteredPraxisCiphertext(t *testing.T) {
	directory := os.Getenv("RELEASE_PRAXIS_REGISTRATION")
	if directory == "" {
		t.Skip("The hosted job supplies the pinned registration archive")
	}
	raw, err := readInput(filepath.Join(directory, "native-proof-registration.json"), 4096)
	if err != nil {
		t.Fatal(err)
	}
	var registration publicProofRegistration
	if err := json.Unmarshal(raw, &registration); err != nil {
		t.Fatal(err)
	}
	instance, err := registrationInstance(registration.Contract, registration.Target, registration.SignedBytesSHA256)
	if err != nil || registration.Schema != 1 || len(registration.Target) != 2*taprootTargetSize ||
		hex.EncodeToString(instance[:]) != registration.Instance {
		t.Fatalf("invalid registered Taproot release instance: %v", err)
	}
	setup, err := readPinned(filepath.Join(directory, "setup", "setup.json"), registration.SetupSHA256, 8192)
	if err != nil {
		t.Fatal(err)
	}
	var manifest setupManifest
	if err := json.Unmarshal(setup, &manifest); err != nil {
		t.Fatal(err)
	}
	keyPin := manifest.Stages["release-bn254"].VerifyKey
	rawKey, err := readPinned(filepath.Join(directory, "setup", "release-bn254.vk"), registration.VerifyingKeySHA256, setupVerifyingLimit)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Schema != preparedSetupSchema || keyPin.SHA256 != registration.VerifyingKeySHA256 || int64(len(rawKey)) != keyPin.Bytes {
		t.Fatal("the prepared verifying key differs from its registration")
	}
	input := bytes.NewReader(rawKey)
	var key groth254.VerifyingKey
	if _, err := key.ReadFrom(input); err != nil || input.Len() != 0 {
		t.Fatalf("invalid registered verifying key encoding: %v", err)
	}
	if len(key.G1.K) != 4 || len(key.CommitmentKeys) != 1 ||
		len(key.PublicAndCommitmentCommitted) != 1 || len(key.PublicAndCommitmentCommitted[0]) != 0 {
		t.Fatal("the registered key requires a different release verifier")
	}
	link := buildPublicLinkedRelease(t, key, instance)
	templates, _ := compileWideRelease(t, link)
	system, _, _ := wideBooleanSystem(t, link, instance, templates)
	stmt, err := system.SubstituteProducts(wideReleaseProductBudget)
	if err != nil {
		t.Fatal(err)
	}
	statementID, err := stmt.StatementDigest()
	if err != nil {
		t.Fatal(err)
	}
	binding := sha256.Sum256(raw)
	t.Logf("WIDE_RELEASE_PRAXIS_REGISTERED instance=%x registration_sha256=%x verifying_key_sha256=%s statement_sha256=%x",
		instance, binding, registration.VerifyingKeySHA256, statementID)
	checkWidePraxisCiphertext(t, stmt, binding)
}

var errPraxisPrefix = errors.New("retained the first Praxis coordinate batch")

type praxisPrefix struct {
	bytes.Buffer
	writes int
}

func (p *praxisPrefix) Write(data []byte) (int, error) {
	if p.writes == 3 {
		return 0, errPraxisPrefix
	}
	if p.Len()+len(data) > 1<<20 {
		return 0, errors.New("Praxis qualification exceeds the prefix cap")
	}
	p.writes++
	return p.Buffer.Write(data)
}

func checkWidePraxisCiphertext(t *testing.T, system *bqs.WideLinkedSystem, binding [32]byte) {
	t.Helper()
	p := praxis.Parameters{
		RingDegree: 64, MatrixRows: 77, LeftLegs: 104, RightLegs: 24,
		QuotientChunks: 11, RemainderChunks: 8, ExtensionConstant: *new(fr.Element).SetUint64(5),
		SearchRange: 1_736_375_024_658_487,
	}
	payload := []byte("retained Proof B ciphertext fixture")
	budget, err := praxis.CiphertextSize(p, system, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	var prefix praxisPrefix
	started := time.Now()
	written, err := praxis.Encrypt(t.Context(), p, system, binding, payload, &prefix, budget)
	if !errors.Is(err, errPraxisPrefix) || written != int64(prefix.Len()) {
		t.Fatalf("expected the prefix writer to stop the stream, got %d bytes and %v", written, err)
	}
	elapsed := time.Since(started)
	input := bytes.NewReader(prefix.Bytes())
	opened, err := praxis.OpenCiphertext(p, system, binding, len(payload), input, budget)
	if err != nil {
		t.Fatal(err)
	}
	coordinates := 0
	for input.Len() > 0 {
		g1, g2, err := opened.ReadCoordinate()
		if err != nil {
			t.Fatal(err)
		}
		if len(g1) != 2*p.LeftLegs+1 || len(g2) != 12*p.RightLegs || g1[0].IsInfinity() {
			t.Fatal("invalid Praxis coordinate batch")
		}
		coordinates++
	}
	if coordinates != 16 {
		t.Fatalf("wrong number of encoded coordinates %d", coordinates)
	}
	t.Logf("WIDE_RELEASE_PRAXIS_ENCRYPT_PREFIX witness_bits=%d coordinates=%d group_points=%d bytes=%d full_size=%d elapsed_ms=%d sha256=%x complete=false",
		system.WitnessBits(), coordinates, coordinates*(2*p.LeftLegs+1+12*p.RightLegs), written, budget,
		elapsed.Milliseconds(), sha256.Sum256(prefix.Bytes()))
}
