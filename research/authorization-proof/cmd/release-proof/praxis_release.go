package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	groth254 "github.com/consensys/gnark/backend/groth16/bn254"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

const maxPraxisPayoutBytes = 16_384

type publicProofRegistration struct {
	Schema             int    `json:"schema"`
	Instance           string `json:"instance"`
	Contract           string `json:"contract"`
	Target             string `json:"target"`
	SignedBytesSHA256  string `json:"signedBytesSha256"`
	SetupSHA256        string `json:"setupSha256"`
	VerifyingKeySHA256 string `json:"verifyingKeySha256"`
}

type praxisRegistration struct {
	record   publicProofRegistration
	binding  digest
	instance digest
	key      groth254.VerifyingKey
}

func loadPraxisRegistration(directory, pin string) (praxisRegistration, error) {
	var selected praxisRegistration
	raw, err := readPinned(filepath.Join(directory, "native-proof-registration.json"), pin, 4096)
	if err != nil {
		return selected, err
	}
	record := &selected.record
	if err := json.Unmarshal(raw, record); err != nil || record.Schema != 1 {
		return selected, errors.New("invalid release registration")
	}
	instance, err := registrationInstance(record.Contract, record.Target, record.SignedBytesSHA256)
	if err != nil || len(record.Target) != 2*taprootTargetSize || hex.EncodeToString(instance[:]) != record.Instance {
		return selected, errors.New("invalid registered Taproot release instance")
	}
	setup, err := readPinned(filepath.Join(directory, "setup", preparedSetupFile), record.SetupSHA256, 8192)
	if err != nil {
		return selected, err
	}
	var manifest setupManifest
	if err := json.Unmarshal(setup, &manifest); err != nil || manifest.Schema != preparedSetupSchema {
		return selected, errors.New("invalid registered setup manifest")
	}
	keyPin := manifest.Stages["release-bn254"].VerifyKey
	rawKey, err := readPinned(filepath.Join(directory, "setup", "release-bn254.vk"), record.VerifyingKeySHA256, setupVerifyingLimit)
	if err != nil {
		return selected, err
	}
	if keyPin.SHA256 != record.VerifyingKeySHA256 || int64(len(rawKey)) != keyPin.Bytes {
		return selected, errors.New("the prepared verifying key differs from its registration")
	}
	input := bytes.NewReader(rawKey)
	if _, err := selected.key.ReadFrom(input); err != nil || input.Len() != 0 {
		return selected, errors.New("invalid registered verifying key encoding")
	}
	if !acceptsReleaseKey(&selected.key) {
		return selected, errors.New("the registered key requires a different release verifier")
	}
	selected.instance = instance
	selected.binding = sha256.Sum256(raw)
	return selected, nil
}

// These experimental parameters are shared with the full-dimension prefix checks.
func releasePraxisParameters() praxis.Parameters {
	return praxis.Parameters{
		RingDegree: 64, MatrixRows: 77, LeftLegs: 104, RightLegs: 24,
		QuotientChunks: 11, RemainderChunks: 8, ExtensionConstant: *new(fr.Element).SetUint64(5),
		SearchRange: 1_736_375_024_658_487,
	}
}

func (r praxisRegistration) publicStatement() (*bqs.WideLinkedSystem, error) {
	link, err := assemblePublicRelease(r.key, r.instance)
	if err != nil {
		return nil, err
	}
	wider, _, err := compileWideStages(link)
	if err != nil {
		return nil, err
	}
	system, _, _, err := newWideBooleanRelease(link, r.instance, wider)
	if err != nil {
		return nil, err
	}
	return system.SubstituteProducts(wideReleaseProductBudget)
}

func planReleasePraxis(directory, pin, length string) error {
	payloadBytes, err := strconv.Atoi(length)
	if err != nil || payloadBytes <= 0 || payloadBytes > maxPraxisPayoutBytes {
		return errors.New("invalid Praxis payout length")
	}
	selected, err := loadPraxisRegistration(directory, pin)
	if err != nil {
		return err
	}
	statement, err := selected.publicStatement()
	if err != nil {
		return err
	}
	size, err := praxis.CiphertextSize(releasePraxisParameters(), statement, payloadBytes)
	if err != nil {
		return err
	}
	statementID, err := statement.StatementDigest()
	if err != nil {
		return err
	}
	fmt.Printf("PRAXIS_PLAN instance=%x registration_sha256=%x verifying_key_sha256=%s statement_sha256=%x payload_bytes=%d ciphertext_bytes=%d\n",
		selected.instance, selected.binding, selected.record.VerifyingKeySHA256, statementID, payloadBytes, size)
	return nil
}

func encryptReleasePraxis(ctx context.Context, directory, pin, signedPath, maxBytes, output string) error {
	budget, err := strconv.ParseInt(maxBytes, 10, 64)
	if err != nil || budget <= 0 {
		return errors.New("invalid Praxis ciphertext byte budget")
	}
	selected, err := loadPraxisRegistration(directory, pin)
	if err != nil {
		return err
	}
	payload, err := readPinned(signedPath, selected.record.SignedBytesSHA256, maxPraxisPayoutBytes)
	if err != nil || len(payload) == 0 {
		return errors.New("the payout bytes differ from the registered signed transaction")
	}
	statement, err := selected.publicStatement()
	if err != nil {
		return err
	}
	parameters := releasePraxisParameters()
	size, err := praxis.CiphertextSize(parameters, statement, len(payload))
	if err != nil {
		return err
	}
	if size > budget {
		return fmt.Errorf("ciphertext needs %d bytes: %w", size, praxis.ErrCiphertextBudget)
	}
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("could not create the Praxis ciphertext exclusively")
	}
	hash := sha256.New()
	written, err := praxis.Encrypt(ctx, parameters, statement, [32]byte(selected.binding), payload, io.MultiWriter(file, hash), budget)
	if err == nil && written == size {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil || written != size {
		return fmt.Errorf("incomplete Praxis ciphertext after %d reported bytes: %v", written, err)
	}
	fmt.Printf("PRAXIS_CIPHERTEXT_COMPLETE instance=%x registration_sha256=%x signed_bytes_sha256=%s ciphertext_bytes=%d ciphertext_sha256=%x\n",
		selected.instance, selected.binding, selected.record.SignedBytesSHA256, written, hash.Sum(nil))
	return nil
}
