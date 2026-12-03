package main

import (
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

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

const (
	payablePraxisSelectionSchema = "zenon-btc-vault/payable-praxis-adaptive-47-v1"
	payablePraxisPayloadLimit    = 8192
)

type payablePraxisSelection struct {
	Schema                    string `json:"schema"`
	Instance                  string `json:"instance"`
	ProofBKeySHA256           string `json:"proofBKeySha256"`
	AuthorizationsSHA256      string `json:"authorizationsSha256"`
	BitcoinRegistrationSHA256 string `json:"bitcoinRegistrationSha256"`
	PayloadSHA256             string `json:"payloadSha256"`
	PayloadBytes              int    `json:"payloadBytes"`
}

type selectedPayablePraxis struct {
	record       payablePraxisSelection
	registration payableReleaseRegistration
	binding      digest
}

func payablePraxisRegistration(work, authSHA, bitcoinSHA string) (payableReleaseRegistration, digest, error) {
	var empty payableReleaseRegistration
	recorded := filepath.Join(work, "recorded")
	auth, err := readPinned(filepath.Join(recorded, "payable-authorizations.json"), authSHA, 49_152)
	if err != nil {
		return empty, digest{}, err
	}
	bitcoin, err := readPinned(filepath.Join(recorded, "bitcoin-registration.json"), bitcoinSHA, 8192)
	if err != nil {
		return empty, digest{}, err
	}
	registration, err := decodePayableRegistration(auth, bitcoin)
	if err != nil {
		return empty, digest{}, err
	}
	roster, err := testAuthorityRoster()
	if err != nil {
		return empty, digest{}, err
	}
	return registration, payableRegisteredInstance(registration, roster.digest), nil
}

func (s selectedPayablePraxis) verifyPayload(payload []byte) error {
	if len(payload) != s.record.PayloadBytes || shaHex(payload) != s.record.PayloadSHA256 {
		return errors.New("the payload differs from the selected Bitcoin capture")
	}
	var packages []struct {
		Parent string `json:"signed"`
		Child  string `json:"signedChild"`
	}
	if err := json.Unmarshal(payload, &packages); err != nil || len(packages) != payableClaimCount {
		return errors.New("expected two signed Taproot packages")
	}
	for i, registered := range s.registration.claims {
		parent, parentErr := hex.DecodeString(packages[i].Parent)
		child, childErr := hex.DecodeString(packages[i].Child)
		if parentErr != nil || childErr != nil || len(parent) == 0 || len(child) == 0 ||
			hex.EncodeToString(parent) != packages[i].Parent || hex.EncodeToString(child) != packages[i].Child ||
			sha256.Sum256(parent) != registered.parent || sha256.Sum256(child) != registered.child {
			return errors.New("a signed Taproot parent or sponsor differs from the registration")
		}
	}
	return nil
}

func selectPayablePraxis(work, authSHA, bitcoinSHA, payloadSHA, keySHA, output string) error {
	if _, err := decodeDigest(keySHA); err != nil {
		return err
	}
	registration, instance, err := payablePraxisRegistration(work, authSHA, bitcoinSHA)
	if err != nil {
		return err
	}
	payload, err := readPinned(filepath.Join(work, "bitcoin", "registrations.json"), payloadSHA, payablePraxisPayloadLimit)
	if err != nil {
		return err
	}
	record := payablePraxisSelection{
		Schema: payablePraxisSelectionSchema, Instance: fmt.Sprintf("%x", instance), ProofBKeySHA256: keySHA,
		AuthorizationsSHA256: authSHA, BitcoinRegistrationSHA256: bitcoinSHA,
		PayloadSHA256: payloadSHA, PayloadBytes: len(payload),
	}
	selected := selectedPayablePraxis{record: record, registration: registration}
	if err := selected.verifyPayload(payload); err != nil {
		return err
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err := writeProofArtifact(output, raw); err != nil {
		return err
	}
	fmt.Printf("PAYABLE_PRAXIS_SELECTED instance=%x selection_sha256=%x payload_sha256=%s payload_bytes=%d packages=%d\n",
		instance, sha256.Sum256(raw), payloadSHA, len(payload), payableClaimCount)
	return nil
}

func loadSelectedPayablePraxis(work, path, pin string) (selectedPayablePraxis, error) {
	var selected selectedPayablePraxis
	raw, err := readPinned(path, pin, 4096)
	if err != nil {
		return selected, err
	}
	record := &selected.record
	if err := json.Unmarshal(raw, record); err != nil || record.Schema != payablePraxisSelectionSchema ||
		record.PayloadBytes <= 0 || record.PayloadBytes > payablePraxisPayloadLimit {
		return selected, errors.New("invalid payable Praxis selection")
	}
	for _, value := range []string{record.PayloadSHA256, record.ProofBKeySHA256} {
		if _, err := decodeDigest(value); err != nil {
			return selected, err
		}
	}
	registration, instance, err := payablePraxisRegistration(work, record.AuthorizationsSHA256, record.BitcoinRegistrationSHA256)
	if err != nil {
		return selected, err
	}
	if record.Instance != fmt.Sprintf("%x", instance) {
		return selected, errors.New("the payable Praxis instance differs from the original registration")
	}
	selected.registration, selected.binding = registration, sha256.Sum256(raw)
	return selected, nil
}

func encryptPayablePraxis(ctx context.Context, work, sp1Key, selectionPath, selectionSHA, payloadPath, maxBytes, output string,
	progress io.Writer) error {
	budget, err := strconv.ParseInt(maxBytes, 10, 64)
	if err != nil || budget <= 0 || budget > sp1PraxisCiphertextCap {
		return errors.New("invalid payable Praxis ciphertext byte budget")
	}
	selected, err := loadSelectedPayablePraxis(work, selectionPath, selectionSHA)
	if err != nil {
		return err
	}
	payload, err := readInput(payloadPath, payablePraxisPayloadLimit)
	if err != nil {
		return err
	}
	if err := selected.verifyPayload(payload); err != nil {
		return err
	}
	record := selected.record
	statement, err := loadPayableSP1Statement(sp1Key, record.Instance, record.ProofBKeySHA256)
	if err != nil {
		return err
	}
	plan, err := statement.sealingPlan(adaptive47PraxisParameters(), selected.binding, record.PayloadBytes, nil)
	if err != nil {
		return err
	}
	if plan.size > budget {
		return fmt.Errorf("ciphertext needs %d bytes: %w", plan.size, praxis.ErrCiphertextBudget)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("could not create the payable Praxis ciphertext exclusively")
	}
	hash := sha256.New()
	written, err := plan.encrypt(ctx, payload,
		io.MultiWriter(file, hash, newPraxisProgress(progress, "write", plan.size)), budget)
	if err == nil && written != plan.size {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("incomplete payable Praxis ciphertext after %d bytes: %w", written, errors.Join(err, file.Close()))
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return fmt.Errorf("could not finalize the payable Praxis ciphertext: %w", err)
	}
	fmt.Printf("PAYABLE_PRAXIS_CIPHERTEXT_COMPLETE instance=%s selection_sha256=%s payload_sha256=%s payload_bytes=%d ciphertext_bytes=%d ciphertext_sha256=%x\n",
		record.Instance, selectionSHA, record.PayloadSHA256, record.PayloadBytes, written, hash.Sum(nil))
	return nil
}

func decryptPayablePraxis(ctx context.Context, work, sp1Key, selectionPath, selectionSHA, proof, proofSHA,
	ciphertext, ciphertextSHA, babySteps, giantSteps, output string, progress io.Writer) error {
	baby, babyErr := strconv.Atoi(babySteps)
	giant, giantErr := strconv.Atoi(giantSteps)
	if babyErr != nil || giantErr != nil || baby <= 0 || giant <= 0 {
		return errors.New("invalid payable Praxis signed search limits")
	}
	ciphertextPin, err := decodeDigest(ciphertextSHA)
	if err != nil {
		return err
	}
	selected, err := loadSelectedPayablePraxis(work, selectionPath, selectionSHA)
	if err != nil {
		return err
	}
	record := selected.record
	statement, err := loadPayableSP1Statement(sp1Key, record.Instance, record.ProofBKeySHA256)
	if err != nil {
		return err
	}
	budget := praxis.SearchBudget{BabySteps: baby, GiantSteps: giant}
	if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
		return errors.New("expected an unused payable Praxis output path")
	}
	payload, err := statement.openPraxis(ctx, adaptive47PraxisParameters(), selected.binding, proof, proofSHA, ciphertext,
		ciphertextPin, record.PayloadBytes, budget, progress)
	if err != nil {
		return err
	}
	if err := selected.verifyPayload(payload); err != nil {
		return err
	}
	if err := writeProofArtifact(output, payload); err != nil {
		return err
	}
	fmt.Printf("PAYABLE_PRAXIS_OPENED instance=%s selection_sha256=%s proof_sha256=%s ciphertext_sha256=%s payload_sha256=%s packages=%d\n",
		record.Instance, selectionSHA, proofSHA, ciphertextSHA, record.PayloadSHA256, payableClaimCount)
	return nil
}
