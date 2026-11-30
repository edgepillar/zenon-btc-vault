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

const (
	maxPraxisPayoutBytes        = 16_384
	directPraxisRegistration    = 1
	wrappedPraxisRegistration   = 2
	compactPraxisRegistration   = 3
	optimizedPraxisRegistration = 4
	fusedPraxisRegistration     = 5
	praxisCompletionFile        = "native-praxis-completion.json"
	praxisCompletionSchema      = "zenon-btc-vault/praxis-ciphertext-completion-v1"
)

type publicProofRegistration struct {
	Schema                   int    `json:"schema"`
	Instance                 string `json:"instance"`
	Contract                 string `json:"contract"`
	Target                   string `json:"target"`
	SignedBytesSHA256        string `json:"signedBytesSha256"`
	SetupSHA256              string `json:"setupSha256"`
	VerifyingKeySHA256       string `json:"verifyingKeySha256"`
	PraxisWrapperSetupSHA256 string `json:"praxisWrapperSetupSha256,omitempty"`
}

type praxisRegistration struct {
	record   publicProofRegistration
	binding  digest
	instance digest
	key      groth254.VerifyingKey
	wrapper  *praxisWrapper
}

type praxisCiphertextCompletion struct {
	Schema             string `json:"schema"`
	Instance           string `json:"instance"`
	RegistrationSHA256 string `json:"registrationSha256"`
	SignedBytesSHA256  string `json:"signedBytesSha256"`
	PayloadBytes       int    `json:"payloadBytes"`
	ProposalSHA256     string `json:"proposalSha256"`
	CiphertextBytes    int64  `json:"ciphertextBytes"`
	CiphertextSHA256   string `json:"ciphertextSha256"`
}

func loadPraxisRegistration(directory, pin string) (praxisRegistration, error) {
	var selected praxisRegistration
	raw, err := readPinned(filepath.Join(directory, "native-proof-registration.json"), pin, 4096)
	if err != nil {
		return selected, err
	}
	record := &selected.record
	if err := json.Unmarshal(raw, record); err != nil || record.Schema < directPraxisRegistration ||
		record.Schema > fusedPraxisRegistration ||
		(record.Schema >= wrappedPraxisRegistration) != (record.PraxisWrapperSetupSHA256 != "") {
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
	if record.Schema >= wrappedPraxisRegistration {
		wrapper, err := loadPraxisWrapper(filepath.Join(directory, praxisWrapperDirectory),
			record.PraxisWrapperSetupSHA256, record.VerifyingKeySHA256)
		if err != nil {
			return selected, err
		}
		selected.wrapper = wrapper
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

func (r praxisRegistration) parameters() praxis.Parameters {
	parameters := releasePraxisParameters()
	if r.record.Schema == optimizedPraxisRegistration || r.record.Schema == fusedPraxisRegistration {
		parameters.MatrixRows = 103
		parameters.LeftLegs = 128
		parameters.RightLegs = 26
	}
	return parameters
}

func (r praxisRegistration) publicStatement() (*bqs.WideLinkedSystem, error) {
	if r.wrapper != nil {
		return r.wrapper.publicStatement(r.instance, r.record.Schema)
	}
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

func praxisPayoutLength(length string) (int, error) {
	payloadBytes, err := strconv.Atoi(length)
	if err != nil || payloadBytes <= 0 || payloadBytes > maxPraxisPayoutBytes {
		return 0, errors.New("invalid Praxis payout length")
	}
	return payloadBytes, nil
}

func planReleasePraxis(directory, pin, length string, header io.Reader) error {
	payloadBytes, err := praxisPayoutLength(length)
	if err != nil {
		return err
	}
	selected, err := loadPraxisRegistration(directory, pin)
	if err != nil {
		return err
	}
	statement, err := selected.publicStatement()
	if err != nil {
		return err
	}
	parameters := selected.parameters()
	size, err := praxis.CiphertextSize(parameters, statement, payloadBytes)
	if err != nil {
		return err
	}
	if header != nil {
		if _, err := praxis.OpenCiphertext(parameters, statement, [32]byte(selected.binding), payloadBytes, header, size); err != nil {
			return err
		}
	}
	statementID, err := statement.StatementDigest()
	if err != nil {
		return err
	}
	fmt.Printf("PRAXIS_PLAN instance=%x registration_sha256=%x verifying_key_sha256=%s statement_sha256=%x payload_bytes=%d ciphertext_bytes=%d\n",
		selected.instance, selected.binding, selected.record.VerifyingKeySHA256, statementID, payloadBytes, size)
	return nil
}

func checkPendingPraxisProposal(directory, proposalSHA string) error {
	if _, err := os.Lstat(filepath.Join(directory, "acceptance.json")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("Praxis ciphertext completion requires a pending Settlement proposal")
	}
	_, err := readPinned(filepath.Join(directory, "proposal.json"), proposalSHA, 49_152)
	return err
}

func writePraxisCompletion(directory string, completion praxisCiphertextCompletion) error {
	if err := checkPendingPraxisProposal(directory, completion.ProposalSHA256); err != nil {
		return err
	}
	raw, err := json.Marshal(completion)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(directory, praxisCompletionFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("could not create the Praxis ciphertext completion record exclusively")
	}
	_, err = file.Write(append(raw, '\n'))
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	parent, err := os.Open(directory)
	if err != nil {
		return err
	}
	return errors.Join(parent.Sync(), parent.Close())
}

func encryptReleasePraxis(ctx context.Context, directory, pin, signedPath, maxBytes, output, proposalSHA string, progress io.Writer) error {
	budget, err := strconv.ParseInt(maxBytes, 10, 64)
	if err != nil || budget <= 0 {
		return errors.New("invalid Praxis ciphertext byte budget")
	}
	selected, err := loadPraxisRegistration(directory, pin)
	if err != nil {
		return err
	}
	var payload []byte
	if signedPath == "-" {
		payload, err = io.ReadAll(io.LimitReader(os.Stdin, maxPraxisPayoutBytes+1))
	} else {
		payload, err = readInput(signedPath, maxPraxisPayoutBytes)
	}
	if err != nil || len(payload) == 0 || len(payload) > maxPraxisPayoutBytes ||
		shaHex(payload) != selected.record.SignedBytesSHA256 {
		return errors.New("the payout bytes differ from the registered signed transaction")
	}
	statement, err := selected.publicStatement()
	if err != nil {
		return err
	}
	parameters := selected.parameters()
	size, err := praxis.CiphertextSize(parameters, statement, len(payload))
	if err != nil {
		return err
	}
	if size > budget {
		return fmt.Errorf("ciphertext needs %d bytes: %w", size, praxis.ErrCiphertextBudget)
	}
	if proposalSHA != "" {
		if err := checkPendingPraxisProposal(directory, proposalSHA); err != nil {
			return err
		}
		if _, err := os.Lstat(filepath.Join(directory, praxisCompletionFile)); !errors.Is(err, os.ErrNotExist) {
			return errors.New("the Praxis ciphertext completion path is already in use")
		}
	}
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("could not create the Praxis ciphertext exclusively")
	}
	hash := sha256.New()
	written, err := praxis.Encrypt(ctx, parameters, statement, [32]byte(selected.binding), payload,
		io.MultiWriter(file, hash, newPraxisProgress(progress, "write", size)), budget)
	if err == nil && written != size {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("incomplete Praxis ciphertext after %d reported bytes: %w", written, errors.Join(err, file.Close()))
	}
	ciphertextSHA := hex.EncodeToString(hash.Sum(nil))
	if proposalSHA != "" {
		// A restart can verify the complete stream if the final ciphertext sync is interrupted.
		err = writePraxisCompletion(directory, praxisCiphertextCompletion{
			Schema: praxisCompletionSchema, Instance: selected.record.Instance, RegistrationSHA256: pin,
			SignedBytesSHA256: selected.record.SignedBytesSHA256, PayloadBytes: len(payload), ProposalSHA256: proposalSHA,
			CiphertextBytes: written, CiphertextSHA256: ciphertextSHA,
		})
	}
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return fmt.Errorf("could not finalize the Praxis ciphertext: %w", err)
	}
	fmt.Printf("PRAXIS_CIPHERTEXT_COMPLETE instance=%x registration_sha256=%x signed_bytes_sha256=%s payload_bytes=%d ciphertext_bytes=%d ciphertext_sha256=%s\n",
		selected.instance, selected.binding, selected.record.SignedBytesSHA256, len(payload), written, ciphertextSHA)
	return nil
}

func (r praxisRegistration) verifyProof(path, pin string) (releaseCertificate, error) {
	cert, err := readReleaseCertificate(path, pin, r.record.VerifyingKeySHA256, r.record.Instance)
	if err != nil {
		return cert, err
	}
	return cert, verifyPublic(&cert.proof, &cert.key, cert.instance)
}

func packPraxisRelease(cert *releaseCertificate) (*bqs.WideLinkedSystem, []byte, error) {
	link, err := assembleLinkedRelease(cert, true, false)
	if err != nil {
		return nil, nil, err
	}
	wider, _, err := compileWideStages(link)
	if err != nil {
		return nil, nil, err
	}
	system, shared, _, err := newWideBooleanRelease(link, cert.instance, wider)
	if err != nil {
		return nil, nil, err
	}
	statement, err := system.SubstituteProducts(wideReleaseProductBudget)
	if err != nil {
		return nil, nil, err
	}
	packed, err := statement.Pack(shared)
	return statement, packed, err
}

func decryptReleasePraxis(ctx context.Context, directory, pin, proofPath, proofSHA, ciphertextPath, ciphertextSHA,
	length, babySteps, giantSteps, output string, progress io.Writer) error {
	payloadBytes, err := praxisPayoutLength(length)
	if err != nil {
		return err
	}
	baby, babyErr := strconv.Atoi(babySteps)
	giant, giantErr := strconv.Atoi(giantSteps)
	if babyErr != nil || giantErr != nil || baby <= 0 || giant <= 0 {
		return errors.New("invalid Praxis signed search limits")
	}
	expectedCiphertextSHA, err := decodeDigest(ciphertextSHA)
	if err != nil {
		return err
	}
	selected, err := loadPraxisRegistration(directory, pin)
	if err != nil {
		return err
	}
	cert, err := selected.verifyProof(proofPath, proofSHA)
	if err != nil {
		return err
	}
	info, err := os.Stat(ciphertextPath)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("could not read the selected Praxis ciphertext file")
	}
	var statement *bqs.WideLinkedSystem
	var packed []byte
	if selected.wrapper == nil {
		statement, packed, err = packPraxisRelease(&cert)
	} else {
		statement, err = selected.publicStatement()
	}
	if err != nil {
		return err
	}
	parameters := selected.parameters()
	size, err := praxis.CiphertextSize(parameters, statement, payloadBytes)
	if err != nil {
		return err
	}
	if info.Size() != size {
		return fmt.Errorf("the selected Praxis ciphertext must contain %d bytes", size)
	}
	src, err := os.Open(ciphertextPath)
	if err != nil {
		return errors.New("could not open the selected Praxis ciphertext file")
	}
	defer src.Close()
	opened, err := src.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != size {
		return errors.New("the selected Praxis ciphertext file changed before opening")
	}
	if selected.wrapper != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		proof, err := selected.wrapper.prove(&cert)
		if err != nil {
			return err
		}
		witness, err := wrappedPraxisWitness(proof)
		if err != nil {
			return err
		}
		packed, err = statement.Pack(witness.Vector().(fr.Vector))
		if err != nil {
			return err
		}
		fmt.Printf("PRAXIS_WRAPPER_PROOF_VERIFIED instance=%x wrapper_setup_sha256=%s proof_b_sha256=%s\n",
			selected.instance, selected.record.PraxisWrapperSetupSHA256, proofSHA)
	}
	stream := io.TeeReader(src, newPraxisProgress(progress, "read", size))
	payload, err := praxis.DecryptPinned(ctx, parameters, statement, [32]byte(selected.binding), packed,
		payloadBytes, stream, size, praxis.SearchBudget{BabySteps: baby, GiantSteps: giant}, expectedCiphertextSHA)
	if err != nil {
		return err
	}
	if shaHex(payload) != selected.record.SignedBytesSHA256 {
		return errors.New("the opened signed transaction differs from its registration")
	}
	if err := writeProofArtifact(output, payload); err != nil {
		return err
	}
	fmt.Printf("PRAXIS_PAYOUT_OPENED instance=%x registration_sha256=%x ciphertext_sha256=%s signed_bytes_sha256=%s\n",
		selected.instance, selected.binding, ciphertextSHA, selected.record.SignedBytesSHA256)
	return nil
}
