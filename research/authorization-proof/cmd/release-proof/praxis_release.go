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
	sp1PraxisRegistration       = 6
	sp1PraxisCiphertextCap       = int64(10 << 30)
	sp1WindowedLayoutName       = "windowed"
	sp1Adaptive47LayoutName     = "adaptive-47"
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
	PraxisSP1KeySHA256        string `json:"praxisSp1KeySha256,omitempty"`
	PraxisSP1ProgramKey       string `json:"praxisSp1ProgramKey,omitempty"`
	PraxisSP1Layout           string `json:"praxisSp1Layout,omitempty"`
}

type praxisRegistration struct {
	record   publicProofRegistration
	binding  digest
	instance digest
	key      groth254.VerifyingKey
	wrapper  *praxisWrapper
	sp1      *sp1ReleaseStatement
}

type praxisSealingPlan struct {
	statementDigest func() ([32]byte, error)
	size            int64
	encrypt         func(context.Context, []byte, io.Writer, int64) (int64, error)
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
		record.Schema > sp1PraxisRegistration {
		return selected, errors.New("invalid release registration")
	}
	wideWrapper := record.Schema >= wrappedPraxisRegistration && record.Schema <= fusedPraxisRegistration
	if wideWrapper != (record.PraxisWrapperSetupSHA256 != "") {
		return selected, errors.New("invalid release registration")
	}
	layout := sp1MillerRegular
	if record.Schema == sp1PraxisRegistration {
		if record.PraxisSP1KeySHA256 != sp1Groth16KeySHA || record.PraxisSP1ProgramKey != sp1ProgramKey {
			return selected, errors.New("the registration differs from the pinned SP1 verifier or program key")
		}
		switch record.PraxisSP1Layout {
		case "":
		case sp1WindowedLayoutName:
			layout = sp1MillerWindowed
		case sp1Adaptive47LayoutName:
			layout = sp1MillerAdaptiveDigits
		default:
			return selected, errors.New("unknown registered SP1 layout")
		}
	} else if record.PraxisSP1KeySHA256 != "" || record.PraxisSP1ProgramKey != "" || record.PraxisSP1Layout != "" {
		return selected, errors.New("the registration does not select the SP1 verifier")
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
	if wideWrapper {
		wrapper, err := loadPraxisWrapper(filepath.Join(directory, praxisWrapperDirectory),
			record.PraxisWrapperSetupSHA256, record.VerifyingKeySHA256)
		if err != nil {
			return selected, err
		}
		selected.wrapper = wrapper
	}
	if record.Schema == sp1PraxisRegistration {
		proofBKey, err := decodeDigest(record.VerifyingKeySHA256)
		if err != nil {
			return selected, err
		}
		selected.sp1, err = loadSP1ReleaseStatement(filepath.Join(directory, "sp1-groth16.vk"), instance, proofBKey)
		if err != nil {
			return selected, err
		}
		selected.sp1.millerLayout = layout
	}
	selected.instance = instance
	selected.binding = sha256.Sum256(raw)
	return selected, nil
}

func verifyRegisteredSP1Proof(directory, registrationSHA, proofPath, proofSHA string) error {
	selected, err := loadPraxisRegistration(directory, registrationSHA)
	if err != nil {
		return err
	}
	if selected.sp1 == nil {
		return errors.New("the registration does not select SP1")
	}
	raw, err := readPinned(proofPath, proofSHA, sp1ProofBytes)
	if err != nil {
		return err
	}
	if _, err := selected.sp1.verifyOuterProof(raw); err != nil {
		return err
	}
	fmt.Printf("RELEASE_REGISTERED_SP1_VERIFIED registration_sha256=%x proof_sha256=%s\n", selected.binding, proofSHA)
	return nil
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

func (r praxisRegistration) sp1Parameters() praxis.BN254Parameters {
	if r.record.PraxisSP1Layout == sp1Adaptive47LayoutName {
		return adaptive47PraxisParameters()
	}
	return sp1PraxisParameters()
}

func adaptive47PraxisParameters() praxis.BN254Parameters {
	parameters := sp1PraxisParameters()
	parameters.MatrixRows = 47
	parameters.LeftLegs, parameters.RightLegs = 128, 12
	parameters.SearchRange = 1 << 54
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

func (r praxisRegistration) sealingPlan(payloadBytes int, header io.Reader) (praxisSealingPlan, error) {
	var plan praxisSealingPlan
	if r.sp1 != nil {
		return r.sp1.sealingPlan(r.sp1Parameters(), r.binding, payloadBytes, header)
	}
	statement, err := r.publicStatement()
	if err != nil {
		return plan, err
	}
	parameters := r.parameters()
	plan.size, err = praxis.CiphertextSize(parameters, statement, payloadBytes)
	if err != nil {
		return plan, err
	}
	if header != nil {
		if _, err := praxis.OpenCiphertext(parameters, statement, r.binding, payloadBytes, header, plan.size); err != nil {
			return plan, err
		}
	}
	plan.statementDigest = statement.StatementDigest
	plan.encrypt = func(ctx context.Context, payload []byte, dst io.Writer, budget int64) (int64, error) {
		return praxis.Encrypt(ctx, parameters, statement, r.binding, payload, dst, budget)
	}
	return plan, nil
}

func (s *sp1ReleaseStatement) sealingPlan(parameters praxis.BN254Parameters, binding digest,
	payloadBytes int, header io.Reader) (praxisSealingPlan, error) {
	var plan praxisSealingPlan
	statement, err := s.publicStatement()
	if err != nil {
		return plan, err
	}
	plan.size, err = praxis.BN254CiphertextSize(parameters, statement, payloadBytes)
	if err != nil {
		return plan, err
	}
	if plan.size > sp1PraxisCiphertextCap {
		return plan, praxis.ErrCiphertextBudget
	}
	if header != nil {
		if err := praxis.CheckBN254CiphertextHeader(parameters, statement, binding, payloadBytes, header, plan.size); err != nil {
			return plan, err
		}
	}
	plan.statementDigest = statement.StatementDigest
	plan.encrypt = func(ctx context.Context, payload []byte, dst io.Writer, budget int64) (int64, error) {
		return praxis.EncryptBN254(ctx, parameters, statement, binding, payload, dst, budget)
	}
	return plan, nil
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
	plan, err := selected.sealingPlan(payloadBytes, header)
	if err != nil {
		return err
	}
	statementID, err := plan.statementDigest()
	if err != nil {
		return err
	}
	fmt.Printf("PRAXIS_PLAN instance=%x registration_sha256=%x verifying_key_sha256=%s statement_sha256=%x payload_bytes=%d ciphertext_bytes=%d\n",
		selected.instance, selected.binding, selected.record.VerifyingKeySHA256, statementID, payloadBytes, plan.size)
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
	plan, err := selected.sealingPlan(len(payload), nil)
	if err != nil {
		return err
	}
	size := plan.size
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
	written, err := plan.encrypt(ctx, payload,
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
	budget := praxis.SearchBudget{BabySteps: baby, GiantSteps: giant}
	var payload []byte
	if selected.sp1 != nil {
		payload, err = selected.openSP1Praxis(ctx, proofPath, proofSHA, ciphertextPath,
			expectedCiphertextSHA, payloadBytes, budget, progress)
	} else {
		payload, err = selected.openWidePraxis(ctx, proofPath, proofSHA, ciphertextPath,
			expectedCiphertextSHA, payloadBytes, budget, progress)
	}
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

func (r praxisRegistration) openSP1Praxis(ctx context.Context, proofPath, proofSHA, ciphertextPath string,
	ciphertextSHA digest, payloadBytes int, budget praxis.SearchBudget, progress io.Writer) ([]byte, error) {
	return r.sp1.openPraxis(ctx, r.sp1Parameters(), r.binding, proofPath, proofSHA, ciphertextPath,
		ciphertextSHA, payloadBytes, budget, progress)
}

func (s *sp1ReleaseStatement) openPraxis(ctx context.Context, parameters praxis.BN254Parameters, binding digest,
	proofPath, proofSHA, ciphertextPath string,
	ciphertextSHA digest, payloadBytes int, budget praxis.SearchBudget, progress io.Writer) ([]byte, error) {
	raw, err := readPinned(proofPath, proofSHA, sp1ProofBytes)
	if err != nil {
		return nil, err
	}
	info, err := statPraxisCiphertextFile(ciphertextPath)
	if err != nil {
		return nil, err
	}
	statement, packed, err := s.packProof(raw)
	if err != nil {
		return nil, err
	}
	size, err := praxis.BN254CiphertextSize(parameters, statement, payloadBytes)
	if err != nil {
		return nil, err
	}
	if size > sp1PraxisCiphertextCap {
		return nil, praxis.ErrCiphertextBudget
	}
	src, err := openPraxisCiphertextFile(ciphertextPath, info, size)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	stream := io.TeeReader(src, newPraxisProgress(progress, "read", size))
	return praxis.DecryptBN254Pinned(ctx, parameters, statement, binding, packed, payloadBytes, stream, size, budget, ciphertextSHA)
}

func statPraxisCiphertextFile(path string) (os.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("could not read the selected Praxis ciphertext file")
	}
	return info, nil
}

func openPraxisCiphertextFile(path string, info os.FileInfo, size int64) (*os.File, error) {
	if info.Size() != size {
		return nil, fmt.Errorf("the selected Praxis ciphertext must contain %d bytes", size)
	}
	src, err := os.Open(path)
	if err != nil {
		return nil, errors.New("could not open the selected Praxis ciphertext file")
	}
	opened, err := src.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != size {
		src.Close()
		return nil, errors.New("the selected Praxis ciphertext file changed before opening")
	}
	return src, nil
}

func (r praxisRegistration) openWidePraxis(ctx context.Context, proofPath, proofSHA, ciphertextPath string,
	ciphertextSHA digest, payloadBytes int, budget praxis.SearchBudget, progress io.Writer) ([]byte, error) {
	cert, err := r.verifyProof(proofPath, proofSHA)
	if err != nil {
		return nil, err
	}
	info, err := statPraxisCiphertextFile(ciphertextPath)
	if err != nil {
		return nil, err
	}
	var statement *bqs.WideLinkedSystem
	var packed []byte
	if r.wrapper == nil {
		statement, packed, err = packPraxisRelease(&cert)
	} else {
		statement, err = r.publicStatement()
	}
	if err != nil {
		return nil, err
	}
	parameters := r.parameters()
	size, err := praxis.CiphertextSize(parameters, statement, payloadBytes)
	if err != nil {
		return nil, err
	}
	src, err := openPraxisCiphertextFile(ciphertextPath, info, size)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	if r.wrapper != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		proof, err := r.wrapper.prove(&cert)
		if err != nil {
			return nil, err
		}
		witness, err := wrappedPraxisWitness(proof)
		if err != nil {
			return nil, err
		}
		packed, err = statement.Pack(witness.Vector().(fr.Vector))
		if err != nil {
			return nil, err
		}
		fmt.Printf("PRAXIS_WRAPPER_PROOF_VERIFIED instance=%x wrapper_setup_sha256=%s proof_b_sha256=%s\n",
			r.instance, r.record.PraxisWrapperSetupSHA256, proofSHA)
	}
	stream := io.TeeReader(src, newPraxisProgress(progress, "read", size))
	return praxis.DecryptPinned(ctx, parameters, statement, r.binding, packed, payloadBytes, stream, size, budget, ciphertextSHA)
}
