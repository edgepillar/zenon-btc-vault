package main

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

func stagePayableSP1(path, bundleSHA, keySHA, expected, output string) error {
	bundle, err := readPayableProofBBundle(path, bundleSHA)
	if err != nil {
		return err
	}
	cert, err := decodeBundleForSchema(bundle, payableProofBSchema, expected, keySHA)
	if err != nil {
		return err
	}
	// The pinned SP1 guest has a fixed gnark encoding and separately verifies
	// the Groth16 and Pedersen equations for this commitment profile.
	if !acceptsReleaseKey(&cert.key) || len(cert.proof.Commitments) != 1 ||
		len(bundle.VerifyingKey) != 560 || len(bundle.Proof) != 196 {
		return errors.New("payable Proof B requires a different SP1 guest profile")
	}
	if err := verifyPublic(&cert.proof, &cert.key, cert.instance); err != nil {
		return err
	}
	packet := make([]byte, 0, len(cert.instance)+len(bundle.VerifyingKey)+len(bundle.Proof))
	packet = append(packet, cert.instance[:]...)
	packet = append(packet, bundle.VerifyingKey...)
	packet = append(packet, bundle.Proof...)
	if err := writeProofArtifact(output, packet); err != nil {
		return err
	}
	fmt.Printf("PAYABLE_SP1_STAGED instance=%s key_sha256=%s bundle_sha256=%s packet_sha256=%x\n",
		expected, keySHA, bundleSHA, sha256.Sum256(packet))
	return nil
}

func loadPayableSP1Statement(sp1Key, expected, keySHA string) (*sp1ReleaseStatement, error) {
	instance, err := decodeDigest(expected)
	if err != nil {
		return nil, err
	}
	key, err := decodeDigest(keySHA)
	if err != nil {
		return nil, err
	}
	statement, err := loadSP1ReleaseStatement(sp1Key, instance, key)
	if err != nil {
		return nil, err
	}
	statement.millerLayout = sp1MillerAdaptiveDigits
	return statement, nil
}

func planPayableSP1Praxis(sp1Key, expected, keySHA, length string) error {
	payloadBytes, err := praxisPayoutLength(length)
	if err != nil {
		return err
	}
	statement, err := loadPayableSP1Statement(sp1Key, expected, keySHA)
	if err != nil {
		return err
	}
	public, err := statement.publicStatement()
	if err != nil {
		return err
	}
	size, err := praxis.BN254CiphertextSize(adaptive47PraxisParameters(), public, payloadBytes)
	if err != nil {
		return err
	}
	statementID, err := public.StatementDigest()
	if err != nil {
		return err
	}
	fmt.Printf("PAYABLE_PRAXIS_PLAN instance=%s proof_b_key_sha256=%s statement_sha256=%x payload_bytes=%d projected_ciphertext_bytes=%d within_10_gib=%t\n",
		expected, keySHA, statementID, payloadBytes, size, size <= sp1PraxisCiphertextCap)
	if size > sp1PraxisCiphertextCap {
		return praxis.ErrCiphertextBudget
	}
	return nil
}

func verifyPayableSP1(sp1Key, expected, keySHA, path, proofSHA string) error {
	statement, err := loadPayableSP1Statement(sp1Key, expected, keySHA)
	if err != nil {
		return err
	}
	raw, err := readPinned(path, proofSHA, sp1ProofBytes)
	if err != nil {
		return err
	}
	if _, err := statement.verifyOuterProof(raw); err != nil {
		return err
	}
	fmt.Printf("PAYABLE_SP1_VERIFIED instance=%s proof_b_key_sha256=%s proof_sha256=%s\n", expected, keySHA, proofSHA)
	return nil
}
