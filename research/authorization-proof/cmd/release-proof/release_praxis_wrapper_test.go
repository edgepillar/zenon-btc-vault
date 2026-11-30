package main

import (
	"bytes"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bw6fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	groth377 "github.com/consensys/gnark/backend/groth16/bls12-377"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/emulated/sw_bn254"
	stdgroth16 "github.com/consensys/gnark/std/recursion/groth16"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

func prepareRetainedPraxisWrapper(t *testing.T, cert *releaseCertificate) (*praxisWrapper, []byte) {
	t.Helper()
	if err := verifyPublic(&cert.proof, &cert.key, cert.instance); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	setup := filepath.Join(work, "setup")
	if err := os.Mkdir(setup, 0o700); err != nil {
		t.Fatal(err)
	}
	var key bytes.Buffer
	if _, err := cert.key.WriteTo(&key); err != nil {
		t.Fatal(err)
	}
	keyPath, keySHA := filepath.Join(setup, "release-bn254.vk"), shaHex(key.Bytes())
	if err := writeProofArtifact(keyPath, key.Bytes()); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(work, praxisWrapperDirectory)
	if err := run([]string{"praxis-prepare-wrapper", keyPath, keySHA, directory}); err != nil {
		t.Fatal(err)
	}
	manifest, err := readInput(filepath.Join(directory, preparedSetupFile), 8192)
	if err != nil {
		t.Fatal(err)
	}
	pin := shaHex(manifest)
	if _, err := loadPraxisWrapper(directory, pin, shaHex(nil)); err == nil {
		t.Fatal("the wrapper setup accepted a different source verifying key")
	}
	prepared, err := loadPraxisWrapper(directory, pin, keySHA)
	if err != nil {
		t.Fatal(err)
	}
	return prepared, manifest
}

func TestRetainedReleaseProofBLSWrapper(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	prepared, manifest := prepareRetainedPraxisWrapper(t, &cert)
	statement, err := prepared.publicStatement(cert.instance, wrappedPraxisRegistration)
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := prepared.prove(&cert)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := compilePraxisWrapper(&cert.key)
	if err != nil {
		t.Fatal(err)
	}
	proofB, err := stdgroth16.ValueOfProof[sw_bn254.G1Affine, sw_bn254.G2Affine](&cert.proof)
	if err != nil {
		t.Fatal(err)
	}
	changed := cert.instance
	changed[31] ^= 1
	wrong, err := frontend.NewWitness(&releaseRelationCircuit{Instance: digestLimbs(changed), Proof: proofB}, ecc.BLS12_377.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if err := inner.IsSolved(wrong); err == nil {
		t.Fatal("the wrapper relation accepted Proof B for a different instance")
	}
	badOpening := cert.proof
	badOpening.CommitmentPok.Neg(&badOpening.CommitmentPok)
	rejectedProof, err := stdgroth16.ValueOfProof[sw_bn254.G1Affine, sw_bn254.G2Affine](&badOpening)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err = frontend.NewWitness(&releaseRelationCircuit{Instance: digestLimbs(cert.instance), Proof: rejectedProof}, ecc.BLS12_377.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if err := inner.IsSolved(wrong); err == nil {
		t.Fatal("the wrapper relation accepted a changed commitment opening")
	}
	proofBytes, err := wrapper.WriteTo(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PRAXIS_RELEASE_WRAPPER constraints=%d proof_bytes=%d commitments=%d verified=true changed_instance=rejected changed_opening=rejected",
		inner.GetNbConstraints(), proofBytes, len(inner.GetCommitments().CommitmentIndexes()))
	witness, err := wrappedPraxisWitness(wrapper)
	if err != nil {
		t.Fatal(err)
	}
	values := witness.Vector().(bw6fr.Vector)
	other, err := compileWrappedRelease(changed, &prepared.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.IsSolved(witness); err == nil {
		t.Fatal("the fixed wrapper verifier accepted a proof for a different instance")
	}
	projected, err := praxis.CiphertextSize(releasePraxisParameters(), statement, 35)
	if err != nil {
		t.Fatal(err)
	}
	bits, err := statement.Pack(values)
	if err != nil {
		t.Fatal(err)
	}
	if err := statement.CheckRows(bits); err != nil {
		t.Fatal(err)
	}
	t.Logf("PRAXIS_REGISTERED_WRAPPER_WITNESS retained_rows=%d witness_bits=%d coset=%d ciphertext_bytes=%d setup_pin=true wrong_source_key=rejected changed_instance=rejected",
		statement.Constraints(), statement.WitnessBits(), statement.CosetSize(), projected)
	binding := sha256.New()
	binding.Write(cert.instance[:])
	binding.Write(manifest)
	bindingDigest := [32]byte(binding.Sum(nil))
	checkWidePraxisCiphertext(t, statement, releasePraxisParameters(), bindingDigest, 0)
	t.Run("PolynomialPairings", func(t *testing.T) {
		options := compactPairingTestOptions()
		compact, packed := checkPraxisCompactWrapper(t, cert.instance, &prepared.key, wrapper.(*groth377.Proof), options)
		parameters := releasePraxisParameters()
		if options.groupFixedLines && options.compressedSquares {
			selected := praxisRegistration{record: publicProofRegistration{Schema: optimizedPraxisRegistration}, instance: cert.instance, wrapper: prepared}
			registered, err := selected.publicStatement()
			if err != nil {
				t.Fatal(err)
			}
			if err := registered.CheckRows(packed); err != nil {
				t.Fatal(err)
			}
			compact = registered
			parameters = selected.parameters()
		}
		checkWidePraxisCiphertext(t, compact, parameters, bindingDigest, 8)
		if options.groupFixedLines && options.compressedSquares {
			candidate, _ := checkPraxisCompactWrapper(t, cert.instance, &prepared.key, wrapper.(*groth377.Proof),
				compactPairingOptions{groupFixedLines: true, seededMiller: true})
			baselineBytes, err := praxis.CiphertextSize(parameters, compact, 35)
			if err != nil {
				t.Fatal(err)
			}
			candidateBytes, err := praxis.CiphertextSize(parameters, candidate, 35)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("PRAXIS_MILLER_SEED_LAYOUT matrix_rows=%d baseline_rows=%d candidate_rows=%d baseline_bits=%d candidate_bits=%d baseline_bytes=%d candidate_bytes=%d",
				parameters.MatrixRows, compact.Constraints(), candidate.Constraints(), compact.WitnessBits(), candidate.WitnessBits(),
				baselineBytes, candidateBytes)
			checkWidePraxisCiphertext(t, candidate, parameters, bindingDigest, 0)
			sharedOptions := compactPairingOptions{groupFixedLines: true, seededMiller: true, reuseMillerG2: true}
			shared, _ := checkPraxisCompactWrapper(t, cert.instance, &prepared.key, wrapper.(*groth377.Proof), sharedOptions)
			sharedBytes, err := praxis.CiphertextSize(parameters, shared, 35)
			if err != nil {
				t.Fatal(err)
			}
			if sharedBytes >= candidateBytes || shared.WitnessBits() >= candidate.WitnessBits() {
				t.Fatal("sharing the G2 order check did not reduce the Praxis ciphertext")
			}
			t.Logf("PRAXIS_MILLER_SHARED_G2_LAYOUT matrix_rows=%d seeded_rows=%d shared_rows=%d seeded_bits=%d shared_bits=%d seeded_bytes=%d shared_bytes=%d",
				parameters.MatrixRows, candidate.Constraints(), shared.Constraints(), candidate.WitnessBits(), shared.WitnessBits(), candidateBytes, sharedBytes)
			checkWidePraxisCiphertext(t, shared, parameters, bindingDigest, 0)
			fusedOptions := sharedOptions
			fusedOptions.fuseMillerSquare = true
			fused, fusedPacked := checkPraxisCompactWrapper(t, cert.instance, &prepared.key, wrapper.(*groth377.Proof), fusedOptions)
			fusedBytes, err := praxis.CiphertextSize(parameters, fused, 35)
			if err != nil {
				t.Fatal(err)
			}
			if fusedBytes >= sharedBytes || fused.WitnessBits() >= shared.WitnessBits() {
				t.Fatal("fusing Miller squares with lines did not reduce the Praxis ciphertext")
			}
			t.Logf("PRAXIS_MILLER_FUSED_LAYOUT matrix_rows=%d shared_rows=%d fused_rows=%d shared_bits=%d fused_bits=%d shared_bytes=%d fused_bytes=%d",
				parameters.MatrixRows, shared.Constraints(), fused.Constraints(), shared.WitnessBits(), fused.WitnessBits(), sharedBytes, fusedBytes)
			if os.Getenv("RELEASE_PRAXIS_COMPACT_QAP") == "true" {
				checkPraxisCompactQuotients(t, cert.instance, &prepared.key, fusedOptions, fused, fusedPacked)
			}
			checkWidePraxisCiphertext(t, fused, parameters, bindingDigest, 0)
		}
	})
}
