package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime/debug"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
)

const releaseBundleSchema = "zenon-btc-vault/release-proof-bn254-v1"

type releaseKeySource func(string, constraint.ConstraintSystem) (groth16.ProvingKey, groth16.VerifyingKey, error)

type releaseBundle struct {
	Schema       string `json:"schema"`
	Instance     string `json:"instance"`
	VerifyingKey []byte `json:"verifyingKey"`
	Proof        []byte `json:"proof"`
}

type releaseCertificate struct {
	proof    bn254.Proof
	key      bn254.VerifyingKey
	instance digest
}

func verifyPublic(proof groth16.Proof, vk groth16.VerifyingKey, instance digest) error {
	public, err := frontend.NewWitness(&releaseCircuit{Instance: digestLimbs(instance)}, ecc.BN254.ScalarField(),
		frontend.PublicOnly())
	if err != nil {
		return err
	}
	return groth16.Verify(proof, vk, public)
}

func decodeReleaseBundle(bundle releaseBundle, expected, keySHA256 string) (releaseCertificate, error) {
	return decodeBundleForSchema(bundle, releaseBundleSchema, expected, keySHA256)
}

func decodeBundleForSchema(bundle releaseBundle, schema, expected, keySHA256 string) (releaseCertificate, error) {
	var cert releaseCertificate
	if bundle.Schema != schema || bundle.Instance != expected || shaHex(bundle.VerifyingKey) != keySHA256 {
		return cert, errors.New("the bundle differs from the verifier-selected instance or key")
	}
	instance, err := decodeDigest(expected)
	if err != nil {
		return cert, err
	}
	cert.instance = instance
	key := bytes.NewReader(bundle.VerifyingKey)
	if _, err := cert.key.ReadFrom(key); err != nil || key.Len() != 0 {
		return cert, errors.New("invalid release verifying key encoding")
	}
	raw := bytes.NewReader(bundle.Proof)
	if _, err := cert.proof.ReadFrom(raw); err != nil || raw.Len() != 0 {
		return cert, errors.New("invalid release proof encoding")
	}
	return cert, nil
}

func verifyReleaseBundle(bundle releaseBundle, expected, keySHA256 string) error {
	cert, err := decodeReleaseBundle(bundle, expected, keySHA256)
	if err != nil {
		return err
	}
	return verifyPublic(&cert.proof, &cert.key, cert.instance)
}

func controls(cs constraint.ConstraintSystem, c releaseCase, assignment *releaseCircuit, roster authorityRoster) error {
	field := ecc.BN254.ScalarField()
	check := func(name string, a *releaseCircuit) error {
		w, err := frontend.NewWitness(a, field)
		if err != nil {
			return err
		}
		if err := cs.IsSolved(w); err == nil {
			return fmt.Errorf("release circuit accepted the %s control", name)
		}
		fmt.Printf("RELEASE_PROOF_REFUSED %s\n", name)
		return nil
	}

	early, ineligible, wrongRoot := *assignment, *assignment, *assignment
	duplicate, wrongTarget, wrongContract := *assignment, *assignment, *assignment
	point := c.checkpoint
	point.height = binary.BigEndian.Uint64(c.paths[0].value[13*32+24:14*32]) - 1
	if err := assignCheckpoint(&early, point, roster, [quorumSize]int{0, 2}); err != nil {
		return err
	}
	changed := c
	changed.checkpoint = point
	early.Instance = digestLimbs(releaseInstance(changed, roster.digest))
	ineligible.BatchEntry[17*32-1] = 1
	point = c.checkpoint
	point.root[0] ^= 1
	if err := assignCheckpoint(&wrongRoot, point, roster, [quorumSize]int{0, 2}); err != nil {
		return err
	}
	changed.checkpoint = point
	wrongRoot.Instance = digestLimbs(releaseInstance(changed, roster.digest))
	if err := assignCheckpoint(&duplicate, c.checkpoint, roster, [quorumSize]int{0, 0}); err != nil {
		return err
	}
	changed = c
	changed.target = bytes.Clone(c.target)
	changed.target[len(changed.target)-1] ^= 1
	assignBytes(wrongTarget.Target[:], changed.target)
	wrongTarget.Instance = digestLimbs(releaseInstance(changed, roster.digest))
	changed = c
	changed.contract[0] ^= 1
	assignBytes(wrongContract.Contract[:], changed.contract[:])
	wrongContract.Instance = digestLimbs(releaseInstance(changed, roster.digest))

	for _, t := range []struct {
		name       string
		assignment *releaseCircuit
	}{
		{"before_finalize_height", &early},
		{"ineligible_batch_status", &ineligible},
		{"unbound_checkpoint_root", &wrongRoot},
		{"duplicate_checkpoint_signer", &duplicate},
		{"different_bitcoin_target", &wrongTarget},
		{"different_contract", &wrongContract},
	} {
		if err := check(t.name, t.assignment); err != nil {
			return err
		}
	}
	return nil
}

func releaseCircuitShape(paths provenPaths, roster authorityRoster, bindCheckpoint bool) *releaseCircuit {
	return &releaseCircuit{
		PathsProof: paths.placeholder, PathsKey: paths.key, Roster: roster.keys, RosterDigest: roster.digest,
		BindCheckpoint: bindCheckpoint,
	}
}

func createReleaseProof(c releaseCase, keyOutput string, keys releaseKeySource) (releaseBundle, error) {
	var bundle releaseBundle
	roster, err := testAuthorityRoster()
	if err != nil {
		return bundle, err
	}
	paths, err := provePaths(c.paths, keys)
	if err != nil {
		return bundle, err
	}
	debug.FreeOSMemory()
	shape := releaseCircuitShape(paths, roster, c.bindCheckpoint)
	cs, err := compilePath(ecc.BN254, "release-bn254", shape)
	if err != nil {
		return bundle, err
	}
	a, err := releaseAssignment(c, paths, roster)
	if err != nil {
		return bundle, err
	}
	if err := controls(cs, c, a, roster); err != nil {
		return bundle, err
	}
	pk, vk, err := keys("release-bn254", cs)
	if err != nil {
		return bundle, err
	}
	var keyBytes bytes.Buffer
	if _, err := vk.WriteTo(&keyBytes); err != nil {
		return bundle, err
	}
	if keyOutput != "" {
		if err := writeProofArtifact(keyOutput, keyBytes.Bytes()); err != nil {
			return bundle, err
		}
		fmt.Printf("RELEASE_PROOF_KEY_SELECTED key_sha256=%s\n", shaHex(keyBytes.Bytes()))
	}
	proof, err := proveAndVerify(ecc.BN254, ecc.UNKNOWN, "release-bn254", cs, pk, vk, a)
	if err != nil {
		return bundle, err
	}
	changed := c
	changed.signed[0] ^= 1
	if err := verifyPublic(proof, vk, releaseInstance(changed, roster.digest)); err == nil {
		return bundle, errors.New("the release proof verified for a different signed transaction digest")
	}
	fmt.Println("RELEASE_PROOF_REFUSED changed_signed_transaction_digest")
	if c.bindCheckpoint {
		changed = c
		changed.checkpoint.hash[0] ^= 1
		if err := verifyPublic(proof, vk, releaseInstance(changed, roster.digest)); err == nil {
			return bundle, errors.New("the replay proof verified for a different accepted checkpoint")
		}
		fmt.Println("RELEASE_PROOF_REFUSED changed_accepted_checkpoint_hash")
	}
	var proofBytes bytes.Buffer
	if _, err := proof.WriteTo(&proofBytes); err != nil {
		return bundle, err
	}
	instance := releaseInstance(c, roster.digest)
	fmt.Printf("RELEASE_PROOF_FORMAT proof_bytes=%d verifying_key_bytes=%d commitment_count=%d\n",
		proofBytes.Len(), keyBytes.Len(), len(proof.(*bn254.Proof).Commitments))
	bundle = releaseBundle{
		Schema: releaseBundleSchema, Instance: hex.EncodeToString(instance[:]),
		VerifyingKey: keyBytes.Bytes(), Proof: proofBytes.Bytes(),
	}
	return bundle, verifyReleaseBundle(bundle, bundle.Instance, shaHex(bundle.VerifyingKey))
}

func writeReleaseProof(directory, output, registration, keyOutput string) error {
	c, err := loadReleaseCase(directory)
	if err != nil {
		return err
	}
	profile := "archived-p2wpkh-target"
	if registration != "" {
		c, err = taprootFixture(c, registration)
		if err != nil {
			return err
		}
		profile = "synthetic-checkpoint-taproot"
	}
	return writeProof(c, profile, output, keyOutput)
}

func writeProof(c releaseCase, profile, output, keyOutput string) error {
	return writeProofWithKeys(c, profile, output, keyOutput, setupPath)
}

func writeProofWithKeys(c releaseCase, profile, output, keyOutput string, keys releaseKeySource) error {
	fmt.Printf("RELEASE_PROOF_FIXTURE profile=%s checkpoint_height=%d path_count=%d target_bytes=%d proof_a_reused_as_witness=false\n",
		profile, c.checkpoint.height, len(c.paths), len(c.target))
	bundle, err := createReleaseProof(c, keyOutput, keys)
	if err != nil {
		return err
	}
	return writeReleaseBundle(bundle, output)
}

func writeReleaseBundle(bundle releaseBundle, output string) error {
	raw, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	if err := writeProofArtifact(output, raw); err != nil {
		return err
	}
	fmt.Printf("RELEASE_PROOF_WRITTEN instance=%s bundle_sha256=%s key_sha256=%s\n",
		bundle.Instance, shaHex(raw), shaHex(bundle.VerifyingKey))
	return nil
}

func writeProofArtifact(path string, raw []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("could not create a release proof artifact")
	}
	_, writeErr := file.Write(raw)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return errors.New("could not complete a release proof artifact")
	}
	return nil
}

func readReleaseProof(path, bundleSHA, keySHA, instance string) error {
	cert, err := readReleaseCertificate(path, bundleSHA, keySHA, instance)
	if err != nil {
		return err
	}
	if err := verifyPublic(&cert.proof, &cert.key, cert.instance); err != nil {
		return err
	}
	fmt.Printf("RELEASE_PROOF_VERIFIED instance=%s bundle_sha256=%s\n", instance, bundleSHA)
	return nil
}

func readReleaseCertificate(path, bundleSHA, keySHA, instance string) (releaseCertificate, error) {
	raw, err := readPinned(path, bundleSHA, 16_384)
	if err != nil {
		return releaseCertificate{}, err
	}
	var bundle releaseBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return releaseCertificate{}, errors.New("invalid release proof bundle")
	}
	return decodeReleaseBundle(bundle, instance, keySHA)
}
