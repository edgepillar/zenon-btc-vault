package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
)

const (
	preparedSetupSchema = "zenon-btc-vault/registered-proof-setup-v1"
	preparedSetupFile   = "setup.json"
	setupProvingLimit   = 5 << 30
	setupVerifyingLimit = 64 << 10
	setupBufferSize     = 1 << 20
)

var setupCurves = map[string]ecc.ID{
	"release-segment": ecc.BLS12_377,
	"release-paths":   ecc.BW6_761,
	"release-bn254":   ecc.BN254,
}

type setupFilePin struct {
	Bytes  int64
	SHA256 string
}

type setupStage struct {
	Constraints int
	ProvingKey  setupFilePin
	VerifyKey   setupFilePin
}

type setupManifest struct {
	Schema  string
	Program setupFilePin
	Stages  map[string]setupStage
}

type cappedSetupWriter struct {
	target io.Writer
	left   int64
}

func (w *cappedSetupWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.left {
		return 0, errors.New("a setup key exceeded its byte limit")
	}
	n, err := w.target.Write(p)
	w.left -= int64(n)
	return n, err
}

func writeSetupKey(path string, write func(io.Writer) (int64, error), limit int64) (setupFilePin, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return setupFilePin{}, errors.New("could not create a prepared proof key")
	}
	h := sha256.New()
	buffer := bufio.NewWriterSize(f, setupBufferSize)
	w := cappedSetupWriter{target: io.MultiWriter(buffer, h), left: limit}
	n, writeErr := write(&w)
	if writeErr == nil {
		writeErr = buffer.Flush()
	}
	if writeErr == nil {
		writeErr = f.Chmod(0o400)
	}
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return setupFilePin{}, errors.New("could not finish a prepared proof key")
	}
	if n <= 0 || n != limit-w.left {
		return setupFilePin{}, errors.New("prepared key writer reported an unexpected byte count")
	}
	return setupFilePin{Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

func inspectSetupFile(f *os.File, limit int64) (setupFilePin, error) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return setupFilePin{}, errors.New("invalid prepared setup file type or size")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, info.Size()+1))
	if err != nil || n != info.Size() {
		return setupFilePin{}, errors.New("could not read the complete prepared setup file")
	}
	return setupFilePin{Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

func readSetupKey(path string, pin setupFilePin, limit int64, key io.ReaderFrom) error {
	f, err := os.Open(path)
	if err != nil {
		return errors.New("could not open the prepared proof key")
	}
	defer f.Close()
	actual, err := inspectSetupFile(f, limit)
	if err != nil || actual != pin {
		return errors.New("the prepared proof key differs from its pinned bytes")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return errors.New("could not rewind the prepared proof key")
	}
	h := sha256.New()
	stream := io.TeeReader(io.LimitReader(f, pin.Bytes), h)
	n, err := key.ReadFrom(bufio.NewReaderSize(stream, setupBufferSize))
	if err != nil || n != pin.Bytes || hex.EncodeToString(h.Sum(nil)) != pin.SHA256 {
		return errors.New("invalid prepared proof key encoding")
	}
	return nil
}

func setupProgramPin() (setupFilePin, error) {
	path, err := os.Executable()
	if err != nil {
		return setupFilePin{}, errors.New("could not identify the prover executable")
	}
	f, err := os.Open(path)
	if err != nil {
		return setupFilePin{}, errors.New("could not open the prover executable")
	}
	defer f.Close()
	return inspectSetupFile(f, 128<<20)
}

func (m setupManifest) prepareStage(directory, label string, shape frontend.Circuit) (constraint.ConstraintSystem, groth16.VerifyingKey, error) {
	cs, err := compilePath(setupCurves[label], label, shape)
	if err != nil {
		return nil, nil, err
	}
	stage, vk, err := savePreparedStage(directory, label, cs)
	if err != nil {
		return nil, nil, err
	}
	m.Stages[label] = stage
	return cs, vk, nil
}

func savePreparedStage(directory, label string, cs constraint.ConstraintSystem) (setupStage, groth16.VerifyingKey, error) {
	done := timer(label + "-setup")
	pk, vk, err := groth16.Setup(cs)
	done()
	if err != nil {
		return setupStage{}, nil, err
	}
	done = timer(label + "-save-prepared-key")
	// Checked decoding of raw coordinates avoids decompressing every point
	// when reopening the locally generated proving keys.
	proving, err := writeSetupKey(filepath.Join(directory, label+".pk"), pk.WriteRawTo, setupProvingLimit)
	if err != nil {
		return setupStage{}, nil, err
	}
	verifying, err := writeSetupKey(filepath.Join(directory, label+".vk"), vk.WriteTo, setupVerifyingLimit)
	done()
	if err != nil {
		return setupStage{}, nil, err
	}
	fmt.Printf("RELEASE_SETUP_KEYS %s proving_key_bytes=%d verifying_key_bytes=%d\n", label, proving.Bytes, verifying.Bytes)
	return setupStage{Constraints: cs.GetNbConstraints(), ProvingKey: proving, VerifyKey: verifying}, vk, nil
}

func prepareRegisteredSetup(directory string) error {
	program, err := setupProgramPin()
	if err != nil {
		return err
	}
	if err := os.Mkdir(directory, 0o700); err != nil {
		return errors.New("the prepared setup requires a new private directory")
	}
	m := setupManifest{Schema: preparedSetupSchema, Program: program, Stages: make(map[string]setupStage)}
	segmentCS, segmentVK, err := m.prepareStage(directory, "release-segment", &pathSegmentCircuit{})
	if err != nil {
		return err
	}
	pathShape, err := pathAggregationShape(segmentCS, segmentVK)
	if err != nil {
		return err
	}
	debug.FreeOSMemory()
	pathCS, pathVK, err := m.prepareStage(directory, "release-paths", pathShape)
	if err != nil {
		return err
	}
	paths, err := pathVerifierMaterial(pathCS, pathVK)
	if err != nil {
		return err
	}
	roster, err := testAuthorityRoster()
	if err != nil {
		return err
	}
	debug.FreeOSMemory()
	if _, _, err := m.prepareStage(directory, "release-bn254", releaseCircuitShape(paths, roster, false)); err != nil {
		return err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := writeProofArtifact(filepath.Join(directory, preparedSetupFile), raw); err != nil {
		return err
	}
	fmt.Printf("RELEASE_SETUP_PREPARED manifest_sha256=%s key_sha256=%s\n", shaHex(raw), m.Stages["release-bn254"].VerifyKey.SHA256)
	return nil
}

func preparedKeys(directory, pin string) (releaseKeySource, error) {
	raw, err := readPinned(filepath.Join(directory, preparedSetupFile), pin, 8192)
	if err != nil {
		return nil, err
	}
	var manifest setupManifest
	if err := json.Unmarshal(raw, &manifest); err != nil || manifest.Schema != preparedSetupSchema ||
		len(manifest.Stages) != len(setupCurves) {
		return nil, errors.New("invalid registered proof setup manifest")
	}
	program, err := setupProgramPin()
	if err != nil || program != manifest.Program {
		return nil, errors.New("the prepared setup requires the selected prover executable")
	}
	return func(label string, cs constraint.ConstraintSystem) (groth16.ProvingKey, groth16.VerifyingKey, error) {
		curve, known := setupCurves[label]
		stage, exists := manifest.Stages[label]
		if !known || !exists || stage.Constraints != cs.GetNbConstraints() || cs.Field().Cmp(curve.ScalarField()) != 0 {
			return nil, nil, errors.New("the compiled circuit differs from the prepared setup")
		}
		done := timer(label + "-load-prepared-key")
		pk, vk := groth16.NewProvingKey(curve), groth16.NewVerifyingKey(curve)
		if err := readSetupKey(filepath.Join(directory, label+".vk"), stage.VerifyKey, setupVerifyingLimit, vk); err != nil {
			return nil, nil, err
		}
		if err := readSetupKey(filepath.Join(directory, label+".pk"), stage.ProvingKey, setupProvingLimit, pk); err != nil {
			return nil, nil, err
		}
		done()
		return pk, vk, nil
	}, nil
}
