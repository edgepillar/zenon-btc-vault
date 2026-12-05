package phaseaqccost

import (
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"testing"
)

type stage2FixtureHeader struct {
	chainID   uint32
	epoch     uint64
	height    uint64
	stateRoot [32]byte
}

func (h stage2FixtureHeader) appendCoordinates(dst []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, h.chainID)
	dst = binary.BigEndian.AppendUint64(dst, h.epoch)
	return binary.BigEndian.AppendUint64(dst, h.height)
}

func (h stage2FixtureHeader) hash() [32]byte {
	preimage := h.appendCoordinates([]byte("zenon-btc-vault/stage-2-header-fixture\x00\x01"))
	return sha3.Sum256(append(preimage, h.stateRoot[:]...))
}

func stage2CheckpointDigest(roster stage2Roster, h stage2FixtureHeader, seal stage2Seal) ([32]byte, error) {
	hash := h.hash()
	if h.epoch != roster.epoch {
		return [32]byte{}, errors.New("header epoch mismatch")
	}
	if err := roster.verifySeal(uint64(h.chainID), hash, seal); err != nil {
		return [32]byte{}, err
	}

	// Use the 95-byte layout implied by the widths in the v5 proposal.
	preimage := h.appendCoordinates([]byte("ZNN_CKPT_V5"))
	preimage = append(preimage, hash[:]...)
	preimage = append(preimage, h.stateRoot[:]...)
	return sha3.Sum256(preimage), nil
}

func TestStage2CertifiedCheckpoint(t *testing.T) {
	manifest := stage2ManifestFixture(t)
	roster, err := prepareStage2Roster(manifest, manifest.digest())
	if err != nil {
		t.Fatal(err)
	}
	header := stage2FixtureHeader{chainID: 1777, epoch: 9, height: 144}
	for i := range header.stateRoot {
		header.stateRoot[i] = byte(32 + i)
	}
	hash := header.hash()
	seal := stage2Seal{
		epoch: header.epoch, bitmap: []byte{0b111},
		signature: signStage2Fixture(t, hash[:], stage2SealDomain, 11+12+13),
	}
	digest, err := stage2CheckpointDigest(roster, header, seal)
	if err != nil {
		t.Fatal(err)
	}
	const expected = "494a7e8852f927e6d467a6da9b97793391c3bbefa7e406039627151d29366cb5"
	if hex.EncodeToString(digest[:]) != expected {
		t.Fatalf("checkpoint digest %x, want %s", digest, expected)
	}

	for _, test := range []struct {
		name   string
		mutate func(*stage2FixtureHeader)
		want   string
	}{
		{"wrong_chain", func(h *stage2FixtureHeader) { h.chainID++ }, "seal context mismatch"},
		{"wrong_epoch", func(h *stage2FixtureHeader) { h.epoch++ }, "header epoch mismatch"},
		{"wrong_height", func(h *stage2FixtureHeader) { h.height++ }, "signature mismatch"},
		{"wrong_state_root_tail", func(h *stage2FixtureHeader) { h.stateRoot[31] ^= 1 }, "signature mismatch"},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := header
			test.mutate(&changed)
			result, err := stage2CheckpointDigest(roster, changed, seal)
			requireStage2Error(t, err, test.want)
			if result != [32]byte{} {
				t.Fatal("refused checkpoint yielded a digest")
			}
		})
	}
	if t.Failed() {
		return
	}
	if path := os.Getenv("STAGE2_CHECKPOINT_DIGEST_PATH"); path != "" {
		output, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := output.Write(digest[:])
		closeErr := output.Close()
		if writeErr != nil {
			t.Fatal(writeErr)
		}
		if closeErr != nil {
			t.Fatal(closeErr)
		}
	}
	t.Logf("verified synthetic Momentum seal and derived Taproot checkpoint digest %x", digest)
}
