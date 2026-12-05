package phaseaqccost

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"math/big"
	"slices"
	"testing"

	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

// These domains, manifest encoding and bitmap order belong to the fixture.
// The registration message follows the field layout in Momentum-Mahi v5.
const (
	stage2ManifestDomain = "zenon-btc-vault/stage-2-epoch-fixture\x00\x01"
	stage2PoPDomain      = "ZENON_BTC_VAULT_STAGE2_FIXTURE_POP_V1"
	stage2SealDomain     = "ZENON_BTC_VAULT_STAGE2_FIXTURE_QC_V1"
)

type stage2Member struct {
	producer [20]byte
	key      [bls.SizeOfG1AffineCompressed]byte
	stake    [16]byte
	pop      [bls.SizeOfG2AffineCompressed]byte
}

type stage2EpochManifest struct {
	chainID uint64
	epoch   uint64
	members []stage2Member
}

type stage2RosterMember struct {
	key   bls.G1Affine
	stake *big.Int
}

// The caller selects the reference digest. Roster preparation verifies
// membership inputs once, and the resulting context can check many seals.
type stage2Roster struct {
	chainID uint64
	epoch   uint64
	members []stage2RosterMember
	total   *big.Int
}

type stage2Seal struct {
	epoch     uint64
	bitmap    []byte
	signature [bls.SizeOfG2AffineCompressed]byte
}

func (m stage2EpochManifest) digest() [32]byte {
	h := sha3.New256()
	h.Write([]byte(stage2ManifestDomain))
	h.Write(binary.BigEndian.AppendUint64(nil, m.chainID))
	h.Write(binary.BigEndian.AppendUint64(nil, m.epoch))
	h.Write(binary.BigEndian.AppendUint16(nil, uint16(len(m.members))))
	for _, member := range m.members {
		h.Write(member.producer[:])
		h.Write(member.key[:])
		h.Write(member.stake[:])
	}
	var result [32]byte
	h.Sum(result[:0])
	return result
}

func stage2PoPMessage(chainID uint64, member stage2Member) []byte {
	message := binary.BigEndian.AppendUint64([]byte("ZNN_BLS_POP_V5"), chainID)
	message = append(message, member.producer[:]...)
	return append(message, member.key[:]...)
}

func decodeStage2Signature(raw [bls.SizeOfG2AffineCompressed]byte) (bls.G2Affine, error) {
	var signature bls.G2Affine
	if n, err := signature.SetBytes(raw[:]); err != nil ||
		n != len(raw) || signature.IsInfinity() || signature.Bytes() != raw {
		return bls.G2Affine{}, fmt.Errorf("invalid compressed G2 signature")
	}
	return signature, nil
}

func verifyStage2Signature(key bls.G1Affine, signature bls.G2Affine, msg []byte, domain string) error {
	if key.IsInfinity() {
		return fmt.Errorf("aggregate identity")
	}
	point, err := bls.HashToG2(msg, []byte(domain))
	if err != nil {
		return err
	}
	_, _, generator, _ := bls.Generators()
	generator.Neg(&generator)
	valid, err := bls.PairingCheck([]bls.G1Affine{key, generator}, []bls.G2Affine{point, signature})
	if err != nil {
		return err
	}
	if !valid {
		return fmt.Errorf("signature mismatch")
	}
	return nil
}

func prepareStage2Roster(m stage2EpochManifest, selected [32]byte) (stage2Roster, error) {
	if len(m.members) == 0 || len(m.members) > 65535 {
		return stage2Roster{}, fmt.Errorf("invalid roster size")
	}
	if m.digest() != selected {
		return stage2Roster{}, fmt.Errorf("manifest digest mismatch")
	}
	roster := stage2Roster{
		chainID: m.chainID, epoch: m.epoch, total: new(big.Int),
		members: make([]stage2RosterMember, 0, len(m.members)),
	}
	keys := make(map[[bls.SizeOfG1AffineCompressed]byte]bool, len(m.members))
	for i, member := range m.members {
		if i > 0 && bytes.Compare(m.members[i-1].producer[:], member.producer[:]) >= 0 {
			return stage2Roster{}, fmt.Errorf("producer order or uniqueness")
		}
		if keys[member.key] {
			return stage2Roster{}, fmt.Errorf("duplicate signing key")
		}
		keys[member.key] = true
		stake := new(big.Int).SetBytes(member.stake[:])
		if stake.Sign() == 0 {
			return stage2Roster{}, fmt.Errorf("zero stake")
		}
		roster.total.Add(roster.total, stake)
		if roster.total.BitLen() > 128 {
			return stage2Roster{}, fmt.Errorf("epoch stake exceeds 128 bits")
		}
		var key bls.G1Affine
		if n, err := key.SetBytes(member.key[:]); err != nil ||
			n != len(member.key) || key.IsInfinity() || key.Bytes() != member.key {
			return stage2Roster{}, fmt.Errorf("invalid compressed G1 key")
		}
		pop, err := decodeStage2Signature(member.pop)
		if err != nil {
			return stage2Roster{}, err
		}
		if err := verifyStage2Signature(key, pop, stage2PoPMessage(m.chainID, member), stage2PoPDomain); err != nil {
			return stage2Roster{}, fmt.Errorf("proof of possession: %w", err)
		}
		roster.members = append(roster.members, stage2RosterMember{key: key, stake: stake})
	}
	return roster, nil
}

func (r stage2Roster) verifySeal(chainID uint64, momentum [32]byte, seal stage2Seal) error {
	if chainID != r.chainID || seal.epoch != r.epoch {
		return fmt.Errorf("seal context mismatch")
	}
	count := len(r.members)
	if count == 0 || len(seal.bitmap) != (count+7)/8 {
		return fmt.Errorf("signer bitmap length")
	}
	if tail := count % 8; tail != 0 && seal.bitmap[len(seal.bitmap)-1]>>tail != 0 {
		return fmt.Errorf("unused signer bitmap bits")
	}
	var aggregate bls.G1Affine
	var signed big.Int
	for i, member := range r.members {
		if seal.bitmap[i/8]&(1<<uint(i%8)) != 0 {
			signed.Add(&signed, member.stake)
			aggregate.Add(&aggregate, &member.key)
		}
	}
	// Compare widened intermediates so 3*signed and 2*total never wrap.
	if signed.Mul(&signed, big.NewInt(3)).Cmp(new(big.Int).Lsh(r.total, 1)) <= 0 {
		return fmt.Errorf("insufficient stake")
	}
	signature, err := decodeStage2Signature(seal.signature)
	if err != nil {
		return err
	}
	return verifyStage2Signature(aggregate, signature, momentum[:], stage2SealDomain)
}

func signStage2Fixture(t *testing.T, message []byte, domain string, secret int64) [bls.SizeOfG2AffineCompressed]byte {
	t.Helper()
	point, err := bls.HashToG2(message, []byte(domain))
	if err != nil {
		t.Fatal(err)
	}
	var signature bls.G2Affine
	signature.ScalarMultiplication(&point, big.NewInt(secret))
	return signature.Bytes()
}

func stage2ManifestFixture(t *testing.T) stage2EpochManifest {
	t.Helper()
	m := stage2EpochManifest{chainID: 1777, epoch: 9, members: make([]stage2Member, 3)}
	_, _, generator, _ := bls.Generators()
	for i := range m.members {
		member := &m.members[i]
		member.producer[19] = byte(i + 1)
		// Three equal stakes add up to the maximum unsigned 128-bit value.
		for j := range member.stake {
			member.stake[j] = 0x55
		}
		secret := int64(11 + i)
		var key bls.G1Affine
		key.ScalarMultiplication(&generator, big.NewInt(secret))
		member.key = key.Bytes()
		member.pop = signStage2Fixture(t, stage2PoPMessage(m.chainID, *member), stage2PoPDomain, secret)
	}
	return m
}

func requireStage2Error(t *testing.T, err error, expected string) {
	t.Helper()
	if err == nil || err.Error() != expected {
		t.Fatalf("got %v, want %q", err, expected)
	}
}

func TestStage2EpochManifest(t *testing.T) {
	m := stage2ManifestFixture(t)
	trusted := m.digest()
	if _, err := prepareStage2Roster(m, trusted); err != nil {
		t.Fatal(err)
	}
	duplicateKey := m.members[1]
	duplicateKey.key = m.members[0].key
	duplicateKey.pop = signStage2Fixture(t, stage2PoPMessage(m.chainID, duplicateKey), stage2PoPDomain, 11)
	for _, test := range []struct {
		name   string
		mutate func(*stage2EpochManifest)
		want   string
	}{
		{"reordered_producers", func(m *stage2EpochManifest) {
			m.members[0], m.members[1] = m.members[1], m.members[0]
		}, "producer order or uniqueness"},
		{"duplicate_producer", func(m *stage2EpochManifest) {
			m.members[1].producer = m.members[0].producer
		}, "producer order or uniqueness"},
		{"duplicate_key_with_valid_pop", func(m *stage2EpochManifest) {
			m.members[1] = duplicateKey
		}, "duplicate signing key"},
		{"pop_bound_to_another_chain", func(m *stage2EpochManifest) {
			m.chainID++
		}, "proof of possession: signature mismatch"},
		{"pop_bound_to_another_producer", func(m *stage2EpochManifest) {
			m.members[0].producer[19] = 0
		}, "proof of possession: signature mismatch"},
		{"zero_stake", func(m *stage2EpochManifest) {
			clear(m.members[0].stake[:])
		}, "zero stake"},
		{"overflowing_total", func(m *stage2EpochManifest) {
			m.members[0].stake[15]++
		}, "epoch stake exceeds 128 bits"},
		{"identity_key", func(m *stage2EpochManifest) {
			m.members[0].key = (&bls.G1Affine{}).Bytes()
		}, "invalid compressed G1 key"},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := m
			changed.members = slices.Clone(m.members)
			test.mutate(&changed)
			_, err := prepareStage2Roster(changed, trusted)
			requireStage2Error(t, err, "manifest digest mismatch")
			_, err = prepareStage2Roster(changed, changed.digest())
			requireStage2Error(t, err, test.want)
		})
	}
}

func TestStage2MomentumQC(t *testing.T) {
	m := stage2ManifestFixture(t)
	roster, err := prepareStage2Roster(m, m.digest())
	if err != nil {
		t.Fatal(err)
	}
	first := sha3.Sum256([]byte("first certified fixture hash"))
	second := sha3.Sum256([]byte("second certified fixture hash"))
	valid := stage2Seal{
		epoch: m.epoch, bitmap: []byte{0b111},
		signature: signStage2Fixture(t, first[:], stage2SealDomain, 11+12+13),
	}
	if err := roster.verifySeal(m.chainID, first, valid); err != nil {
		t.Fatal(err)
	}
	if err := roster.verifySeal(m.chainID, second, valid); err == nil {
		t.Fatal("accepted the first seal for a different certified hash")
	}
	updated := valid
	updated.signature = signStage2Fixture(t, second[:], stage2SealDomain, 11+12+13)
	if err := roster.verifySeal(m.chainID, second, updated); err != nil {
		t.Fatal(err)
	}
	requireStage2Error(t, roster.verifySeal(m.chainID+1, first, valid), "seal context mismatch")
	smallerSignerSignature := signStage2Fixture(t, first[:], stage2SealDomain, 11+12)

	for _, test := range []struct {
		name   string
		mutate func(*stage2Seal)
		want   string
	}{
		{"exact_two_thirds", func(seal *stage2Seal) {
			seal.bitmap = []byte{0b011}
			seal.signature = smallerSignerSignature
		}, "insufficient stake"},
		{"previous_epoch", func(seal *stage2Seal) { seal.epoch-- }, "seal context mismatch"},
		{"extra_byte", func(seal *stage2Seal) { seal.bitmap = []byte{0b111, 0} }, "signer bitmap length"},
		{"unused_bit", func(seal *stage2Seal) { seal.bitmap = []byte{0b1111} }, "unused signer bitmap bits"},
		{"identity_signature", func(seal *stage2Seal) {
			seal.signature = (&bls.G2Affine{}).Bytes()
		}, "invalid compressed G2 signature"},
		{"signature_for_smaller_signer_set", func(seal *stage2Seal) {
			seal.signature = smallerSignerSignature
		}, "signature mismatch"},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := valid
			test.mutate(&changed)
			requireStage2Error(t, roster.verifySeal(m.chainID, first, changed), test.want)
		})
	}
}
