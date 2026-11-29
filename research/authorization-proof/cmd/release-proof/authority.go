package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"fmt"

	nativeMiMC "github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
	"github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark-crypto/signature"
	nativeEdDSA "github.com/consensys/gnark-crypto/signature/eddsa"
	"github.com/consensys/gnark/frontend"
	gadgetEdwards "github.com/consensys/gnark/std/algebra/native/twistededwards"
	gadgetMiMC "github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/math/uints"
	"github.com/consensys/gnark/std/signature/eddsa"
)

const (
	rosterSize = 3
	quorumSize = 2
)

type authorityRoster struct {
	signers [rosterSize]signature.Signer
	keys    [rosterSize]eddsa.PublicKey
	digest  digest
}

// The deterministic keys are public test data. The verifier fixes the roster
// at setup so that the witness cannot supply its own checkpoint authorities.
func testAuthorityRoster() (authorityRoster, error) {
	var r authorityRoster
	hash := sha3.New256()
	hash.Write([]byte("zenon-btc-vault/test-roster\x00\x01"))
	hash.Write([]byte{quorumSize, rosterSize})
	for i := range r.signers {
		seed := sha256.Sum256([]byte(fmt.Sprintf("zenon-btc-vault/public-test-authority-%d", i)))
		signer, err := nativeEdDSA.New(twistededwards.BN254, bytes.NewReader(seed[:]))
		if err != nil {
			return r, err
		}
		key := signer.Public().Bytes()
		r.signers[i] = signer
		r.keys[i].Assign(twistededwards.BN254, key)
		hash.Write(key)
	}
	copy(r.digest[:], hash.Sum(nil))
	return r, nil
}

func (r authorityRoster) sign(c checkpoint, selected [quorumSize]int) ([quorumSize]eddsa.Signature, error) {
	// Match the circuit's two big-endian 128-bit inputs to MiMC.
	h := checkpointMessage(c)
	var input [64]byte
	copy(input[16:32], h[:16])
	copy(input[48:], h[16:])
	fieldHash := nativeMiMC.NewMiMC()
	if _, err := fieldHash.Write(input[:]); err != nil {
		return [quorumSize]eddsa.Signature{}, err
	}
	message := fieldHash.Sum(nil)
	var signatures [quorumSize]eddsa.Signature
	for i, index := range selected {
		raw, err := r.signers[index].Sign(message, nativeMiMC.NewMiMC())
		if err != nil {
			return signatures, err
		}
		signatures[i].Assign(twistededwards.BN254, raw)
	}
	return signatures, nil
}

func assertCheckpoint(s smtCircuit, height, blockHash, root []uints.U8, roster [rosterSize]eddsa.PublicKey,
	indices [quorumSize]frontend.Variable, signatures [quorumSize]eddsa.Signature) ([]uints.U8, error) {
	constant := uints.NewU8Array
	hash := s.sum(constant([]byte(checkpointDomain)), constant(sourceContext[:8]), constant(fixedHex(sourceGenesis)),
		height, blockHash, root)
	curve, err := gadgetEdwards.NewEdCurve(s.api, twistededwards.BN254)
	if err != nil {
		return nil, err
	}
	h, err := gadgetMiMC.NewMiMC(s.api)
	if err != nil {
		return nil, err
	}
	halves := s.limbs(hash)
	h.Write(halves[:]...)
	message := h.Sum()
	h.Reset()
	s.api.AssertIsDifferent(indices[0], indices[1])
	for i, index := range indices {
		var selected, x, y frontend.Variable = 0, 0, 0
		for j, key := range roster {
			match := s.api.IsZero(s.api.Sub(index, j))
			selected = s.api.Add(selected, match)
			x = s.api.Add(x, s.api.Mul(match, key.A.X))
			y = s.api.Add(y, s.api.Mul(match, key.A.Y))
		}
		s.api.AssertIsEqual(selected, 1)
		pk := eddsa.PublicKey{A: gadgetEdwards.Point{X: x, Y: y}}
		if err := eddsa.Verify(curve, signatures[i], message, pk, &h); err != nil {
			return nil, err
		}
		h.Reset()
	}
	return hash, nil
}
