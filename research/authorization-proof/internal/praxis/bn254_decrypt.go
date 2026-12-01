package praxis

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

var bn254PairingOps = curvePairingOps[fr.Element, bn254.G1Affine, bn254.G2Affine, bn254.G1Jac, bn254.G2Jac, bn254.GT]{
	g1: curvePointOps[fr.Element, bn254.G1Affine, bn254.G1Jac]{bn254.SizeOfG1AffineCompressed, decodeBN254G1,
		(*bn254.G1Jac).AddMixed, (*bn254.G1Affine).FromJacobian, (*bn254.G1Affine).MultiExp},
	g2: curvePointOps[fr.Element, bn254.G2Affine, bn254.G2Jac]{bn254.SizeOfG2AffineCompressed, decodeBN254G2,
		(*bn254.G2Jac).AddMixed, (*bn254.G2Affine).FromJacobian, (*bn254.G2Affine).MultiExp},
	g1Infinity: (*bn254.G1Affine).IsInfinity, g2Infinity: (*bn254.G2Affine).IsInfinity,
	negate: (*bn254.G1Affine).Neg, pair: bn254.Pair, identity: (*bn254.GT).SetOne,
}

type bn254CiphertextHeader struct {
	raw      [bn254HeaderBytes]byte
	seed     [32]byte
	alphaKey bn254.GT
}

// CheckBN254CiphertextHeader checks the bound header and reads the complete
// sealed payload prefix without requiring the proof or reading coordinates.
func CheckBN254CiphertextHeader(p BN254Parameters, statement *bqs.LinkedQuadraticSystem, binding [32]byte,
	payloadBytes int, src io.Reader, budget int64) error {
	if src == nil || binding == [32]byte{} {
		return errors.New("Praxis requires a ciphertext reader and statement binding")
	}
	layout, err := bn254CipherLayout(p, statement)
	if err != nil {
		return err
	}
	size, err := layout.encodedSize(payloadBytes, bn254HeaderBytes, bn254.SizeOfG1AffineCompressed, bn254.SizeOfG2AffineCompressed)
	if err != nil {
		return err
	}
	if size > budget {
		return ErrCiphertextBudget
	}
	if _, err := readBN254CiphertextHeader(layout, statement, binding, payloadBytes, src); err != nil {
		return err
	}
	_, err = io.CopyN(io.Discard, src, int64(payloadBytes)+payloadTag)
	return err
}

func readBN254CiphertextHeader(layout streamLayout[fr.Element], statement *bqs.LinkedQuadraticSystem, binding [32]byte,
	payloadBytes int, src io.Reader) (bn254CiphertextHeader, error) {
	var header bn254CiphertextHeader
	if _, err := io.ReadFull(src, header.raw[:]); err != nil {
		return header, err
	}
	statementID, err := statement.StatementDigest()
	if err != nil {
		return header, err
	}
	extension := layout.ExtensionConstant.Bytes()
	digest := layout.layoutDigest(statementID, "zenon-btc-vault/praxis/bn254/layout/v1", extension[:])
	const offset = len(bn254StreamMagic)
	if string(header.raw[:offset]) != bn254StreamMagic || !bytes.Equal(header.raw[offset:offset+32], binding[:]) ||
		!bytes.Equal(header.raw[offset+32:offset+64], digest[:]) ||
		binary.BigEndian.Uint32(header.raw[bn254HeaderBytes-4:]) != uint32(payloadBytes+payloadTag) {
		return header, errors.New("BN254 ciphertext does not match the selected statement and layout")
	}
	copy(header.seed[:], header.raw[offset+64:offset+96])
	alphaEncoded := header.raw[offset+96 : bn254HeaderBytes-nonceBytes-4]
	if err := header.alphaKey.SetBytes(alphaEncoded); err != nil {
		return header, err
	}
	canonical := header.alphaKey.Bytes()
	if !bytes.Equal(canonical[:], alphaEncoded) || header.alphaKey.IsZero() ||
		header.alphaKey.IsOne() || !header.alphaKey.IsInSubGroup() {
		return header, errors.New("invalid BN254 target-group key")
	}
	return header, nil
}

// DecryptBN254Pinned checks the witness and full stream digest before the
// bounded signed search, then authenticates the payload against the header.
func DecryptBN254Pinned(ctx context.Context, p BN254Parameters, statement *bqs.LinkedQuadraticSystem, binding [32]byte,
	packed []byte, payloadBytes int, src io.Reader, budget int64, search SearchBudget, ciphertextSHA [32]byte) ([]byte, error) {
	if src == nil || binding == [32]byte{} || ciphertextSHA == [32]byte{} {
		return nil, errors.New("Praxis requires a ciphertext reader, registration and stream digest")
	}
	if search.BabySteps <= 0 || search.GiantSteps <= 0 {
		return nil, ErrSearchBudget
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	layout, err := bn254CipherLayout(p, statement)
	if err != nil {
		return nil, err
	}
	size, err := layout.encodedSize(payloadBytes, bn254HeaderBytes, bn254.SizeOfG1AffineCompressed, bn254.SizeOfG2AffineCompressed)
	if err != nil {
		return nil, err
	}
	if size > budget {
		return nil, ErrCiphertextBudget
	}
	if err := statement.CheckRows(packed); err != nil {
		return nil, err
	}
	hasher := sha256.New()
	// Read at most the complete stream and one byte to detect trailing data.
	reader := bufio.NewReaderSize(io.TeeReader(io.LimitReader(src, size+1), hasher), 128<<10)
	header, err := readBN254CiphertextHeader(layout, statement, binding, payloadBytes, reader)
	if err != nil {
		return nil, err
	}
	payload := make([]byte, payloadBytes+payloadTag)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err
	}
	matrix, err := newBN254FormMatrix(header.seed, p.RingDegree, p.MatrixRows)
	if err != nil {
		return nil, err
	}
	form, err := matrix.WitnessForm(packed, layout.bits)
	if err != nil {
		return nil, err
	}
	weights, err := buildBN254Weights(form, p.ExtensionConstant, p.LeftLegs)
	if err != nil {
		return nil, err
	}
	weight := weights.U[0]
	if weight.IsZero() {
		return nil, errors.New("Praxis witness has zero key weight")
	}
	qap, err := statement.BuildUnpaddedOpeningQAP(packed, 1<<28)
	if err != nil {
		return nil, err
	}
	sums, err := sumBN254Coordinates(ctx, reader, layout, packed)
	if err != nil {
		return nil, err
	}
	combined, err := combineCurveBases(ctx, reader, layout, sums,
		openingPolynomials[fr.Element]{qap.Coefficients, qap.Remainder, qap.OtherQuotientCoefficient}, weights, bn254PairingOps)
	if err != nil {
		return nil, err
	}
	if [32]byte(hasher.Sum(nil)) != ciphertextSHA {
		return nil, ErrCiphertextDigest
	}
	center, bound := searchCenter(packed, layout.bits, layout.SearchRange)
	var term, target bn254.GT
	negativeWeight := weight.BigInt(new(big.Int))
	term.Exp(header.alphaKey, negativeWeight.Neg(negativeWeight))
	target.Mul(&combined.lambda[1], &term)
	term.Exp(combined.psi[1], new(big.Int).Neg(center))
	target.Mul(&target, &term)
	delta, err := searchBN254Signed(ctx, combined.psi[1], target, bound, search)
	if err != nil {
		return nil, err
	}
	delta.Add(delta, center)
	var key bn254.GT
	term.Exp(combined.psi[0], delta.Neg(delta))
	key.Mul(&combined.lambda[0], &term)
	var inverseWeight fr.Element
	inverseWeight.Inverse(&weight)
	key.Exp(key, inverseWeight.BigInt(new(big.Int)))
	encodedKey := key.Bytes()
	aead, err := payloadCipherFromBytes(bn254PayloadLabel, encodedKey[:])
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, header.raw[bn254HeaderBytes-nonceBytes-4:bn254HeaderBytes-4], payload, header.raw[:])
}

func sumBN254Coordinates(ctx context.Context, src io.Reader, l streamLayout[fr.Element], packed []byte) (coordinateTotals[bn254.G1Affine, bn254.G2Affine], error) {
	var empty coordinateTotals[bn254.G1Affine, bn254.G2Affine]
	g1, g2 := bn254PairingOps.g1, bn254PairingOps.g2
	left, right := make([]bn254.G1Jac, l.g1PerCoordinate), make([]bn254.G2Jac, l.g2PerCoordinate)
	recordBytes := len(left)*g1.width + len(right)*g2.width
	window := min(l.bits+1, max(1, coordinateWindowBytes/recordBytes))
	batch := make([]byte, window*recordBytes)
	selected := make([]int, 0, window)
	for start := 0; start <= l.bits; start += window {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		count := min(l.bits+1-start, window)
		if _, err := io.ReadFull(src, batch[:count*recordBytes]); err != nil {
			return empty, err
		}
		selected = selected[:0]
		for i := range count {
			coordinate := start + i
			if coordinate == 0 || packed[(coordinate-1)/8]&(1<<((coordinate-1)%8)) != 0 {
				selected = append(selected, i*recordBytes)
			}
		}
		if len(selected) > 0 {
			if err := accumulateCurveWindow(batch, selected, left, right, g1, g2); err != nil {
				return empty, err
			}
		}
	}
	return curveCoordinateTotals(l, left, right, g1, g2), nil
}

func decodeBN254G1(encoded []byte, point *bn254.G1Affine) error {
	n, err := point.SetBytes(encoded)
	if err != nil {
		return err
	}
	canonical := point.Bytes()
	if n != len(encoded) || !bytes.Equal(canonical[:], encoded) {
		return errors.New("noncanonical Praxis BN254 G1 point")
	}
	return nil
}

func decodeBN254G2(encoded []byte, point *bn254.G2Affine) error {
	n, err := point.SetBytes(encoded)
	if err != nil {
		return err
	}
	canonical := point.Bytes()
	if n != len(encoded) || !bytes.Equal(canonical[:], encoded) {
		return errors.New("noncanonical Praxis BN254 G2 point")
	}
	return nil
}
