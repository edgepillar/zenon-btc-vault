package praxis

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

const bn254PayloadLabel = "zenon-btc-vault/praxis/bn254/payload/v1"

// EncryptBN254 writes the framed research ciphertext for a linked BN254
// statement. The caller selects a profile and provides its registration
// digest, output writer and byte ceiling.
func EncryptBN254(ctx context.Context, p BN254Parameters, statement *bqs.LinkedQuadraticSystem, binding [32]byte,
	payload []byte, dst io.Writer, budget int64) (int64, error) {
	if dst == nil || binding == [32]byte{} {
		return 0, errors.New("Praxis requires a ciphertext writer and statement binding")
	}
	layout, err := bn254CipherLayout(p, statement)
	if err != nil {
		return 0, err
	}
	size, err := layout.encodedSize(len(payload), bn254HeaderBytes, bn254.SizeOfG1AffineCompressed, bn254.SizeOfG2AffineCompressed)
	if err != nil {
		return 0, err
	}
	if size > budget {
		return 0, ErrCiphertextBudget
	}
	statementID, err := statement.StatementDigest()
	if err != nil {
		return 0, err
	}
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return 0, err
	}
	matrix, err := newBN254FormMatrix(seed, p.RingDegree, p.MatrixRows)
	if err != nil {
		return 0, err
	}
	coins, err := newBN254Coins(ctx, layout, statement)
	if err != nil {
		return 0, err
	}
	r0, r, err := sampleCurveCentered[fr.Element, *fr.Element](ctx, layout.bits, layout.SearchRange)
	if err != nil {
		return 0, err
	}
	writer, err := newBN254PointWriter(ctx, dst, size, coins.alpha)
	if err != nil {
		return 0, err
	}
	extension := layout.ExtensionConstant.Bytes()
	digest := layout.layoutDigest(statementID, "zenon-btc-vault/praxis/bn254/layout/v1", extension[:])
	if err := writeBN254Payload(writer, coins, binding, digest, seed, payload); err != nil {
		return writer.written, err
	}
	if err := writeCurveCoordinates(ctx, layout, statement.EvaluateUnpaddedFactors, matrix, coins, r0, r,
		func(left, right []fr.Element) error { return writer.writeCoordinateBatch(layout, left, right) }); err != nil {
		return writer.written, err
	}
	if err := writeCurveBases[fr.Element, *fr.Element](layout, coins, writer.writeG1, writer.writeG2); err != nil {
		return writer.written, err
	}
	if writer.written != size {
		return writer.written, errors.New("BN254 ciphertext size differs from its layout")
	}
	return writer.written, nil
}

func writeBN254Payload(w *bn254PointWriter, c curveCoins[fr.Element], binding, digest, seed [32]byte, payload []byte) error {
	pairing, err := bn254.Pair([]bn254.G1Affine{w.g1}, []bn254.G2Affine{w.g2})
	if err != nil {
		return err
	}
	var key, alphaKey bn254.GT
	key.Exp(pairing, c.kappa.BigInt(new(big.Int)))
	var alphaKappa fr.Element
	alphaKappa.Mul(&c.kappa, &c.alpha)
	alphaKey.Exp(pairing, alphaKappa.BigInt(new(big.Int)))
	encodedKey := key.Bytes()
	aead, err := payloadCipherFromBytes(bn254PayloadLabel, encodedKey[:])
	if err != nil {
		return err
	}
	alphaEncoded := alphaKey.Bytes()
	return writeEncryptedPayload(&w.boundedStream, bn254StreamMagic, aead, alphaEncoded[:], binding, digest, seed, payload)
}
