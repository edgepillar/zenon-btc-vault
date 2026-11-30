package praxis

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/big"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

var ErrCiphertextBudget = errors.New("Praxis ciphertext exceeds the supplied byte budget")

// CiphertextSize computes the stream size before sampling coins or writing bytes.
func CiphertextSize(p Parameters, statement *bqs.WideLinkedSystem, payloadBytes int) (int64, error) {
	layout, err := newCipherLayout(p, statement)
	if err != nil {
		return 0, err
	}
	return layout.ciphertextSize(payloadBytes)
}

// Encrypt streams the Praxis Figure 9 elements and an authenticated
// payload. The binding is the digest selected by the caller's registration.
// A successful return covers the complete stream.
func Encrypt(ctx context.Context, p Parameters, statement *bqs.WideLinkedSystem, binding [32]byte,
	payload []byte, dst io.Writer, budget int64) (int64, error) {
	if dst == nil || binding == [32]byte{} {
		return 0, errors.New("Praxis requires a ciphertext writer and statement binding")
	}
	layout, err := newCipherLayout(p, statement)
	if err != nil {
		return 0, err
	}
	size, err := layout.ciphertextSize(len(payload))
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
	matrix, err := NewFormMatrix(seed, p.RingDegree, p.MatrixRows)
	if err != nil {
		return 0, err
	}
	coins, err := newEncryptionCoins(ctx, layout, statement)
	if err != nil {
		return 0, err
	}
	r0, r, err := sampleCentered(ctx, layout.bits, p.SearchRange)
	if err != nil {
		return 0, err
	}
	_, _, g1, g2 := bw6.Generators()
	mulG1, err := fixedBaseMultiplier[bw6.G1Affine, bw6.G1Jac, *bw6.G1Affine, *bw6.G1Jac](ctx, g1, bw6.BatchJacobianToAffineG1, fixedBaseWindowBits)
	if err != nil {
		return 0, err
	}
	mulG2, err := fixedBaseMultiplier[bw6.G2Affine, bw6.G2Jac, *bw6.G2Affine, *bw6.G2Jac](ctx, g2, batchAffineG2, fixedBaseWindowBits)
	if err != nil {
		return 0, err
	}
	writer := &pointWriter{ctx: ctx, dst: dst, g1: g1, g2: g2, mulG1: mulG1, mulG2: mulG2, alpha: coins.alpha, limit: size}
	if err := writePayload(writer, coins, binding, layout.digest(statementID), seed, payload); err != nil {
		return writer.written, err
	}
	if err := writeCoordinates(writer, layout, statement, matrix, coins, r0, r); err != nil {
		return writer.written, err
	}
	if err := writeBases(writer, layout, coins); err != nil {
		return writer.written, err
	}
	if writer.written != size {
		return writer.written, errors.New("Praxis ciphertext size differs from its layout")
	}
	return writer.written, nil
}

func payloadCipher(secret bw6.GT) (cipher.AEAD, error) {
	raw := secret.Bytes()
	hash := sha256.New()
	hash.Write([]byte("zenon-btc-vault/praxis/bw6-761/payload/v1"))
	hash.Write(raw[:])
	block, err := aes.NewCipher(hash.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func writePayload(w *pointWriter, c encryptionCoins, binding, digest, seed [32]byte, payload []byte) error {
	pairing, err := bw6.Pair([]bw6.G1Affine{w.g1}, []bw6.G2Affine{w.g2})
	if err != nil {
		return err
	}
	var key, alphaKey bw6.GT
	key.Exp(pairing, c.kappa.BigInt(new(big.Int)))
	var alphaKappa fr.Element
	alphaKappa.Mul(&c.kappa, &c.alpha)
	alphaKey.Exp(pairing, alphaKappa.BigInt(new(big.Int)))
	aead, err := payloadCipher(key)
	if err != nil {
		return err
	}
	var nonce [nonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	alphaEncoded := alphaKey.Bytes()
	header := make([]byte, 0, headerBytes)
	header = append(header, streamMagic...)
	header = append(header, binding[:]...)
	header = append(header, digest[:]...)
	header = append(header, seed[:]...)
	header = append(header, alphaEncoded[:]...)
	header = append(header, nonce[:]...)
	header = binary.BigEndian.AppendUint32(header, uint32(len(payload)+payloadTag))
	if err := w.write(header); err != nil {
		return err
	}
	return w.write(aead.Seal(nil, nonce[:], payload, header))
}

type formCoordinate struct {
	index  int
	values [3]fr.Element
}

func writeCoordinates(w *pointWriter, l cipherLayout, statement *bqs.WideLinkedSystem, matrix *FormMatrix,
	c encryptionCoins, r0 fr.Element, r []uint64) error {
	formPoints, err := TieEvaluationPoints(l.ExtensionConstant, l.forms, c.upsilon)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(w.ctx)
	defer cancel()
	columns := make(chan formCoordinate, 128)
	done := make(chan error, 1)
	go func() {
		err := matrix.EvaluateColumns(l.bits, formPoints, func(i int, values [3]fr.Element) error {
			select {
			case columns <- formCoordinate{i, values}:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		done <- err
		close(columns)
	}()
	const batchCoordinates = 16
	left := make(fr.Vector, 0, batchCoordinates*l.g1PerCoordinate)
	right := make(fr.Vector, 0, batchCoordinates*l.g2PerCoordinate/2)
	seen := 0
	factorErr := statement.EvaluateUnpaddedFactors(c.tau, func(i int, a, b fr.Element) error {
		var column formCoordinate
		select {
		case candidate, ok := <-columns:
			if !ok {
				return errors.New("Praxis form stream ended before the QAP stream")
			}
			column = candidate
		case <-ctx.Done():
			return ctx.Err()
		}
		if i != seen || column.index != i || i > len(r) {
			return errors.New("Praxis form and QAP coordinate order differs")
		}
		randomizer := r0
		if i > 0 {
			randomizer.SetUint64(r[i-1])
		}
		y, err := randomField(false)
		if err != nil {
			return err
		}
		left, right = coordinateScalars(l, c, left, right, a, b, y, randomizer, column.values)
		seen++
		if seen%batchCoordinates == 0 {
			if err := w.writeCoordinateBatch(l, left, right); err != nil {
				return err
			}
			left, right = left[:0], right[:0]
		}
		return nil
	})
	if factorErr != nil {
		cancel()
		<-done
		return factorErr
	}
	if seen != l.bits+1 {
		cancel()
		<-done
		return errors.New("Praxis coordinate stream has the wrong length")
	}
	if err := <-done; err != nil {
		return err
	}
	if len(left) > 0 {
		return w.writeCoordinateBatch(l, left, right)
	}
	return nil
}

func coordinateScalars(l cipherLayout, c encryptionCoins, left, right fr.Vector,
	a, b, y, randomizer fr.Element, forms [3]fr.Element) (fr.Vector, fr.Vector) {
	var transformedA, term fr.Element
	transformedA.Mul(&c.omega22, &a).Add(&transformedA, term.Mul(&c.omega12, &y))
	for i := range c.left {
		var f0, f1 fr.Element
		left = append(left, *f0.Mul(&c.left[i], &y), *f1.Mul(&c.left[i], &transformedA))
	}
	left = append(left, *term.Mul(&c.zetaCancel, &y))

	var positiveU, negativeU, positiveV fr.Element
	positiveU.Mul(&c.eta[0], &forms[1]).Add(&positiveU, term.Mul(&c.eta[1], &forms[2]))
	negativeU.Mul(&c.eta[1], &forms[0]).Add(&negativeU, term.Mul(&c.eta[2], &forms[1]))
	positiveV.Mul(&c.eta[2], &forms[2]).Sub(&positiveV, term.Mul(&c.eta[0], &forms[0]))
	var rPlusA, bMinusY fr.Element
	rPlusA.Add(&randomizer, &a)
	bMinusY.Sub(&b, &y)
	for i, leg := range c.right {
		var mask, h0, h1 fr.Element
		if i/l.RightLegs == 2 {
			mask.Mul(&leg.upsilonPower, &positiveV)
		} else {
			mask.Mul(&leg.upsilonPower, &positiveU).Sub(&mask, term.Mul(&leg.rotatedPower, &negativeU))
		}
		h1.Mul(&leg.scale, &bMinusY)
		h0.Mul(&leg.scale, &rPlusA).Add(&h0, &mask).Sub(&h0, term.Mul(&c.omegaRatio, &h1))
		h1.Mul(&h1, &c.inverseOmega22)
		right = append(right, h0, h1)
	}
	return left, right
}
