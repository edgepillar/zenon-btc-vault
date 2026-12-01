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
	writer, err := newPointWriter(ctx, dst, size, coins.alpha)
	if err != nil {
		return 0, err
	}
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
	return payloadCipherFromBytes("zenon-btc-vault/praxis/bw6-761/payload/v1", raw[:])
}

func payloadCipherFromBytes(label string, raw []byte) (cipher.AEAD, error) {
	hash := sha256.New()
	hash.Write([]byte(label))
	hash.Write(raw)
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
	alphaEncoded := alphaKey.Bytes()
	return writeEncryptedPayload(&w.boundedStream, streamMagic, aead, alphaEncoded[:], binding, digest, seed, payload)
}

func writeEncryptedPayload(w *boundedStream, magic string, aead cipher.AEAD, alphaEncoded []byte,
	binding, digest, seed [32]byte, payload []byte) error {
	var nonce [nonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	header := make([]byte, 0, len(magic)+3*sha256.Size+len(alphaEncoded)+nonceBytes+4)
	header = append(header, magic...)
	header = append(header, binding[:]...)
	header = append(header, digest[:]...)
	header = append(header, seed[:]...)
	header = append(header, alphaEncoded...)
	header = append(header, nonce[:]...)
	header = binary.BigEndian.AppendUint32(header, uint32(len(payload)+payloadTag))
	if err := w.write(header); err != nil {
		return err
	}
	return w.write(aead.Seal(nil, nonce[:], payload, header))
}

type formCoordinate[E any] struct {
	index  int
	values [3]E
}

func writeCoordinates(w *pointWriter, l cipherLayout, statement *bqs.WideLinkedSystem, matrix *FormMatrix,
	c encryptionCoins, r0 fr.Element, r []uint64) error {
	return writeCurveCoordinates(w.ctx, l.streamLayout, statement.EvaluateUnpaddedFactors, matrix, c, r0, r,
		func(left, right []fr.Element) error { return w.writeCoordinateBatch(l, left, right) })
}

func writeCurveCoordinates[E any, P encryptionScalar[E]](ctx context.Context, l streamLayout[E],
	factors func(E, func(int, E, E) error) error, matrix *curveFormMatrix[E, P], c curveCoins[E],
	r0 E, r []uint64, write func([]E, []E) error) error {
	formPoints := tieEvaluationPoints[E, P](c.omega, c.upsilon)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	columns := make(chan formCoordinate[E], 128)
	done := make(chan error, 1)
	go func() {
		err := matrix.EvaluateColumns(l.bits, formPoints, func(i int, values [3]E) error {
			select {
			case columns <- formCoordinate[E]{i, values}:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		done <- err
		close(columns)
	}()
	const batchCoordinates = 16
	left := make([]E, 0, batchCoordinates*l.g1PerCoordinate)
	right := make([]E, 0, batchCoordinates*l.g2PerCoordinate/2)
	seen := 0
	factorErr := factors(c.tau, func(i int, a, b E) error {
		var column formCoordinate[E]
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
			P(&randomizer).SetUint64(r[i-1])
		}
		y, err := randomCurveScalar[E, P](false)
		if err != nil {
			return err
		}
		left, right = curveCoordinateScalars[E, P](l, c, left, right, a, b, y, randomizer, column.values)
		seen++
		if seen%batchCoordinates == 0 {
			if err := write(left, right); err != nil {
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
		return write(left, right)
	}
	return nil
}

func coordinateScalars(l cipherLayout, c encryptionCoins, left, right fr.Vector,
	a, b, y, randomizer fr.Element, forms [3]fr.Element) (fr.Vector, fr.Vector) {
	return curveCoordinateScalars[fr.Element, *fr.Element](l.streamLayout, c, left, right, a, b, y, randomizer, forms)
}

func curveCoordinateScalars[E any, P encryptionScalar[E]](l streamLayout[E], c curveCoins[E], left, right []E,
	a, b, y, randomizer E, forms [3]E) ([]E, []E) {
	var transformedA, term E
	P(&transformedA).Mul(&c.omega22, &a)
	P(&transformedA).Add(&transformedA, P(&term).Mul(&c.omega12, &y))
	for i := range c.left {
		var f0, f1 E
		left = append(left, *P(&f0).Mul(&c.left[i], &y), *P(&f1).Mul(&c.left[i], &transformedA))
	}
	left = append(left, *P(&term).Mul(&c.zetaCancel, &y))

	var positiveU, negativeU, positiveV E
	P(&positiveU).Mul(&c.eta[0], &forms[1])
	P(&positiveU).Add(&positiveU, P(&term).Mul(&c.eta[1], &forms[2]))
	P(&negativeU).Mul(&c.eta[1], &forms[0])
	P(&negativeU).Add(&negativeU, P(&term).Mul(&c.eta[2], &forms[1]))
	P(&positiveV).Mul(&c.eta[2], &forms[2])
	P(&positiveV).Sub(&positiveV, P(&term).Mul(&c.eta[0], &forms[0]))
	var rPlusA, bMinusY E
	P(&rPlusA).Add(&randomizer, &a)
	P(&bMinusY).Sub(&b, &y)
	for i, leg := range c.right {
		var mask, h0, h1 E
		if i/l.RightLegs == 2 {
			P(&mask).Mul(&leg.upsilonPower, &positiveV)
		} else {
			P(&mask).Mul(&leg.upsilonPower, &positiveU)
			P(&mask).Sub(&mask, P(&term).Mul(&leg.rotatedPower, &negativeU))
		}
		P(&h1).Mul(&leg.scale, &bMinusY)
		P(&h0).Mul(&leg.scale, &rPlusA)
		P(&h0).Add(&h0, &mask)
		P(&h0).Sub(&h0, P(&term).Mul(&c.omegaRatio, &h1))
		P(&h1).Mul(&h1, &c.inverseOmega22)
		right = append(right, h0, h1)
	}
	return left, right
}
