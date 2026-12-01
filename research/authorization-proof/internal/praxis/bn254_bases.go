package praxis

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

type bn254PointWriter struct {
	boundedStream
	g1      bn254.G1Affine
	g2      bn254.G2Affine
	mulG1   func([]fr.Element) []bn254.G1Affine
	mulG2   func([]fr.Element) []bn254.G2Affine
	alpha   fr.Element
	bytes   []byte
	scalars []fr.Element
}

func newBN254PointWriter(ctx context.Context, dst io.Writer, limit int64, alpha fr.Element) (*bn254PointWriter, error) {
	_, _, g1, g2 := bn254.Generators()
	mulG1, err := bn254FixedBaseMultiplier[bn254.G1Affine, bn254.G1Jac, *bn254.G1Affine, *bn254.G1Jac](ctx, g1, bn254.BatchJacobianToAffineG1)
	if err != nil {
		return nil, err
	}
	mulG2, err := bn254FixedBaseMultiplier[bn254.G2Affine, bn254.G2Jac, *bn254.G2Affine, *bn254.G2Jac](ctx, g2, batchBN254AffineG2)
	if err != nil {
		return nil, err
	}
	return &bn254PointWriter{boundedStream: boundedStream{ctx: ctx, dst: dst, limit: limit},
		g1: g1, g2: g2, mulG1: mulG1, mulG2: mulG2, alpha: alpha}, nil
}

func (w *bn254PointWriter) writeG1(scalars []fr.Element) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	w.bytes = w.bytes[:0]
	for _, point := range w.mulG1(scalars) {
		encoded := point.Bytes()
		w.bytes = append(w.bytes, encoded[:]...)
	}
	return w.write(w.bytes)
}

func (w *bn254PointWriter) writeG2(scalars []fr.Element) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	w.bytes = w.bytes[:0]
	for _, point := range w.pairedG2(scalars) {
		encoded := point.Bytes()
		w.bytes = append(w.bytes, encoded[:]...)
	}
	return w.write(w.bytes)
}

func (w *bn254PointWriter) pairedG2(scalars []fr.Element) []bn254.G2Affine {
	w.scalars = w.scalars[:0]
	for i := range scalars {
		var copyScalar fr.Element
		copyScalar.Mul(&scalars[i], &w.alpha)
		w.scalars = append(w.scalars, scalars[i], copyScalar)
	}
	return w.mulG2(w.scalars)
}

func (w *bn254PointWriter) writeCoordinateBatch(l streamLayout[fr.Element], left, right []fr.Element) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	first := w.mulG1(left)
	second := w.pairedG2(right)
	w.bytes = w.bytes[:0]
	for i := range len(first) / l.g1PerCoordinate {
		for _, point := range first[i*l.g1PerCoordinate : (i+1)*l.g1PerCoordinate] {
			encoded := point.Bytes()
			w.bytes = append(w.bytes, encoded[:]...)
		}
		for _, point := range second[i*l.g2PerCoordinate : (i+1)*l.g2PerCoordinate] {
			encoded := point.Bytes()
			w.bytes = append(w.bytes, encoded[:]...)
		}
	}
	return w.write(w.bytes)
}

func newBN254Coins(ctx context.Context, layout streamLayout[fr.Element], statement *bqs.LinkedQuadraticSystem) (curveCoins[fr.Element], error) {
	return newCurveCoins[fr.Element, *fr.Element](ctx, layout, func(point fr.Element) (publicDomain[fr.Element], error) {
		domain, err := statement.EvaluateUnpaddedDomain(point)
		return publicDomain[fr.Element](domain), err
	}, bqs.ErrInterpolationPoint)
}

// MeasureBN254Auxiliary generates the compressed quotient, remainder and
// cancellation bases and hashes their bytes as they are written. It measures
// the auxiliary section only and does not save or publish the sampled coins.
func MeasureBN254Auxiliary(ctx context.Context, p BN254Parameters, statement *bqs.LinkedQuadraticSystem,
	budget int64) (int64, [32]byte, error) {
	layout, err := bn254CipherLayout(p, statement)
	if err != nil {
		return 0, [32]byte{}, err
	}
	g1, g2 := layout.auxiliaryPointCounts()
	size := g1*bn254.SizeOfG1AffineCompressed + g2*bn254.SizeOfG2AffineCompressed
	if size > budget {
		return 0, [32]byte{}, ErrCiphertextBudget
	}
	coins, err := newBN254Coins(ctx, layout, statement)
	if err != nil {
		return 0, [32]byte{}, err
	}
	h := sha256.New()
	writer, err := newBN254PointWriter(ctx, h, size, coins.alpha)
	if err != nil {
		return 0, [32]byte{}, err
	}
	if err := writeCurveBases[fr.Element, *fr.Element](layout, coins, writer.writeG1, writer.writeG2); err != nil {
		return writer.written, [32]byte{}, err
	}
	if writer.written != size {
		return writer.written, [32]byte{}, errors.New("BN254 auxiliary stream size differs from its layout")
	}
	return writer.written, [32]byte(h.Sum(nil)), nil
}
