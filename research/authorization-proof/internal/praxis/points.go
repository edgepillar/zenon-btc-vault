package praxis

import (
	"context"
	"io"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
)

type boundedStream struct {
	ctx     context.Context
	dst     io.Writer
	written int64
	limit   int64
}

type pointWriter struct {
	boundedStream
	g1      bw6.G1Affine
	g2      bw6.G2Affine
	mulG1   func(fr.Vector) []bw6.G1Affine
	mulG2   func(fr.Vector) []bw6.G2Affine
	alpha   fr.Element
	bytes   []byte
	scalars fr.Vector
}

func newPointWriter(ctx context.Context, dst io.Writer, limit int64, alpha fr.Element) (*pointWriter, error) {
	_, _, g1, g2 := bw6.Generators()
	mulG1, err := fixedBaseMultiplier[bw6.G1Affine, bw6.G1Jac, *bw6.G1Affine, *bw6.G1Jac](ctx, g1, bw6.BatchJacobianToAffineG1, fixedBaseWindowBits)
	if err != nil {
		return nil, err
	}
	mulG2, err := fixedBaseMultiplier[bw6.G2Affine, bw6.G2Jac, *bw6.G2Affine, *bw6.G2Jac](ctx, g2, batchAffineG2, fixedBaseWindowBits)
	if err != nil {
		return nil, err
	}
	return &pointWriter{boundedStream: boundedStream{ctx: ctx, dst: dst, limit: limit},
		g1: g1, g2: g2, mulG1: mulG1, mulG2: mulG2, alpha: alpha}, nil
}

func (w *boundedStream) write(p []byte) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if int64(len(p)) > w.limit-w.written {
		return ErrCiphertextBudget
	}
	n, err := w.dst.Write(p)
	w.written += int64(n)
	if err != nil {
		return err
	}
	if n != len(p) {
		return io.ErrShortWrite
	}
	return nil
}

func (w *pointWriter) writeG1(scalars []fr.Element) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	for _, point := range w.mulG1(scalars) {
		encoded := point.Bytes()
		w.bytes = append(w.bytes, encoded[:]...)
	}
	return w.flush()
}

func (w *pointWriter) pairedG2(scalars fr.Vector) []bw6.G2Affine {
	w.scalars = w.scalars[:0]
	for i := range scalars {
		var copyScalar fr.Element
		copyScalar.Mul(&scalars[i], &w.alpha)
		w.scalars = append(w.scalars, scalars[i], copyScalar)
	}
	return w.mulG2(w.scalars)
}

func (w *pointWriter) writeG2(scalars []fr.Element) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	for _, point := range w.pairedG2(scalars) {
		encoded := point.Bytes()
		w.bytes = append(w.bytes, encoded[:]...)
	}
	return w.flush()
}

func (w *pointWriter) writeCoordinateBatch(l cipherLayout, left, right fr.Vector) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	first := w.mulG1(left)
	second := w.pairedG2(right)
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
	return w.flush()
}

func (w *pointWriter) flush() error {
	err := w.write(w.bytes)
	w.bytes = w.bytes[:0]
	return err
}
