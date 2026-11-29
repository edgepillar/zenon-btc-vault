package praxis

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

// CiphertextReader opens a statement-bound stream and reads one coordinate
// record at a time. The point slices are reused on each read.
type CiphertextReader struct {
	src         io.Reader
	layout      cipherLayout
	header      [headerBytes]byte
	seed        [32]byte
	alphaKey    bw6.GT
	payload     []byte
	left        []bw6.G1Affine
	right       []bw6.G2Affine
	coordinates int
	err         error
}

func OpenCiphertext(p Parameters, statement *bqs.WideLinkedSystem, binding [32]byte,
	payloadBytes int, src io.Reader, budget int64) (*CiphertextReader, error) {
	if src == nil || binding == [32]byte{} {
		return nil, errors.New("Praxis requires a ciphertext reader and statement binding")
	}
	layout, err := newCipherLayout(p, statement)
	if err != nil {
		return nil, err
	}
	size, err := layout.ciphertextSize(payloadBytes)
	if err != nil {
		return nil, err
	}
	if size > budget {
		return nil, ErrCiphertextBudget
	}
	reader := &CiphertextReader{src: src, layout: layout}
	if _, err := io.ReadFull(reader.src, reader.header[:]); err != nil {
		return nil, err
	}
	offset := len(streamMagic)
	if string(reader.header[:offset]) != streamMagic ||
		!bytes.Equal(reader.header[offset:offset+32], binding[:]) ||
		binary.BigEndian.Uint32(reader.header[headerBytes-4:]) != uint32(payloadBytes+payloadTag) {
		return nil, errors.New("Praxis ciphertext does not match the selected statement and layout")
	}
	statementID, err := statement.StatementDigest()
	if err != nil {
		return nil, err
	}
	digest := layout.digest(statementID)
	if !bytes.Equal(reader.header[offset+32:offset+64], digest[:]) {
		return nil, errors.New("Praxis ciphertext equations or parameters differ from the selected statement")
	}
	copy(reader.seed[:], reader.header[offset+64:offset+96])
	encodedKey := reader.header[offset+96 : offset+96+gtBytes]
	if err := reader.alphaKey.SetBytes(encodedKey); err != nil {
		return nil, err
	}
	canonicalKey := reader.alphaKey.Bytes()
	if !bytes.Equal(canonicalKey[:], encodedKey) || reader.alphaKey.IsZero() ||
		reader.alphaKey.IsOne() || !reader.alphaKey.IsInSubGroup() {
		return nil, errors.New("invalid Praxis target-group key")
	}
	reader.payload = make([]byte, payloadBytes+payloadTag)
	if _, err := io.ReadFull(reader.src, reader.payload); err != nil {
		return nil, err
	}
	reader.left = make([]bw6.G1Affine, layout.g1PerCoordinate)
	reader.right = make([]bw6.G2Affine, layout.g2PerCoordinate)
	return reader, nil
}

// ReadCoordinate returns a coordinate's G1 points and the interleaved
// ordinary and alpha G2 points. It returns EOF after the coordinate section.
func (r *CiphertextReader) ReadCoordinate() ([]bw6.G1Affine, []bw6.G2Affine, error) {
	if r.err != nil {
		return nil, nil, r.err
	}
	if r.coordinates == r.layout.bits+1 {
		return nil, nil, io.EOF
	}
	for i := range r.left {
		if err := readG1(r.src, &r.left[i]); err != nil {
			r.err = err
			return nil, nil, err
		}
	}
	for i := range r.right {
		if err := readG2(r.src, &r.right[i]); err != nil {
			r.err = err
			return nil, nil, err
		}
	}
	r.coordinates++
	return r.left, r.right, nil
}

func readG1(src io.Reader, point *bw6.G1Affine) error {
	var encoded [bw6.SizeOfG1AffineCompressed]byte
	if _, err := io.ReadFull(src, encoded[:]); err != nil {
		return err
	}
	n, err := point.SetBytes(encoded[:])
	if err != nil {
		return err
	}
	if n != len(encoded) || point.Bytes() != encoded {
		return errors.New("noncanonical Praxis G1 point")
	}
	return nil
}

func readG2(src io.Reader, point *bw6.G2Affine) error {
	var encoded [bw6.SizeOfG2AffineCompressed]byte
	if _, err := io.ReadFull(src, encoded[:]); err != nil {
		return err
	}
	n, err := point.SetBytes(encoded[:])
	if err != nil {
		return err
	}
	if n != len(encoded) || point.Bytes() != encoded {
		return errors.New("noncanonical Praxis G2 point")
	}
	return nil
}
