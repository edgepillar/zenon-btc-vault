//go:build praxis_measurement

package praxis

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math/bits"
	"reflect"
	"time"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

type CoordinateOpeningMeasurement struct {
	PrefixBytes, PlannedBytes                         int64
	PrefixSHA256                                      [sha256.Size]byte
	SelectedPrefix, SelectedFull                      int
	Encode, WindowedRead, GnarkG2Read, PerRecordCheck time.Duration
}

var errCoordinateSampleComplete = errors.New("finished the bounded Praxis coordinate sample")

type coordinateSampleWriter struct {
	bytes.Buffer
	limit int
}

func (w *coordinateSampleWriter) Write(data []byte) (int, error) {
	n, err := w.Buffer.Write(data[:min(len(data), w.limit-w.Len())])
	if err != nil {
		return n, err
	}
	if n < len(data) {
		return n, errCoordinateSampleComplete
	}
	return n, nil
}

// MeasureCoordinateOpening checks a bounded prefix from the full statement's
// encoder with the same witness selection and point decoder as opening.
func MeasureCoordinateOpening(ctx context.Context, p Parameters, statement *bqs.WideLinkedSystem,
	binding [32]byte, packed, payload []byte, records int) (CoordinateOpeningMeasurement, error) {
	var result CoordinateOpeningMeasurement
	layout, err := newCipherLayout(p, statement)
	if err != nil {
		return result, err
	}
	if records < 1 || records > 1024 || records > layout.bits+1 {
		return result, errors.New("invalid Praxis coordinate sample count")
	}
	planned, err := layout.ciphertextSize(len(payload))
	if err != nil {
		return result, err
	}
	recordBytes := int64(layout.g1PerCoordinate)*bw6.SizeOfG1AffineCompressed +
		int64(layout.g2PerCoordinate)*bw6.SizeOfG2AffineCompressed
	prefixBytes := int64(headerBytes+len(payload)+payloadTag) + int64(records)*recordBytes
	if prefixBytes > 64<<20 || prefixBytes >= planned {
		return result, ErrCiphertextBudget
	}
	if err := statement.CheckRows(packed); err != nil {
		return result, err
	}
	encoded := coordinateSampleWriter{limit: int(prefixBytes)}
	encoded.Grow(encoded.limit)
	started := time.Now()
	written, err := Encrypt(ctx, p, statement, binding, payload, &encoded, planned)
	result.Encode = time.Since(started)
	if err != nil && !errors.Is(err, errCoordinateSampleComplete) {
		return result, err
	}
	if err == nil || written != prefixBytes || encoded.Len() != int(prefixBytes) {
		return result, errors.New("the full-statement encoder did not finish the expected Praxis sample")
	}
	result.PrefixBytes, result.PlannedBytes = prefixBytes, planned
	result.PrefixSHA256 = sha256.Sum256(encoded.Bytes())
	result.SelectedFull = 1
	for _, b := range packed {
		result.SelectedFull += bits.OnesCount8(b)
	}

	input := bytes.NewReader(encoded.Bytes())
	var windowedSums [2]witnessSums
	for i, variant := range []struct {
		decode  coordinateDecoders
		elapsed *time.Duration
	}{
		{coordinateDecoders{decodeCoordinateG1, decodeG2}, &result.GnarkG2Read},
		{coordinateDecoders{decodeCoordinateG1, decodeCoordinateG2}, &result.WindowedRead},
	} {
		input.Reset(encoded.Bytes())
		digest := sha256.New()
		reader, err := OpenCiphertext(p, statement, binding, len(payload), io.TeeReader(input, digest), planned)
		if err != nil {
			return result, err
		}
		reader.src = bufio.NewReaderSize(reader.src, 128<<10)
		started = time.Now()
		windowedSums[i], err = reader.sumCoordinates(ctx, packed, records, variant.decode)
		*variant.elapsed = time.Since(started)
		if err != nil {
			return result, err
		}
		if input.Len() != 0 || reader.coordinates != records || [sha256.Size]byte(digest.Sum(nil)) != result.PrefixSHA256 {
			return result, errors.New("the Praxis coordinate scan differs from its encoded prefix")
		}
	}

	input.Reset(encoded.Bytes())
	reference, err := OpenCiphertext(p, statement, binding, len(payload), input, planned)
	if err != nil {
		return result, err
	}
	started = time.Now()
	expected, selected, err := measurePerRecordSums(ctx, reference, packed, records)
	result.PerRecordCheck = time.Since(started)
	if err != nil {
		return result, err
	}
	if input.Len() != 0 || !reflect.DeepEqual(expected, windowedSums[0]) || !reflect.DeepEqual(expected, windowedSums[1]) {
		return result, errors.New("the Praxis coordinate sums differ from the per-record check")
	}
	result.SelectedPrefix = selected
	return result, nil
}

func measurePerRecordSums(ctx context.Context, reader *CiphertextReader, packed []byte, records int) (witnessSums, int, error) {
	layout := reader.layout
	left := make([]bw6.G1Jac, layout.g1PerCoordinate)
	right := make([]bw6.G2Jac, layout.g2PerCoordinate)
	selected := 0
	for i := range records {
		if err := ctx.Err(); err != nil {
			return witnessSums{}, 0, err
		}
		g1, g2, err := reader.ReadCoordinate()
		if err != nil {
			return witnessSums{}, 0, err
		}
		if i == 0 || packed[(i-1)/8]&(1<<((i-1)%8)) != 0 {
			selected++
			for j := range left {
				left[j].AddMixed(&g1[j])
			}
			for j := range right {
				right[j].AddMixed(&g2[j])
			}
		}
	}
	return layout.coordinateSums(left, right), selected, nil
}
