package praxis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math/big"
	"reflect"
	"testing"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
)

func coordinateFixture(rows int) (cipherLayout, []byte) {
	// The production schema 4 point counts, with a bounded coordinate count.
	l := cipherLayout{Parameters: Parameters{LeftLegs: 128, RightLegs: 26},
		bits: rows - 1, legs: 78, g1PerCoordinate: 257, g2PerCoordinate: 312}
	_, _, g1, g2 := bw6.Generators()
	var left [11][bw6.SizeOfG1AffineCompressed]byte
	var right [13][bw6.SizeOfG2AffineCompressed]byte
	for i := range left {
		var point bw6.G1Affine
		left[i] = point.ScalarMultiplication(&g1, big.NewInt(int64(i-5))).Bytes()
	}
	for i := range right {
		var point bw6.G2Affine
		right[i] = point.ScalarMultiplication(&g2, big.NewInt(int64(i-6))).Bytes()
	}
	encoded := make([]byte, 0, rows*coordinateRecordSize(l))
	for row := range rows {
		for col := range l.g1PerCoordinate {
			encoded = append(encoded, left[(row+col)%len(left)][:]...)
		}
		for col := range l.g2PerCoordinate {
			encoded = append(encoded, right[(3*row+col)%len(right)][:]...)
		}
	}
	return l, encoded
}

func coordinateRecordSize(l cipherLayout) int {
	return l.g1PerCoordinate*bw6.SizeOfG1AffineCompressed + l.g2PerCoordinate*bw6.SizeOfG2AffineCompressed
}

func coordinateReader(src io.Reader, l cipherLayout) *CiphertextReader {
	return &CiphertextReader{src: src, layout: l, record: make([]byte, coordinateRecordSize(l)),
		left: make([]bw6.G1Affine, l.g1PerCoordinate), right: make([]bw6.G2Affine, l.g2PerCoordinate)}
}

// Check the same selection with the one-record traversal and canonical decoder.
func sumOneRecordAtATime(ctx context.Context, r *CiphertextReader, packed []byte) (witnessSums, error) {
	l := r.layout
	left, right := make([]bw6.G1Jac, l.g1PerCoordinate), make([]bw6.G2Jac, l.g2PerCoordinate)
	for i := 0; i <= l.bits; i++ {
		if err := ctx.Err(); err != nil {
			return witnessSums{}, err
		}
		if i > 0 && packed[(i-1)/8]&(1<<((i-1)%8)) == 0 {
			if _, err := io.CopyN(io.Discard, r.src, int64(len(r.record))); err != nil {
				return witnessSums{}, err
			}
			r.coordinates++
			continue
		}
		g1, g2, err := r.ReadCoordinate()
		if err != nil {
			return witnessSums{}, err
		}
		for col := range g1 {
			left[col].AddMixed(&g1[col])
		}
		for col := range g2 {
			right[col].AddMixed(&g2[col])
		}
	}
	return l.coordinateSums(left, right), nil
}

func TestPraxisCoordinateWindows(t *testing.T) {
	l, encoded := coordinateFixture(43)
	// The middle window is entirely skipped. The first and partial final
	// windows each contain selected and unselected records.
	packed := []byte{1, 1, 2, 0, 0, 1}
	want, err := sumOneRecordAtATime(t.Context(), coordinateReader(bytes.NewReader(encoded), l), packed)
	if err != nil {
		t.Fatal(err)
	}
	src := bytes.NewReader(append(bytes.Clone(encoded), 0xaa))
	hash := sha256.New()
	reader := coordinateReader(io.TeeReader(src, hash), l)
	got, err := reader.sumCoordinates(t.Context(), packed, l.bits+1)
	if err != nil || !reflect.DeepEqual(want, got) {
		t.Fatalf("windowed sums differ from the one-record traversal: %v", err)
	}
	sum := sha256.Sum256(encoded)
	boundary, err := src.ReadByte()
	if err != nil || boundary != 0xaa || !bytes.Equal(hash.Sum(nil), sum[:]) || reader.coordinates != l.bits+1 {
		t.Fatal("the windowed scan changed the coordinate section boundary or digest")
	}

	lastSelected := 41 * coordinateRecordSize(l)
	for _, offset := range []int{lastSelected, lastSelected + l.g1PerCoordinate*bw6.SizeOfG1AffineCompressed} {
		bad := bytes.Clone(encoded)
		for i := range bw6.SizeOfG1AffineCompressed {
			bad[offset+i] = 0xff
		}
		badReader := coordinateReader(bytes.NewReader(bad), l)
		if _, err := badReader.sumCoordinates(t.Context(), packed, l.bits+1); err == nil {
			t.Fatal("a malformed selected point in the final window was accepted")
		}
		if _, _, err := badReader.ReadCoordinate(); err == nil {
			t.Fatal("reading continued after a malformed point")
		}
	}
	short := coordinateReader(bytes.NewReader(encoded[:len(encoded)-1]), l)
	if _, err := short.sumCoordinates(t.Context(), packed, l.bits+1); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a truncated unselected record must fail the complete scan: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	input := bytes.NewReader(encoded)
	if _, err := coordinateReader(input, l).sumCoordinates(ctx, packed, l.bits+1); !errors.Is(err, context.Canceled) || input.Len() != len(encoded) {
		t.Fatalf("a canceled scan consumed the ciphertext: %v", err)
	}
}

func BenchmarkPraxisCoordinateSums(b *testing.B) {
	l, encoded := coordinateFixture(65)
	packed := bytes.Repeat([]byte{0x55}, l.bits/8)
	for _, variant := range []struct {
		name string
		sum  func(context.Context, *CiphertextReader, []byte) (witnessSums, error)
	}{
		{"per-record", sumOneRecordAtATime},
		{"windowed", func(ctx context.Context, r *CiphertextReader, packed []byte) (witnessSums, error) {
			return r.sumCoordinates(ctx, packed, r.layout.bits+1)
		}},
	} {
		b.Run(variant.name, func(b *testing.B) {
			b.SetBytes(int64(len(encoded)))
			b.ReportAllocs()
			for b.Loop() {
				src := io.TeeReader(bytes.NewReader(encoded), sha256.New())
				if _, err := variant.sum(b.Context(), coordinateReader(src, l), packed); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkPraxisCoordinateColumns(b *testing.B) {
	l, _ := coordinateFixture(1)
	recordBytes := coordinateRecordSize(l)
	records := coordinateWindowBytes / recordBytes
	batch := make([]byte, 0, records*recordBytes)
	selected := make([]int, 0, (records+1)/2)
	_, _, g1, g2 := bw6.Generators()
	p, q := g1, g2
	for record := range records {
		if record%2 == 0 {
			selected = append(selected, len(batch))
		}
		for range l.g1PerCoordinate {
			encoded := p.Bytes()
			batch = append(batch, encoded[:]...)
			p.Add(&p, &g1)
		}
		for range l.g2PerCoordinate {
			encoded := q.Bytes()
			batch = append(batch, encoded[:]...)
			q.Add(&q, &g2)
		}
	}

	for _, variant := range []struct {
		name string
		add  func([]byte, []int, []bw6.G1Jac, []bw6.G2Jac) error
	}{
		{"contiguous", func(batch []byte, selected []int, left []bw6.G1Jac, right []bw6.G2Jac) error {
			return decodePointBatch(len(left)+len(right), coordinateColumnAdder(batch, selected, left, right))
		}},
		{"mixed-groups", accumulateCoordinateWindow},
	} {
		b.Run(variant.name, func(b *testing.B) {
			left := make([]bw6.G1Jac, l.g1PerCoordinate)
			right := make([]bw6.G2Jac, l.g2PerCoordinate)
			for b.Loop() {
				clear(left)
				clear(right)
				if err := variant.add(batch, selected, left, right); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(selected)*(len(left)+len(right))), "points/op")
		})
	}
}
