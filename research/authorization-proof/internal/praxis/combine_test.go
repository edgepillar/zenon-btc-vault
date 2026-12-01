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
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
)

func coordinateFixture(rows int) (cipherLayout, []byte) {
	// The production schema 4 point counts, with a bounded coordinate count.
	l := cipherLayout{streamLayout: streamLayout[fr.Element]{
		curveParameters: Parameters{LeftLegs: 128, RightLegs: 26},
		bits: rows - 1, legs: 78, g1PerCoordinate: 257, g2PerCoordinate: 312,
	}}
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
	decoders := coordinateDecoders{decodeCoordinateG1, decodeCoordinateG2}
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
	got, err := reader.sumCoordinates(t.Context(), packed, l.bits+1, decoders)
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
		if _, err := badReader.sumCoordinates(t.Context(), packed, l.bits+1, decoders); err == nil {
			t.Fatal("a malformed selected point in the final window was accepted")
		}
		if _, _, err := badReader.ReadCoordinate(); err == nil {
			t.Fatal("reading continued after a malformed point")
		}
	}
	short := coordinateReader(bytes.NewReader(encoded[:len(encoded)-1]), l)
	if _, err := short.sumCoordinates(t.Context(), packed, l.bits+1, decoders); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a truncated unselected record must fail the complete scan: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	input := bytes.NewReader(encoded)
	if _, err := coordinateReader(input, l).sumCoordinates(ctx, packed, l.bits+1, decoders); !errors.Is(err, context.Canceled) || input.Len() != len(encoded) {
		t.Fatalf("a canceled scan consumed the ciphertext: %v", err)
	}
}

func checkCoordinateDecoder[P comparable](t *testing.T, name string, encoded []byte, accepted bool,
	reference, coordinate func([]byte, *P) error) {
	t.Helper()
	var original, decoded P
	referenceErr := reference(encoded, &original)
	coordinateErr := coordinate(encoded, &decoded)
	if (referenceErr == nil) != accepted || (coordinateErr == nil) != accepted ||
		(accepted && original != decoded) {
		t.Fatalf("%s: canonical decoder error %v, coordinate decoder error %v", name, referenceErr, coordinateErr)
	}
}

func TestPraxisCoordinateG1(t *testing.T) {
	_, _, generator, _ := bw6.Generators()
	var identity, negative, torsion, mixed bw6.G1Affine
	negative.Neg(&generator)
	torsion.X.SetOne() // (1,0) is an on-curve point of order two.
	mixed.Add(&generator, &torsion)
	check := func(name string, encoded []byte, accepted bool) {
		t.Helper()
		checkCoordinateDecoder(t, name, encoded, accepted, decodeG1, decodeCoordinateG1)
	}
	for _, fixture := range []struct {
		name     string
		point    bw6.G1Affine
		accepted bool
	}{
		{"identity", identity, true},
		{"generator", generator, true},
		{"negative generator", negative, true},
		{"torsion", torsion, false},
		{"generator plus torsion", mixed, false},
	} {
		if !fixture.point.IsOnCurve() {
			t.Fatalf("%s fixture is off the curve", fixture.name)
		}
		encoded := fixture.point.Bytes()
		check(fixture.name, encoded[:], fixture.accepted)
	}
	encoded := generator.Bytes()
	check("short point", encoded[:len(encoded)-1], false)
	check("trailing byte", append(encoded[:], 0), false)
	check("invalid tag", bytes.Repeat([]byte{0xff}, len(encoded)), false)
	raw := generator.RawBytes()
	check("uncompressed point", raw[:], false)
	infinity := identity.Bytes()
	infinity[len(infinity)-1] = 1
	check("noncanonical identity", infinity[:], false)
}

func TestPraxisCoordinateG2(t *testing.T) {
	_, _, _, generator := bw6.Generators()
	var identity, negative, torsion, mixed bw6.G2Affine
	negative.Neg(&generator)
	torsion.Y.SetUint64(2) // (0,2) is an on-curve point of order three.
	mixed.Add(&generator, &torsion)
	for _, fixture := range []struct {
		name     string
		point    bw6.G2Affine
		accepted bool
	}{
		{"identity", identity, true},
		{"generator", generator, true},
		{"negative generator", negative, true},
		{"torsion", torsion, false},
		{"generator plus torsion", mixed, false},
	} {
		if !fixture.point.IsOnCurve() {
			t.Fatalf("%s fixture is off the curve", fixture.name)
		}
		encoded := fixture.point.Bytes()
		checkCoordinateDecoder(t, fixture.name, encoded[:], fixture.accepted, decodeG2, decodeCoordinateG2)
	}
	encoded := generator.Bytes()
	checkCoordinateDecoder(t, "short point", encoded[:len(encoded)-1], false, decodeG2, decodeCoordinateG2)
	checkCoordinateDecoder(t, "trailing byte", append(encoded[:], 0), false, decodeG2, decodeCoordinateG2)
	checkCoordinateDecoder(t, "invalid tag", bytes.Repeat([]byte{0xff}, len(encoded)), false, decodeG2, decodeCoordinateG2)
	raw := generator.RawBytes()
	checkCoordinateDecoder(t, "uncompressed point", raw[:], false, decodeG2, decodeCoordinateG2)
	infinity := identity.Bytes()
	infinity[len(infinity)-1] = 1
	checkCoordinateDecoder(t, "noncanonical identity", infinity[:], false, decodeG2, decodeCoordinateG2)
}

func TestPraxisCoordinateG2Doubling(t *testing.T) {
	_, generator, _, _ := bw6.Generators()
	var identity, projective, torsion bw6.G2Jac
	identity.FromAffine(&bw6.G2Affine{})
	projective.Double(&generator)
	var orderThree bw6.G2Affine
	orderThree.Y.SetUint64(2)
	torsion.FromAffine(&orderThree)
	for index, point := range []bw6.G2Jac{identity, generator, projective, torsion} {
		for _, count := range []int{0, 1, 2, 3, 5, 7, 46} {
			expected, actual := point, point
			for range count {
				expected.DoubleAssign()
			}
			doubleG2Repeated(&actual, count)
			if actual != expected {
				t.Fatalf("fixture %d differs after %d doublings", index, count)
			}
		}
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
			return r.sumCoordinates(ctx, packed, r.layout.bits+1, coordinateDecoders{decodeCoordinateG1, decodeCoordinateG2})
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
			decode := coordinateDecoders{decodeG1, decodeG2}
			return decodePointBatch(len(left)+len(right), coordinateColumnAdder(batch, selected, left, right, decode))
		}},
		{"mixed-groups", func(batch []byte, selected []int, left []bw6.G1Jac, right []bw6.G2Jac) error {
			return accumulateCoordinateWindow(batch, selected, left, right, coordinateDecoders{decodeG1, decodeG2})
		}},
		{"shared-g1-seed", func(batch []byte, selected []int, left []bw6.G1Jac, right []bw6.G2Jac) error {
			return accumulateCoordinateWindow(batch, selected, left, right, coordinateDecoders{decodeCoordinateG1, decodeG2})
		}},
		{"repeated-g2-doubling", func(batch []byte, selected []int, left []bw6.G1Jac, right []bw6.G2Jac) error {
			return accumulateCoordinateWindow(batch, selected, left, right, coordinateDecoders{decodeCoordinateG1, decodeCoordinateG2})
		}},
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
