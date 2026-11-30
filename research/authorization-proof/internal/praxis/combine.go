package praxis

import (
	"context"
	"errors"
	"io"

	"github.com/consensys/gnark-crypto/ecc"
	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

type combinedCiphertext struct {
	lambda, psi [2]bw6.GT
}

type pairings struct {
	g1 []bw6.G1Affine
	g2 []bw6.G2Affine
}

func (p *pairings) add(a bw6.G1Affine, b bw6.G2Affine) {
	if !a.IsInfinity() && !b.IsInfinity() {
		p.g1 = append(p.g1, a)
		p.g2 = append(p.g2, b)
	}
}

func (p *pairings) sub(a bw6.G1Affine, b bw6.G2Affine) {
	p.add(*a.Neg(&a), b)
}

func (p *pairings) evaluate() (bw6.GT, error) {
	if len(p.g1) == 0 {
		var identity bw6.GT
		return *identity.SetOne(), nil
	}
	return bw6.Pair(p.g1, p.g2)
}

type witnessSums struct {
	left   [2][]bw6.G1Affine
	right  [2][][2]bw6.G2Affine
	cancel bw6.G1Affine
}

const coordinateWindowBytes = 1 << 20

type coordinateDecoders struct {
	g1 func([]byte, *bw6.G1Affine) error
	g2 func([]byte, *bw6.G2Affine) error
}

// end is the exclusive coordinate index in the authenticated layout.
func (r *CiphertextReader) sumCoordinates(ctx context.Context, packed []byte, end int, decode coordinateDecoders) (witnessSums, error) {
	if r.err != nil {
		return witnessSums{}, r.err
	}
	l := r.layout
	if end < r.coordinates || end > l.bits+1 {
		return witnessSums{}, errors.New("invalid Praxis coordinate range")
	}
	left := make([]bw6.G1Jac, l.g1PerCoordinate)
	right := make([]bw6.G2Jac, l.g2PerCoordinate)
	recordBytes := len(r.record)
	window := min(end-r.coordinates, max(1, coordinateWindowBytes/recordBytes))
	batch := make([]byte, window*recordBytes)
	selected := make([]int, 0, window)
	for r.coordinates < end {
		if err := ctx.Err(); err != nil {
			return witnessSums{}, err
		}
		count := min(window, end-r.coordinates)
		if _, err := io.ReadFull(r.src, batch[:count*recordBytes]); err != nil {
			r.err = err
			return witnessSums{}, err
		}
		selected = selected[:0]
		for i := range count {
			coordinate := r.coordinates + i
			if coordinate == 0 || packed[(coordinate-1)/8]&(1<<((coordinate-1)%8)) != 0 {
				selected = append(selected, i*recordBytes)
			}
		}
		if len(selected) > 0 {
			if err := accumulateCoordinateWindow(batch, selected, left, right, decode); err != nil {
				r.err = err
				return witnessSums{}, err
			}
		}
		r.coordinates += count
	}
	return l.coordinateSums(left, right), nil
}

func (l cipherLayout) coordinateSums(left []bw6.G1Jac, right []bw6.G2Jac) witnessSums {
	var sums witnessSums
	sums.cancel.FromJacobian(&left[len(left)-1])
	for i := range 2 {
		sums.left[i] = make([]bw6.G1Affine, l.LeftLegs)
		for j := range sums.left[i] {
			sums.left[i][j].FromJacobian(&left[2*j+i])
		}
		sums.right[i] = make([][2]bw6.G2Affine, l.legs)
		for leg := range sums.right[i] {
			for j := range 2 {
				sums.right[i][leg][j].FromJacobian(&right[4*leg+2*j+i])
			}
		}
	}
	return sums
}

func accumulateCoordinateWindow(batch []byte, selected []int, left []bw6.G1Jac, right []bw6.G2Jac, decode coordinateDecoders) error {
	addColumn := coordinateColumnAdder(batch, selected, left, right, decode)
	leftColumns := len(left)
	columns := leftColumns + len(right)
	// Give each worker a proportional mix of the two point groups. Each column
	// remains owned by a single worker and is accumulated in stream order.
	return decodePointBatch(columns, func(i int) error {
		leftBefore := i * leftColumns / columns
		leftAfter := (i + 1) * leftColumns / columns
		if leftBefore < leftAfter {
			return addColumn(leftBefore)
		}
		return addColumn(leftColumns + i - leftBefore)
	})
}

func coordinateColumnAdder(batch []byte, selected []int, left []bw6.G1Jac, right []bw6.G2Jac, decode coordinateDecoders) func(int) error {
	firstG2 := len(left) * bw6.SizeOfG1AffineCompressed
	return func(column int) error {
		if column < len(left) {
			size := bw6.SizeOfG1AffineCompressed
			var point bw6.G1Affine
			for _, base := range selected {
				at := base + column*size
				if err := decode.g1(batch[at:at+size], &point); err != nil {
					return err
				}
				left[column].AddMixed(&point)
			}
			return nil
		}
		column -= len(left)
		size := bw6.SizeOfG2AffineCompressed
		var point bw6.G2Affine
		for _, base := range selected {
			at := base + firstG2 + column*size
			if err := decode.g2(batch[at:at+size], &point); err != nil {
				return err
			}
			right[column].AddMixed(&point)
		}
		return nil
	}
}

type polynomialSum struct {
	point       bw6.G1Jac
	coefficient func(int) fr.Element
}

// sumPowers reads one window of consecutive bases at a time and adds
// their contributions to every requested polynomial chunk.
func (r *CiphertextReader) sumPowers(ctx context.Context, width, omitStride int, sums []polynomialSum) error {
	const window = 4096
	points, exponents := make([]bw6.G1Affine, window), make([]int, 0, window)
	encoded := make([]byte, window*bw6.SizeOfG1AffineCompressed)
	scalars := make(fr.Vector, window)
	for k := 0; k < width; {
		if err := ctx.Err(); err != nil {
			return err
		}
		exponents = exponents[:0]
		for ; k < width && len(exponents) < window; k++ {
			if omitStride > 0 && k%omitStride == 0 {
				continue
			}
			exponents = append(exponents, k)
		}
		count := len(exponents)
		if count == 0 {
			continue
		}
		if _, err := io.ReadFull(r.src, encoded[:count*bw6.SizeOfG1AffineCompressed]); err != nil {
			return err
		}
		if err := decodePointBatch(count, func(i int) error {
			at := i * bw6.SizeOfG1AffineCompressed
			return decodeG1(encoded[at:at+bw6.SizeOfG1AffineCompressed], &points[i])
		}); err != nil {
			return err
		}
		for i := range sums {
			for j, k := range exponents {
				scalars[j] = sums[i].coefficient(k)
			}
			var contribution bw6.G1Affine
			if _, err := contribution.MultiExp(points[:count], scalars[:count], ecc.MultiExpConfig{}); err != nil {
				return err
			}
			sums[i].point.AddMixed(&contribution)
		}
	}
	return nil
}

func (r *CiphertextReader) sumPairedBases(ctx context.Context, scalars fr.Vector) ([2]bw6.G2Affine, error) {
	const window = 4096
	points := [2][]bw6.G2Affine{
		make([]bw6.G2Affine, min(window, len(scalars))),
		make([]bw6.G2Affine, min(window, len(scalars))),
	}
	encoded := make([]byte, 2*len(points[0])*bw6.SizeOfG2AffineCompressed)
	var sums [2]bw6.G2Jac
	for start := 0; start < len(scalars); start += window {
		if err := ctx.Err(); err != nil {
			return [2]bw6.G2Affine{}, err
		}
		count := min(window, len(scalars)-start)
		if _, err := io.ReadFull(r.src, encoded[:2*count*bw6.SizeOfG2AffineCompressed]); err != nil {
			return [2]bw6.G2Affine{}, err
		}
		if err := decodePointBatch(2*count, func(i int) error {
			at := i * bw6.SizeOfG2AffineCompressed
			return decodeG2(encoded[at:at+bw6.SizeOfG2AffineCompressed], &points[i%2][i/2])
		}); err != nil {
			return [2]bw6.G2Affine{}, err
		}
		for i := range 2 {
			var contribution bw6.G2Affine
			if _, err := contribution.MultiExp(points[i][:count], scalars[start:start+count], ecc.MultiExpConfig{}); err != nil {
				return [2]bw6.G2Affine{}, err
			}
			sums[i].AddMixed(&contribution)
		}
	}
	var result [2]bw6.G2Affine
	for i := range result {
		result[i].FromJacobian(&sums[i])
	}
	return result, nil
}

func (r *CiphertextReader) combine(ctx context.Context, packed []byte, qap bqs.WideKeyQAP, weights Weights) (combinedCiphertext, error) {
	sums, err := r.sumCoordinates(ctx, packed, r.layout.bits+1, coordinateDecoders{decodeCoordinateG1, decodeCoordinateG2})
	if err != nil {
		return combinedCiphertext{}, err
	}
	return r.combineBases(ctx, sums, qap, weights)
}

func (r *CiphertextReader) combineBases(ctx context.Context, sums witnessSums, qap bqs.WideKeyQAP, weights Weights) (combinedCiphertext, error) {
	l := r.layout
	quotients := make([]polynomialSum, 2*l.QuotientChunks)
	for j := range l.QuotientChunks {
		offset := j * l.quotientWidth
		quotients[2*j].coefficient = func(k int) fr.Element {
			if at := offset + k; at < len(qap.Coefficients) {
				return qap.Coefficients[at]
			}
			return fr.Element{}
		}
		quotients[2*j+1].coefficient = func(k int) fr.Element { return qap.OtherQuotientCoefficient(offset + k) }
	}
	if err := r.sumPowers(ctx, l.quotientWidth, 0, quotients); err != nil {
		return combinedCiphertext{}, err
	}
	remainders := make([]polynomialSum, l.RemainderChunks)
	for j := range remainders {
		offset := j * l.remainderWidth
		remainders[j].coefficient = func(k int) fr.Element { return qap.Remainder[offset+k] }
	}
	if err := r.sumPowers(ctx, l.remainderWidth, l.coset, remainders); err != nil {
		return combinedCiphertext{}, err
	}
	var lambda, psi [2]pairings
	cells := make(fr.Vector, l.cells)
	for leg := range l.legs {
		exponent := l.legExponent(leg)
		weight := weights.U
		if leg/l.RightLegs == 2 {
			weight = weights.V
		}
		column := cells[leg*l.LeftLegs : (leg+1)*l.LeftLegs]
		for i := range column {
			column[i] = weight[exponent+2*i]
		}
		var f [2]bw6.G1Affine
		for i := range f {
			if _, err := f[i].MultiExp(sums.left[i], column, ecc.MultiExpConfig{}); err != nil {
				return combinedCiphertext{}, err
			}
		}
		for i := range 2 {
			lambda[i].add(f[0], sums.right[i][leg][0])
			lambda[i].add(f[1], sums.right[i][leg][1])
			var searchBase bw6.G2Affine
			if err := readG2(r.src, &searchBase); err != nil {
				return combinedCiphertext{}, err
			}
			psi[i].add(f[0], searchBase)
		}
	}
	for j := range l.QuotientChunks {
		basesByCopy := [2]fr.Vector{cells[:1], cells[1:]}
		for copyIndex, scalars := range basesByCopy {
			base, err := r.sumPairedBases(ctx, scalars)
			if err != nil {
				return combinedCiphertext{}, err
			}
			var power bw6.G1Affine
			power.FromJacobian(&quotients[2*j+copyIndex].point)
			for sector := range base {
				lambda[sector].sub(power, base[sector])
			}
		}
	}
	for j := range remainders {
		base, err := r.sumPairedBases(ctx, cells)
		if err != nil {
			return combinedCiphertext{}, err
		}
		var power bw6.G1Affine
		power.FromJacobian(&remainders[j].point)
		for sector := range base {
			lambda[sector].sub(power, base[sector])
		}
	}
	var cancel [2]bw6.G2Jac
	for _, coefficients := range []fr.Vector{weights.Ties[0], weights.Ties[1], weights.Ties[2], weights.CrossPlus[0],
		weights.CrossPlus[1], weights.CrossPlus[2], weights.CrossMinus[0], weights.CrossMinus[1]} {
		base, err := r.sumPairedBases(ctx, coefficients)
		if err != nil {
			return combinedCiphertext{}, err
		}
		for i := range base {
			cancel[i].AddMixed(&base[i])
		}
	}
	var extra [1]byte
	if n, err := io.ReadFull(r.src, extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		return combinedCiphertext{}, errors.New("unexpected data after the Praxis ciphertext")
	}
	var result combinedCiphertext
	for i := range 2 {
		var base bw6.G2Affine
		base.FromJacobian(&cancel[i])
		lambda[i].sub(sums.cancel, base)
		var err error
		result.lambda[i], err = lambda[i].evaluate()
		if err != nil {
			return combinedCiphertext{}, err
		}
		result.psi[i], err = psi[i].evaluate()
		if err != nil {
			return combinedCiphertext{}, err
		}
	}
	return result, nil
}
