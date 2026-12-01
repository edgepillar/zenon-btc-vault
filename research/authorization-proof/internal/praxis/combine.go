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

type combinedCiphertext = combinedSectors[bw6.GT]

type combinedSectors[T any] struct {
	lambda, psi [2]T
}

type pairingTerms[A, B any] struct {
	g1 []A
	g2 []B
}

type curvePointOps[E, A, J any] struct {
	width int
	decode func([]byte, *A) error
	add func(*J, *A) *J
	affine func(*A, *J) *A
	msm func(*A, []A, []E, ecc.MultiExpConfig) (*A, error)
}

type curvePairingOps[E, A, B, JA, JB, T any] struct {
	g1 curvePointOps[E, A, JA]
	g2 curvePointOps[E, B, JB]
	g1Infinity func(*A) bool
	g2Infinity func(*B) bool
	negate func(*A, *A) *A
	pair func([]A, []B) (T, error)
	identity func(*T) *T
}

func (c curvePairingOps[E, A, B, JA, JB, T]) appendPair(p *pairingTerms[A, B], a A, b B) {
	if !c.g1Infinity(&a) && !c.g2Infinity(&b) {
		p.g1 = append(p.g1, a)
		p.g2 = append(p.g2, b)
	}
}

func (c curvePairingOps[E, A, B, JA, JB, T]) subtractPair(p *pairingTerms[A, B], a A, b B) {
	c.appendPair(p, *c.negate(&a, &a), b)
}

func (c curvePairingOps[E, A, B, JA, JB, T]) evaluate(p pairingTerms[A, B]) (T, error) {
	if len(p.g1) == 0 {
		var identity T
		return *c.identity(&identity), nil
	}
	return c.pair(p.g1, p.g2)
}

var bw6PairingOps = curvePairingOps[fr.Element, bw6.G1Affine, bw6.G2Affine, bw6.G1Jac, bw6.G2Jac, bw6.GT]{
	g1: curvePointOps[fr.Element, bw6.G1Affine, bw6.G1Jac]{bw6.SizeOfG1AffineCompressed, decodeG1,
		(*bw6.G1Jac).AddMixed, (*bw6.G1Affine).FromJacobian, (*bw6.G1Affine).MultiExp},
	g2: curvePointOps[fr.Element, bw6.G2Affine, bw6.G2Jac]{bw6.SizeOfG2AffineCompressed, decodeG2,
		(*bw6.G2Jac).AddMixed, (*bw6.G2Affine).FromJacobian, (*bw6.G2Affine).MultiExp},
	g1Infinity: (*bw6.G1Affine).IsInfinity, g2Infinity: (*bw6.G2Affine).IsInfinity,
	negate: (*bw6.G1Affine).Neg, pair: bw6.Pair, identity: (*bw6.GT).SetOne,
}

type witnessSums = coordinateTotals[bw6.G1Affine, bw6.G2Affine]

type coordinateTotals[A, B any] struct {
	left   [2][]A
	right  [2][][2]B
	cancel A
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
	return curveCoordinateTotals(l.streamLayout, left, right, bw6PairingOps.g1, bw6PairingOps.g2)
}

func curveCoordinateTotals[E, A, B, JA, JB any](l streamLayout[E], left []JA, right []JB,
	g1 curvePointOps[E, A, JA], g2 curvePointOps[E, B, JB]) (sums coordinateTotals[A, B]) {
	g1.affine(&sums.cancel, &left[len(left)-1])
	for i := range 2 {
		sums.left[i] = make([]A, l.LeftLegs)
		for j := range sums.left[i] {
			g1.affine(&sums.left[i][j], &left[2*j+i])
		}
		sums.right[i] = make([][2]B, l.legs)
		for leg := range sums.right[i] {
			for j := range 2 {
				g2.affine(&sums.right[i][leg][j], &right[4*leg+2*j+i])
			}
		}
	}
	return sums
}

func accumulateCoordinateWindow(batch []byte, selected []int, left []bw6.G1Jac, right []bw6.G2Jac, decode coordinateDecoders) error {
	g1, g2 := bw6PairingOps.g1, bw6PairingOps.g2
	g1.decode, g2.decode = decode.g1, decode.g2
	return accumulateCurveWindow(batch, selected, left, right, g1, g2)
}

func accumulateCurveWindow[E, A, B, JA, JB any](batch []byte, selected []int, left []JA, right []JB,
	g1 curvePointOps[E, A, JA], g2 curvePointOps[E, B, JB]) error {
	addColumn := curveColumnAdder(batch, selected, left, right, g1, g2)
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
	g1, g2 := bw6PairingOps.g1, bw6PairingOps.g2
	g1.decode, g2.decode = decode.g1, decode.g2
	return curveColumnAdder(batch, selected, left, right, g1, g2)
}

func curveColumnAdder[E, A, B, JA, JB any](batch []byte, selected []int, left []JA, right []JB,
	g1 curvePointOps[E, A, JA], g2 curvePointOps[E, B, JB]) func(int) error {
	firstG2 := len(left) * g1.width
	return func(column int) error {
		if column < len(left) {
			var point A
			for _, base := range selected {
				at := base + column*g1.width
				if err := g1.decode(batch[at:at+g1.width], &point); err != nil {
					return err
				}
				g1.add(&left[column], &point)
			}
			return nil
		}
		column -= len(left)
		var point B
		for _, base := range selected {
			at := base + firstG2 + column*g2.width
			if err := g2.decode(batch[at:at+g2.width], &point); err != nil {
				return err
			}
			g2.add(&right[column], &point)
		}
		return nil
	}
}

type polynomialSum[E, J any] struct {
	point       J
	coefficient func(int) E
}

// sumPowers reads one window of consecutive bases at a time and adds
// their contributions to every requested polynomial chunk.
func sumPowers[E, A, J any](ctx context.Context, src io.Reader, width, omitStride int,
	sums []polynomialSum[E, J], ops curvePointOps[E, A, J]) error {
	const window = 4096
	points, exponents := make([]A, window), make([]int, 0, window)
	encoded := make([]byte, window*ops.width)
	scalars := make([]E, window)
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
		if _, err := io.ReadFull(src, encoded[:count*ops.width]); err != nil {
			return err
		}
		if err := decodePointBatch(count, func(i int) error {
			at := i * ops.width
			return ops.decode(encoded[at:at+ops.width], &points[i])
		}); err != nil {
			return err
		}
		for i := range sums {
			for j, k := range exponents {
				scalars[j] = sums[i].coefficient(k)
			}
			var contribution A
			if _, err := ops.msm(&contribution, points[:count], scalars[:count], ecc.MultiExpConfig{}); err != nil {
				return err
			}
			ops.add(&sums[i].point, &contribution)
		}
	}
	return nil
}

func sumPairedBases[E, B, J any](ctx context.Context, src io.Reader, scalars []E, ops curvePointOps[E, B, J]) ([2]B, error) {
	const window = 4096
	points := [2][]B{
		make([]B, min(window, len(scalars))),
		make([]B, min(window, len(scalars))),
	}
	encoded := make([]byte, 2*len(points[0])*ops.width)
	var sums [2]J
	for start := 0; start < len(scalars); start += window {
		if err := ctx.Err(); err != nil {
			return [2]B{}, err
		}
		count := min(window, len(scalars)-start)
		if _, err := io.ReadFull(src, encoded[:2*count*ops.width]); err != nil {
			return [2]B{}, err
		}
		if err := decodePointBatch(2*count, func(i int) error {
			at := i * ops.width
			return ops.decode(encoded[at:at+ops.width], &points[i%2][i/2])
		}); err != nil {
			return [2]B{}, err
		}
		for i := range 2 {
			var contribution B
			if _, err := ops.msm(&contribution, points[i][:count], scalars[start:start+count], ecc.MultiExpConfig{}); err != nil {
				return [2]B{}, err
			}
			ops.add(&sums[i], &contribution)
		}
	}
	var result [2]B
	for i := range result {
		ops.affine(&result[i], &sums[i])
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
	return combineCurveBases(ctx, r.src, r.layout.streamLayout, sums,
		openingPolynomials[fr.Element]{qap.Coefficients, qap.Remainder, qap.OtherQuotientCoefficient}, weights, bw6PairingOps)
}

type openingPolynomials[E any] struct {
	key, remainder []E
	other func(int) E
}

func combineCurveBases[E, A, B, JA, JB, T any](ctx context.Context, src io.Reader, l streamLayout[E],
	sums coordinateTotals[A, B], qap openingPolynomials[E], weights curveWeights[E],
	curve curvePairingOps[E, A, B, JA, JB, T]) (combinedSectors[T], error) {
	quotients := make([]polynomialSum[E, JA], 2*l.QuotientChunks)
	for j := range l.QuotientChunks {
		offset := j * l.quotientWidth
		quotients[2*j].coefficient = func(k int) E {
			if at := offset + k; at < len(qap.key) {
				return qap.key[at]
			}
			var zero E
			return zero
		}
		quotients[2*j+1].coefficient = func(k int) E { return qap.other(offset + k) }
	}
	if err := sumPowers(ctx, src, l.quotientWidth, 0, quotients, curve.g1); err != nil {
		return combinedSectors[T]{}, err
	}
	remainders := make([]polynomialSum[E, JA], l.RemainderChunks)
	for j := range remainders {
		offset := j * l.remainderWidth
		remainders[j].coefficient = func(k int) E { return qap.remainder[offset+k] }
	}
	if err := sumPowers(ctx, src, l.remainderWidth, l.coset, remainders, curve.g1); err != nil {
		return combinedSectors[T]{}, err
	}
	var lambda, psi [2]pairingTerms[A, B]
	cells := make([]E, l.cells)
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
		var f [2]A
		for i := range f {
			if _, err := curve.g1.msm(&f[i], sums.left[i], column, ecc.MultiExpConfig{}); err != nil {
				return combinedSectors[T]{}, err
			}
		}
		for i := range 2 {
			curve.appendPair(&lambda[i], f[0], sums.right[i][leg][0])
			curve.appendPair(&lambda[i], f[1], sums.right[i][leg][1])
			var searchBase B
			encoded := make([]byte, curve.g2.width)
			if _, err := io.ReadFull(src, encoded); err != nil {
				return combinedSectors[T]{}, err
			}
			if err := curve.g2.decode(encoded, &searchBase); err != nil {
				return combinedSectors[T]{}, err
			}
			curve.appendPair(&psi[i], f[0], searchBase)
		}
	}
	for j := range l.QuotientChunks {
		basesByCopy := [2][]E{cells[:1], cells[1:]}
		for copyIndex, scalars := range basesByCopy {
			base, err := sumPairedBases(ctx, src, scalars, curve.g2)
			if err != nil {
				return combinedSectors[T]{}, err
			}
			var power A
			curve.g1.affine(&power, &quotients[2*j+copyIndex].point)
			for sector := range base {
				curve.subtractPair(&lambda[sector], power, base[sector])
			}
		}
	}
	for j := range remainders {
		base, err := sumPairedBases(ctx, src, cells, curve.g2)
		if err != nil {
			return combinedSectors[T]{}, err
		}
		var power A
		curve.g1.affine(&power, &remainders[j].point)
		for sector := range base {
			curve.subtractPair(&lambda[sector], power, base[sector])
		}
	}
	var cancel [2]JB
	for _, coefficients := range [][]E{weights.Ties[0], weights.Ties[1], weights.Ties[2], weights.CrossPlus[0],
		weights.CrossPlus[1], weights.CrossPlus[2], weights.CrossMinus[0], weights.CrossMinus[1]} {
		base, err := sumPairedBases(ctx, src, coefficients, curve.g2)
		if err != nil {
			return combinedSectors[T]{}, err
		}
		for i := range base {
			curve.g2.add(&cancel[i], &base[i])
		}
	}
	var extra [1]byte
	if n, err := io.ReadFull(src, extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		return combinedSectors[T]{}, errors.New("unexpected data after the Praxis ciphertext")
	}
	var result combinedSectors[T]
	for i := range 2 {
		var base B
		curve.g2.affine(&base, &cancel[i])
		curve.subtractPair(&lambda[i], sums.cancel, base)
		var err error
		result.lambda[i], err = curve.evaluate(lambda[i])
		if err != nil {
			return combinedSectors[T]{}, err
		}
		result.psi[i], err = curve.evaluate(psi[i])
		if err != nil {
			return combinedSectors[T]{}, err
		}
	}
	return result, nil
}
