package bqs

import (
	"errors"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr/fft"
)

// The two ambient vectors and the row remainder use at most 7.5 GiB.
// The hosted run also needs room for the solver and FFT twiddles.
const maxWideQAPSlots = 5 << 25

var ErrWideInterpolationPoint = errors.New("point is in the wider QAP interpolation subgroup")

// WideDomainEvaluation contains the public polynomials used in the Praxis
// ciphertext bases. RemainderVanishing is Z0 and RhoBasis is L_rho.
type WideDomainEvaluation struct {
	KeyVanishing, OtherVanishing, RemainderVanishing, RhoBasis fr.Element
}

func (s *WideLinkedSystem) EvaluateUnpaddedDomain(point fr.Element) (WideDomainEvaluation, error) {
	size, rowPoints := QuadraticDomainSize(s.rows, s.bits, s.coset)
	generator, err := fft.Generator(uint64(size))
	if err != nil {
		return WideDomainEvaluation{}, err
	}
	ambient := wideVanishing(point, uint64(size))
	if ambient.IsZero() {
		return WideDomainEvaluation{}, ErrWideInterpolationPoint
	}
	omitted := newOmittedCosets[fr.Element, *fr.Element](generator, size, rowPoints+s.bits+2)
	removed := omitted.evaluate(point)
	var result WideDomainEvaluation
	result.KeyVanishing.Div(&ambient, &removed)
	var rho, delta, cardinality fr.Element
	rho.Exp(generator, big.NewInt(int64(reverseIndex(rowPoints+1, bits.Len(uint(size-1))))))
	delta.Sub(&point, &rho)
	result.OtherVanishing.Div(&result.KeyVanishing, &delta)
	rowVanishing := wideVanishing(point, uint64(rowPoints))
	result.RemainderVanishing.Div(&result.KeyVanishing, &rowVanishing)
	rhoWeight := omitted.evaluate(rho)
	cardinality.SetUint64(uint64(size))
	result.RhoBasis.Mul(&result.OtherVanishing, &rhoWeight).Mul(&result.RhoBasis, &rho).Div(&result.RhoBasis, &cardinality)
	return result, nil
}

// WideKeyQAP contains the key quotient, row remainder and the witness
// factors at the comparison point. It derives the other quotient from
// these coefficients without allocating another full polynomial.
type WideKeyQAP struct {
	Coefficients, Remainder    fr.Vector
	Left, Right                fr.Element
	rho, inverseVanishingAtRho fr.Element
}

// VisitOtherQuotient emits the non-key quotient in ascending degree
// order. Q_other(X) = (X-rho) Q_key(X) + 1/Z(rho).
func (q WideKeyQAP) VisitOtherQuotient(visit func(int, fr.Element) error) error {
	if len(q.Coefficients) == 0 || visit == nil {
		return errors.New("the wider other-copy quotient requires a key quotient and visitor")
	}
	for i := 0; i <= len(q.Coefficients); i++ {
		if err := visit(i, q.OtherQuotientCoefficient(i)); err != nil {
			return err
		}
	}
	return nil
}

// OtherQuotientCoefficient returns one coefficient in the non-key copy,
// with zero padding beyond its degree bound.
func (q WideKeyQAP) OtherQuotientCoefficient(i int) (value fr.Element) {
	if i < 0 || i > len(q.Coefficients) {
		return value
	}
	value = q.inverseVanishingAtRho
	if i > 0 {
		value = q.Coefficients[i-1]
	}
	if i < len(q.Coefficients) {
		var product fr.Element
		value.Sub(&value, product.Mul(&q.rho, &q.Coefficients[i]))
	}
	return value
}

// BuildUnpaddedKeyQuotient constructs the Praxis key quotient for the
// packed witness. The row cosets fill a subgroup and the other selected
// points hold one Booleanity test per bit, d0 and rho. A direct Lagrange
// evaluation checks the resulting coefficients at the supplied point.
func (s *WideLinkedSystem) BuildUnpaddedKeyQuotient(packed []byte, point fr.Element) (WideKeyQAP, error) {
	size, rowPoints := QuadraticDomainSize(s.rows, s.bits, s.coset)
	if 2*size+rowPoints > maxWideQAPSlots {
		return WideKeyQAP{}, errors.New("the wider QAP exceeds its interpolation buffer budget")
	}
	if err := checkPackedLength(packed, s.bits); err != nil {
		return WideKeyQAP{}, err
	}
	if _, err := fft.Generator(uint64(size)); err != nil {
		return WideKeyQAP{}, err
	}
	domain := fft.NewDomain(uint64(size), fft.WithoutPrecompute())
	rowDomain := fft.NewDomain(uint64(rowPoints), fft.WithoutPrecompute())
	points := rowPoints + s.bits + 2
	omitted := newOmittedCosets[fr.Element, *fr.Element](domain.Generator, size, points)
	rowScale := *new(fr.Element).SetUint64(uint64(size / rowPoints))
	left, right := make(fr.Vector, size), make(fr.Vector, size)
	remainder := make(fr.Vector, rowPoints)
	if err := s.visitSatisfiedProducts(packed, func(row int, products []evaluatedProduct[fr.Element], out fr.Element) error {
		start := row * s.coset
		for i, product := range products {
			left[start+i].Mul(&rowScale, &product.left)
			right[start+i] = product.right
			remainder[start+i] = product.value
		}
		last := start + s.coset - 1
		left[last] = rowScale
		right[last].Neg(&out)
		remainder[last] = right[last]
		return nil
	}); err != nil {
		return WideKeyQAP{}, err
	}
	for i := s.rows*s.coset + s.coset - 1; i < rowPoints; i += s.coset {
		left[i] = rowScale
	}
	right[rowPoints].SetOne()
	rhoIndex := rowPoints + 1
	left[rhoIndex].SetOne()
	right[rhoIndex].SetOne()
	for i := range s.bits {
		at := rowPoints + 2 + i
		if packed[i/8]&(1<<(i%8)) != 0 {
			right[at].SetOne()
		} else {
			left[at].SetInt64(-1)
		}
	}
	// On the row subgroup, E(p)*Z0(p) is size/rowPoints with E
	// the omitted vanishing factor. The left row samples above already
	// include this multiplier. The other left samples and all right
	// samples need the pointwise E multiplier before the FFT.
	omitted.weightSamples(left[:points], domain.Generator, size, rowPoints)
	omitted.weightSamples(right[:points], domain.Generator, size, 0)
	var rho fr.Element
	rho.Exp(domain.Generator, big.NewInt(int64(reverseIndex(rhoIndex, bits.Len(uint(size-1))))))
	rhoWeight := omitted.evaluate(rho)
	expected, err := wideQuotientsAt(point, domain, rowDomain, omitted.evaluate(point), rho, rhoWeight,
		left[:points], right[:points], remainder)
	if err != nil {
		return WideKeyQAP{}, err
	}
	rowDomain.FFTInverse(remainder, fft.DIT)
	for i := 0; i < rowPoints; i += s.coset {
		if !remainder[i].IsZero() {
			return WideKeyQAP{}, errors.New("the wider QAP remainder has a nonzero coefficient at a multiple of the coset order")
		}
	}
	domain.FFTInverse(left, fft.DIT)
	domain.FFTInverse(right, fft.DIT)
	rightCoefficients, err := omitted.divide(right)
	if err != nil {
		return WideKeyQAP{}, err
	}
	copy(right, rightCoefficients)
	clear(right[points:])
	domain.FFT(left, fft.DIF, fft.OnCoset())
	domain.FFT(right, fft.DIF, fft.OnCoset())
	if err := divideWideProductCoset(left, right, remainder, domain, rowDomain, rho, rhoWeight); err != nil {
		return WideKeyQAP{}, err
	}
	domain.FFTInverse(right, fft.DIT, fft.OnCoset())
	for _, coefficient := range right[points-1:] {
		if !coefficient.IsZero() {
			return WideKeyQAP{}, errors.New("the wider key quotient exceeds the selected degree bound")
		}
	}
	quotient := right[:points-1]
	var actual fr.Element
	for i := len(quotient) - 1; i >= 0; i-- {
		actual.Mul(&actual, &point).Add(&actual, &quotient[i])
	}
	if actual != expected.key {
		return WideKeyQAP{}, errors.New("the wider key quotient differs from direct interpolation")
	}
	actual.SetZero()
	for i := len(remainder) - 1; i >= 0; i-- {
		actual.Mul(&actual, &point).Add(&actual, &remainder[i])
	}
	if actual != expected.remainder {
		return WideKeyQAP{}, errors.New("the wider remainder differs from direct interpolation")
	}
	var inverseVanishing fr.Element
	inverseVanishing.Mul(&rhoWeight, &rho).Mul(&inverseVanishing, &domain.CardinalityInv)
	result := WideKeyQAP{Coefficients: quotient, Remainder: remainder, Left: expected.left, Right: expected.right,
		rho: rho, inverseVanishingAtRho: inverseVanishing}
	power := fr.One()
	actual.SetZero()
	if err := result.VisitOtherQuotient(func(_ int, coefficient fr.Element) error {
		actual.Add(&actual, coefficient.Mul(&coefficient, &power))
		power.Mul(&power, &point)
		return nil
	}); err != nil {
		return WideKeyQAP{}, err
	}
	if actual != expected.other {
		return WideKeyQAP{}, errors.New("the wider other-copy quotient differs from direct interpolation")
	}
	return result, nil
}

type wideQAPEvaluation struct {
	left, right, remainder, key, other fr.Element
}

func wideQuotientsAt(point fr.Element, full, rows *fft.Domain, omittedAt, rho, rhoWeight fr.Element,
	left, right, remainder fr.Vector) (wideQAPEvaluation, error) {
	fullZ := wideVanishing(point, full.Cardinality)
	if fullZ.IsZero() {
		return wideQAPEvaluation{}, errors.New("the wider QAP comparison point lies in the interpolation subgroup")
	}
	rowZ := wideVanishing(point, rows.Cardinality)
	var values wideQAPEvaluation
	values.left, values.right = wideSamplesAt(point, full, fullZ, left, right)
	values.remainder, _ = wideSamplesAt(point, rows, rowZ, remainder, nil)
	var atRho, delta, term, numerator fr.Element
	delta.Sub(&point, &rho)
	atRho.Mul(&rhoWeight, &rho).Mul(&atRho, &fullZ).Mul(&atRho, &full.CardinalityInv)
	atRho.Div(&atRho, &delta)
	values.right.Div(&values.right, &omittedAt)
	numerator.Mul(&values.left, &values.right)
	term.Div(&fullZ, &rowZ).Mul(&term, &values.remainder)
	numerator.Sub(&numerator, &term)
	values.key.Sub(&numerator, &atRho).Div(&values.key, &fullZ)
	values.other.Mul(&numerator, &delta).Div(&values.other, &fullZ)
	values.left.Div(&values.left, &omittedAt)
	return values, nil
}

func wideSamplesAt(point fr.Element, domain *fft.Domain, vanishing fr.Element, left, right fr.Vector) (a, b fr.Element) {
	size := int(domain.Cardinality)
	width := bits.Len(uint(size - 1))
	roots := subgroupRootBatch[fr.Element, *fr.Element](domain.Generator, size)
	denominators, reciprocals := make(fr.Vector, len(roots)), make(fr.Vector, len(roots))
	var scale fr.Element
	scale.Mul(&vanishing, &domain.CardinalityInv)
	for start := 0; start < len(left); start += len(roots) {
		var shift, prefactor fr.Element
		shift.Exp(domain.Generator, big.NewInt(int64(reverseIndex(start, width))))
		invertShiftedRoots[fr.Element, *fr.Element](point, shift, roots, denominators, reciprocals)
		prefactor.Mul(&shift, &scale)
		for j := range min(len(roots), len(left)-start) {
			i := start + j
			var weight, term fr.Element
			weight.Mul(&prefactor, &roots[j]).Mul(&weight, &reciprocals[j])
			a.Add(&a, term.Mul(&left[i], &weight))
			if i < len(right) {
				b.Add(&b, term.Mul(&right[i], &weight))
			}
		}
	}
	return
}

func wideVanishing(point fr.Element, size uint64) (value fr.Element) {
	one := fr.One()
	value.Exp(point, new(big.Int).SetUint64(size)).Sub(&value, &one)
	return value
}

func divideWideProductCoset(left, right, remainder fr.Vector, full, rows *fft.Domain, rho, rhoWeight fr.Element) error {
	subgroup, size := len(remainder), len(right)
	shards := size / subgroup
	fullZ := wideVanishing(full.FrMultiplicativeGen, full.Cardinality)
	if fullZ.IsZero() {
		return errors.New("the wider QAP quotient coset intersects the interpolation subgroup")
	}
	var inverse, rhoNumerator fr.Element
	inverse.Inverse(&fullZ)
	rhoNumerator.Mul(&rhoWeight, &rho).Mul(&rhoNumerator, &fullZ)
	rhoNumerator.Mul(&rhoNumerator, &full.CardinalityInv).Neg(&rhoNumerator)
	shardWidth := bits.Len(uint(shards - 1))
	rowWidth := bits.Len(uint(subgroup - 1))
	roots := subgroupRootBatch[fr.Element, *fr.Element](rows.Generator, subgroup)
	denominators, reciprocals := make(fr.Vector, len(roots)), make(fr.Vector, len(roots))
	for shard := range shards {
		var shift, rowScale fr.Element
		shift.Exp(full.Generator, big.NewInt(int64(reverseIndex(shard, shardWidth)))).Mul(&shift, &full.FrMultiplicativeGen)
		rowZ := wideVanishing(shift, rows.Cardinality)
		rowScale.Div(&fullZ, &rowZ)
		rowCoset := fft.NewDomain(rows.Cardinality, fft.WithShift(shift), fft.WithoutPrecompute())
		rowCoset.FFT(remainder, fft.DIF, fft.OnCoset())
		for start := 0; start < subgroup; start += len(roots) {
			var batchShift fr.Element
			batchShift.Exp(rows.Generator, big.NewInt(int64(reverseIndex(start, rowWidth)))).Mul(&batchShift, &shift)
			invertShiftedRoots[fr.Element, *fr.Element](rho, batchShift, roots, denominators, reciprocals)
			for j, reciprocal := range reciprocals {
				i := shard*subgroup + start + j
				var term fr.Element
				right[i].Mul(&right[i], &left[i])
				right[i].Sub(&right[i], term.Mul(&rhoNumerator, &reciprocal))
				right[i].Sub(&right[i], term.Mul(&rowScale, &remainder[start+j])).Mul(&right[i], &inverse)
			}
		}
		rowCoset.FFTInverse(remainder, fft.DIT, fft.OnCoset())
	}
	return nil
}
