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

// WideKeyQAP contains the quotient and the witness factors at the
// comparison point used to check the interpolation.
type WideKeyQAP struct {
	Coefficients fr.Vector
	Left, Right  fr.Element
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
	leftAt, rightAt, expected, err := wideKeyQuotientAt(point, domain, rowDomain, omitted.evaluate(point), rho, rhoWeight,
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
	if actual != expected {
		return WideKeyQAP{}, errors.New("the wider key quotient differs from direct interpolation")
	}
	return WideKeyQAP{Coefficients: quotient, Left: leftAt, Right: rightAt}, nil
}

func wideKeyQuotientAt(point fr.Element, full, rows *fft.Domain, omittedAt, rho, rhoWeight fr.Element,
	left, right, remainder fr.Vector) (leftAt, rightAt, expected fr.Element, err error) {
	fullZ := wideVanishing(point, full.Cardinality)
	if fullZ.IsZero() {
		return leftAt, rightAt, expected, errors.New("the wider QAP comparison point lies in the interpolation subgroup")
	}
	rowZ := wideVanishing(point, rows.Cardinality)
	leftAt, rightAt = wideSamplesAt(point, full, fullZ, left, right)
	remAt, _ := wideSamplesAt(point, rows, rowZ, remainder, nil)
	var atRho, denominator, term fr.Element
	atRho.Mul(&rhoWeight, &rho).Mul(&atRho, &fullZ).Mul(&atRho, &full.CardinalityInv)
	atRho.Div(&atRho, denominator.Sub(&point, &rho))
	expected.Mul(&leftAt, rightAt.Div(&rightAt, &omittedAt))
	term.Div(&fullZ, &rowZ).Mul(&term, &remAt)
	expected.Sub(&expected, &atRho).Sub(&expected, &term).Div(&expected, &fullZ)
	leftAt.Div(&leftAt, &omittedAt)
	return leftAt, rightAt, expected, nil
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
		if shard+1 < shards {
			rowCoset.FFTInverse(remainder, fft.DIT, fft.OnCoset())
		}
	}
	return nil
}
