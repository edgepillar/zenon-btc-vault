package bqs

import (
	"errors"
	"fmt"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
)

// BuildKeyQuotient returns the rank-one key quotient coefficients.
// It transforms B in place and recovers A using the row difference
// polynomial. maxPoints bounds the single full-domain scratch vector.
func (s *LinkedSystem) BuildKeyQuotient(packed []byte, maxPoints int) (fr.Vector, error) {
	return s.buildKeyQuotient(packed, maxPoints, 2, false, nil)
}

// BuildKeyQuotient interpolates the substituted system's key quotient
// using one full-domain vector.
func (s *LinkedQuadraticSystem) BuildKeyQuotient(packed []byte, maxPoints int) (fr.Vector, error) {
	return s.linked.buildKeyQuotient(packed, maxPoints, s.coset, false, nil)
}

// BuildUnpaddedKeyQuotient interpolates the quotient for the selected points.
// maxPoints bounds the ambient FFT scratch vector.
func (s *LinkedQuadraticSystem) BuildUnpaddedKeyQuotient(packed []byte, maxPoints int) (fr.Vector, error) {
	return s.linked.buildKeyQuotient(packed, maxPoints, s.coset, true, nil)
}

// KeyQAP contains the BN254 coefficient streams needed for Praxis opening.
// The non-key quotient is computed from the key quotient one term at a time.
type KeyQAP struct {
	Coefficients, Remainder    fr.Vector
	rho, inverseVanishingAtRho fr.Element
}

// BuildUnpaddedOpeningQAP retains the row remainder alongside the key
// quotient while using the same bounded interpolation buffers.
func (s *LinkedQuadraticSystem) BuildUnpaddedOpeningQAP(packed []byte, maxPoints int) (KeyQAP, error) {
	var opening KeyQAP
	_, err := s.linked.buildKeyQuotient(packed, maxPoints, s.coset, true, &opening)
	return opening, err
}

func (q KeyQAP) OtherQuotientCoefficient(i int) fr.Element {
	return otherQuotientCoefficient[fr.Element, *fr.Element](q.Coefficients, q.rho, q.inverseVanishingAtRho, i)
}

func (s *LinkedSystem) buildKeyQuotient(packed []byte, maxPoints, coset int, unpadded bool, opening *KeyQAP) (fr.Vector, error) {
	size, constraintPoints := QuadraticDomainSize(s.rows, s.bits, coset)
	if size > maxPoints || !FitsLinkedQuotient(size, constraintPoints) {
		return nil, errors.New("linked QAP exceeds its interpolation bounds")
	}
	if err := checkPackedLength(packed, s.bits); err != nil {
		return nil, err
	}
	if _, err := fft.Generator(uint64(size)); err != nil {
		return nil, err
	}
	domain := fft.NewDomain(uint64(size), fft.WithoutPrecompute())
	points := size
	var omitted bnOmittedCosets
	if unpadded {
		points = constraintPoints + s.bits + 2
		omitted = newOmittedCosets[fr.Element, *fr.Element](domain.Generator, size, points)
	}
	values := make(fr.Vector, size)
	rowPolynomials, err := s.buildRowPolynomials(packed, size, constraintPoints, coset, values, omitted)
	if err != nil {
		return nil, err
	}
	values[constraintPoints].SetOne()
	values[constraintPoints+1].SetOne()
	for i := range s.bits {
		if packed[i/8]&(1<<(i%8)) != 0 {
			values[constraintPoints+2+i].SetOne()
		}
	}
	if len(omitted) > 0 {
		omitted.weightSamples(values[:points], domain.Generator, size, 0)
	}
	domain.FFTInverse(values, fft.DIT)
	if len(omitted) > 0 {
		coefficients, err := omitted.divide(values)
		if err != nil {
			return nil, err
		}
		copy(values, coefficients)
		clear(values[points:])
	}
	domain.FFT(values, fft.DIF, fft.OnCoset())
	rho, inverseVanishing := keyPoint(domain, constraintPoints, omitted)
	if err := evaluateKeyQuotientCoset(values, domain, rowPolynomials, omitted, rho, inverseVanishing, opening != nil); err != nil {
		return nil, err
	}
	domain.FFTInverse(values, fft.DIT, fft.OnCoset())
	for _, coefficient := range values[points-1:] {
		if !coefficient.IsZero() {
			return nil, fmt.Errorf("key QAP quotient exceeds degree %d", points-2)
		}
	}
	if opening != nil {
		*opening = KeyQAP{Coefficients: values[:points-1], Remainder: rowPolynomials.Remainder,
			rho: rho, inverseVanishingAtRho: inverseVanishing}
	}
	return values[:points], nil
}

// Multiplying the selected samples of B by the omitted vanishing
// polynomial extends them with zeros on the full interpolation domain.
func (o omittedCosets[E, P]) weightSamples(samples []E, generator E, size, start int) {
	if len(o) == 0 {
		return
	}
	roots := subgroupRootBatch[E, P](generator, size)
	width := bits.Len(uint(size - 1))
	for offset := start / len(roots) * len(roots); offset < len(samples); offset += len(roots) {
		var shift E
		P(&shift).Exp(generator, big.NewInt(int64(reverseIndex(offset, width))))
		for j := max(0, start-offset); j < min(len(roots), len(samples)-offset); j++ {
			sample := &samples[offset+j]
			if P(sample).IsZero() {
				continue
			}
			var root E
			P(&root).Mul(&shift, &roots[j])
			weight := o.evaluate(root)
			P(sample).Mul(sample, &weight)
		}
	}
}

// On a row root, removing E from the vanishing polynomial multiplies
// 1/Z0 by E. Apply that change to the (1-B)/Z0 part of Delta.
func (o omittedCosets[E, P]) adjustRowDifference(difference, right []E, generator, inverseScale E) {
	roots := subgroupRootBatch[E, P](generator, len(difference))
	width := bits.Len(uint(len(difference) - 1))
	var one E
	P(&one).SetOne()
	for start := 0; start < len(difference); start += len(roots) {
		var shift E
		P(&shift).Exp(generator, big.NewInt(int64(reverseIndex(start, width))))
		for j, root := range roots {
			i := start + j
			if P(&right[i]).IsOne() {
				continue
			}
			P(&root).Mul(&root, &shift)
			weight := o.evaluate(root)
			var correction E
			P(&correction).Sub(&one, &right[i])
			P(&correction).Mul(&correction, &inverseScale)
			P(&weight).Sub(&weight, &one)
			P(&weight).Mul(&weight, &correction)
			P(&difference[i]).Add(&difference[i], &weight)
		}
	}
}

// divide removes the omitted vanishing factors in place. For X^d-a, each
// high coefficient folds down by d slots. The first d entries are the
// remainder and the remaining entries hold the quotient.
func (o omittedCosets[E, P]) divide(coefficients []E) ([]E, error) {
	for _, coset := range o {
		degree := 1 << coset.logSize
		for i := len(coefficients) - 1; i >= degree; i-- {
			var term E
			P(&term).Mul(&coefficients[i], &coset.power)
			target := &coefficients[i-degree]
			P(target).Add(target, &term)
		}
		for _, remainder := range coefficients[:degree] {
			if !P(&remainder).IsZero() {
				return nil, errors.New("the weighted samples do not vanish on the omitted points")
			}
		}
		coefficients = coefficients[degree:]
	}
	return coefficients, nil
}

func keyPoint(domain *fft.Domain, rowPoints int, omitted bnOmittedCosets) (rho, inverseVanishing fr.Element) {
	rho.Exp(domain.Generator, big.NewInt(int64(reverseIndex(rowPoints+1, bits.Len(uint(domain.Cardinality-1))))))
	weight := omitted.evaluate(rho)
	inverseVanishing.Mul(&rho, &domain.CardinalityInv).Mul(&inverseVanishing, &weight)
	return rho, inverseVanishing
}

func evaluateKeyQuotientCoset(values fr.Vector, domain *fft.Domain, rows QAPRowPolynomials, omitted bnOmittedCosets,
	rho, inverseVanishing fr.Element, keepRemainder bool) error {
	size, subgroup := len(values), len(rows.Remainder)
	shards := size / subgroup
	shardWidth, rowWidth := bits.Len(uint(shards-1)), bits.Len(uint(subgroup-1))
	one := fr.One()
	var cosetZ, invCosetZ, rhoNumerator fr.Element
	cosetZ.Exp(domain.FrMultiplicativeGen, big.NewInt(int64(size))).Sub(&cosetZ, &one)
	if cosetZ.IsZero() {
		return errors.New("QAP quotient coset intersects the interpolation subgroup")
	}
	invCosetZ.Inverse(&cosetZ)
	// The inversion routine uses rho - eta.
	rhoNumerator.Mul(&inverseVanishing, &cosetZ).Neg(&rhoNumerator)
	rowGenerator, err := fft.Generator(uint64(subgroup))
	if err != nil {
		return err
	}
	roots := subgroupRootBatch[fr.Element, *fr.Element](rowGenerator, subgroup)
	denominators, reciprocals := make(fr.Vector, len(roots)), make(fr.Vector, len(roots))
	// The coefficient vectors are private to this calculation. Recover
	// their coefficients in place between shards to reuse both buffers.
	remainders, differences := rows.Remainder, rows.Difference
	for shard := range shards {
		var shift, rowZ, scale fr.Element
		// The top index bits select the coset of the row subgroup in the
		// bit-reversed full-domain ordering.
		shift.Exp(domain.Generator, big.NewInt(int64(reverseIndex(shard, shardWidth))))
		shift.Mul(&shift, &domain.FrMultiplicativeGen)
		rowDomain := fft.NewDomain(uint64(subgroup), fft.WithShift(shift), fft.WithoutPrecompute())
		rowZ.Exp(shift, big.NewInt(int64(subgroup))).Sub(&rowZ, &one)
		scale.Div(&cosetZ, &rowZ)
		rowDomain.FFT(remainders, fft.DIF, fft.OnCoset())
		rowDomain.FFT(differences, fft.DIF, fft.OnCoset())
		block := values[shard*subgroup : (shard+1)*subgroup]
		for start := 0; start < subgroup; start += len(roots) {
			var batchShift fr.Element
			batchShift.Exp(rowGenerator, big.NewInt(int64(reverseIndex(start, rowWidth)))).Mul(&batchShift, &shift)
			invertShiftedRoots[fr.Element, *fr.Element](rho, batchShift, roots, denominators, reciprocals)
			for j, reciprocal := range reciprocals {
				i := start + j
				b := block[i]
				var atRho, factor, remainder fr.Element
				atRho.Mul(&rhoNumerator, &reciprocal)
				factor.Sub(&b, &one)
				if len(omitted) > 0 {
					var point fr.Element
					point.Mul(&batchShift, &roots[j])
					weight := omitted.evaluate(point)
					factor.Mul(&factor, &weight)
				}
				// With H the ambient vanishing polynomial and E the omitted
				// factor, this is E*A. The quotient divides by H.
				var rowDifference fr.Element
				rowDifference.Mul(&differences[i], &scale)
				factor.Add(&factor, &rowDifference).Add(&factor, &atRho)
				remainder.Mul(&remainders[i], &scale).Add(&remainder, &atRho)
				block[i].Mul(&factor, &b).Sub(&block[i], &remainder).Mul(&block[i], &invCosetZ)
			}
		}
		if shard+1 < shards || keepRemainder {
			rowDomain.FFTInverse(remainders, fft.DIT, fft.OnCoset())
		}
		if shard+1 < shards {
			rowDomain.FFTInverse(differences, fft.DIT, fft.OnCoset())
		}
	}
	return nil
}
