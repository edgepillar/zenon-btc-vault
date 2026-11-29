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
	return s.buildKeyQuotient(packed, maxPoints, 2)
}

// BuildKeyQuotient interpolates the substituted system's key quotient
// using one full-domain vector.
func (s *LinkedQuadraticSystem) BuildKeyQuotient(packed []byte, maxPoints int) (fr.Vector, error) {
	return s.linked.buildKeyQuotient(packed, maxPoints, s.coset)
}

func (s *LinkedSystem) buildKeyQuotient(packed []byte, maxPoints, coset int) (fr.Vector, error) {
	size, constraintPoints := QuadraticDomainSize(s.rows, s.bits, coset)
	if size > maxPoints || constraintPoints > maxQAPDomain {
		return nil, errors.New("linked QAP exceeds its interpolation bounds")
	}
	if err := checkPackedLength(packed, s.bits); err != nil {
		return nil, err
	}
	if _, err := fft.Generator(uint64(size)); err != nil {
		return nil, err
	}
	values := make(fr.Vector, size)
	rowPolynomials, err := s.buildRowPolynomials(packed, size, constraintPoints, coset, values)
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
	domain := fft.NewDomain(uint64(size), fft.WithoutPrecompute())
	domain.FFTInverse(values, fft.DIT)
	domain.FFT(values, fft.DIF, fft.OnCoset())
	if err := evaluateKeyQuotientCoset(values, domain, rowPolynomials); err != nil {
		return nil, err
	}
	domain.FFTInverse(values, fft.DIT, fft.OnCoset())
	if !values[size-1].IsZero() {
		return nil, fmt.Errorf("key QAP quotient exceeds degree %d", size-2)
	}
	return values, nil
}

func evaluateKeyQuotientCoset(values fr.Vector, domain *fft.Domain, rows QAPRowPolynomials) error {
	size, subgroup := len(values), len(rows.Remainder)
	shards := size / subgroup
	fullWidth, shardWidth, rowWidth := bits.Len(uint(size-1)), bits.Len(uint(shards-1)), bits.Len(uint(subgroup-1))
	one := fr.One()
	var rho, cosetZ, invCosetZ, rhoNumerator fr.Element
	rho.Exp(domain.Generator, big.NewInt(int64(reverseIndex(subgroup+1, fullWidth))))
	cosetZ.Exp(domain.FrMultiplicativeGen, big.NewInt(int64(size))).Sub(&cosetZ, &one)
	if cosetZ.IsZero() {
		return errors.New("QAP quotient coset intersects the interpolation subgroup")
	}
	invCosetZ.Inverse(&cosetZ)
	rhoNumerator.Mul(&rho, &cosetZ).Mul(&rhoNumerator, &domain.CardinalityInv)
	remainders, differences := make(fr.Vector, subgroup), make(fr.Vector, subgroup)
	denominators, reciprocals := make(fr.Vector, subgroup), make(fr.Vector, subgroup)
	for shard := range shards {
		var shift, rowZ, scale fr.Element
		// The top index bits select the coset of the row subgroup in the
		// bit-reversed full-domain ordering.
		shift.Exp(domain.Generator, big.NewInt(int64(reverseIndex(shard, shardWidth))))
		shift.Mul(&shift, &domain.FrMultiplicativeGen)
		rowDomain := fft.NewDomain(uint64(subgroup), fft.WithShift(shift), fft.WithoutPrecompute())
		rowZ.Exp(shift, big.NewInt(int64(subgroup))).Sub(&rowZ, &one)
		scale.Div(&cosetZ, &rowZ)
		copy(remainders, rows.Remainder)
		copy(differences, rows.Difference)
		rowDomain.FFT(remainders, fft.DIF, fft.OnCoset())
		rowDomain.FFT(differences, fft.DIF, fft.OnCoset())
		eta := shift
		for i := range denominators {
			denominators[reverseIndex(i, rowWidth)].Sub(&eta, &rho)
			eta.Mul(&eta, &rowDomain.Generator)
		}
		invertNonzeroBatch(denominators, reciprocals)
		block := values[shard*subgroup : (shard+1)*subgroup]
		for i, b := range block {
			var atRho, a, remainder fr.Element
			atRho.Mul(&rhoNumerator, &reciprocals[i])
			a.Mul(&differences[i], &scale).Add(&a, &atRho).Add(&a, &b).Sub(&a, &one)
			remainder.Mul(&remainders[i], &scale).Add(&remainder, &atRho)
			block[i].Mul(&a, &b).Sub(&block[i], &remainder).Mul(&block[i], &invCosetZ)
		}
	}
	return nil
}
