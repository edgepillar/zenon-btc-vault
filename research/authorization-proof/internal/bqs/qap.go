package bqs

import (
	"errors"
	"fmt"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
)

// The polynomial prototype materializes several field vectors. Cap the base
// FFT at 2^21 points, independently of the BN254 subgroup limit. This
// admits the retained target-field multiplication without allocating a
// full-size G2 or verifier polynomial.
const maxQAPDomain = 1 << 21

// RankOneQAP holds witness polynomials from Praxis Definition 4.6. The
// constraint cosets form the subgroup of order len(Remainder). The full
// domain has order len(A), and Rho is the distinguished key point.
type RankOneQAP struct {
	A, B          fr.Vector
	Remainder     fr.Vector
	KeyQuotient   fr.Vector
	OtherQuotient fr.Vector
	Rho           fr.Element
}

// BuildRankOneQAP interpolates one Boolean witness. Zero equations pad the
// row cosets to a subgroup. Unused Boolean variables fill the other domain
// points, with zero chosen for the supplied witness. Removing either kind
// of padding recovers the original relation.
func (s *RowMeasurement) BuildRankOneQAP(packed []byte) (*RankOneQAP, error) {
	if err := s.RequireNoExternalCommitments(); err != nil {
		return nil, err
	}
	rows := s.source.GetNbConstraints()
	cosets := 1 << bits.Len(uint(rows-1))
	constraintPoints := 2 * cosets
	minimumPoints := constraintPoints + s.WitnessBits() + 2
	if minimumPoints > maxQAPDomain {
		return nil, errors.New("rank-one QAP exceeds the polynomial prototype limit")
	}
	domainSize := 1 << bits.Len(uint(minimumPoints-1))
	values, err := s.unpack(packed)
	if err != nil {
		return nil, err
	}
	qap := &RankOneQAP{
		A: make(fr.Vector, domainSize), B: make(fr.Vector, domainSize),
		Remainder: make(fr.Vector, constraintPoints),
	}
	// The row cosets occupy the bit-reversed prefix. If D and M are the
	// full and row subgroup orders, Z0(X) = (X^D-1)/(X^M-1). Its value
	// at every row point is D/M.
	var z0 fr.Element
	z0.SetUint64(uint64(domainSize / constraintPoints))
	iter := s.source.GetR1CIterator()
	rowIndex := 0
	for row := iter.Next(); row != nil; row = iter.Next() {
		if rowIndex >= rows {
			return nil, errors.New("R1CS iterator exposed too many rows")
		}
		i := 2 * rowIndex
		left := s.linear(row.L, values)
		right := s.linear(row.R, values)
		out := s.linear(row.O, values)
		qap.A[i].Mul(&z0, &left)
		qap.B[i] = right
		qap.A[i+1] = z0
		qap.B[i+1].Neg(&out)
		qap.Remainder[i].Mul(&left, &right)
		qap.Remainder[i+1].Neg(&out)
		rowIndex++
	}
	if rowIndex != rows {
		return nil, errors.New("R1CS iterator did not expose every equation")
	}
	// d0 has A=0 and B=1. Rho has both evaluations one. Each remaining
	// point carries a Booleanity product (bit-1)*bit.
	qap.B[constraintPoints].SetOne()
	rhoIndex := constraintPoints + 1
	qap.A[rhoIndex].SetOne()
	qap.B[rhoIndex].SetOne()
	for j := range domainSize - constraintPoints - 2 {
		i := constraintPoints + 2 + j
		if j < s.WitnessBits() && (packed[j/8]>>(j%8))&1 != 0 {
			qap.B[i].SetOne()
		} else {
			qap.A[i].SetInt64(-1)
		}
	}

	rowDomain := fft.NewDomain(uint64(constraintPoints))
	rowDomain.FFTInverse(qap.Remainder, fft.DIT)
	for i := 0; i < constraintPoints; i += 2 {
		if !qap.Remainder[i].IsZero() {
			return nil, errors.New("QAP remainder has a nonzero even coefficient")
		}
	}
	fullDomain := fft.NewDomain(uint64(domainSize))
	exponent := bits.Reverse64(uint64(rhoIndex)) >> (64 - bits.Len(uint(domainSize-1)))
	qap.Rho.Exp(fullDomain.Generator, new(big.Int).SetUint64(exponent))
	fullDomain.FFTInverse(qap.A, fft.DIT)
	fullDomain.FFTInverse(qap.B, fft.DIT)
	if err := qap.divideProduct(fullDomain.CardinalityInv); err != nil {
		return nil, err
	}
	return qap, nil
}

func (q *RankOneQAP) divideProduct(sizeInverse fr.Element) error {
	size := len(q.A)
	product, right := make(fr.Vector, 2*size), make(fr.Vector, 2*size)
	copy(product, q.A)
	copy(right, q.B)
	domain := fft.NewDomain(uint64(2 * size))
	domain.FFT(product, fft.DIF)
	domain.FFT(right, fft.DIF)
	for i := range product {
		product[i].Mul(&product[i], &right[i])
	}
	domain.FFTInverse(product, fft.DIT)

	// Z0*R repeats R's coefficients at offsets divisible by the row
	// subgroup size. L_rho has coefficients D^-1 * rho^-i. Division by
	// X^D-1 adds corresponding high and low coefficients in the remainder.
	var rhoInverse fr.Element
	rhoInverse.Inverse(&q.Rho)
	basis := sizeInverse
	for i := range size {
		var residue fr.Element
		residue.Add(&product[i], &product[size+i])
		residue.Sub(&residue, &q.Remainder[i%len(q.Remainder)]).Sub(&residue, &basis)
		if !residue.IsZero() {
			return fmt.Errorf("key QAP division left a residue at coefficient %d", i)
		}
		basis.Mul(&basis, &rhoInverse)
	}
	q.KeyQuotient = append(fr.Vector(nil), product[size:]...)
	// With Z=(X^D-1)/(X-rho), the other quotient is
	// (X-rho)*h_key + rho/D, because L_rho=(rho/D)*Z.
	q.OtherQuotient = make(fr.Vector, size+1)
	for i, coefficient := range q.KeyQuotient {
		var scaled fr.Element
		scaled.Mul(&coefficient, &q.Rho)
		q.OtherQuotient[i].Sub(&q.OtherQuotient[i], &scaled)
		q.OtherQuotient[i+1].Add(&q.OtherQuotient[i+1], &coefficient)
	}
	var constant fr.Element
	constant.Mul(&q.Rho, &sizeInverse)
	q.OtherQuotient[0].Add(&q.OtherQuotient[0], &constant)
	return nil
}
