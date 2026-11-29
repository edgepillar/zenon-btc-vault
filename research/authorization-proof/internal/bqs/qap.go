package bqs

import (
	"errors"
	"fmt"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"github.com/consensys/gnark/constraint"
)

// A product FFT uses two additional field vectors of the base domain size.
// Cap the domain at 2^25 points for the retained G2 component's hosted run.
const maxQAPDomain = 1 << 25

// RankOneDomainSize includes the padded row subgroup, one point per
// Boolean coordinate and the two distinguished points.
func RankOneDomainSize(rows, witnessBits int) (domain, constraintPoints int) {
	return QuadraticDomainSize(rows, witnessBits, 2)
}

// QuadraticDomainSize accounts for the coset of each row and the padding
// needed for the row cosets to fill a subgroup.
func QuadraticDomainSize(rows, witnessBits, cosetSize int) (domain, constraintPoints int) {
	constraintPoints = cosetSize << bits.Len(uint(max(1, rows)-1))
	minimumPoints := constraintPoints + witnessBits + 2
	return 1 << bits.Len(uint(minimumPoints-1)), constraintPoints
}

func (s *RowMeasurement) rankOneDomain() (domain, constraintPoints int, err error) {
	domain, constraintPoints = RankOneDomainSize(s.constraints, s.WitnessBits())
	if domain > maxQAPDomain {
		return 0, 0, errors.New("rank-one QAP exceeds the polynomial prototype limit")
	}
	return domain, constraintPoints, nil
}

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
	rows := s.constraints
	domainSize, constraintPoints, err := s.rankOneDomain()
	if err != nil {
		return nil, err
	}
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
	if err := s.walkRows(func(rowIndex int, row *constraint.R1C) error {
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
		return nil
	}); err != nil {
		return nil, err
	}
	for i := 2*rows + 1; i < constraintPoints; i += 2 {
		// The output point of a padded zero equation still has A=Z0*w0.
		qap.A[i] = z0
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

	if err := interpolateRankOneRemainder(qap.Remainder); err != nil {
		return nil, err
	}
	fullDomain := fft.NewDomain(uint64(domainSize), fft.WithoutPrecompute())
	exponent := bits.Reverse64(uint64(rhoIndex)) >> (64 - bits.Len(uint(domainSize-1)))
	qap.Rho.Exp(fullDomain.Generator, new(big.Int).SetUint64(exponent))
	fullDomain.FFTInverse(qap.A, fft.DIT)
	fullDomain.FFTInverse(qap.B, fft.DIT)
	if err := qap.divideProduct(fullDomain); err != nil {
		return nil, err
	}
	return qap, nil
}

// RankOneRowPolynomials contains the remainder R and the polynomial Delta
// such that A - B = -1 + Z0*Delta + L_rho on the full domain. Delta permits
// reconstruction of the two factors from one full-size factor vector.
type RankOneRowPolynomials struct {
	Remainder, Difference fr.Vector
}

// BuildRankOneRowPolynomials interpolates R and Delta on the row subgroup
// after independently checking every row against the packed witness.
func (s *LinkedSystem) BuildRankOneRowPolynomials(packed []byte) (RankOneRowPolynomials, error) {
	size, constraintPoints := RankOneDomainSize(s.rows, s.bits)
	return s.buildRankOneRowPolynomials(packed, size, constraintPoints, nil)
}

func (s *LinkedSystem) buildRankOneRowPolynomials(packed []byte, size, constraintPoints int, rightValues fr.Vector) (RankOneRowPolynomials, error) {
	if constraintPoints > maxQAPDomain {
		return RankOneRowPolynomials{}, errors.New("rank-one row polynomials exceed the polynomial prototype limit")
	}
	result := RankOneRowPolynomials{Remainder: make(fr.Vector, constraintPoints), Difference: make(fr.Vector, constraintPoints)}
	one := fr.One()
	var inverseScale fr.Element
	inverseScale.SetUint64(uint64(size / constraintPoints)).Inverse(&inverseScale)
	if err := s.visitSatisfiedRows(packed, func(row int, left, right, out fr.Element) error {
		even, odd := 2*row, 2*row+1
		result.Remainder[even] = out
		result.Remainder[odd].Neg(&out)
		if rightValues != nil {
			rightValues[even], rightValues[odd] = right, result.Remainder[odd]
		}
		result.Difference[even].Sub(&one, &right).Mul(&result.Difference[even], &inverseScale).Add(&result.Difference[even], &left)
		result.Difference[odd].Add(&one, &out).Mul(&result.Difference[odd], &inverseScale).Add(&result.Difference[odd], &one)
		return nil
	}); err != nil {
		return RankOneRowPolynomials{}, err
	}
	var paddedOdd fr.Element
	paddedOdd.Add(&one, &inverseScale)
	for i := 2 * s.rows; i < constraintPoints; i += 2 {
		result.Difference[i], result.Difference[i+1] = inverseScale, paddedOdd
	}
	if err := interpolateRankOneRemainder(result.Remainder); err != nil {
		return RankOneRowPolynomials{}, err
	}
	rowDomain := fft.NewDomain(uint64(constraintPoints), fft.WithoutPrecompute())
	rowDomain.FFTInverse(result.Difference, fft.DIT)
	return result, nil
}

func interpolateRankOneRemainder(remainder fr.Vector) error {
	domain := fft.NewDomain(uint64(len(remainder)), fft.WithoutPrecompute())
	domain.FFTInverse(remainder, fft.DIT)
	for i := 0; i < len(remainder); i += 2 {
		if !remainder[i].IsZero() {
			return errors.New("QAP remainder has a nonzero even coefficient")
		}
	}
	return nil
}

func (q *RankOneQAP) divideProduct(domain *fft.Domain) error {
	size := len(q.A)
	var inverseDifference fr.Element
	one := fr.One()
	inverseDifference.Exp(domain.FrMultiplicativeGen, big.NewInt(int64(size))).Sub(&inverseDifference, &one)
	if inverseDifference.IsZero() {
		return errors.New("QAP coset shift lies in the interpolation subgroup")
	}
	inverseDifference.Inverse(&inverseDifference)
	product := append(fr.Vector(nil), q.A...)
	right := make(fr.Vector, size+1)
	copy(right, q.B)
	domain.FFT(product, fft.DIF, fft.OnCoset())
	domain.FFT(right[:size], fft.DIF, fft.OnCoset())
	for i := range product {
		product[i].Mul(&product[i], &right[i])
	}
	domain.FFTInverse(product, fft.DIT, fft.OnCoset())

	// On the shifted subgroup X^D=g^D, with g the coset generator.
	// On the original subgroup AB agrees with Z0*R+L_rho. The difference
	// of the degree-<D reductions is (g^D-1)*h_key.
	var rhoInverse fr.Element
	rhoInverse.Inverse(&q.Rho)
	sizeInverse := domain.CardinalityInv
	basis := sizeInverse
	for i := range size {
		product[i].Sub(&product[i], &q.Remainder[i%len(q.Remainder)]).
			Sub(&product[i], &basis).Mul(&product[i], &inverseDifference)
		basis.Mul(&basis, &rhoInverse)
	}
	if !product[size-1].IsZero() {
		return fmt.Errorf("key QAP quotient exceeds degree %d", size-2)
	}
	q.KeyQuotient = product
	// With Z=(X^D-1)/(X-rho), the other quotient is
	// (X-rho)*h_key + rho/D, because L_rho=(rho/D)*Z.
	clear(right)
	q.OtherQuotient = right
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
