package praxis

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fp"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

const (
	streamMagic = "ZBVPX\x00\x00\x02"
	gtBytes     = 6 * fp.Bytes
	nonceBytes  = 12
	payloadTag  = 16
	headerBytes = len(streamMagic) + 3*sha256.Size + gtBytes + nonceBytes + 4
)

// Parameters select the ring and the factor grid of Praxis Figure 9.
// Admissibility and Module-SIS hardness also depend on the statement.
type Parameters struct {
	RingDegree, MatrixRows          int
	LeftLegs, RightLegs             int
	QuotientChunks, RemainderChunks int
	ExtensionConstant               fr.Element
	SearchRange                     uint64
}

type cipherLayout struct {
	Parameters
	bits, coset, rowPoints, points int
	forms, cells, legs             int
	quotientWidth, remainderWidth  int
	g1PerCoordinate                int
	g2PerCoordinate                int
}

func newCipherLayout(p Parameters, statement *bqs.WideLinkedSystem) (cipherLayout, error) {
	const maxForms = 1 << 20
	if statement == nil || p.RingDegree < 1 || p.RingDegree&(p.RingDegree-1) != 0 ||
		p.MatrixRows < 1 || p.MatrixRows >= maxForms/p.RingDegree || p.LeftLegs < 1 ||
		p.RightLegs < 1 || p.SearchRange < 1 || p.SearchRange == math.MaxUint64 {
		return cipherLayout{}, errors.New("invalid Praxis ciphertext parameters")
	}
	n := (p.MatrixRows + 1) * p.RingDegree
	if n%2 != 0 || (n/2)%p.LeftLegs != 0 || p.RightLegs != (n/2)/p.LeftLegs {
		return cipherLayout{}, errors.New("the Praxis grid must partition the weight exponents")
	}
	domain, rowPoints := bqs.QuadraticDomainSize(statement.Constraints(), statement.WitnessBits(), statement.CosetSize())
	points := rowPoints + statement.WitnessBits() + 2
	coset := statement.CosetSize()
	if domain <= 0 || domain > 1<<26 || coset < 2 || rowPoints <= 0 || n > points ||
		p.RemainderChunks < 1 || rowPoints/coset%p.RemainderChunks != 0 ||
		p.QuotientChunks < 1 || p.QuotientChunks > points {
		return cipherLayout{}, errors.New("invalid Praxis ciphertext domain or chunk layout")
	}
	delta := (points + p.QuotientChunks - 1) / p.QuotientChunks
	if p.QuotientChunks*delta > points+n {
		return cipherLayout{}, errors.New("the Praxis quotient padding exceeds the form count")
	}
	if _, err := extensionRoot(p.ExtensionConstant, n); err != nil {
		return cipherLayout{}, err
	}
	return cipherLayout{
		Parameters: p, bits: statement.WitnessBits(), coset: coset, rowPoints: rowPoints, points: points,
		forms: n, cells: 3 * n / 2, legs: 3 * p.RightLegs,
		quotientWidth: delta, remainderWidth: rowPoints / p.RemainderChunks,
		g1PerCoordinate: 2*p.LeftLegs + 1, g2PerCoordinate: 12 * p.RightLegs,
	}, nil
}

func (l cipherLayout) ciphertextSize(payloadBytes int) (int64, error) {
	if payloadBytes < 0 || uint64(payloadBytes) > math.MaxUint32-payloadTag {
		return 0, errors.New("Praxis payload does not fit the ciphertext header")
	}
	g1 := int64(l.bits+1)*int64(l.g1PerCoordinate) +
		int64(l.quotientWidth+l.remainderWidth-l.remainderWidth/l.coset)
	g2 := int64(l.bits+1)*int64(l.g2PerCoordinate) + 2*(int64(l.legs)+
		int64(l.cells)*int64(l.QuotientChunks+l.RemainderChunks)+int64(3*(l.forms-1)+5*(2*l.forms-1)))
	return int64(headerBytes) + int64(payloadBytes) + payloadTag +
		g1*bw6.SizeOfG1AffineCompressed + g2*bw6.SizeOfG2AffineCompressed, nil
}

func (l cipherLayout) digest(statement [32]byte) [32]byte {
	encoded := append([]byte("zenon-btc-vault/praxis/bw6-761/layout/v2"), statement[:]...)
	for _, n := range []int{l.bits, l.coset, l.rowPoints, l.RingDegree, l.MatrixRows,
		l.LeftLegs, l.RightLegs, l.QuotientChunks, l.RemainderChunks} {
		encoded = binary.BigEndian.AppendUint64(encoded, uint64(n))
	}
	encoded = binary.BigEndian.AppendUint64(encoded, l.SearchRange)
	c0 := l.ExtensionConstant.Bytes()
	return sha256.Sum256(append(encoded, c0[:]...))
}

func (l cipherLayout) legExponent(i int) int {
	exponent := 2 * l.LeftLegs * (i % l.RightLegs)
	if i/l.RightLegs == 1 {
		exponent++
	}
	return exponent
}
