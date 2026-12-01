package praxis

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	bnfp "github.com/consensys/gnark-crypto/ecc/bn254/fp"
	bnfr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fp"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

const (
	streamMagic      = "ZBVPX\x00\x00\x02"
	bn254StreamMagic = "ZBVBN\x00\x00\x01"
	gtBytes          = 6 * fp.Bytes
	nonceBytes       = 12
	payloadTag       = 16
	headerBytes      = len(streamMagic) + 3*sha256.Size + gtBytes + nonceBytes + 4
	bn254HeaderBytes = len(bn254StreamMagic) + 3*sha256.Size + 12*bnfp.Bytes + nonceBytes + 4
)

// Parameters select the ring and the factor grid of Praxis Figure 9.
// Admissibility and Module-SIS hardness also depend on the statement.
type Parameters = curveParameters[fr.Element]

// BN254Parameters selects the ring and the factor grid over BN254 Fr.
// A structurally valid layout does not establish security admissibility.
type BN254Parameters = curveParameters[bnfr.Element]

type curveParameters[E any] struct {
	RingDegree, MatrixRows          int
	LeftLegs, RightLegs             int
	QuotientChunks, RemainderChunks int
	ExtensionConstant               E
	SearchRange                     uint64
}

type streamLayout[E any] struct {
	curveParameters[E]
	bits, coset, rowPoints, points int
	forms, cells, legs             int
	quotientWidth, remainderWidth  int
	g1PerCoordinate                int
	g2PerCoordinate                int
	omega                          E
}

type cipherLayout struct{ streamLayout[fr.Element] }

func newCipherLayout(p Parameters, statement *bqs.WideLinkedSystem) (cipherLayout, error) {
	if statement == nil {
		return cipherLayout{}, errors.New("missing Praxis statement")
	}
	layout, err := newStreamLayout(p, statement, 1<<26, extensionRoot)
	return cipherLayout{layout}, err
}

type statementDimensions interface {
	Constraints() int
	WitnessBits() int
	CosetSize() int
}

func newStreamLayout[E any](p curveParameters[E], statement statementDimensions, maxDomain int,
	extension func(E, int) (E, error)) (streamLayout[E], error) {
	const maxForms = 1 << 20
	if p.RingDegree < 1 || p.RingDegree&(p.RingDegree-1) != 0 ||
		p.MatrixRows < 1 || p.MatrixRows >= maxForms/p.RingDegree || p.LeftLegs < 1 ||
		p.RightLegs < 1 || p.SearchRange < 1 || p.SearchRange == math.MaxUint64 {
		return streamLayout[E]{}, errors.New("invalid Praxis ciphertext parameters")
	}
	n := (p.MatrixRows + 1) * p.RingDegree
	if n%2 != 0 || (n/2)%p.LeftLegs != 0 || p.RightLegs != (n/2)/p.LeftLegs {
		return streamLayout[E]{}, errors.New("the Praxis grid must partition the weight exponents")
	}
	domain, rowPoints := bqs.QuadraticDomainSize(statement.Constraints(), statement.WitnessBits(), statement.CosetSize())
	points := rowPoints + statement.WitnessBits() + 2
	coset := statement.CosetSize()
	if domain <= 0 || domain > maxDomain || coset < 2 || rowPoints <= 0 || n > points ||
		p.RemainderChunks < 1 || rowPoints/coset%p.RemainderChunks != 0 ||
		p.QuotientChunks < 1 || p.QuotientChunks > points {
		return streamLayout[E]{}, errors.New("invalid Praxis ciphertext domain or chunk layout")
	}
	delta := (points + p.QuotientChunks - 1) / p.QuotientChunks
	if p.QuotientChunks*delta > points+n {
		return streamLayout[E]{}, errors.New("the Praxis quotient padding exceeds the form count")
	}
	omega, err := extension(p.ExtensionConstant, n)
	if err != nil {
		return streamLayout[E]{}, err
	}
	return streamLayout[E]{
		curveParameters: p, bits: statement.WitnessBits(), coset: coset, rowPoints: rowPoints, points: points,
		forms: n, cells: 3 * n / 2, legs: 3 * p.RightLegs,
		quotientWidth: delta, remainderWidth: rowPoints / p.RemainderChunks,
		g1PerCoordinate: 2*p.LeftLegs + 1, g2PerCoordinate: 12 * p.RightLegs,
		omega: omega,
	}, nil
}

func (l cipherLayout) ciphertextSize(payloadBytes int) (int64, error) {
	return l.encodedSize(payloadBytes, headerBytes, bw6.SizeOfG1AffineCompressed, bw6.SizeOfG2AffineCompressed)
}

func (l streamLayout[E]) encodedSize(payloadBytes, header, g1Bytes, g2Bytes int) (int64, error) {
	if payloadBytes < 0 || uint64(payloadBytes) > math.MaxUint32-payloadTag {
		return 0, errors.New("Praxis payload does not fit the ciphertext header")
	}
	g1, g2 := l.auxiliaryPointCounts()
	g1 += int64(l.bits+1) * int64(l.g1PerCoordinate)
	g2 += int64(l.bits+1) * int64(l.g2PerCoordinate)
	return int64(header) + int64(payloadBytes) + payloadTag + g1*int64(g1Bytes) + g2*int64(g2Bytes), nil
}

func (l streamLayout[E]) auxiliaryPointCounts() (g1, g2 int64) {
	return int64(l.quotientWidth + l.remainderWidth - l.remainderWidth/l.coset),
		2 * (int64(l.legs) + int64(l.cells)*int64(l.QuotientChunks+l.RemainderChunks) + int64(13*l.forms-8))
}

func bn254CipherLayout(p BN254Parameters, statement *bqs.LinkedQuadraticSystem) (streamLayout[bnfr.Element], error) {
	if statement == nil {
		return streamLayout[bnfr.Element]{}, errors.New("missing BN254 Praxis statement")
	}
	return newStreamLayout(p, statement, 1<<28, bn254ExtensionRoot)
}

// BN254CiphertextSize returns the framed byte count, including payload and
// tag. This is a size projection and does not generate a ciphertext.
func BN254CiphertextSize(p BN254Parameters, statement *bqs.LinkedQuadraticSystem, payloadBytes int) (int64, error) {
	layout, err := bn254CipherLayout(p, statement)
	if err != nil {
		return 0, err
	}
	return layout.encodedSize(payloadBytes, bn254HeaderBytes, bn254.SizeOfG1AffineCompressed, bn254.SizeOfG2AffineCompressed)
}

func (l cipherLayout) digest(statement [32]byte) [32]byte {
	c0 := l.ExtensionConstant.Bytes()
	return l.layoutDigest(statement, "zenon-btc-vault/praxis/bw6-761/layout/v2", c0[:])
}

func (l streamLayout[E]) layoutDigest(statement [32]byte, label string, extension []byte) [32]byte {
	encoded := append([]byte(label), statement[:]...)
	for _, n := range []int{l.bits, l.coset, l.rowPoints, l.RingDegree, l.MatrixRows,
		l.LeftLegs, l.RightLegs, l.QuotientChunks, l.RemainderChunks} {
		encoded = binary.BigEndian.AppendUint64(encoded, uint64(n))
	}
	encoded = binary.BigEndian.AppendUint64(encoded, l.SearchRange)
	return sha256.Sum256(append(encoded, extension...))
}

func (l streamLayout[E]) legExponent(i int) int {
	exponent := 2 * l.LeftLegs * (i % l.RightLegs)
	if i/l.RightLegs == 1 {
		exponent++
	}
	return exponent
}
