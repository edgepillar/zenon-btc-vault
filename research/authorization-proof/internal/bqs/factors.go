package bqs

import (
	"errors"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"github.com/consensys/gnark/constraint"
)

// EvaluateRankOneFactors streams the statement's A_i(t), B_i(t), beginning
// with coordinate zero, then the packed witness coordinates and padding.
// The computation uses only the relation, its fixed public inputs and t.
func (s *RowMeasurement) EvaluateRankOneFactors(t fr.Element, visit func(i int, a, b fr.Element) error) error {
	if err := s.RequireNoExternalCommitments(); err != nil {
		return err
	}
	size, constraintPoints, err := s.rankOneDomain()
	if err != nil {
		return err
	}
	if visit == nil {
		return errors.New("a QAP factor visitor is required")
	}
	weights, err := newLagrangeCursor(t, size)
	if err != nil {
		return err
	}
	a, b := make(fr.Vector, s.wires), make(fr.Vector, s.wires)
	z0 := new(fr.Element).SetUint64(uint64(size / constraintPoints))
	var outsideBits fr.Element
	rows := s.constraints
	if err := s.walkRows(func(_ int, row *constraint.R1C) error {
		even, odd := weights.next(), weights.next()
		outsideBits.Add(&outsideBits, &even).Add(&outsideBits, &odd)
		var scaled fr.Element
		scaled.Mul(&even, z0)
		s.accumulateFactor(a, row.L, &scaled)
		s.accumulateFactor(b, row.R, &even)
		scaled.Mul(&odd, z0)
		a[0].Add(&a[0], &scaled)
		scaled.Neg(&odd)
		s.accumulateFactor(b, row.O, &scaled)
		return nil
	}); err != nil {
		return err
	}
	for i := 2 * rows; i < constraintPoints; i += 2 {
		even, odd := weights.next(), weights.next()
		outsideBits.Add(&outsideBits, &even).Add(&outsideBits, &odd)
		var scaled fr.Element
		scaled.Mul(&odd, z0)
		a[0].Add(&a[0], &scaled)
	}
	d0, rho := weights.next(), weights.next()
	outsideBits.Add(&outsideBits, &d0).Add(&outsideBits, &rho)
	a[0].Add(&a[0], &rho)
	b[0].Add(&b[0], &d0).Add(&b[0], &rho)
	for wire, expression := range s.aliases {
		s.accumulateFactor(a, expression, &a[wire])
		s.accumulateFactor(b, expression, &b[wire])
	}
	// All Lagrange basis polynomials sum to one. Subtract the weight of
	// every Booleanity point from A_0 before streaming coordinate zero.
	one := fr.One()
	a[0].Add(&a[0], &outsideBits).Sub(&a[0], &one)
	if err := visit(0, a[0], b[0]); err != nil {
		return err
	}
	coordinate := 1
	for private := range s.wires - len(s.fixed) {
		wire := len(s.fixed) + private
		if _, aliased := s.aliases[wire]; aliased {
			continue
		}
		left, right := a[wire], b[wire]
		width := fr.Bits
		if s.booleanWire != nil && s.booleanWire[private] {
			width = 1
		}
		for range width {
			weight := weights.next()
			var x, y fr.Element
			x.Add(&left, &weight)
			y.Add(&right, &weight)
			if err := visit(coordinate, x, y); err != nil {
				return err
			}
			coordinate++
			left.Double(&left)
			right.Double(&right)
		}
	}
	for ; coordinate <= size-constraintPoints-2; coordinate++ {
		weight := weights.next()
		if err := visit(coordinate, weight, weight); err != nil {
			return err
		}
	}
	return nil
}

func (s *RowMeasurement) accumulateFactor(target fr.Vector, form constraint.LinearExpression, weight *fr.Element) {
	for _, term := range form {
		var value fr.Element
		value.Mul(weight, &s.source.Coefficients[term.CoeffID()])
		wire := term.WireID()
		if term.IsConstant() {
			wire = 0
		} else if wire < len(s.fixed) {
			value.Mul(&value, &s.fixed[wire])
			wire = 0
		}
		target[wire].Add(&target[wire], &value)
	}
}

// lagrangeCursor computes L_x(t) = (t^D-1)*x / (D*(t-x)) in
// bit-reversed order. Each inversion batch is bounded independently of D.
type lagrangeCursor struct {
	point, generator, prefactor fr.Element
	width, index                int
	blockRoots, denominators    fr.Vector
	weights                     fr.Vector
}

func newLagrangeCursor(point fr.Element, size int) (*lagrangeCursor, error) {
	g, err := fft.Generator(uint64(size))
	if err != nil {
		return nil, err
	}
	one := fr.One()
	var prefactor, sizeElement fr.Element
	prefactor.Exp(point, big.NewInt(int64(size))).Sub(&prefactor, &one)
	if prefactor.IsZero() {
		return nil, errors.New("QAP factor point lies in the interpolation domain")
	}
	sizeElement.SetUint64(uint64(size))
	prefactor.Div(&prefactor, &sizeElement)
	block := min(size, 4096)
	blockRoots := make(fr.Vector, block)
	var step fr.Element
	step.Exp(g, big.NewInt(int64(size/block)))
	root := one
	for i := range blockRoots {
		j := reverseIndex(i, bits.Len(uint(block-1)))
		blockRoots[j] = root
		root.Mul(&root, &step)
	}
	return &lagrangeCursor{
		point: point, generator: g, prefactor: prefactor, width: bits.Len(uint(size - 1)),
		blockRoots: blockRoots, denominators: make(fr.Vector, block),
	}, nil
}

func reverseIndex(index, width int) int {
	return int(bits.Reverse64(uint64(index)) >> (64 - width))
}

func (c *lagrangeCursor) next() fr.Element {
	offset := c.index % len(c.blockRoots)
	if offset == 0 {
		exponent := int64(reverseIndex(c.index, c.width))
		var delta, domainPoint fr.Element
		delta.Exp(c.generator, big.NewInt(exponent))
		for i, root := range c.blockRoots {
			domainPoint.Mul(&root, &delta)
			c.denominators[i].Sub(&c.point, &domainPoint)
		}
		c.weights = fr.BatchInvert(c.denominators)
		delta.Mul(&delta, &c.prefactor)
		for i, root := range c.blockRoots {
			domainPoint.Mul(&root, &delta)
			c.weights[i].Mul(&c.weights[i], &domainPoint)
		}
	}
	c.index++
	return c.weights[offset]
}
