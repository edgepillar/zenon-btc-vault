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
	if err := s.rankOneRowFactors(weights, z0, &outsideBits, a, b); err != nil {
		return err
	}
	finishFactorOffsets(weights, rows, constraintPoints, 2, z0, &outsideBits, &a[0], &b[0])
	if err := visit(0, a[0], b[0]); err != nil {
		return err
	}
	coordinate := 1
	for wire := len(s.fixed); wire < s.wires; wire++ {
		if _, aliased := s.aliases[wire]; aliased {
			continue
		}
		width := s.wireWidth(wire)
		if err := emitWordFactors(weights, coordinate, width, a[wire], b[wire], visit); err != nil {
			return err
		}
		coordinate += width
	}
	for ; coordinate <= size-constraintPoints-2; coordinate++ {
		weight := weights.next()
		if err := visit(coordinate, weight, weight); err != nil {
			return err
		}
	}
	return nil
}

func (s *RowMeasurement) rankOneRowFactors(weights *lagrangeCursor, z0, outsideBits *fr.Element, a, b fr.Vector) error {
	if err := s.walkRows(func(_ int, row *constraint.R1C) error {
		even, odd := weights.next(), weights.next()
		outsideBits.Add(outsideBits, &even).Add(outsideBits, &odd)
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
	s.expandAliasFactors(a, b)
	return nil
}

func (s *RowMeasurement) expandAliasFactors(a, b fr.Vector) {
	for wire, expression := range s.aliases {
		s.accumulateFactor(a, expression, &a[wire])
		s.accumulateFactor(b, expression, &b[wire])
	}
}

func finishFactorOffsets(weights *lagrangeCursor, rows, constraintPoints, coset int, z0, outsideBits, a0, b0 *fr.Element) fr.Element {
	for i := coset * rows; i < constraintPoints; i += coset {
		for range coset - 1 {
			weight := weights.next()
			outsideBits.Add(outsideBits, &weight)
		}
		out := weights.next()
		outsideBits.Add(outsideBits, &out)
		var scaled fr.Element
		a0.Add(a0, scaled.Mul(&out, z0))
	}
	d0, rho := weights.next(), weights.next()
	outsideBits.Add(outsideBits, &d0).Add(outsideBits, &rho)
	a0.Add(a0, &rho)
	b0.Add(b0, &d0).Add(b0, &rho)
	// All Lagrange basis polynomials sum to one. Subtract the weight of
	// every Booleanity point from the constant term of A.
	one := fr.One()
	a0.Add(a0, outsideBits).Sub(a0, &one)
	return rho
}

func emitWordFactors(weights *lagrangeCursor, coordinate, width int, a, b fr.Element, visit func(int, fr.Element, fr.Element) error) error {
	for bit := range width {
		weight := weights.next()
		var x, y fr.Element
		x.Add(&a, &weight)
		y.Add(&b, &weight)
		if err := visit(coordinate+bit, x, y); err != nil {
			return err
		}
		a.Double(&a)
		b.Double(&b)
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
	blockRoots := subgroupRootBatch(g, size)
	return &lagrangeCursor{
		point: point, generator: g, prefactor: prefactor, width: bits.Len(uint(size - 1)),
		blockRoots: blockRoots, denominators: make(fr.Vector, len(blockRoots)), weights: make(fr.Vector, len(blockRoots)),
	}, nil
}

// The low bits of a bit-reversed index select these roots. The remaining
// index bits multiply the entire batch by the same subgroup element.
func subgroupRootBatch(generator fr.Element, size int) fr.Vector {
	block := min(size, 4096)
	roots := make(fr.Vector, block)
	var step fr.Element
	step.Exp(generator, big.NewInt(int64(size/block)))
	root := fr.One()
	for i := range roots {
		j := reverseIndex(i, bits.Len(uint(block-1)))
		roots[j] = root
		root.Mul(&root, &step)
	}
	return roots
}

func invertShiftedRoots(point, shift fr.Element, roots, denominators, reciprocals fr.Vector) {
	for i, root := range roots {
		denominators[i].Mul(&root, &shift)
		denominators[i].Sub(&point, &denominators[i])
	}
	invertNonzeroBatch(denominators, reciprocals)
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
		invertShiftedRoots(c.point, delta, c.blockRoots, c.denominators, c.weights)
		delta.Mul(&delta, &c.prefactor)
		for i, root := range c.blockRoots {
			domainPoint.Mul(&root, &delta)
			c.weights[i].Mul(&c.weights[i], &domainPoint)
		}
	}
	c.index++
	return c.weights[offset]
}

// The disjoint interpolation domains ensure that each denominator is
// nonzero. Reuse the destination vector for the prefix products.
func invertNonzeroBatch(values, inverses fr.Vector) {
	product := fr.One()
	for i := range values {
		inverses[i] = product
		product.Mul(&product, &values[i])
	}
	product.Inverse(&product)
	for i := len(values) - 1; i >= 0; i-- {
		inverses[i].Mul(&inverses[i], &product)
		product.Mul(&product, &values[i])
	}
}
