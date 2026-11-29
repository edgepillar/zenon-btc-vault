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
		leftEven, even := weights.nextRow()
		leftOdd, odd := weights.nextRow()
		outsideBits.Add(outsideBits, &even).Add(outsideBits, &odd)
		var scaled fr.Element
		scaled.Mul(&leftEven, z0)
		s.accumulateFactor(a, row.L, &scaled)
		s.accumulateFactor(b, row.R, &even)
		scaled.Mul(&leftOdd, z0)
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

func finishFactorOffsets[E any, P interpolationScalar[E]](weights *interpolationCursor[E, P], rows, constraintPoints, coset int,
	z0, outsideBits, a0, b0 *E) E {
	for i := coset * rows; i < constraintPoints; i += coset {
		for range coset - 1 {
			weight := weights.next()
			P(outsideBits).Add(outsideBits, &weight)
		}
		left, out := weights.nextRow()
		P(outsideBits).Add(outsideBits, &out)
		var scaled E
		P(&scaled).Mul(&left, z0)
		P(a0).Add(a0, &scaled)
	}
	d0, rho := weights.next(), weights.next()
	P(outsideBits).Add(outsideBits, &d0)
	P(outsideBits).Add(outsideBits, &rho)
	P(a0).Add(a0, &rho)
	P(b0).Add(b0, &d0)
	P(b0).Add(b0, &rho)
	// All Lagrange basis polynomials sum to one. Subtract the weight of
	// every Booleanity point from the constant term of A.
	var one E
	P(&one).SetOne()
	P(a0).Add(a0, outsideBits)
	P(a0).Sub(a0, &one)
	return rho
}

func emitWordFactors[E any, P interpolationScalar[E]](weights *interpolationCursor[E, P], coordinate, width int, a, b E,
	visit func(int, E, E) error) error {
	for bit := range width {
		weight := weights.next()
		var x, y E
		P(&x).Add(&a, &weight)
		P(&y).Add(&b, &weight)
		if err := visit(coordinate+bit, x, y); err != nil {
			return err
		}
		P(&a).Add(&a, &a)
		P(&b).Add(&b, &b)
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
type interpolationCursor[E any, P interpolationScalar[E]] struct {
	point, generator, prefactor E
	width, index, batchStart    int
	blockRoots, denominators    []E
	weights                     []E
	shift, prefixScale          E
	omitted                     omittedCosets[E, P]
}

type lagrangeCursor = interpolationCursor[fr.Element, *fr.Element]

type interpolationScalar[E any] interface {
	scalarPointer[E]
	Exp(E, *big.Int) *E
	Inverse(*E) *E
	IsOne() bool
	IsZero() bool
	SetOne() *E
	SetUint64(uint64) *E
	Square(*E) *E
	Sub(*E, *E) *E
}

type omittedCoset[E any] struct {
	logSize int
	power   E
}

type omittedCosets[E any, P interpolationScalar[E]] []omittedCoset[E]

type bnOmittedCosets = omittedCosets[fr.Element, *fr.Element]

func newLagrangeCursor(point fr.Element, size int) (*lagrangeCursor, error) {
	return newPrefixLagrangeCursor(point, size, size)
}

// newPrefixLagrangeCursor keeps the first count points in bit-reversed
// order. Each aligned block in the omitted suffix is a coset whose root
// polynomial is X^(2^logSize) - power.
func newPrefixLagrangeCursor(point fr.Element, size, count int) (*lagrangeCursor, error) {
	return newInterpolationCursor[fr.Element, *fr.Element](point, size, count, fft.Generator)
}

func newInterpolationCursor[E any, P interpolationScalar[E]](point E, size, count int,
	generator func(uint64) (E, error)) (*interpolationCursor[E, P], error) {
	if count < 1 || count > size {
		return nil, errors.New("invalid QAP interpolation prefix")
	}
	g, err := generator(uint64(size))
	if err != nil {
		return nil, err
	}
	var one, prefactor, inverseSize E
	P(&one).SetOne()
	P(&prefactor).Exp(point, big.NewInt(int64(size)))
	P(&prefactor).Sub(&prefactor, &one)
	if P(&prefactor).IsZero() {
		return nil, errors.New("QAP factor point lies in the interpolation domain")
	}
	P(&inverseSize).SetUint64(uint64(size))
	P(&inverseSize).Inverse(&inverseSize)
	P(&prefactor).Mul(&prefactor, &inverseSize)
	blockRoots := subgroupRootBatch[E, P](g, size)
	cursor := &interpolationCursor[E, P]{
		point: point, generator: g, prefactor: prefactor, width: bits.Len(uint(size - 1)),
		batchStart: -1, blockRoots: blockRoots, denominators: make([]E, len(blockRoots)),
		weights: make([]E, len(blockRoots)),
	}
	if count < size {
		cursor.omitted = newOmittedCosets[E, P](g, size, count)
		denominator := cursor.omitted.evaluate(point)
		P(&cursor.prefixScale).Inverse(&denominator)
	}
	return cursor, nil
}

func newOmittedCosets[E any, P interpolationScalar[E]](generator E, size, count int) (omitted omittedCosets[E, P]) {
	width := bits.Len(uint(size - 1))
	for start := count; start < size; {
		logSize := bits.TrailingZeros(uint(start))
		exponent := reverseIndex(start, width) << logSize
		var power E
		P(&power).Exp(generator, big.NewInt(int64(exponent)))
		omitted = append(omitted, omittedCoset[E]{logSize, power})
		start += 1 << logSize
	}
	return omitted
}

func (o omittedCosets[E, P]) evaluate(point E) E {
	var value E
	P(&value).SetOne()
	var exponent int
	for _, coset := range o {
		for exponent < coset.logSize {
			P(&point).Square(&point)
			exponent++
		}
		var gap E
		P(&gap).Sub(&point, &coset.power)
		P(&value).Mul(&value, &gap)
	}
	return value
}

func (c *interpolationCursor[E, P]) vanishing(size int) (value E) {
	P(&value).SetUint64(uint64(size))
	P(&value).Mul(&value, &c.prefactor)
	if len(c.omitted) > 0 {
		P(&value).Mul(&value, &c.prefixScale)
	}
	return value
}

// The low bits of a bit-reversed index select these roots. The remaining
// index bits multiply the entire batch by the same subgroup element.
func subgroupRootBatch[E any, P interpolationScalar[E]](generator E, size int) []E {
	block := min(size, 4096)
	roots := make([]E, block)
	var step, root E
	P(&step).Exp(generator, big.NewInt(int64(size/block)))
	P(&root).SetOne()
	for i := range roots {
		j := reverseIndex(i, bits.Len(uint(block-1)))
		roots[j] = root
		P(&root).Mul(&root, &step)
	}
	return roots
}

func invertShiftedRoots[E any, P interpolationScalar[E]](point, shift E, roots, denominators, reciprocals []E) {
	for i, root := range roots {
		delta := &denominators[i]
		P(delta).Mul(&root, &shift)
		P(delta).Sub(&point, delta)
	}
	invertNonzeroBatch[E, P](denominators, reciprocals)
}

func reverseIndex(index, width int) int {
	return int(bits.Reverse64(uint64(index)) >> (64 - width))
}

func (c *interpolationCursor[E, P]) next() E {
	_, weight := c.nextRow()
	return weight
}

// nextRow returns the weight used for a row-left factor and the ordinary
// Lagrange weight. The row-left Z0 multiplier cancels the omitted vanishing
// polynomial at the root. Its weight only needs the common prefix scale.
func (c *interpolationCursor[E, P]) nextRow() (left, weight E) {
	offset := c.index % len(c.blockRoots)
	batchStart := c.index - offset
	if batchStart != c.batchStart {
		c.batchStart = batchStart
		exponent := int64(reverseIndex(batchStart, c.width))
		var delta, domainPoint E
		P(&c.shift).Exp(c.generator, big.NewInt(exponent))
		invertShiftedRoots[E, P](c.point, c.shift, c.blockRoots, c.denominators, c.weights)
		P(&delta).Mul(&c.shift, &c.prefactor)
		for i, root := range c.blockRoots {
			P(&domainPoint).Mul(&root, &delta)
			P(&c.weights[i]).Mul(&c.weights[i], &domainPoint)
		}
	}
	c.index++
	left = c.weights[offset]
	if len(c.omitted) == 0 {
		return left, left
	}
	var root E
	P(&root).Mul(&c.shift, &c.blockRoots[offset])
	omitted := c.omitted.evaluate(root)
	P(&left).Mul(&left, &c.prefixScale)
	P(&weight).Mul(&left, &omitted)
	return left, weight
}

// The disjoint interpolation domains ensure that each denominator is
// nonzero. Reuse the destination vector for the prefix products.
func invertNonzeroBatch[E any, P interpolationScalar[E]](values, inverses []E) {
	var product E
	P(&product).SetOne()
	for i := range values {
		inverses[i] = product
		P(&product).Mul(&product, &values[i])
	}
	P(&product).Inverse(&product)
	for i := len(values) - 1; i >= 0; i-- {
		P(&inverses[i]).Mul(&inverses[i], &product)
		P(&product).Mul(&product, &values[i])
	}
}
