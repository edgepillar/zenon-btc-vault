package bqs

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

type stageFactors[E any] struct{ left, right []E }

func (f *stageFactors[E]) reset(size int) {
	if cap(f.left) < size {
		f.left, f.right = make([]E, size), make([]E, size)
		return
	}
	f.left, f.right = f.left[:size], f.right[:size]
	clear(f.left)
	clear(f.right)
}

// EvaluateFactors evaluates the statement's rank-one factors at a point
// outside the interpolation subgroup. It visits the constant, shared and
// internal coordinates in witness order and then visits padding.
// A first pass gathers the common factors. A second pass emits the private
// factors one block at a time, so the scratch vectors fit the largest block.
func (s *LinkedSystem) EvaluateFactors(point fr.Element, visit func(int, fr.Element, fr.Element) error) error {
	return s.evaluateFactors(point, 2, false, visit)
}

// EvaluateFactors streams the factors of the substituted quadratic system.
func (s *LinkedQuadraticSystem) EvaluateFactors(point fr.Element, visit func(int, fr.Element, fr.Element) error) error {
	return s.linked.evaluateFactors(point, s.coset, false, visit)
}

// EvaluateUnpaddedFactors streams the factors that use one Booleanity point
// per witness bit. The row subgroup is unchanged.
func (s *LinkedQuadraticSystem) EvaluateUnpaddedFactors(point fr.Element, visit func(int, fr.Element, fr.Element) error) error {
	return s.linked.evaluateFactors(point, s.coset, true, visit)
}

func (s *LinkedSystem) evaluateFactors(point fr.Element, coset int, unpadded bool, visit func(int, fr.Element, fr.Element) error) error {
	if visit == nil {
		return errors.New("a QAP factor visitor is required")
	}
	size, constraintPoints := QuadraticDomainSize(s.rows, s.bits, coset)
	points := size
	if unpadded {
		points = constraintPoints + s.bits + 2
	}
	weights, err := newPrefixLagrangeCursor(point, size, points)
	if err != nil {
		return err
	}
	var local stageFactors[fr.Element]
	commonLeft, commonRight := make(fr.Vector, len(s.sharedOffsets)), make(fr.Vector, len(s.sharedOffsets))
	digitLeft, digitRight := make(fr.Vector, s.SharedBits()), make(fr.Vector, s.SharedBits())
	z0 := new(fr.Element).SetUint64(uint64(size / constraintPoints))
	var outsideBits fr.Element
	for i, stage := range s.stages {
		local.reset(stage.layout.wires)
		if err := stage.productRowFactors(weights, coset, z0, &outsideBits, local); err != nil {
			return fmt.Errorf("linked block %d: %w", i, err)
		}
		commonLeft[0].Add(&commonLeft[0], &local.left[0])
		commonRight[0].Add(&commonRight[0], &local.right[0])
		for wire, input := range stage.inputs {
			a, b := local.left[wire+1], local.right[wire+1]
			index := input.Shared + 1
			if input.Shared == -1 {
				a.Mul(&a, &input.Fixed)
				b.Mul(&b, &input.Fixed)
			}
			commonLeft[index].Add(&commonLeft[index], &a)
			commonRight[index].Add(&commonRight[index], &b)
		}
		for wire, digit := range stage.layout.inputBits {
			input := stage.inputs[digit.wire-1]
			if input.Shared == -1 {
				if readFieldBit(input.Fixed, digit.shift) != 0 {
					commonLeft[0].Add(&commonLeft[0], &local.left[wire])
					commonRight[0].Add(&commonRight[0], &local.right[wire])
				}
				continue
			}
			coordinate := s.sharedOffsets[input.Shared] + digit.shift
			if coordinate < s.sharedOffsets[input.Shared+1] {
				digitLeft[coordinate].Add(&digitLeft[coordinate], &local.left[wire])
				digitRight[coordinate].Add(&digitRight[coordinate], &local.right[wire])
			}
		}
	}
	finishFactorOffsets(weights, s.rows, constraintPoints, coset, z0, &outsideBits, &commonLeft[0], &commonRight[0])
	if err := visit(0, commonLeft[0], commonRight[0]); err != nil {
		return err
	}
	for i := range len(s.sharedOffsets) - 1 {
		start, end := s.sharedOffsets[i], s.sharedOffsets[i+1]
		if err := emitWordFactors(weights, start+1, end-start, commonLeft[i+1], commonRight[i+1], func(i int, a, b fr.Element) error {
			a.Add(&a, &digitLeft[i-1])
			b.Add(&b, &digitRight[i-1])
			return visit(i, a, b)
		}); err != nil {
			return err
		}
	}
	rows, err := newPrefixLagrangeCursor(point, size, points)
	if err != nil {
		return err
	}
	coordinate := s.SharedBits() + 1
	var discarded fr.Element
	for i, stage := range s.stages {
		local.reset(stage.layout.wires)
		if err := stage.productRowFactors(rows, coset, z0, &discarded, local); err != nil {
			return fmt.Errorf("linked block %d: %w", i, err)
		}
		for wire := len(stage.inputs) + 1; wire < stage.layout.wires; wire++ {
			if _, shared := stage.layout.inputBits[wire]; shared {
				continue
			}
			if _, alias := stage.layout.aliases[wire]; alias {
				continue
			}
			if _, product := stage.productWires()[wire]; product {
				continue
			}
			width := stage.layout.wireWidth(wire)
			if err := emitWordFactors(weights, coordinate, width, local.left[wire], local.right[wire], visit); err != nil {
				return err
			}
			coordinate += width
		}
	}
	if coordinate != s.bits+1 {
		return errors.New("linked QAP factors do not cover the full witness")
	}
	for ; coordinate <= points-constraintPoints-2; coordinate++ {
		weight := weights.next()
		if err := visit(coordinate, weight, weight); err != nil {
			return err
		}
	}
	return nil
}

func (s linkedStage) productRowFactors(weights *lagrangeCursor, coset int, z0, outsideBits *fr.Element, factors stageFactors[fr.Element]) error {
	layout := s.layout
	if s.products == nil {
		return layout.rankOneRowFactors(weights, z0, outsideBits, factors.left, factors.right)
	}
	if err := s.walkProductRows(func(_ int, row productRow[fr.Element]) error {
		if len(row.extra)+2 > coset {
			return errors.New("quadratic row exceeds the QAP coset size")
		}
		left, weight := weights.nextRow()
		outsideBits.Add(outsideBits, &weight)
		var scaled fr.Element
		layout.accumulateFactor(factors.left, row.left, scaled.Mul(&left, z0))
		layout.accumulateFactor(factors.right, row.right, &weight)
		for _, product := range row.extra {
			left, weight := weights.nextRow()
			outsideBits.Add(outsideBits, &weight)
			layout.accumulateFactor(factors.left, product.left, scaled.Mul(&left, z0))
			layout.accumulateFactor(factors.right, product.right, scaled.Mul(&weight, &product.scale))
		}
		for range coset - len(row.extra) - 2 {
			weight := weights.next()
			outsideBits.Add(outsideBits, &weight)
		}
		left, out := weights.nextRow()
		outsideBits.Add(outsideBits, &out)
		factors.left[0].Add(&factors.left[0], scaled.Mul(&left, z0))
		layout.accumulateFactor(factors.right, row.out, scaled.Neg(&out))
		return nil
	}); err != nil {
		return err
	}
	layout.expandAliasFactors(factors.left, factors.right)
	return nil
}

// QAPEvaluation holds the values at one point of the two witness
// factors, the row remainder and the key-copy and other-copy quotients.
type QAPEvaluation struct {
	A, B, Remainder            fr.Element
	KeyQuotient, OtherQuotient fr.Element
}

// EvaluateWitness evaluates the rank-one witness polynomials directly from
// the packed bits and row evaluations, without a dense polynomial vector.
func (s *LinkedSystem) EvaluateWitness(packed []byte, point fr.Element) (QAPEvaluation, error) {
	return s.evaluateWitness(packed, point, 2, false)
}

// EvaluateWitness evaluates the substituted system from its packed witness.
func (s *LinkedQuadraticSystem) EvaluateWitness(packed []byte, point fr.Element) (QAPEvaluation, error) {
	return s.linked.evaluateWitness(packed, point, s.coset, false)
}

// EvaluateUnpaddedWitness evaluates the QAP with the exact Boolean bit count.
func (s *LinkedQuadraticSystem) EvaluateUnpaddedWitness(packed []byte, point fr.Element) (QAPEvaluation, error) {
	return s.linked.evaluateWitness(packed, point, s.coset, true)
}

func (s *LinkedSystem) evaluateWitness(packed []byte, point fr.Element, coset int, unpadded bool) (result QAPEvaluation, err error) {
	size, constraintPoints := QuadraticDomainSize(s.rows, s.bits, coset)
	points := size
	if unpadded {
		points = constraintPoints + s.bits + 2
	}
	weights, err := newPrefixLagrangeCursor(point, size, points)
	if err != nil {
		return result, err
	}
	rowWeights, err := newLagrangeCursor(point, constraintPoints)
	if err != nil {
		return result, err
	}
	rowScale := new(fr.Element).SetUint64(uint64(size / constraintPoints))
	var outsideBits fr.Element
	err = s.visitSatisfiedProducts(packed, coset, func(_ int, products []evaluatedProduct[fr.Element], out fr.Element) error {
		for _, product := range products {
			left, weight := weights.nextRow()
			rowWeight := rowWeights.next()
			outsideBits.Add(&outsideBits, &weight)
			var term fr.Element
			result.A.Add(&result.A, term.Mul(&left, &product.left))
			result.B.Add(&result.B, term.Mul(&weight, &product.right))
			result.Remainder.Add(&result.Remainder, term.Mul(&rowWeight, &product.value))
		}
		for range coset - len(products) - 1 {
			weight := weights.next()
			outsideBits.Add(&outsideBits, &weight)
			rowWeights.next()
		}
		left, last := weights.nextRow()
		rowLast := rowWeights.next()
		outsideBits.Add(&outsideBits, &last)
		result.A.Add(&result.A, &left)
		var term fr.Element
		result.B.Sub(&result.B, term.Mul(&last, &out))
		result.Remainder.Sub(&result.Remainder, term.Mul(&rowLast, &out))
		return nil
	})
	if err != nil {
		return result, err
	}
	result.A.Mul(&result.A, rowScale)
	atRho := finishFactorOffsets(weights, s.rows, constraintPoints, coset, rowScale, &outsideBits, &result.A, &result.B)
	var selected fr.Element
	for bit := range s.bits {
		weight := weights.next()
		if packed[bit/8]&(1<<(bit%8)) != 0 {
			selected.Add(&selected, &weight)
		}
	}
	one := fr.One()
	result.A.Add(&result.A, &selected)
	result.B.Add(&result.B, &selected)

	allRoots := weights.vanishing(size)
	var rowRoots, rho, z0, numerator, scaled fr.Element
	rowRoots.Exp(point, big.NewInt(int64(constraintPoints))).Sub(&rowRoots, &one)
	z0.Div(&allRoots, &rowRoots)
	rho.Exp(weights.generator, big.NewInt(int64(reverseIndex(constraintPoints+1, weights.width))))
	numerator.Mul(&result.A, &result.B).Sub(&numerator, scaled.Mul(&z0, &result.Remainder))
	result.OtherQuotient.Mul(&numerator, scaled.Sub(&point, &rho)).Div(&result.OtherQuotient, &allRoots)
	result.KeyQuotient.Sub(&numerator, &atRho).Div(&result.KeyQuotient, &allRoots)
	return result, nil
}
