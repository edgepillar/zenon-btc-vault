package bqs

import (
	"errors"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr/fft"
	"github.com/consensys/gnark/constraint"
)

type wideLagrangeCursor = interpolationCursor[fr.Element, *fr.Element]

// EvaluateUnpaddedFactors streams the statement's A_i(t), B_i(t) in
// witness order, starting with the constant coordinate. It needs only
// the public instance, verifying key and an evaluation point. Two passes
// through the rows keep private coefficient arrays local to one block.
func (s *WideLinkedSystem) EvaluateUnpaddedFactors(point fr.Element, visit func(int, fr.Element, fr.Element) error) error {
	if visit == nil {
		return errors.New("a wider QAP factor visitor is required")
	}
	size, rowPoints := QuadraticDomainSize(s.rows, s.bits, s.coset)
	points := rowPoints + s.bits + 2
	weights, err := newInterpolationCursor[fr.Element, *fr.Element](point, size, points, fft.Generator)
	if err != nil {
		return err
	}
	rowScale := *new(fr.Element).SetUint64(uint64(size / rowPoints))
	var stageValues stageFactors[fr.Element]
	var common stageFactors[fr.Element]
	common.reset(s.sharedWires + 1)
	var outsideBits fr.Element
	for i, stage := range s.stages {
		stageValues.reset(len(stage.Inputs) + 1 + len(stage.layout.boolean))
		if err := stage.qapFactors(weights, s.coset, &rowScale, &outsideBits, stageValues); err != nil {
			return fmt.Errorf("wider block %d: %w", i, err)
		}
		common.left[0].Add(&common.left[0], &stageValues.left[0])
		common.right[0].Add(&common.right[0], &stageValues.right[0])
		for j, input := range stage.Inputs {
			left, right := stageValues.left[j+1], stageValues.right[j+1]
			if input.Shared == -1 {
				left.Mul(&left, &input.Fixed)
				right.Mul(&right, &input.Fixed)
			}
			k := input.Shared + 1
			common.left[k].Add(&common.left[k], &left)
			common.right[k].Add(&common.right[k], &right)
		}
	}
	if weights.index != s.rows*s.coset {
		return errors.New("the wider QAP factors do not cover every row")
	}
	finishFactorOffsets(weights, s.rows, rowPoints, s.coset, &rowScale, &outsideBits, &common.left[0], &common.right[0])
	if err := visit(0, common.left[0], common.right[0]); err != nil {
		return err
	}
	coordinate := 1
	for i := 1; i <= s.sharedWires; i++ {
		if err := emitWordFactors(weights, coordinate, fr.Bits, common.left[i], common.right[i], visit); err != nil {
			return err
		}
		coordinate += fr.Bits
	}
	rows, err := newInterpolationCursor[fr.Element, *fr.Element](point, size, points, fft.Generator)
	if err != nil {
		return err
	}
	for i, stage := range s.stages {
		first := len(stage.Inputs) + 1
		stageValues.reset(first + len(stage.layout.boolean))
		if err := stage.qapFactors(rows, s.coset, &rowScale, nil, stageValues); err != nil {
			return fmt.Errorf("wider block %d: %w", i, err)
		}
		for j, oneBit := range stage.layout.boolean {
			wire := first + j
			if _, aliased := stage.layout.aliases[wire]; aliased {
				continue
			}
			if _, substituted := stage.productWires()[wire]; substituted {
				continue
			}
			width := fr.Bits
			if oneBit {
				width = 1
			}
			if err := emitWordFactors(weights, coordinate, width, stageValues.left[wire], stageValues.right[wire], visit); err != nil {
				return err
			}
			coordinate += width
		}
	}
	if coordinate != s.bits+1 || weights.index != points {
		return errors.New("the wider QAP factors do not cover every witness coordinate")
	}
	return nil
}

func (s wideStage) qapFactors(weights *wideLagrangeCursor, coset int, rowScale, outsideBits *fr.Element, result stageFactors[fr.Element]) error {
	next := func() (fr.Element, fr.Element) {
		left, right := weights.nextRow()
		if outsideBits != nil {
			outsideBits.Add(outsideBits, &right)
		}
		return left, right
	}
	addProduct := func(left, right constraint.LinearExpression, scale *fr.Element) {
		leftWeight, rightWeight := next()
		s.accumulateQAPTerms(result.left, left, leftWeight.Mul(&leftWeight, rowScale))
		s.accumulateQAPTerms(result.right, right, rightWeight.Mul(&rightWeight, scale))
	}
	one := fr.One()
	err := s.walkProductRows(func(row productRow[fr.Element]) error {
		empty := coset - len(row.extra) - 2
		if empty < 0 {
			return errors.New("wider quadratic row exceeds the QAP coset size")
		}
		addProduct(row.left, row.right, &one)
		for _, extra := range row.extra {
			addProduct(extra.left, extra.right, &extra.scale)
		}
		if outsideBits == nil {
			weights.index += empty
		} else {
			for range empty {
				next()
			}
		}
		left, out := next()
		result.left[0].Add(&result.left[0], left.Mul(&left, rowScale))
		s.accumulateQAPTerms(result.right, row.out, out.Neg(&out))
		return nil
	})
	if err != nil {
		return err
	}
	for wire, form := range s.layout.aliases {
		s.accumulateQAPTerms(result.left, form, &result.left[wire])
		s.accumulateQAPTerms(result.right, form, &result.right[wire])
	}
	return nil
}

func (s wideStage) accumulateQAPTerms(target []fr.Element, form constraint.LinearExpression, scale *fr.Element) {
	for _, term := range form {
		var value fr.Element
		value.Mul(scale, &s.Source.Coefficients[term.CoeffID()])
		wire := term.WireID()
		if term.IsConstant() {
			wire = 0
		}
		target[wire].Add(&target[wire], &value)
	}
}
