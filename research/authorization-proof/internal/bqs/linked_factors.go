package bqs

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
)

type stageFactors struct{ left, right fr.Vector }

func (f *stageFactors) reset(size int) {
	if cap(f.left) < size {
		f.left, f.right = make(fr.Vector, size), make(fr.Vector, size)
		return
	}
	f.left, f.right = f.left[:size], f.right[:size]
	clear(f.left)
	clear(f.right)
}

// EvaluateRankOneFactors evaluates the statement's factors at a point
// outside the interpolation subgroup. It visits the constant, shared and
// internal coordinates in witness order and then visits padding.
// A first pass gathers the common factors. A second pass emits the private
// factors one block at a time, so the scratch vectors fit the largest block.
func (s *LinkedSystem) EvaluateRankOneFactors(point fr.Element, visit func(int, fr.Element, fr.Element) error) error {
	if visit == nil {
		return errors.New("a QAP factor visitor is required")
	}
	size, constraintPoints := RankOneDomainSize(s.rows, s.bits)
	weights, err := newLagrangeCursor(point, size)
	if err != nil {
		return err
	}
	var local stageFactors
	commonLeft, commonRight := make(fr.Vector, len(s.sharedOffsets)), make(fr.Vector, len(s.sharedOffsets))
	z0 := new(fr.Element).SetUint64(uint64(size / constraintPoints))
	var outsideBits fr.Element
	for i, stage := range s.stages {
		local.reset(stage.layout.wires)
		if err := stage.layout.rankOneRowFactors(weights, z0, &outsideBits, local.left, local.right); err != nil {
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
	}
	finishRankOneOffsets(weights, s.rows, constraintPoints, z0, &outsideBits, &commonLeft[0], &commonRight[0])
	if err := visit(0, commonLeft[0], commonRight[0]); err != nil {
		return err
	}
	for i := range len(s.sharedOffsets) - 1 {
		start, end := s.sharedOffsets[i], s.sharedOffsets[i+1]
		if err := emitRankOneWord(weights, start+1, end-start, commonLeft[i+1], commonRight[i+1], visit); err != nil {
			return err
		}
	}
	rows, err := newLagrangeCursor(point, size)
	if err != nil {
		return err
	}
	coordinate := s.SharedBits() + 1
	var discarded fr.Element
	for i, stage := range s.stages {
		local.reset(stage.layout.wires)
		if err := stage.layout.rankOneRowFactors(rows, z0, &discarded, local.left, local.right); err != nil {
			return fmt.Errorf("linked block %d: %w", i, err)
		}
		for wire := len(stage.inputs) + 1; wire < stage.layout.wires; wire++ {
			if _, alias := stage.layout.aliases[wire]; alias {
				continue
			}
			width := stage.layout.wireWidth(wire)
			if err := emitRankOneWord(weights, coordinate, width, local.left[wire], local.right[wire], visit); err != nil {
				return err
			}
			coordinate += width
		}
	}
	if coordinate != s.bits+1 {
		return errors.New("linked QAP factors do not cover the full witness")
	}
	for ; coordinate <= size-constraintPoints-2; coordinate++ {
		weight := weights.next()
		if err := visit(coordinate, weight, weight); err != nil {
			return err
		}
	}
	return nil
}

// RankOneEvaluation holds the values at one point of the two witness
// factors, the row remainder and the key-copy and other-copy quotients.
type RankOneEvaluation struct {
	A, B, Remainder            fr.Element
	KeyQuotient, OtherQuotient fr.Element
}

// EvaluateRankOneWitness evaluates the witness polynomials directly from
// the packed bits and row evaluations, without a dense polynomial vector.
func (s *LinkedSystem) EvaluateRankOneWitness(packed []byte, point fr.Element) (result RankOneEvaluation, err error) {
	size, constraintPoints := RankOneDomainSize(s.rows, s.bits)
	weights, err := newLagrangeCursor(point, size)
	if err != nil {
		return result, err
	}
	rowWeights, err := newLagrangeCursor(point, constraintPoints)
	if err != nil {
		return result, err
	}
	rowScale := new(fr.Element).SetUint64(uint64(size / constraintPoints))
	var outsideBits fr.Element
	err = s.visitAssignments(packed, func(stage linkedStage, values fr.Vector) error {
		return stage.layout.walkRows(func(index int, row *constraint.R1C) error {
			left := stage.layout.linear(row.L, values)
			right := stage.layout.linear(row.R, values)
			out := stage.layout.linear(row.O, values)
			var product fr.Element
			if !product.Mul(&left, &right).Equal(&out) {
				return &RejectedRow{Index: stage.firstRow + index}
			}
			even, odd := weights.next(), weights.next()
			outsideBits.Add(&outsideBits, &even).Add(&outsideBits, &odd)
			var term fr.Element
			term.Mul(&even, &left).Add(&term, &odd).Mul(&term, rowScale)
			result.A.Add(&result.A, &term)
			result.B.Add(&result.B, term.Mul(&even, &right))
			result.B.Sub(&result.B, term.Mul(&odd, &out))
			even, odd = rowWeights.next(), rowWeights.next()
			result.Remainder.Add(&result.Remainder, term.Sub(&even, &odd).Mul(&term, &out))
			return nil
		})
	})
	if err != nil {
		return result, err
	}
	for i := 2 * s.rows; i < constraintPoints; i += 2 {
		even, odd := weights.next(), weights.next()
		outsideBits.Add(&outsideBits, &even).Add(&outsideBits, &odd)
		var term fr.Element
		result.A.Add(&result.A, term.Mul(&odd, rowScale))
	}
	d0, atRho := weights.next(), weights.next()
	outsideBits.Add(&outsideBits, &d0).Add(&outsideBits, &atRho)
	var selected fr.Element
	for bit := range s.bits {
		weight := weights.next()
		if packed[bit/8]&(1<<(bit%8)) != 0 {
			selected.Add(&selected, &weight)
		}
	}
	one := fr.One()
	result.A.Add(&result.A, &atRho).Add(&result.A, &selected).Add(&result.A, &outsideBits).Sub(&result.A, &one)
	result.B.Add(&result.B, &d0).Add(&result.B, &atRho).Add(&result.B, &selected)

	var allRoots, rowRoots, rho, z0, numerator, scaled fr.Element
	allRoots.Exp(point, big.NewInt(int64(size))).Sub(&allRoots, &one)
	rowRoots.Exp(point, big.NewInt(int64(constraintPoints))).Sub(&rowRoots, &one)
	z0.Div(&allRoots, &rowRoots)
	rho.Exp(weights.generator, big.NewInt(int64(reverseIndex(constraintPoints+1, weights.width))))
	numerator.Mul(&result.A, &result.B).Sub(&numerator, scaled.Mul(&z0, &result.Remainder))
	result.OtherQuotient.Mul(&numerator, scaled.Sub(&point, &rho)).Div(&result.OtherQuotient, &allRoots)
	result.KeyQuotient.Sub(&numerator, &atRho).Div(&result.KeyQuotient, &allRoots)
	return result, nil
}
