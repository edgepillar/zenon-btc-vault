package bqs

import (
	"errors"
	"fmt"
	"slices"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/witness"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
)

// LinkedInput binds an R1CS input to a common witness wire. A Shared index
// of -1 substitutes the selected statement's fixed field value.
type LinkedInput struct {
	Shared int
	Fixed  fr.Element
}

// LinkedBlock contains the bindings of the source's public and secret input
// wires in R1CS order after the implicit one wire.
type LinkedBlock struct {
	Source *bn254cs.R1CS
	Inputs []LinkedInput
}

type linkedStage struct {
	layout   *RowMeasurement
	inputs   []LinkedInput
	firstBit int
	firstRow int
	products *productSubstitution
}

// LinkedSystem reuses compiled blocks while assigning one Boolean coordinate
// range to each shared field word. Internal words follow in block order.
type LinkedSystem struct {
	stages                []linkedStage
	sharedOffsets         []int
	bits, rows, templates int
}

func NewLinkedSystem(sharedWires int, blocks []LinkedBlock) (*LinkedSystem, error) {
	if sharedWires < 0 || sharedWires > maxWitnessBits/fr.Bits || len(blocks) == 0 {
		return nil, errors.New("invalid linked Boolean system dimensions")
	}
	widths := make([]int, sharedWires)
	layouts := make(map[*bn254cs.R1CS]*RowMeasurement)
	system := &LinkedSystem{stages: make([]linkedStage, 0, len(blocks)), sharedOffsets: make([]int, sharedWires+1)}
	for i, block := range blocks {
		layout, exists := layouts[block.Source]
		if !exists {
			var err error
			layout, err = linkedStageLayout(block.Source)
			if err != nil {
				return nil, fmt.Errorf("linked block %d: %w", i, err)
			}
			layouts[block.Source] = layout
		}
		if len(block.Inputs) != block.Source.GetNbPublicVariables()+block.Source.GetNbSecretVariables()-1 {
			return nil, fmt.Errorf("linked block %d has the wrong input count", i)
		}
		internalBits := layout.bits
		for wire, input := range block.Inputs {
			width := layout.wireWidth(wire + 1)
			internalBits -= width
			switch {
			case input.Shared == -1:
				if width == 1 && !input.Fixed.IsZero() && !input.Fixed.IsOne() {
					return nil, fmt.Errorf("linked block %d input %d requires a Boolean constant", i, wire)
				}
			case input.Shared < 0 || input.Shared >= sharedWires:
				return nil, fmt.Errorf("linked block %d input %d refers to an unknown shared wire", i, wire)
			default:
				if widths[input.Shared] == 0 || widths[input.Shared] > width {
					widths[input.Shared] = width
				}
			}
		}
		if internalBits > maxWitnessBits-system.bits {
			return nil, errors.New("linked Boolean witness exceeds the prototype limit")
		}
		system.stages = append(system.stages, linkedStage{
			layout: layout, inputs: slices.Clone(block.Inputs), firstBit: system.bits, firstRow: system.rows,
		})
		system.bits += internalBits
		system.rows += layout.constraints
	}
	for i, width := range widths {
		if width == 0 {
			return nil, fmt.Errorf("linked shared wire %d has no consumer", i)
		}
		system.sharedOffsets[i+1] = system.sharedOffsets[i] + width
	}
	sharedBits := system.SharedBits()
	if sharedBits > maxWitnessBits-system.bits {
		return nil, errors.New("linked Boolean witness exceeds the prototype limit")
	}
	for i := range system.stages {
		system.stages[i].firstBit += sharedBits
	}
	system.bits += sharedBits
	system.templates = len(layouts)
	return system, nil
}

func (s *LinkedSystem) WitnessBits() int { return s.bits }
func (s *LinkedSystem) Constraints() int { return s.rows }
func (s *LinkedSystem) CosetSize() int   { return 2 }
func (s *LinkedSystem) Templates() int   { return s.templates }
func (s *LinkedSystem) SharedBits() int  { return s.sharedOffsets[len(s.sharedOffsets)-1] }

func (s *LinkedSystem) SharedBitOffset(wire int) int { return s.sharedOffsets[wire] }

// Pack solves one block at a time and writes its internal words to a
// single witness buffer. It encodes each shared word once.
func (s *LinkedSystem) Pack(shared fr.Vector) ([]byte, error) {
	if len(shared)+1 != len(s.sharedOffsets) {
		return nil, errors.New("unexpected shared field witness length")
	}
	packed := make([]byte, (s.bits+7)/8)
	for i, value := range shared {
		start, end := s.sharedOffsets[i], s.sharedOffsets[i+1]
		if !packWord(packed, start, end-start, value) {
			return nil, fmt.Errorf("linked shared wire %d is not Boolean", i)
		}
	}
	for i, stage := range s.stages {
		if err := stage.pack(packed, shared); err != nil {
			return nil, fmt.Errorf("linked block %d: %w", i, err)
		}
	}
	return packed, nil
}

func (s *LinkedSystem) unpackShared(packed []byte) fr.Vector {
	shared := make(fr.Vector, len(s.sharedOffsets)-1)
	for i := range shared {
		start, end := s.sharedOffsets[i], s.sharedOffsets[i+1]
		shared[i] = unpackWord(packed, start, end-start)
	}
	return shared
}

// CheckRows reconstructs the stages from the packed witness and the fixed
// statement. It evaluates the retained rows without solving the R1CS.
func (s *LinkedSystem) CheckRows(packed []byte) error {
	return s.visitSatisfiedRows(packed, nil)
}

func (s *LinkedSystem) visitSatisfiedRows(packed []byte, visit func(int, fr.Element, fr.Element, fr.Element) error) error {
	return s.visitPackedStages(packed, func(stage linkedStage, values fr.Vector) error {
		return stage.layout.visitSatisfiedRows(values, stage.firstRow, visit)
	})
}

func (s *LinkedSystem) visitPackedStages(packed []byte, visit func(linkedStage, fr.Vector) error) error {
	if err := checkPackedLength(packed, s.bits); err != nil {
		return err
	}
	shared := s.unpackShared(packed)
	var values fr.Vector
	for i, stage := range s.stages {
		if cap(values) < stage.layout.wires {
			values = make(fr.Vector, stage.layout.wires)
		} else {
			values = values[:stage.layout.wires]
		}
		stage.fillInputs(values, shared)
		stage.layout.unpackSuffix(packed, stage.firstBit, len(stage.inputs)+1, values, stage.productWires())
		if err := visit(stage, values); err != nil {
			return fmt.Errorf("linked block %d: %w", i, err)
		}
	}
	return nil
}

func (s linkedStage) fillInputs(values, shared fr.Vector) {
	values[0].SetOne()
	for i, input := range s.inputs {
		if input.Shared == -1 {
			values[i+1] = input.Fixed
		} else {
			values[i+1] = shared[input.Shared]
		}
	}
}

func (s linkedStage) pack(packed []byte, shared fr.Vector) error {
	inputs := make(fr.Vector, len(s.inputs)+1)
	s.fillInputs(inputs, shared)
	assignment, err := witness.New(fr.Modulus())
	if err != nil {
		return err
	}
	feed := make(chan any, len(s.inputs))
	for _, value := range inputs[1:] {
		feed <- value
	}
	close(feed)
	source := s.layout.source
	if err := assignment.Fill(source.GetNbPublicVariables()-1, source.GetNbSecretVariables(), feed); err != nil {
		return err
	}
	result, err := source.Solve(assignment)
	if err != nil {
		return err
	}
	solution, ok := result.(*bn254cs.R1CSSolution)
	if !ok || len(solution.W) != s.layout.wires || !slices.Equal(solution.W[:len(inputs)], inputs) {
		return errors.New("resolved linked assignment differs from its input bindings")
	}
	return s.layout.packSuffix(packed, s.firstBit, len(inputs), solution.W, s.productWires())
}
