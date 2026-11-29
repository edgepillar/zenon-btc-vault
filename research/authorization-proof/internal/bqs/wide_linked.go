package bqs

import (
	"errors"
	"fmt"
	"math/bits"
	"slices"

	fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	bw6cs "github.com/consensys/gnark/constraint/bw6-761"
)

// WideLinkedInput binds a circuit input to a shared word or to a fixed
// public value when Shared is -1.
type WideLinkedInput struct {
	Shared int
	Fixed  fr.Element
}

type WideLinkedBlock struct {
	Source *bw6cs.R1CS
	Inputs []WideLinkedInput
}

type wideStage struct {
	WideLinkedBlock
	boolean  []bool
	products *productSubstitution
}

// WideLinkedSystem uses a single Boolean representation of each shared
// input and explicitly bounded Boolean columns for private words.
type WideLinkedSystem struct {
	stages      []wideStage
	sharedWires int
	bits, rows  int
	coset       int
}

func NewWideLinkedSystem(sharedWires int, blocks []WideLinkedBlock) (*WideLinkedSystem, error) {
	if sharedWires < 0 || sharedWires > maxWitnessBits/fr.Bits || len(blocks) == 0 {
		return nil, errors.New("invalid wider Boolean system dimensions")
	}
	system := &WideLinkedSystem{sharedWires: sharedWires, bits: sharedWires * fr.Bits, coset: 2}
	used := make([]bool, sharedWires)
	type layout struct {
		boolean []bool
		bits    int
	}
	layouts := make(map[*bw6cs.R1CS]layout)
	for i, block := range blocks {
		source := block.Source
		if source == nil || source.Type != constraint.SystemR1CS || source.GetNbConstraints() == 0 {
			return nil, fmt.Errorf("block %d requires a nonempty BW6-761 R1CS", i)
		}
		if len(source.GetCommitments().CommitmentIndexes()) != 0 {
			return nil, fmt.Errorf("block %d requires an external commitment", i)
		}
		first := source.GetNbPublicVariables() + source.GetNbSecretVariables()
		if len(block.Inputs) != first-1 {
			return nil, fmt.Errorf("unexpected input count of block %d", i)
		}
		for _, input := range block.Inputs {
			if input.Shared < -1 || input.Shared >= sharedWires {
				return nil, fmt.Errorf("invalid shared word in block %d", i)
			}
			if input.Shared >= 0 {
				used[input.Shared] = true
			}
		}
		wireLayout, ok := layouts[source]
		if !ok {
			iter := source.GetR1CIterator()
			private := source.GetNbInternalVariables()
			columns, single, err := explicitBooleanColumns(iter.Next, source.GetNbConstraints(), first, first+private)
			if err != nil {
				return nil, err
			}
			wireLayout = layout{columns, private*fr.Bits - single*(fr.Bits-1)}
			layouts[source] = wireLayout
		}
		if wireLayout.bits > maxWitnessBits-system.bits {
			return nil, errors.New("wider Boolean witness exceeds the prototype limit")
		}
		block.Inputs = slices.Clone(block.Inputs)
		system.stages = append(system.stages, wideStage{WideLinkedBlock: block, boolean: wireLayout.boolean})
		system.bits += wireLayout.bits
		system.rows += source.GetNbConstraints()
	}
	if slices.Contains(used, false) {
		return nil, errors.New("the wider system contains an unused shared word")
	}
	return system, nil
}

func (s *WideLinkedSystem) WitnessBits() int { return s.bits }
func (s *WideLinkedSystem) Constraints() int { return s.rows }
func (s *WideLinkedSystem) CosetSize() int   { return s.coset }

// SubstituteProducts removes private field words defined by a single
// product when each remaining use keeps the equation quadratic.
func (s *WideLinkedSystem) SubstituteProducts(maxTerms int) (*WideLinkedSystem, error) {
	if maxTerms < 2 || maxTerms > maxWitnessBits || len(s.stages) == 0 || s.stages[0].products != nil {
		return nil, errors.New("invalid wider product substitution")
	}
	result := *s
	result.stages = slices.Clone(s.stages)
	result.coset = 1 << bits.Len(uint(maxTerms-1))
	plans := make(map[*bw6cs.R1CS]*productSubstitution)
	for i := range result.stages {
		stage := &result.stages[i]
		plan, found := plans[stage.Source]
		if !found {
			first := len(stage.Inputs) + 1
			var err error
			plan, err = planProductSubstitution(stage.Source.GetNbConstraints(), maxTerms, stage.walkRows,
				func(wire int) bool {
					return wire >= first && wire-first < len(stage.boolean) && !stage.boolean[wire-first]
				},
				func(form constraint.LinearExpression) bool { return fixedLinearForm(form, 1) })
			if err != nil {
				return nil, fmt.Errorf("wider block %d: %w", i, err)
			}
			plans[stage.Source] = plan
		}
		stage.products = plan
		result.bits -= fr.Bits * len(plan.definitions)
		result.rows -= len(plan.definitions)
	}
	return &result, nil
}

func (s wideStage) walkRows(visit func(int, *constraint.R1C) error) error {
	iter := s.Source.GetR1CIterator()
	count := 0
	for row := iter.Next(); row != nil; row = iter.Next() {
		if err := visit(count, row); err != nil {
			return err
		}
		count++
	}
	if count != s.Source.GetNbConstraints() {
		return errors.New("the wider R1CS iterator did not expose every row")
	}
	return nil
}

func (s wideStage) productWires() map[int]productFactors {
	if s.products == nil {
		return nil
	}
	return s.products.definitions
}

func (s wideStage) product(factors productFactors, values fr.Vector) fr.Element {
	left := s.linear(factors.left, values)
	right := s.linear(factors.right, values)
	left.Mul(&left, &right)
	return left
}

func (s wideStage) linear(form constraint.LinearExpression, values fr.Vector) fr.Element {
	return linearValue[fr.Element, *fr.Element](s.Source.Coefficients, form, values)
}

func (s wideStage) inputs(shared fr.Vector) fr.Vector {
	values := make(fr.Vector, len(s.Inputs)+1)
	values[0].SetOne()
	for i, input := range s.Inputs {
		values[i+1] = input.Fixed
		if input.Shared >= 0 {
			values[i+1] = shared[input.Shared]
		}
	}
	return values
}

// Pack solves each block and writes its private words after the shared inputs.
func (s *WideLinkedSystem) Pack(shared fr.Vector) ([]byte, error) {
	if len(shared) != s.sharedWires {
		return nil, errors.New("unexpected wider shared witness length")
	}
	packed := make([]byte, (s.bits+7)/8)
	position := 0
	for _, value := range shared {
		word := value.Bytes()
		packBinaryWord(packed, position, fr.Bits, word[:])
		position += fr.Bits
	}
	for i, stage := range s.stages {
		fixed := stage.inputs(shared)
		w, err := witness.New(stage.Source.Field())
		if err != nil {
			return nil, err
		}
		feed := make(chan any, len(fixed)-1)
		for _, value := range fixed[1:] {
			feed <- value
		}
		close(feed)
		if err := w.Fill(stage.Source.GetNbPublicVariables()-1, stage.Source.GetNbSecretVariables(), feed); err != nil {
			return nil, err
		}
		result, err := stage.Source.Solve(w)
		if err != nil {
			return nil, fmt.Errorf("wider block %d: %w", i, err)
		}
		solved, ok := result.(*bw6cs.R1CSSolution)
		if !ok || len(solved.W) != len(fixed)+len(stage.boolean) || !slices.Equal(solved.W[:len(fixed)], fixed) {
			return nil, fmt.Errorf("wider block %d differs from its input bindings", i)
		}
		products := stage.productWires()
		for j, value := range solved.W[len(fixed):] {
			if stage.boolean[j] {
				if value.IsOne() {
					packed[position/8] |= 1 << (position % 8)
				} else if !value.IsZero() {
					return nil, fmt.Errorf("wider block %d column %d is not Boolean", i, j)
				}
				position++
				continue
			}
			if factors, ok := products[len(fixed)+j]; ok {
				if stage.product(factors, solved.W) != value {
					return nil, fmt.Errorf("wider block %d column %d differs from its defining product", i, j)
				}
				continue
			}
			word := value.Bytes()
			packBinaryWord(packed, position, fr.Bits, word[:])
			position += fr.Bits
		}
	}
	return packed, nil
}

// CheckRows evaluates every retained rank-one equation over the packed bits.
// Field words are their binary linear combinations in the BW6-761 field.
func (s *WideLinkedSystem) CheckRows(packed []byte) error {
	if err := checkPackedLength(packed, s.bits); err != nil {
		return err
	}
	shared := make(fr.Vector, s.sharedWires)
	position := 0
	for i := range shared {
		var word [fr.Bytes]byte
		unpackBinaryWord(packed, position, fr.Bits, word[:])
		shared[i].SetBytes(word[:])
		position += fr.Bits
	}
	index := 0
	for _, stage := range s.stages {
		values := stage.inputs(shared)
		values = slices.Grow(values, len(stage.boolean))
		first := len(values)
		products := stage.productWires()
		for j, single := range stage.boolean {
			var value fr.Element
			if single {
				value.SetUint64(uint64(packed[position/8]>>(position%8)) & 1)
				position++
			} else if _, substituted := products[first+j]; !substituted {
				var word [fr.Bytes]byte
				unpackBinaryWord(packed, position, fr.Bits, word[:])
				value.SetBytes(word[:])
				position += fr.Bits
			}
			values = append(values, value)
		}
		for wire, factors := range products {
			values[wire] = stage.product(factors, values)
		}
		err := stage.walkRows(func(i int, row *constraint.R1C) error {
			if stage.products != nil && stage.products.omit[i] {
				return nil
			}
			left := stage.linear(row.L, values)
			right := stage.linear(row.R, values)
			out := stage.linear(row.O, values)
			left.Mul(&left, &right)
			if left != out {
				return &RejectedRow{Index: index}
			}
			index++
			return nil
		})
		if err != nil {
			return err
		}
	}
	if index != s.rows || position != s.bits {
		return errors.New("the wider Boolean layout differs from its dimensions")
	}
	return nil
}
