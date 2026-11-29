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
	layout   *wideLayout
	products *productSubstitution
}

type wideLayout struct {
	boolean    []bool
	aliases    map[int]constraint.LinearExpression
	omit       []bool
	bits, rows int
}

func newWideLayout(source *bw6cs.R1CS, first int) (*wideLayout, error) {
	private := source.GetNbInternalVariables()
	wires := first + private
	iter := source.GetR1CIterator()
	columns, singles, err := explicitBooleanColumns(iter.Next, source.GetNbConstraints(), first, wires)
	if err != nil {
		return nil, err
	}
	layout := &wideLayout{
		boolean: columns,
		aliases: make(map[int]constraint.LinearExpression),
		omit:    make([]bool, source.GetNbConstraints()),
		bits:    private*fr.Bits - singles*(fr.Bits-1),
		rows:    source.GetNbConstraints(),
	}
	canAlias := func(wire int) bool { return wire >= first && wire < wires && !columns[wire-first] }
	knownLinear := func(wire int) bool { return wire < first || (wire < wires && columns[wire-first]) }
	iter = source.GetR1CIterator()
	for i, row := 0, iter.Next(); row != nil; i, row = i+1, iter.Next() {
		if wire, ok := explicitBooleanRow(row); ok && wire >= first && wire < wires {
			layout.omit[i] = true
			layout.rows--
			continue
		}
		if wire, form, ok := matchPackedWord(row, canAlias, knownLinear); ok {
			if _, chosen := layout.aliases[wire]; !chosen {
				layout.aliases[wire] = slices.Clone(form)
				layout.omit[i] = true
				layout.rows--
				layout.bits -= fr.Bits
			}
		}
	}
	return layout, nil
}

// WideLinkedSystem uses a single Boolean representation of each shared
// input and explicitly bounded Boolean columns for private words. It
// reconstructs private words that are linear forms of known coordinates.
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
	layouts := make(map[*bw6cs.R1CS]*wideLayout)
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
			var err error
			wireLayout, err = newWideLayout(source, first)
			if err != nil {
				return nil, fmt.Errorf("wider block %d: %w", i, err)
			}
			layouts[source] = wireLayout
		}
		if wireLayout.bits > maxWitnessBits-system.bits {
			return nil, errors.New("wider Boolean witness exceeds the prototype limit")
		}
		block.Inputs = slices.Clone(block.Inputs)
		system.stages = append(system.stages, wideStage{WideLinkedBlock: block, layout: wireLayout})
		system.bits += wireLayout.bits
		system.rows += wireLayout.rows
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
			plan, err = planProductSubstitution(stage.layout.rows, maxTerms, stage.walkRows,
				func(wire int) bool {
					_, aliased := stage.layout.aliases[wire]
					return !aliased && wire >= first && wire-first < len(stage.layout.boolean) &&
						!stage.layout.boolean[wire-first]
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
	count, retained := 0, 0
	for row := iter.Next(); row != nil; row = iter.Next() {
		if count >= len(s.layout.omit) {
			return errors.New("the wider R1CS iterator exposed too many rows")
		}
		omitted := s.layout.omit[count]
		count++
		if omitted {
			continue
		}
		if err := visit(retained, row); err != nil {
			return err
		}
		retained++
	}
	if count != len(s.layout.omit) || retained != s.layout.rows {
		return errors.New("the wider R1CS iterator did not expose every retained row")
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
		if !ok || len(solved.W) != len(fixed)+len(stage.layout.boolean) || !slices.Equal(solved.W[:len(fixed)], fixed) {
			return nil, fmt.Errorf("wider block %d differs from its input bindings", i)
		}
		products := stage.productWires()
		for j, value := range solved.W[len(fixed):] {
			if stage.layout.boolean[j] {
				if value.IsOne() {
					packed[position/8] |= 1 << (position % 8)
				} else if !value.IsZero() {
					return nil, fmt.Errorf("wider block %d column %d is not Boolean", i, j)
				}
				position++
				continue
			}
			wire := len(fixed) + j
			if form, ok := stage.layout.aliases[wire]; ok {
				if stage.linear(form, solved.W) != value {
					return nil, fmt.Errorf("wider block %d column %d differs from its defining linear form", i, j)
				}
				continue
			}
			if factors, ok := products[wire]; ok {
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
	if position != s.bits {
		return nil, errors.New("the wider packed witness differs from its dimensions")
	}
	return packed, nil
}

// CheckRows evaluates every retained rank-one equation over the packed bits.
// Field words are their binary linear combinations in the BW6-761 field.
func (s *WideLinkedSystem) CheckRows(packed []byte) error {
	index := 0
	err := s.visitPackedStages(packed, func(stage wideStage, values fr.Vector) error {
		return stage.walkRows(func(i int, row *constraint.R1C) error {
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
	})
	if err == nil && index != s.rows {
		return errors.New("the wider Boolean equations differ from their dimensions")
	}
	return err
}

func (s *WideLinkedSystem) visitPackedStages(packed []byte, visit func(wideStage, fr.Vector) error) error {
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
	for _, stage := range s.stages {
		values := stage.inputs(shared)
		values = slices.Grow(values, len(stage.layout.boolean))
		first := len(values)
		products := stage.productWires()
		for j, single := range stage.layout.boolean {
			var value fr.Element
			_, aliased := stage.layout.aliases[first+j]
			_, substituted := products[first+j]
			switch {
			case single:
				value.SetUint64(uint64(packed[position/8]>>(position%8)) & 1)
				position++
			case !aliased && !substituted:
				var word [fr.Bytes]byte
				unpackBinaryWord(packed, position, fr.Bits, word[:])
				value.SetBytes(word[:])
				position += fr.Bits
			}
			values = append(values, value)
		}
		for wire, form := range stage.layout.aliases {
			values[wire] = stage.linear(form, values)
		}
		for wire, factors := range products {
			values[wire] = stage.product(factors, values)
		}
		if err := visit(stage, values); err != nil {
			return err
		}
	}
	if position != s.bits {
		return errors.New("the wider Boolean layout differs from its dimensions")
	}
	return nil
}

func (s *WideLinkedSystem) visitSatisfiedProducts(packed []byte, visit func(int, []evaluatedProduct[fr.Element], fr.Element) error) error {
	var products []evaluatedProduct[fr.Element]
	index := 0
	err := s.visitPackedStages(packed, func(stage wideStage, values fr.Vector) error {
		linear := func(form constraint.LinearExpression) fr.Element { return stage.linear(form, values) }
		return stage.walkProductRows(func(row productRow[fr.Element]) error {
			if len(row.extra)+2 > s.coset {
				return errors.New("wider quadratic row exceeds the QAP coset size")
			}
			var out fr.Element
			var valid bool
			products, out, valid = evaluateProductRow[fr.Element, *fr.Element](row, linear, products)
			if !valid {
				return &RejectedRow{Index: index}
			}
			err := visit(index, products, out)
			index++
			return err
		})
	})
	if err == nil && index != s.rows {
		return errors.New("the wider quadratic equations differ from their dimensions")
	}
	return err
}

// walkProductRows visits rows in the order used by the packed witness QAP.
func (s wideStage) walkProductRows(visit func(productRow[fr.Element]) error) error {
	var buffer productRowBuffer[fr.Element]
	constant := fr.Vector{fr.One()}
	return s.walkRows(func(i int, raw *constraint.R1C) error {
		if s.products != nil && s.products.omit[i] {
			return nil
		}
		row, err := splitProductRow[fr.Element, *fr.Element](raw, s.products, s.Source.Coefficients,
			func(form constraint.LinearExpression) bool { return fixedLinearForm(form, 1) },
			func(form constraint.LinearExpression) fr.Element { return s.linear(form, constant) }, &buffer)
		if err != nil {
			return err
		}
		return visit(row)
	})
}
