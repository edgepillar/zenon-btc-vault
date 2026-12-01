package bqs

import (
	"strings"
	"errors"
	"fmt"
	"math/bits"
	"slices"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
)

type productFactors struct{ left, right constraint.LinearExpression }

func (p productFactors) evaluate(layout *RowMeasurement, values fr.Vector) fr.Element {
	left, right := layout.linear(p.left, values), layout.linear(p.right, values)
	return *left.Mul(&left, &right)
}

type productSubstitution struct {
	definitions map[int]productFactors
	omit        []bool
}

type productUse struct{ row, terms int }

type productCandidate struct {
	row     int
	uses    []productUse
	blocked bool
}

// LinkedQuadraticSystem is the linked witness after substitutions that
// replace linear uses of an internal wire by its defining product.
type LinkedQuadraticSystem struct {
	linked LinkedSystem
	coset  int
}

// SubstituteProducts permits up to maxTerms products per equation,
// including the linear output term. It preserves the original input
// bindings and uses the same Groth16 verifier witness.
func (s *LinkedSystem) SubstituteProducts(maxTerms int) (*LinkedQuadraticSystem, error) {
	if maxTerms < 2 || maxTerms > maxWitnessBits {
		return nil, errors.New("invalid product budget for one quadratic equation")
	}
	result := &LinkedQuadraticSystem{linked: *s, coset: 1 << bits.Len(uint(maxTerms-1))}
	result.linked.stages = slices.Clone(s.stages)
	plans := make(map[*RowMeasurement]*productSubstitution)
	var removedBits, removedRows int
	for i := range result.linked.stages {
		stage := &result.linked.stages[i]
		plan, ok := plans[stage.layout]
		if !ok {
			var err error
			plan, err = stage.layout.substituteProducts(len(stage.inputs)+1, maxTerms)
			if err != nil {
				return nil, fmt.Errorf("linked block %d: %w", i, err)
			}
			plans[stage.layout] = plan
		}
		stage.products = plan
		stage.firstBit -= removedBits
		stage.firstRow -= removedRows
		removedRows += len(plan.definitions)
		removedBits += len(plan.definitions) * fr.Bits
	}
	result.linked.bits -= removedBits
	result.linked.rows -= removedRows
	return result, nil
}

func (s *LinkedQuadraticSystem) WitnessBits() int { return s.linked.bits }
func (s *LinkedQuadraticSystem) Constraints() int { return s.linked.rows }
func (s *LinkedQuadraticSystem) CosetSize() int   { return s.coset }

// BlockWitnessBits reports the private coordinates retained in each block.
// Shared inputs are counted once by the linked system.
func (s *LinkedQuadraticSystem) BlockWitnessBits() []int {
	stages := s.linked.stages
	widths := make([]int, len(stages))
	end := s.linked.bits
	for i := len(stages) - 1; i >= 0; i-- {
		widths[i] = end - stages[i].firstBit
		end = stages[i].firstBit
	}
	return widths
}

// HintOutputWitnessBits counts retained private coordinates of a named
// hint's outputs. The first bucket holds all leading outputs and each
// trailing output has its own bucket. Aliases are traced to the coordinates
// they use, and each coordinate in a block is counted once.
func (s *LinkedQuadraticSystem) HintOutputWitnessBits(hintSuffix string, trailing int) ([]int, error) {
	widths := make([]int, trailing+1)
	for _, stage := range s.linked.stages {
		layout := stage.layout
		source := layout.source
		firstPrivate := len(stage.inputs) + 1
		owners := make(map[int]int)
		var countWire func(wire, bucket int) error
		countWire = func(wire, bucket int) error {
			if wire < firstPrivate {
				return nil
			}
			if owner, seen := owners[wire]; seen {
				if owner != bucket {
					return errors.New("a hint output coordinate belongs to different buckets")
				}
				return nil
			}
			owners[wire] = bucket
			if _, shared := layout.inputBits[wire]; shared {
				return nil
			}
			if form, aliased := layout.aliases[wire]; aliased {
				for _, term := range form {
					if !term.IsConstant() && term.CoeffID() != constraint.CoeffIdZero {
						if err := countWire(term.WireID(), bucket); err != nil {
							return err
						}
					}
				}
				return nil
			}
			if _, substituted := stage.productWires()[wire]; !substituted {
				widths[bucket] += layout.wireWidth(wire)
			}
			return nil
		}
		for i, packed := range source.Instructions {
			blueprint, ok := source.Blueprints[packed.BlueprintID].(constraint.BlueprintHint)
			if !ok {
				continue
			}
			var hint constraint.HintMapping
			blueprint.DecompressHint(&hint, source.GetInstruction(i))
			if !strings.HasSuffix(source.MHintsDependencies[hint.HintID], hintSuffix) {
				continue
			}
			start, end := int(hint.OutputRange.Start), int(hint.OutputRange.End)
			if start < firstPrivate || end > layout.wires || end-start < trailing {
				return nil, errors.New("invalid source hint output range")
			}
			for wire := start; wire < end; wire++ {
				bucket := max(0, wire-(end-trailing)+1)
				if err := countWire(wire, bucket); err != nil {
					return nil, err
				}
			}
		}
	}
	return widths, nil
}

func (s *LinkedQuadraticSystem) Pack(shared fr.Vector) ([]byte, error) {
	return s.linked.Pack(shared)
}

// CheckRows computes sums of products directly from the compact witness.
// The source equations that defined the substituted wires are implicit in
// their expressions, so they contribute neither coordinates nor rows.
func (s *LinkedQuadraticSystem) CheckRows(packed []byte) error {
	return s.linked.visitPackedStages(packed, func(stage linkedStage, values fr.Vector) error {
		retained := stage.firstRow
		return stage.layout.walkRows(func(index int, row *constraint.R1C) error {
			if stage.products.omit[index] {
				return nil
			}
			value := stage.products.evaluateRow(stage.layout, row, values)
			if !value.IsZero() {
				return &RejectedRow{Index: retained}
			}
			retained++
			return nil
		})
	})
}

func (s linkedStage) productWires() map[int]productFactors {
	if s.products == nil {
		return nil
	}
	return s.products.definitions
}

func (s *RowMeasurement) substituteProducts(firstInternal, maxTerms int) (*productSubstitution, error) {
	return planProductSubstitution(s.constraints, maxTerms, s.walkRows, func(wire int) bool {
		if wire < firstInternal || s.wireWidth(wire) != fr.Bits {
			return false
		}
		_, aliased := s.aliases[wire]
		return !aliased
	}, s.fixedForm)
}

func planProductSubstitution(constraints, maxTerms int, walk func(func(int, *constraint.R1C) error) error,
	mayReplace func(int) bool, isFixed func(constraint.LinearExpression) bool) (*productSubstitution, error) {
	var candidates []productCandidate
	byWire := make(map[int]int)
	if err := walk(func(index int, row *constraint.R1C) error {
		if len(row.O) != 1 || row.O[0].CoeffID() != constraint.CoeffIdOne || row.O[0].IsConstant() {
			return nil
		}
		wire := row.O[0].WireID()
		if !mayReplace(wire) || isFixed(row.L) || isFixed(row.R) {
			return nil
		}
		if _, seen := byWire[wire]; !seen {
			byWire[wire] = len(candidates)
			candidates = append(candidates, productCandidate{row: index})
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := walk(func(index int, row *constraint.R1C) error {
		for side, form := range [...]constraint.LinearExpression{row.L, row.R, row.O} {
			for _, term := range form {
				candidateIndex, ok := byWire[term.WireID()]
				if !ok || term.IsConstant() || term.CoeffID() == constraint.CoeffIdZero {
					continue
				}
				candidate := &candidates[candidateIndex]
				if candidate.blocked || (index == candidate.row && side == 2) {
					continue
				}
				nonlinear := (side == 0 && !isFixed(row.R)) || (side == 1 && !isFixed(row.L))
				if nonlinear {
					candidate.blocked = true
					candidate.uses = nil
					continue
				}
				last := len(candidate.uses) - 1
				if last >= 0 && candidate.uses[last].row == index {
					candidate.uses[last].terms++
				} else {
					candidate.uses = append(candidate.uses, productUse{row: index, terms: 1})
				}
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	result := &productSubstitution{definitions: make(map[int]productFactors), omit: make([]bool, constraints)}
	added := make([]int, constraints)
	for _, candidate := range candidates {
		if candidate.blocked || slices.ContainsFunc(candidate.uses, func(u productUse) bool {
			return 2+added[u.row]+u.terms > maxTerms
		}) {
			continue
		}
		for _, use := range candidate.uses {
			added[use.row] += use.terms
		}
		result.omit[candidate.row] = true
	}
	if err := walk(func(index int, row *constraint.R1C) error {
		if result.omit[index] {
			result.definitions[row.O[0].WireID()] = productFactors{left: slices.Clone(row.L), right: slices.Clone(row.R)}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *RowMeasurement) fixedForm(form constraint.LinearExpression) bool {
	return fixedLinearForm(form, len(s.fixed))
}

func fixedLinearForm(form constraint.LinearExpression, firstPrivate int) bool {
	for _, term := range form {
		if !term.IsConstant() && term.WireID() >= firstPrivate && term.CoeffID() != constraint.CoeffIdZero {
			return false
		}
	}
	return true
}

func (p *productSubstitution) evaluateRow(layout *RowMeasurement, row *constraint.R1C, values fr.Vector) fr.Element {
	left, leftProducts := p.evaluateForm(layout, row.L, values)
	right, rightProducts := p.evaluateForm(layout, row.R, values)
	out, outputProducts := p.evaluateForm(layout, row.O, values)
	// The selection only allows a product on one side of the row when
	// the opposite side is fixed. Each added term stays quadratic.
	var result, term fr.Element
	result.Mul(&left, &right)
	result.Add(&result, term.Mul(&leftProducts, &right))
	result.Add(&result, term.Mul(&rightProducts, &left))
	result.Sub(&result, &out).Sub(&result, &outputProducts)
	return result
}

func (p *productSubstitution) evaluateForm(layout *RowMeasurement, form constraint.LinearExpression, values fr.Vector) (linear, products fr.Element) {
	for _, term := range form {
		coefficient := &layout.source.Coefficients[term.CoeffID()]
		if term.IsConstant() {
			linear.Add(&linear, coefficient)
			continue
		}
		wire := term.WireID()
		if factors, ok := p.definitions[wire]; ok {
			if !coefficient.IsZero() {
				value := factors.evaluate(layout, values)
				products.Add(&products, value.Mul(&value, coefficient))
			}
		} else {
			var value fr.Element
			linear.Add(&linear, value.Mul(coefficient, &values[wire]))
		}
	}
	return linear, products
}
