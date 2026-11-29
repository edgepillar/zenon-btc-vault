package bqs

import (
	"errors"
	"slices"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
)

// WithPackedWordAliases substitutes a wire when a row equates it to a
// linear form of Boolean coordinates and fixed inputs. The Boolean inputs
// already have their own coordinates, so the equality and the extra field
// word can be removed. The substitutions have no dependencies on one another.
func (s *RowMeasurement) WithPackedWordAliases() (*RowMeasurement, error) {
	return s.withPackedWordAliases(len(s.fixed))
}

func (s *RowMeasurement) withPackedWordAliases(firstAlias int) (*RowMeasurement, error) {
	if len(s.aliasRows) != 0 {
		return s, nil
	}
	layout, err := s.WithoutRedundantBooleanRows()
	if err != nil {
		return nil, err
	}
	compact := *layout
	compact.aliases = make(map[int]constraint.LinearExpression)
	compact.aliasRows = make([]bool, s.source.GetNbConstraints())
	iter := s.source.GetR1CIterator()
	count := 0
	for row := iter.Next(); row != nil; row = iter.Next() {
		if count >= len(compact.aliasRows) {
			return nil, errors.New("R1CS iterator exposed too many equations")
		}
		wire, expression, ok := compact.packedWord(row, firstAlias)
		if ok {
			if _, chosen := compact.aliases[wire]; !chosen {
				compact.aliases[wire] = slices.Clone(expression)
				compact.aliasRows[count] = true
				compact.constraints--
				compact.bits -= fr.Bits
			}
		}
		count++
	}
	if count != len(compact.aliasRows) {
		return nil, errors.New("R1CS iterator did not expose every equation")
	}
	return &compact, nil
}

func (s *RowMeasurement) packedWord(row *constraint.R1C, firstAlias int) (int, constraint.LinearExpression, bool) {
	form := row.R
	if !constantOne(row.L) {
		if !constantOne(row.R) {
			return 0, nil, false
		}
		form = row.L
	}
	if wire, ok := s.packedWordDirection(row.O, form, firstAlias); ok {
		return wire, form, true
	}
	wire, ok := s.packedWordDirection(form, row.O, firstAlias)
	return wire, row.O, ok
}

func constantOne(form constraint.LinearExpression) bool {
	return len(form) == 1 && form[0].CoeffID() == constraint.CoeffIdOne &&
		(form[0].IsConstant() || form[0].WireID() == 0)
}

func (s *RowMeasurement) packedWordDirection(word, form constraint.LinearExpression, firstAlias int) (int, bool) {
	if len(word) != 1 || len(form) < 2 || word[0].IsConstant() || word[0].CoeffID() != constraint.CoeffIdOne {
		return 0, false
	}
	wire := word[0].WireID()
	if wire < firstAlias || wire >= s.wires || s.booleanWire[wire-len(s.fixed)] {
		return 0, false
	}
	for _, term := range form {
		index := term.WireID()
		if term.IsConstant() || index < len(s.fixed) {
			continue
		}
		if index >= s.wires || !s.booleanWire[index-len(s.fixed)] {
			return 0, false
		}
	}
	return wire, true
}
