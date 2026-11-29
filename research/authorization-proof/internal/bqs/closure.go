package bqs

import (
	"errors"
	"slices"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
)

// WithDerivedBooleanWidths propagates Boolean widths through small rank-one
// rows. A one-wire output is narrowed only after evaluating every possible
// assignment of its already Boolean inputs. Each derivation therefore holds
// for every satisfying assignment of the source rows.
func (s *RowMeasurement) WithDerivedBooleanWidths() (*RowMeasurement, error) {
	seed := s
	if seed.booleanWire == nil {
		var err error
		seed, err = s.WithExplicitBooleanWidths()
		if err != nil {
			return nil, err
		}
	}
	result := *seed
	result.booleanWire = slices.Clone(seed.booleanWire)
	iter := result.source.GetR1CIterator()
	count := 0
	for row := iter.Next(); row != nil; row = iter.Next() {
		count++
		if index, ok := result.derivedBoolean(row); ok {
			if _, aliased := result.aliases[len(result.fixed)+index]; aliased {
				continue
			}
			result.booleanWire[index] = true
			result.bits -= fr.Bits - 1
		}
	}
	if count != s.source.GetNbConstraints() {
		return nil, errors.New("R1CS iterator did not expose every equation")
	}
	return &result, nil
}

// Short factors cover the Boolean arithmetic used in the range checks.
const maxBooleanInputs = 3

func (s *RowMeasurement) derivedBoolean(row *constraint.R1C) (int, bool) {
	if len(row.L) > 3 || len(row.R) > 3 || len(row.O) > 3 {
		return 0, false
	}
	output := -1
	negative := false
	for _, term := range row.O {
		wire := term.WireID()
		if term.CoeffID() == constraint.CoeffIdZero || term.IsConstant() || wire < len(s.fixed) || s.booleanWire[wire-len(s.fixed)] {
			continue
		}
		if output != -1 || (term.CoeffID() != constraint.CoeffIdOne && term.CoeffID() != constraint.CoeffIdMinusOne) {
			return 0, false
		}
		output = wire
		negative = term.CoeffID() == constraint.CoeffIdMinusOne
	}
	if output == -1 {
		return 0, false
	}
	var inputs [maxBooleanInputs]int
	used := 0
	var factors [3][1 + maxBooleanInputs]fr.Element
	for side, form := range [...]constraint.LinearExpression{row.L, row.R, row.O} {
		for _, term := range form {
			if term.CoeffID() == constraint.CoeffIdZero {
				continue
			}
			wire := term.WireID()
			slope := &s.source.Coefficients[term.CoeffID()]
			if term.IsConstant() {
				factors[side][0].Add(&factors[side][0], slope)
				continue
			}
			if wire < len(s.fixed) {
				var constant fr.Element
				constant.Mul(slope, &s.fixed[wire])
				factors[side][0].Add(&factors[side][0], &constant)
				continue
			}
			if side == 2 && wire == output {
				continue
			}
			if !s.booleanWire[wire-len(s.fixed)] {
				return 0, false
			}
			slot := slices.Index(inputs[:used], wire)
			if slot == -1 {
				if used == len(inputs) {
					return 0, false
				}
				inputs[used] = wire
				slot = used
				used++
			}
			factors[side][slot+1].Add(&factors[side][slot+1], slope)
		}
	}
	for assignment := range 1 << used {
		var evaluated [3]fr.Element
		for side, factor := range factors {
			evaluated[side] = factor[0]
			for j := range used {
				if assignment&(1<<j) != 0 {
					evaluated[side].Add(&evaluated[side], &factor[j+1])
				}
			}
		}
		var value fr.Element
		value.Mul(&evaluated[0], &evaluated[1]).Sub(&value, &evaluated[2])
		if negative {
			value.Neg(&value)
		}
		if !value.IsOne() && !value.IsZero() {
			return 0, false
		}
	}
	return output - len(s.fixed), true
}
