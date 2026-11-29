package bqs

import (
	"errors"
	"slices"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
)

type inputBit struct{ wire, shift int }

// reuseLinkedInputBits folds an internal Boolean decomposition into the
// linked input. Below the field's bit length the integer recomposition
// is unique. Every remaining row can read the same digits from the input.
func (s *RowMeasurement) reuseLinkedInputBits(firstInternal int) error {
	s.inputWidths = make(map[int]int)
	s.inputBits = make(map[int]inputBit)
	powers := make(map[fr.Element]int, fr.Bits-1)
	coefficient := fr.One()
	for bit := range fr.Bits - 1 {
		powers[coefficient] = bit
		coefficient.Double(&coefficient)
	}
	iter := s.source.GetR1CIterator()
	count := 0
	var digits [fr.Bits - 1]int
	for row := iter.Next(); row != nil; row = iter.Next() {
		if count >= len(s.aliasRows) {
			return errors.New("R1CS iterator exposed too many equations")
		}
		index := count
		count++
		if s.omitsRow(index, row) {
			continue
		}
		wire, form, ok := s.packedWord(row, len(s.fixed))
		if !ok || wire >= firstInternal || len(form) >= fr.Bits {
			continue
		}
		bits := digits[:len(form)]
		clear(bits)
		if !s.matchInputDigits(form, firstInternal, powers, bits) {
			continue
		}
		if width := s.wireWidth(wire); len(bits) < width {
			s.bits -= width - len(bits)
			s.inputWidths[wire] = len(bits)
		}
		for shift, digit := range bits {
			s.inputBits[digit] = inputBit{wire, shift}
		}
		s.aliasRows[index] = true
		s.bits -= len(bits)
		s.constraints--
	}
	if count != len(s.aliasRows) {
		return errors.New("R1CS iterator did not expose every equation")
	}
	return nil
}

func (s *RowMeasurement) matchInputDigits(form constraint.LinearExpression, firstInternal int, powers map[fr.Element]int, digits []int) bool {
	for _, term := range form {
		digit := term.WireID()
		shift, ok := powers[s.source.Coefficients[term.CoeffID()]]
		if term.IsConstant() || digit < firstInternal || !ok || shift >= len(digits) || digits[shift] != 0 {
			return false
		}
		if _, reused := s.inputBits[digit]; reused || slices.Contains(digits, digit) {
			return false
		}
		digits[shift] = digit
	}
	return true
}

func readFieldBit(value fr.Element, shift int) uint64 {
	words := value.Bits()
	return words[shift/64] >> (shift % 64) & 1
}
