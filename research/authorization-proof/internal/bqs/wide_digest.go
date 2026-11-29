package bqs

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"

	"github.com/consensys/gnark/constraint"
)

// StatementDigest binds the equations and ordered public inputs. It
// excludes solver diagnostics, file locations and witness assignments.
func (s *WideLinkedSystem) StatementDigest() ([32]byte, error) {
	h := sha256.New()
	h.Write([]byte("zenon-btc-vault/wide-boolean-statement/v1"))
	writeNumbers(h, s.sharedWires, s.bits, s.rows, s.coset, len(s.stages))
	templates := make(map[*wideLayout][32]byte)
	for _, stage := range s.stages {
		digest, ok := templates[stage.layout]
		if !ok {
			var err error
			digest, err = stage.templateDigest()
			if err != nil {
				return [32]byte{}, err
			}
			templates[stage.layout] = digest
		}
		h.Write(digest[:])
		writeNumbers(h, len(stage.Inputs))
		for _, input := range stage.Inputs {
			writeNumbers(h, input.Shared+1)
			if input.Shared < 0 {
				encoded := input.Fixed.Bytes()
				h.Write(encoded[:])
			}
		}
	}
	return [32]byte(h.Sum(nil)), nil
}

func (s wideStage) templateDigest() ([32]byte, error) {
	h := sha256.New()
	coefficients := s.Source.Coefficients
	writeNumbers(h, s.Source.GetNbPublicVariables(), s.Source.GetNbSecretVariables(),
		s.Source.GetNbInternalVariables(), s.Source.GetNbConstraints(), len(coefficients))
	for _, coefficient := range coefficients {
		encoded := coefficient.Bytes()
		h.Write(encoded[:])
	}
	iterator := s.Source.GetR1CIterator()
	rows := 0
	for row := iterator.Next(); row != nil; row = iterator.Next() {
		writeForm(h, row.L)
		writeForm(h, row.R)
		writeForm(h, row.O)
		rows++
	}
	if rows != s.Source.GetNbConstraints() {
		return [32]byte{}, errors.New("the wide statement digest did not cover every row")
	}
	writeFlags(h, s.layout.boolean)
	writeFlags(h, s.layout.omit)
	writeNumbers(h, len(s.layout.aliases), len(s.productWires()))
	first := len(s.Inputs) + 1
	for wire := first; wire < first+len(s.layout.boolean); wire++ {
		if alias, ok := s.layout.aliases[wire]; ok {
			writeNumbers(h, wire)
			writeForm(h, alias)
		}
	}
	for wire := first; wire < first+len(s.layout.boolean); wire++ {
		if p, ok := s.productWires()[wire]; ok {
			writeNumbers(h, wire)
			writeForm(h, p.left)
			writeForm(h, p.right)
		}
	}
	if s.products != nil {
		writeFlags(h, s.products.omit)
	} else {
		writeFlags(h, nil)
	}
	return [32]byte(h.Sum(nil)), nil
}

func writeNumbers(h hash.Hash, numbers ...int) {
	var encoded [8]byte
	for _, n := range numbers {
		binary.BigEndian.PutUint64(encoded[:], uint64(n))
		h.Write(encoded[:])
	}
}

func writeForm(h hash.Hash, form constraint.LinearExpression) {
	writeNumbers(h, len(form))
	var encoded [8]byte
	for _, term := range form {
		wire := uint32(term.WireID())
		if term.IsConstant() {
			wire = ^uint32(0)
		}
		binary.BigEndian.PutUint32(encoded[:4], wire)
		binary.BigEndian.PutUint32(encoded[4:], uint32(term.CoeffID()))
		h.Write(encoded[:])
	}
}

func writeFlags(h hash.Hash, flags []bool) {
	writeNumbers(h, len(flags))
	var encoded [1024]byte
	for start := 0; start < len(flags); start += len(encoded) {
		part := encoded[:min(len(encoded), len(flags)-start)]
		clear(part)
		for i := range part {
			if flags[start+i] {
				part[i] = 1
			}
		}
		h.Write(part)
	}
}
