package bqs

import (
	"crypto/sha256"
	"errors"
)

// StatementDigest binds the ordered equations, public inputs and witness
// layout without depending on assignments or solver diagnostics.
func (s *LinkedQuadraticSystem) StatementDigest() ([32]byte, error) {
	h := sha256.New()
	h.Write([]byte("zenon-btc-vault/bn254-boolean-statement/v1"))
	writeNumbers(h, s.WitnessBits(), s.Constraints(), s.coset, len(s.linked.sharedOffsets), len(s.linked.stages))
	writeNumbers(h, s.linked.sharedOffsets...)
	type template struct {
		layout   *RowMeasurement
		products *productSubstitution
	}
	templates := make(map[template][32]byte)
	for _, stage := range s.linked.stages {
		key := template{stage.layout, stage.products}
		digest, ok := templates[key]
		if !ok {
			var err error
			digest, err = stage.templateDigest()
			if err != nil {
				return [32]byte{}, err
			}
			templates[key] = digest
		}
		h.Write(digest[:])
		writeNumbers(h, stage.firstBit, stage.firstRow, len(stage.inputs))
		for _, input := range stage.inputs {
			writeNumbers(h, input.Shared+1)
			if input.Shared < 0 {
				encoded := input.Fixed.Bytes()
				h.Write(encoded[:])
			}
		}
	}
	return [32]byte(h.Sum(nil)), nil
}

func (s linkedStage) templateDigest() ([32]byte, error) {
	h := sha256.New()
	layout := s.layout
	source := layout.source
	writeNumbers(h, source.GetNbPublicVariables(), source.GetNbSecretVariables(),
		source.GetNbInternalVariables(), source.GetNbConstraints(), len(source.Coefficients))
	for _, coefficient := range source.Coefficients {
		encoded := coefficient.Bytes()
		h.Write(encoded[:])
	}
	iterator := source.GetR1CIterator()
	rows := 0
	for row := iterator.Next(); row != nil; row = iterator.Next() {
		retained := byte(1)
		if layout.omitsRow(rows, row) {
			retained = 0
		}
		h.Write([]byte{retained})
		writeForm(h, row.L)
		writeForm(h, row.R)
		writeForm(h, row.O)
		rows++
	}
	if rows != source.GetNbConstraints() {
		return [32]byte{}, errors.New("the BN254 statement digest did not cover every row")
	}
	writeFlags(h, s.products.omit)
	writeNumbers(h, len(layout.fixed), layout.wires, layout.bits, layout.constraints,
		len(layout.inputBits), len(layout.aliases), len(s.productWires()))
	for wire := len(layout.fixed); wire < layout.wires; wire++ {
		writeNumbers(h, layout.wireWidth(wire))
	}
	for wire := len(layout.fixed); wire < layout.wires; wire++ {
		if digit, ok := layout.inputBits[wire]; ok {
			writeNumbers(h, wire, digit.wire, digit.shift)
		}
	}
	for wire := len(layout.fixed); wire < layout.wires; wire++ {
		if alias, ok := layout.aliases[wire]; ok {
			writeNumbers(h, wire)
			writeForm(h, alias)
		}
	}
	for wire := len(layout.fixed); wire < layout.wires; wire++ {
		if product, ok := s.productWires()[wire]; ok {
			writeNumbers(h, wire)
			writeForm(h, product.left)
			writeForm(h, product.right)
		}
	}
	return [32]byte(h.Sum(nil)), nil
}
