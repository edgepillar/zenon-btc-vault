package bqs

import (
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
)

// StageDimensions describes one reusable block of a linked Boolean system.
// InputWidths follows R1CS wire order after wire zero. A caller can share
// an input across blocks and use the lowest width proved by any occurrence.
type StageDimensions struct {
	Rows         int
	InternalBits int
	InputWidths  []int
}

// MeasureLinkedStage only fixes the constant wire. It retains each symbolic
// input as a coordinate even where a local bit expression defines that input.
func MeasureLinkedStage(source *bn254cs.R1CS) (StageDimensions, error) {
	layout, err := newRowMeasurement(source, []fr.Element{fr.One()})
	if err != nil {
		return StageDimensions{}, err
	}
	if err := layout.RequireNoExternalCommitments(); err != nil {
		return StageDimensions{}, err
	}
	firstInternal := source.GetNbPublicVariables() + source.GetNbSecretVariables()
	layout, err = layout.WithDerivedBooleanWidths()
	if err != nil {
		return StageDimensions{}, err
	}
	layout, err = layout.withPackedWordAliases(firstInternal)
	if err != nil {
		return StageDimensions{}, err
	}
	dimensions := StageDimensions{
		Rows: layout.Constraints(), InternalBits: layout.WitnessBits(), InputWidths: make([]int, firstInternal-1),
	}
	for i := range dimensions.InputWidths {
		width := fr.Bits
		if layout.booleanWire[i] {
			width = 1
		}
		dimensions.InputWidths[i] = width
		dimensions.InternalBits -= width
	}
	return dimensions, nil
}
