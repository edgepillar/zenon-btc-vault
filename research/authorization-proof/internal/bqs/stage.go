package bqs

import (
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
)

// linkedStageLayout retains all symbolic inputs for wiring across stages.
// Its aliases only remove words owned by this stage.
func linkedStageLayout(source *bn254cs.R1CS) (*RowMeasurement, error) {
	layout, err := newRowMeasurement(source, []fr.Element{fr.One()})
	if err != nil {
		return nil, err
	}
	if err := layout.RequireNoExternalCommitments(); err != nil {
		return nil, err
	}
	firstInternal := source.GetNbPublicVariables() + source.GetNbSecretVariables()
	layout, err = layout.WithDerivedBooleanWidths()
	if err != nil {
		return nil, err
	}
	layout, err = layout.withPackedWordAliases(firstInternal)
	if err != nil {
		return nil, err
	}
	if err := layout.reuseLinkedInputBits(firstInternal); err != nil {
		return nil, err
	}
	return layout, nil
}
