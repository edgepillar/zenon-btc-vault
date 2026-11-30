//go:build praxis_measurement

package praxis

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
)

func TestPraxisAuxiliaryOpeningFixture(t *testing.T) {
	statement, p, binding := cipherFixture(t)
	packed, err := statement.Pack(fr.Vector{fr.One()})
	if err != nil {
		t.Fatal(err)
	}
	report, err := MeasureAuxiliaryOpening(t.Context(), p, statement, binding, packed, []byte("auxiliary fixture"))
	if err != nil {
		t.Fatal(err)
	}
	if report.Bytes <= 0 {
		t.Fatal("the fixture did not encode auxiliary bases")
	}
}
