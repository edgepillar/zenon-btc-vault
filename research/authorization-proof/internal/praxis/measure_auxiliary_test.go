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
	search := SearchBudget{BabySteps: 32, GiantSteps: 256}
	report, err := MeasureAuxiliaryOpening(t.Context(), p, statement, binding, packed, []byte("auxiliary fixture"), &search)
	if err != nil {
		t.Fatal(err)
	}
	if report.Bytes <= 0 || report.PrefixRecords != 16 || report.PrefixBytes <= 0 ||
		report.ReadPrefix <= 0 || report.Search <= 0 {
		t.Fatal("the fixture must read its coordinate prefix and combine the auxiliary bases before search")
	}
}

func TestPraxisCoordinateOpeningFixture(t *testing.T) {
	statement, p, binding := cipherFixture(t)
	packed, err := statement.Pack(fr.Vector{fr.One()})
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("coordinate opening fixture")
	report, err := MeasureCoordinateOpening(t.Context(), p, statement, binding, packed, payload, 3)
	if err != nil {
		t.Fatal(err)
	}
	if report.SelectedPrefix != 2 || report.SelectedFull < report.SelectedPrefix || report.PrefixBytes >= report.PlannedBytes {
		t.Fatalf("unexpected witness selection or prefix size: %+v", report)
	}
}
