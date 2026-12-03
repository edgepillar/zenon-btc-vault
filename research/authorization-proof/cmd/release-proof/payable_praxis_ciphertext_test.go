package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPayablePraxisCapturedPayload(t *testing.T) {
	work := os.Getenv("PAYABLE_PRAXIS_WORK")
	if work == "" {
		t.Skip("the original paired capture is selected by hosted qualification")
	}
	path := filepath.Join(work, "praxis-selection.json")
	pin := os.Getenv("PAYABLE_PRAXIS_SELECTION_SHA")
	selected, err := loadSelectedPayablePraxis(work, path, pin)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := readPinned(filepath.Join(work, "bitcoin", "registrations.json"),
		selected.record.PayloadSHA256, payablePraxisPayloadLimit)
	if err != nil {
		t.Fatal(err)
	}
	if err := selected.verifyPayload(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSelectedPayablePraxis(work, path, selected.record.PayloadSHA256); err == nil {
		t.Fatal("a substituted selection digest was accepted")
	}

	for _, index := range []int{0, 1} {
		for _, field := range []string{"signed", "signedChild"} {
			t.Run(fmt.Sprintf("changed %s in package %d", field, index+1), func(t *testing.T) {
				var packages []map[string]any
				if err := json.Unmarshal(payload, &packages); err != nil {
					t.Fatal(err)
				}
				packages[index][field] = "00"
				changed, err := json.Marshal(packages)
				if err != nil {
					t.Fatal(err)
				}
				substituted := selected
				substituted.record.PayloadBytes = len(changed)
				substituted.record.PayloadSHA256 = shaHex(changed)
				err = substituted.verifyPayload(changed)
				if err == nil || !strings.Contains(err.Error(), "differs from the registration") {
					t.Fatalf("expected refusal against the original transaction digest, got %v", err)
				}
			})
		}
	}
}
