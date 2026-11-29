package main

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

type quadraticProductControl struct {
	A, B, C, D, E, Result frontend.Variable
}

func (c *quadraticProductControl) Define(api frontend.API) error {
	first := api.Mul(c.A, c.B)
	second := api.Mul(c.C, c.D)
	third := api.Mul(first, c.E)
	api.AssertIsEqual(api.Add(second, third), c.Result)
	return nil
}

func TestLinkedQuadraticProducts(t *testing.T) {
	source := compileDirectRelation(t, "quadratic-product-control", &quadraticProductControl{}).(*bn254cs.R1CS)
	inputs := make([]bqs.LinkedInput, 6)
	for i := range inputs {
		inputs[i].Shared = i
	}
	system, err := bqs.NewLinkedSystem(len(inputs), []bqs.LinkedBlock{{Source: source, Inputs: inputs}})
	if err != nil {
		t.Fatal(err)
	}
	quadratic, err := system.SubstituteProducts(4)
	if err != nil {
		t.Fatal(err)
	}
	if system.Constraints()-quadratic.Constraints() != 2 || system.WitnessBits()-quadratic.WitnessBits() != 2*fr.Bits {
		t.Fatal("expected to substitute two products while retaining the product with a nonlinear consumer")
	}
	shared := make(fr.Vector, len(inputs))
	for i, value := range [...]uint64{3, 5, 7, 11, 2, 107} {
		shared[i].SetUint64(value)
	}
	packed := checkLinkedProductWitness(t, system, quadratic, shared, len(shared)-1)
	direct := checkLinkedQAPPoint(t, quadratic, packed)
	checkFullLinkedKeyQuotient(t, quadratic, packed, direct)
	packed[0] ^= 1
	if _, err := quadratic.EvaluateWitness(packed, *new(fr.Element).SetUint64(5)); err == nil {
		t.Fatal("the quadratic QAP accepted an altered witness")
	}
	limited, err := system.SubstituteProducts(3)
	if err != nil {
		t.Fatal(err)
	}
	if system.Constraints()-limited.Constraints() != 1 {
		t.Fatal("the stated product budget must limit the substitutions")
	}
}

func qualifyLinkedProductSubstitution(t *testing.T, system *bqs.LinkedSystem, shared fr.Vector, changedWire int) {
	t.Helper()
	_, _, fieldLimit := booleanRowDomain(system.WitnessBits(), system.Constraints())
	var best *bqs.LinkedQuadraticSystem
	var bestCost int
	full := os.Getenv("RELEASE_RELATION_FULL_QAP") == "true"
	for _, limit := range []int{4, 8, 16, 32, 64, 128, 256} {
		start := time.Now()
		quadratic, err := system.SubstituteProducts(limit)
		if err != nil {
			t.Fatal(err)
		}
		domain, rowPoints := bqs.QuadraticDomainSize(quadratic.Constraints(), quadratic.WitnessBits(), quadratic.CosetSize())
		fits := uint64(domain) <= fieldLimit
		t.Logf("LINKED_QUADRATIC_DIMENSIONS coset=%d substituted=%d rows=%d bits=%d row_points=%d domain=%d fft_fits=%t layout_ms=%d",
			quadratic.CosetSize(), system.Constraints()-quadratic.Constraints(), quadratic.Constraints(), quadratic.WitnessBits(), rowPoints, domain, fits, time.Since(start).Milliseconds())
		cost := quadratic.WitnessBits()
		if full {
			// The largest interpolation allocation holds one full vector
			// and six row vectors, including the two row polynomials.
			cost = domain + 6*rowPoints
		}
		if fits && (best == nil || cost < bestCost) {
			best, bestCost = quadratic, cost
		}
	}
	if best == nil || best.WitnessBits() >= system.WitnessBits() {
		t.Fatal("no reduced product layout fits the BN254 scalar field")
	}
	packed := checkLinkedProductWitness(t, system, best, shared, changedWire)
	if full {
		direct := checkLinkedQAPPoint(t, best, packed)
		checkFullLinkedKeyQuotient(t, best, packed, direct)
	}
}

func checkLinkedProductWitness(t *testing.T, source *bqs.LinkedSystem, quadratic *bqs.LinkedQuadraticSystem, shared fr.Vector, changedWire int) []byte {
	t.Helper()
	started := time.Now()
	packed, err := quadratic.Pack(shared)
	if err != nil {
		t.Fatal(err)
	}
	packTime := time.Since(started)
	started = time.Now()
	if err := quadratic.CheckRows(packed); err != nil {
		t.Fatal(err)
	}
	checkTime := time.Since(started)
	bit := source.SharedBitOffset(changedWire)
	packed[bit/8] ^= 1 << (bit % 8)
	var rejected *bqs.RejectedRow
	if err := quadratic.CheckRows(packed); !errors.As(err, &rejected) {
		t.Fatalf("expected a sum-of-products row to reject the changed witness: %v", err)
	}
	packed[bit/8] ^= 1 << (bit % 8)
	t.Logf("LINKED_QUADRATIC_PACKED coset=%d rows_checked=%d witness_bytes=%d pack_ms=%d check_ms=%d changed_shared=rejected",
		quadratic.CosetSize(), quadratic.Constraints(), len(packed), packTime.Milliseconds(), checkTime.Milliseconds())
	return packed
}
