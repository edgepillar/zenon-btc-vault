package main

import (
	"errors"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

func TestRetainedReleaseProofDirectG2(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	t.Run("reuse Miller loop point", func(t *testing.T) {
		checkMillerG2Membership(t, cert.proof.Bs)
	})
	cs, err := compilePath(ecc.BN254, "release-finite-g2-membership", &directG2Membership{})
	if err != nil {
		t.Fatal(err)
	}
	source, ok := cs.(*bn254cs.R1CS)
	if !ok {
		t.Fatal("expected a BN254 R1CS")
	}
	rows, err := bqs.NewRowMeasurement(source, []fr.Element{fr.One()})
	if err != nil {
		t.Fatal(err)
	}
	if err := rows.RequireNoExternalCommitments(); err != nil {
		t.Fatal(err)
	}
	solve := func(t *testing.T, p bn254.G2Affine) (any, error) {
		t.Helper()
		point := directfp.G2Point{X: directfp.ValueOfFp2(p.X), Y: directfp.ValueOfFp2(p.Y)}
		w, err := frontend.NewWitness(&directG2Membership{point}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		return cs.Solve(w)
	}
	proofPoint := cert.proof.Bs
	assignment, err := solve(t, proofPoint)
	if err != nil {
		t.Fatalf("retained proof G2: %v", err)
	}
	proofWires := assignment.(*bn254cs.R1CSSolution).W
	packed, err := rows.Pack(proofWires)
	if err != nil {
		t.Fatal(err)
	}
	if err := rows.CheckRows(packed); err != nil {
		t.Fatal(err)
	}
	narrowed, err := rows.WithExplicitBooleanWidths()
	if err != nil {
		t.Fatal(err)
	}
	if narrowed.WitnessBits() >= rows.WitnessBits() {
		t.Fatal("no Boolean wires were found in the direct G2 circuit")
	}
	smaller, err := narrowed.Pack(proofWires)
	if err != nil {
		t.Fatal(err)
	}
	if err := narrowed.CheckRows(smaller); err != nil {
		t.Fatal(err)
	}
	smaller[0] ^= 1
	var changedRow *bqs.RejectedRow
	if err := narrowed.CheckRows(smaller); !errors.As(err, &changedRow) {
		t.Fatalf("narrowed G2 rows must reject a changed proof bit: %v", err)
	}
	points, domain, limit := booleanRowDomain(narrowed.WitnessBits(), cs.GetNbConstraints())
	t.Logf("DIRECT_G2_BOOLEAN witness_bits=%d packed_bytes=%d one_bit_wires=%d qap_points=%d fft_domain=%d fr_fft_limit=%d fft_fits=%t changed_coordinate_row=%d",
		narrowed.WitnessBits(), len(smaller), (rows.WitnessBits()-narrowed.WitnessBits())/(fr.Bits-1), points, domain, limit, domain <= limit, changedRow.Index)
	derived, err := narrowed.WithDerivedBooleanWidths()
	if err != nil {
		t.Fatal(err)
	}
	if derived.WitnessBits() > narrowed.WitnessBits() {
		t.Fatal("deriving Boolean widths increased the witness size")
	}
	compact, err := derived.Pack(proofWires)
	if err != nil {
		t.Fatal(err)
	}
	if err := derived.CheckRows(compact); err != nil {
		t.Fatal(err)
	}
	compact[0] ^= 1
	if err := derived.CheckRows(compact); !errors.As(err, &changedRow) {
		t.Fatalf("the derived layout must reject a changed proof bit: %v", err)
	}
	compact[0] ^= 1
	points, domain, limit = booleanRowDomain(derived.WitnessBits(), cs.GetNbConstraints())
	t.Logf("DIRECT_G2_BOOLEAN_DERIVED witness_bits=%d packed_bytes=%d derived_one_bit_wires=%d qap_points=%d fft_domain=%d fr_fft_limit=%d fft_fits=%t changed_coordinate_row=%d",
		derived.WitnessBits(), len(compact), (narrowed.WitnessBits()-derived.WitnessBits())/(fr.Bits-1), points, domain, limit, domain <= limit, changedRow.Index)
	filtered, err := derived.WithoutRedundantBooleanRows()
	if err != nil {
		t.Fatal(err)
	}
	if filtered.Constraints() >= derived.Constraints() || filtered.WitnessBits() != derived.WitnessBits() {
		t.Fatal("omitting G2 Boolean rows must preserve the bit layout and shrink the system")
	}
	if err := filtered.CheckRows(compact); err != nil {
		t.Fatal(err)
	}
	compact[0] ^= 1
	if err := filtered.CheckRows(compact); !errors.As(err, &changedRow) {
		t.Fatalf("omitting redundant rows must preserve the changed-bit rejection: %v", err)
	}
	compact[0] ^= 1
	t.Logf("DIRECT_G2_COMPACT source_rows=%d retained_rows=%d witness_bits=%d changed_coordinate=rejected",
		derived.Constraints(), filtered.Constraints(), filtered.WitnessBits())
	aliased, err := filtered.WithPackedWordAliases()
	if err != nil {
		t.Fatal(err)
	}
	if aliased.Constraints() >= filtered.Constraints() || aliased.WitnessBits() >= filtered.WitnessBits() {
		t.Fatal("packing equalities must reduce both the G2 witness and the row count")
	}
	compact, err = aliased.Pack(proofWires)
	if err != nil {
		t.Fatal(err)
	}
	if err := aliased.CheckRows(compact); err != nil {
		t.Fatal(err)
	}
	compact[0] ^= 1
	if err := aliased.CheckRows(compact); !errors.As(err, &changedRow) {
		t.Fatalf("substituting packed words must preserve the changed-bit rejection: %v", err)
	}
	compact[0] ^= 1
	t.Logf("DIRECT_G2_PACKED_WORDS packed_words=%d retained_rows=%d witness_bits=%d changed_coordinate=rejected",
		filtered.Constraints()-aliased.Constraints(), aliased.Constraints(), aliased.WitnessBits())

	var seed bn254.E2
	seed.A0.SetUint64(7)
	seed.A1.SetUint64(11)
	outside := bn254.MapToCurve2(&seed)
	if outside.IsInfinity() || !outside.IsOnCurve() || outside.IsInSubGroup() {
		t.Fatal("expected a finite point on the twist outside the prime-order subgroup")
	}
	_, err = solve(t, outside)
	var rejected *bn254cs.UnsatisfiedConstraintError
	// The last constraints compare the limbs of the four base-field
	// coordinates in the subgroup identity. Require this control to
	// reach that identity, after passing the twist and arithmetic checks.
	if !errors.As(err, &rejected) || rejected.CID < cs.GetNbConstraints()-4*len(directfp.Limbs{}) {
		t.Fatalf("expected the subgroup identity to reject the control: %v", err)
	}
	subgroupRow := rejected.CID

	changed := proofPoint
	var one fp.Element
	one.SetOne()
	changed.Y.A0.Add(&changed.Y.A0, &one)
	if changed.IsOnCurve() {
		t.Fatal("changed point remained on the twist")
	}
	if _, err := solve(t, changed); err == nil {
		t.Fatal("direct G2 circuit accepted an off-curve point")
	}
	if _, err := solve(t, bn254.G2Affine{}); err == nil {
		t.Fatal("direct G2 circuit accepted the infinity representation")
	}
	t.Logf("DIRECT_G2 constraints=%d witness_bits=%d external_commitments=0 real_proof_point=true wrong_subgroup_row=%d off_curve=rejected infinity=rejected",
		cs.GetNbConstraints(), rows.WitnessBits(), subgroupRow)
	t.Run("rank-one QAP", func(t *testing.T) {
		qap, err := aliased.BuildRankOneQAP(compact)
		if err != nil {
			t.Fatal(err)
		}
		for _, point := range []uint64{5, 7} {
			checkQAPIdentities(t, qap, point)
		}
		checkFactorEvaluations(t, aliased, qap, compact, 5)
		t.Logf("DIRECT_G2_QAP input_bits=%d padded_bits=%d padded_rows=%d domain=%d key_quotient=verified other_quotient=verified factors=verified",
			aliased.WitnessBits(), len(qap.A)-len(qap.Remainder)-2, len(qap.Remainder)/2, len(qap.A))
	})
}

func checkMillerG2Membership(t *testing.T, proofPoint bn254.G2Affine) {
	t.Helper()
	cs := compileDirectRelation(t, "miller-loop-g2-membership", &directG2MillerMembership{})
	solve := func(base, loop bn254.G2Affine) error {
		return solveDirectRelation(t, cs, &directG2MillerMembership{
			Base: directG2Point(base), Loop: directG2Point(loop),
		})
	}
	scalar, ok := new(big.Int).SetString("29793968203157093288", 10)
	if !ok {
		t.Fatal("invalid BN254 Miller-loop scalar")
	}
	// Use ordinary point operations for both inputs, including the point
	// outside the prime-order subgroup. GLV scalar multiplication assumes
	// the eigenvalue relation that the circuit is testing.
	loopPoint := func(base bn254.G2Affine) bn254.G2Affine {
		acc := base
		for i := scalar.BitLen() - 2; i >= 0; i-- {
			acc.Double(&acc)
			if scalar.Bit(i) != 0 {
				acc.Add(&acc, &base)
			}
		}
		return acc
	}
	loop := loopPoint(proofPoint)
	if err := solve(proofPoint, loop); err != nil {
		t.Fatalf("retained proof G2 with its Miller point: %v", err)
	}
	var changed bn254.G2Affine
	changed.Add(&loop, &proofPoint)
	if err := solve(proofPoint, changed); err == nil {
		t.Fatal("the membership constraint accepted a changed loop point")
	}
	var seed bn254.E2
	seed.A0.SetUint64(7)
	seed.A1.SetUint64(11)
	outside := bn254.MapToCurve2(&seed)
	if outside.IsInfinity() || !outside.IsOnCurve() || outside.IsInSubGroup() {
		t.Fatal("expected a finite point on the twist outside the prime-order subgroup")
	}
	err := solve(outside, loopPoint(outside))
	var rejected *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &rejected) || rejected.CID < cs.GetNbConstraints()-4*len(directfp.Limbs{}) {
		t.Fatalf("the subgroup identity must reject the outside point with its genuine Miller point: %v", err)
	}
	t.Logf("MILLER_G2_MEMBERSHIP constraints=%d retained_point=accepted changed_loop_point=rejected outside_subgroup=rejected",
		cs.GetNbConstraints())
}
