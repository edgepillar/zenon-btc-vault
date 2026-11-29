package main

import (
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

type releasePort struct{ field, shared string }

func sharedReleasePort(field, shared string) releasePort {
	return releasePort{field: field, shared: shared}
}

// Fixed ports are reserved for the retained key, loop constants and identities.
func fixedReleasePort(field string) releasePort { return releasePort{field: field} }

type releaseWireInput struct {
	wire  int // -1 selects the fixed field value.
	fixed fr.Element
}

type releaseStage struct {
	name   string
	source *bn254cs.R1CS
	inputs []releaseWireInput
}

type linkedRelease struct {
	wires       map[string]int
	values      fr.Vector
	stages      []releaseStage
	instanceKey [3]bn254.G1Affine
	rows        int
	private     int
}

// addStage maps every public and private frontend input to a shared wire or
// a declared constant. gnark allocates public wires first, with wire 0 set to
// one. Each stage retains its own disjoint block of internal wires.
func (r *linkedRelease) addStage(t *testing.T, name string, cs constraint.ConstraintSystem, assignment frontend.Circuit, ports ...releasePort) {
	t.Helper()
	source, ok := cs.(*bn254cs.R1CS)
	if !ok || len(source.GetCommitments().CommitmentIndexes()) != 0 {
		t.Fatalf("%s requires a BN254 R1CS without backend commitments", name)
	}
	w, err := frontend.NewWitness(assignment, fr.Modulus())
	if err != nil {
		t.Fatalf("%s witness: %v", name, err)
	}
	fields := slices.Concat(source.Public[1:], source.Secret)
	values := w.Vector().(fr.Vector)
	if len(values) != len(fields) {
		t.Fatalf("%s witness length differs from the source input count", name)
	}
	stage := releaseStage{name: name, source: source, inputs: make([]releaseWireInput, len(fields))}
	used := make([]bool, len(ports))
	for i, field := range fields {
		matched := false
		for j, port := range ports {
			if field != port.field && !strings.HasPrefix(field, port.field+"_") {
				continue
			}
			if matched {
				t.Fatalf("%s input %s has multiple bindings", name, field)
			}
			matched, used[j] = true, true
			if port.shared == "" {
				stage.inputs[i] = releaseWireInput{wire: -1, fixed: values[i]}
				continue
			}
			key := port.shared + strings.TrimPrefix(field, port.field)
			wire, exists := r.wires[key]
			if !exists {
				wire = len(r.values)
				r.wires[key] = wire
				r.values = append(r.values, values[i])
			} else if r.values[wire] != values[i] {
				t.Fatalf("%s input %s differs on shared wire %s", name, field, key)
			}
			stage.inputs[i].wire = wire
		}
		if !matched {
			t.Fatalf("%s input %s requires an explicit binding", name, field)
		}
	}
	for i, port := range ports {
		if !used[i] {
			t.Fatalf("%s binding %s did not select an input", name, port.field)
		}
	}
	r.stages = append(r.stages, stage)
	r.rows += source.GetNbConstraints()
	r.private += source.GetNbInternalVariables()
}

type releaseStageError struct {
	stage string
	err   error
}

func (e *releaseStageError) Error() string { return fmt.Sprintf("%s: %v", e.stage, e.err) }
func (e *releaseStageError) Unwrap() error { return e.err }

func (r *linkedRelease) instanceWires() (indices [2][len(directfp.Limbs{})]int, err error) {
	for i, coordinate := range [...]string{"X", "Y"} {
		for j := range indices[i] {
			name := fmt.Sprintf("instance.point_%s_%d", coordinate, j)
			wire, ok := r.wires[name]
			if !ok {
				return indices, fmt.Errorf("missing public instance coordinate %s", name)
			}
			indices[i][j] = wire
		}
	}
	return indices, nil
}

// check evaluates the same assignment against every block of rows. The
// initial G1 point is computed independently from the public instance.
// Solving the blocks in order bounds peak memory by the largest stage.
func (r *linkedRelease) check(instance [32]byte, values fr.Vector) error {
	if len(values) != len(r.values) {
		return errors.New("linked release witness has the wrong length")
	}
	indices, err := r.instanceWires()
	if err != nil {
		return err
	}
	values = slices.Clone(values)
	point := directG1Point(releaseInstancePoint(r.instanceKey, instance))
	for i, coordinate := range [...]directfp.Limbs{point.X, point.Y} {
		for j, limb := range coordinate {
			values[indices[i][j]].SetUint64(limb.(uint64))
		}
	}
	for _, stage := range r.stages {
		w, err := witness.New(fr.Modulus())
		if err != nil {
			return err
		}
		inputs := make(chan any, len(stage.inputs))
		for _, input := range stage.inputs {
			value := input.fixed
			if input.wire >= 0 {
				value = values[input.wire]
			}
			inputs <- value
		}
		close(inputs)
		if err := w.Fill(stage.source.GetNbPublicVariables()-1, stage.source.GetNbSecretVariables(), inputs); err != nil {
			return &releaseStageError{stage.name, err}
		}
		if _, err := stage.source.Solve(w); err != nil {
			return &releaseStageError{stage.name, err}
		}
	}
	return nil
}

func (r *linkedRelease) measureBooleanSystem(t *testing.T) {
	t.Helper()
	layouts := make(map[*bn254cs.R1CS]bqs.StageDimensions)
	sharedWidths := make([]int, len(r.values))
	for i := range sharedWidths {
		sharedWidths[i] = fr.Bits
	}
	indices, err := r.instanceWires()
	if err != nil {
		t.Fatal(err)
	}
	for _, coordinate := range indices {
		for _, wire := range coordinate {
			sharedWidths[wire] = 0
		}
	}
	var rows, witnessBits int
	for _, stage := range r.stages {
		layout, exists := layouts[stage.source]
		if !exists {
			var err error
			layout, err = bqs.MeasureLinkedStage(stage.source)
			if err != nil {
				t.Fatalf("%s Boolean dimensions: %v", stage.name, err)
			}
			if len(layout.InputWidths) != len(stage.inputs) {
				t.Fatalf("%s Boolean input layout differs from its bindings", stage.name)
			}
			layouts[stage.source] = layout
		}
		rows += layout.Rows
		witnessBits += layout.InternalBits
		for i, input := range stage.inputs {
			if input.wire >= 0 {
				sharedWidths[input.wire] = min(sharedWidths[input.wire], layout.InputWidths[i])
			}
		}
	}
	for _, width := range sharedWidths {
		witnessBits += width
	}
	domain, constraintPoints := bqs.RankOneDomainSize(rows, witnessBits)
	points := constraintPoints + witnessBits + 2
	_, _, fieldLimit := booleanRowDomain(witnessBits, rows)
	fftFits := uint64(domain) <= fieldLimit
	if fftFits {
		// Check the actual domain and its multiplicative coset without
		// allocating the full coefficient vectors.
		geometry := fft.NewDomain(uint64(domain), fft.WithoutPrecompute())
		var shiftedRoot fr.Element
		shiftedRoot.Exp(geometry.FrMultiplicativeGen, big.NewInt(int64(domain)))
		if shiftedRoot.IsOne() {
			t.Fatal("the shifted domain intersects the interpolation subgroup")
		}
	}
	t.Logf("LINKED_RELEASE_BOOLEAN templates=%d rows=%d witness_bits=%d constraint_points=%d required_points=%d fft_domain=%d fr_fft_limit=%d fft_fits=%t coset_disjoint=%t",
		len(layouts), rows, witnessBits, constraintPoints, points, domain, fieldLimit, fftFits, fftFits)
}

func solveOrLinkReleaseStage(t *testing.T, link *linkedRelease, name string, cs constraint.ConstraintSystem, assignment frontend.Circuit, ports ...releasePort) error {
	t.Helper()
	if link == nil {
		return solveDirectRelation(t, cs, assignment)
	}
	link.addStage(t, name, cs, assignment, ports...)
	return nil
}

func linkReleaseProofInputs(t *testing.T, link *linkedRelease, cert *releaseCertificate, challenge fr.Element) {
	t.Helper()
	point := directG1Assignment(cert.proof.Commitments[0])
	transcript := compileDirectRelation(t, "linked-release-transcript", &directReleaseTranscript{})
	link.addStage(t, "transcript", transcript, &directReleaseTranscript{
		X: point.X, Y: point.Y, Curve: point.Curve, Challenge: challenge,
	}, sharedReleasePort("X", "proof.commitment_X"), sharedReleasePort("Y", "proof.commitment_Y"),
		sharedReleasePort("Curve", "transcript.curve"), sharedReleasePort("Challenge", "transcript.challenge"))
	membership := compileDirectRelation(t, "linked-release-g2-membership", &directG2Membership{})
	link.addStage(t, "g2-membership", membership, &directG2Membership{directG2Point(cert.proof.Bs)},
		sharedReleasePort("Point", "proof.B"))
}

func TestRetainedReleaseProofLinked(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	scalars := releasePairingScalars(t, &cert)
	link := &linkedRelease{wires: make(map[string]int), instanceKey: [3]bn254.G1Affine(cert.key.G1.K[:3])}
	linkReleaseProofInputs(t, link, &cert, scalars[2])
	qualifyDirectGroth16(t, &cert, scalars, link)
	qualifyDirectPedersen(t, &cert, link)
	if err := link.check(cert.instance, link.values); err != nil {
		t.Fatal(err)
	}
	reject := func(instance [32]byte, values fr.Vector, expected string) {
		t.Helper()
		err := link.check(instance, values)
		var stage *releaseStageError
		var row *bn254cs.UnsatisfiedConstraintError
		if !errors.As(err, &stage) || stage.stage != expected || !errors.As(err, &row) {
			t.Fatalf("expected rejection by %s rows: %v", expected, err)
		}
	}
	changed := cert.instance
	changed[31] ^= 1
	reject(changed, link.values, "challenge-window-0")
	changedValues := slices.Clone(link.values)
	one := fr.One()
	firstRound := len(bn254.LoopCounter) - 2
	for _, control := range []struct{ wire, stage string }{
		{"transcript.challenge", "transcript"},
		{"transcript.challenge.digits_0", "challenge-digits"},
		{variableLineWire(firstRound, 0) + "_R0_A0_0", fmt.Sprintf("variable-line-%d", firstRound)},
		{"groth16.residue.inverse_C0_B0_A0_0", "groth16-residue-inverse"},
		{"groth16.miller.result_C0_B0_A0_0", "groth16-miller--1"},
		{"groth16.miller.combined_C0_B0_A0_0", "groth16-fixed-pairing"},
		{"groth16.residue.correction_B0_A0_0", "groth16-residue-terminal"},
	} {
		wire, exists := link.wires[control.wire]
		if !exists {
			t.Fatalf("missing control wire %s", control.wire)
		}
		changedValues[wire].Add(&changedValues[wire], &one)
		reject(cert.instance, changedValues, control.stage)
		changedValues[wire] = link.values[wire]
	}
	t.Logf("LINKED_RELEASE_VERIFIER stages=%d rows=%d input_wires=%d internal_wires=%d backend_commitments=0 changed_instance=rejected changed_challenge=rejected changed_digit=rejected changed_line=rejected changed_miller=rejected changed_fixed_product=rejected changed_residue_inverse=rejected changed_correction=rejected",
		len(link.stages), link.rows, len(link.values), link.private)
	link.measureBooleanSystem(t)
}
