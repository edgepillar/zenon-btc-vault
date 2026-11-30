package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	bw6fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	groth254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	bw6cs "github.com/consensys/gnark/constraint/bw6-761"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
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
	shapes      map[*bn254cs.R1CS]frontend.Circuit
	publicOnly  bool
}

func (r *linkedRelease) compileStage(t *testing.T, label string, circuit frontend.Circuit) constraint.ConstraintSystem {
	t.Helper()
	source := compileDirectRelation(t, label, circuit)
	if r != nil && r.shapes != nil {
		r.shapes[source.(*bn254cs.R1CS)] = circuit
	}
	return source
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
				value := values[i]
				if r.publicOnly {
					value.SetZero()
				}
				r.values = append(r.values, value)
			} else if !r.publicOnly && r.values[wire] != values[i] {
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

func (r *linkedRelease) bindInstance(instance [32]byte, values fr.Vector) (fr.Vector, error) {
	if len(values) != len(r.values) {
		return nil, errors.New("linked release witness has the wrong length")
	}
	indices, err := r.instanceWires()
	if err != nil {
		return nil, err
	}
	values = slices.Clone(values)
	point := directG1Point(releaseInstancePoint(r.instanceKey, instance))
	for i, coordinate := range [...]directfp.Limbs{point.X, point.Y} {
		for j, limb := range coordinate {
			values[indices[i][j]].SetUint64(limb.(uint64))
		}
	}
	return values, nil
}

// check evaluates the same assignment against every block of gnark rows.
// Solving the blocks in order bounds peak memory by the largest stage.
func (r *linkedRelease) check(instance [32]byte, values fr.Vector) error {
	return r.checkUsing(instance, values, nil)
}

func (r *linkedRelease) checkUsing(instance [32]byte, values fr.Vector, replacements map[*bn254cs.R1CS]constraint.ConstraintSystem) error {
	values, err := r.bindInstance(instance, values)
	if err != nil {
		return err
	}
	for _, stage := range r.stages {
		var source constraint.ConstraintSystem = stage.source
		if replacements != nil {
			source = replacements[stage.source]
			if source == nil {
				return &releaseStageError{stage.name, errors.New("missing circuit in the selected field")}
			}
		}
		w, err := witness.New(source.Field())
		if err != nil {
			return err
		}
		inputs := make(chan any, len(stage.inputs))
		for _, input := range stage.inputs {
			value := input.fixed
			if input.wire >= 0 {
				value = values[input.wire]
			}
			if replacements == nil {
				inputs <- value
			} else {
				inputs <- value.BigInt(new(big.Int))
			}
		}
		close(inputs)
		if err := w.Fill(source.GetNbPublicVariables()-1, source.GetNbSecretVariables(), inputs); err != nil {
			return &releaseStageError{stage.name, err}
		}
		if _, err := source.Solve(w); err != nil {
			return &releaseStageError{stage.name, err}
		}
	}
	return nil
}

func (r *linkedRelease) booleanBlocks(instance [32]byte) ([]bqs.LinkedBlock, fr.Vector, []int, error) {
	values, err := r.bindInstance(instance, r.values)
	if err != nil {
		return nil, nil, nil, err
	}
	public := make([]bool, len(values))
	indices, err := r.instanceWires()
	if err != nil {
		return nil, nil, nil, err
	}
	for _, coordinate := range indices {
		for _, wire := range coordinate {
			public[wire] = true
		}
	}
	sharedIndex := make([]int, len(values))
	var shared fr.Vector
	for wire, value := range values {
		if public[wire] {
			sharedIndex[wire] = -1
		} else {
			sharedIndex[wire] = len(shared)
			shared = append(shared, value)
		}
	}
	blocks := make([]bqs.LinkedBlock, 0, len(r.stages))
	for _, stage := range r.stages {
		inputs := make([]bqs.LinkedInput, len(stage.inputs))
		for i, input := range stage.inputs {
			inputs[i] = bqs.LinkedInput{Shared: -1, Fixed: input.fixed}
			if input.wire >= 0 {
				inputs[i].Shared = sharedIndex[input.wire]
				if inputs[i].Shared == -1 {
					inputs[i].Fixed = values[input.wire]
				}
			}
		}
		blocks = append(blocks, bqs.LinkedBlock{Source: stage.source, Inputs: inputs})
	}
	return blocks, shared, sharedIndex, nil
}

func (r *linkedRelease) booleanSystem(instance [32]byte) (*bqs.LinkedSystem, fr.Vector, []int, error) {
	blocks, shared, sharedIndex, err := r.booleanBlocks(instance)
	if err != nil {
		return nil, nil, nil, err
	}
	system, err := bqs.NewLinkedSystem(len(shared), blocks)
	return system, shared, sharedIndex, err
}

func (r *linkedRelease) qualifyPackedBooleanSystem(t *testing.T, instance [32]byte) {
	t.Helper()
	system, shared, sharedIndex, err := r.booleanSystem(instance)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	packed, err := system.Pack(shared)
	if err != nil {
		t.Fatal(err)
	}
	packTime := time.Since(started)
	started = time.Now()
	if err := system.CheckRows(packed); err != nil {
		t.Fatal(err)
	}
	checkTime := time.Since(started)
	reject := func(system *bqs.LinkedSystem) {
		t.Helper()
		var rejected *bqs.RejectedRow
		if err := system.CheckRows(packed); !errors.As(err, &rejected) {
			t.Fatalf("expected rejection by a packed Boolean row: %v", err)
		}
	}
	digit, exists := r.wires["transcript.challenge.digits_0"]
	if !exists || sharedIndex[digit] < 0 {
		t.Fatal("the transcript digit must occupy a shared Boolean coordinate")
	}
	for _, bit := range []int{system.SharedBitOffset(sharedIndex[digit]), system.SharedBits()} {
		packed[bit/8] ^= 1 << (bit % 8)
		reject(system)
		packed[bit/8] ^= 1 << (bit % 8)
	}
	changed := instance
	changed[31] ^= 1
	alternate, _, _, err := r.booleanSystem(changed)
	if err != nil {
		t.Fatal(err)
	}
	reject(alternate)
	if err := system.CheckRows(packed[:len(packed)-1]); err == nil {
		t.Fatal("the compact verifier accepted a truncated witness")
	}
	rows, witnessBits := system.Constraints(), system.WitnessBits()
	if used := witnessBits % 8; used != 0 {
		packed[len(packed)-1] ^= 1 << used
		if err := system.CheckRows(packed); err == nil {
			t.Fatal("the compact verifier accepted nonzero witness padding")
		}
		packed[len(packed)-1] ^= 1 << used
	}
	t.Logf("LINKED_RELEASE_PACKED rows_checked=%d witness_bits=%d shared_bits=%d witness_bytes=%d sha256=%x pack_ms=%d check_ms=%d changed_shared=rejected changed_internal=rejected changed_instance=rejected truncated=rejected",
		rows, witnessBits, system.SharedBits(), len(packed), sha256.Sum256(packed), packTime.Milliseconds(), checkTime.Milliseconds())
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
		system.Templates(), rows, witnessBits, constraintPoints, points, domain, fieldLimit, fftFits, fftFits)
	if os.Getenv("RELEASE_RELATION_PROFILE") == "signed-taproot" {
		if fftFits {
			t.Run("full rank-one evaluation", func(t *testing.T) {
				direct := checkLinkedQAPPoint(t, system, packed)
				if os.Getenv("RELEASE_RELATION_FULL_QAP") == "true" {
					checkFullLinkedKeyQuotient(t, system, packed, direct)
				}
			})
		}
		t.Run("sum-of-products witness", func(t *testing.T) {
			if os.Getenv("RELEASE_RELATION_FULL_QAP") == "true" {
				debug.FreeOSMemory()
			}
			quadratic := qualifyLinkedProductSubstitution(t, system, shared, sharedIndex[digit])
			r.reportTemplateWitnessBits(t, quadratic.BlockWitnessBits())
		})
	}
}

func (r *linkedRelease) reportTemplateWitnessBits(t *testing.T, widths []int) {
	t.Helper()
	type template struct {
		firstStage string
		blocks     int
		bits       int
	}
	bySource := make(map[*bn254cs.R1CS]int)
	var templates []template
	for i, stage := range r.stages {
		index, exists := bySource[stage.source]
		if !exists {
			index = len(templates)
			bySource[stage.source] = index
			templates = append(templates, template{firstStage: stage.name})
		}
		templates[index].blocks++
		templates[index].bits += widths[i]
	}
	slices.SortStableFunc(templates, func(a, b template) int { return b.bits - a.bits })
	for _, group := range templates[:min(12, len(templates))] {
		t.Logf("LINKED_TEMPLATE_BITS first_stage=%s blocks=%d private_bits=%d", group.firstStage, group.blocks, group.bits)
	}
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
	transcript := link.compileStage(t, "linked-release-transcript", &directReleaseTranscript{})
	link.addStage(t, "transcript", transcript, &directReleaseTranscript{
		X: point.X, Y: point.Y, Curve: point.Curve, Challenge: challenge,
	}, sharedReleasePort("X", "proof.commitment_X"), sharedReleasePort("Y", "proof.commitment_Y"),
		sharedReleasePort("Curve", "transcript.curve"), sharedReleasePort("Challenge", "transcript.challenge"))
	membership := link.compileStage(t, "linked-release-g2-membership", &directG2Membership{})
	link.addStage(t, "g2-membership", membership, &directG2Membership{directG2Point(cert.proof.Bs)},
		sharedReleasePort("Point", "proof.B"))
}

func buildLinkedRelease(t *testing.T, cert *releaseCertificate, keepShapes, publicOnly bool) *linkedRelease {
	t.Helper()
	scalars := releasePairingScalars(t, cert)
	link := &linkedRelease{wires: make(map[string]int), instanceKey: [3]bn254.G1Affine(cert.key.G1.K[:3]), publicOnly: publicOnly}
	if keepShapes {
		link.shapes = make(map[*bn254cs.R1CS]frontend.Circuit)
	}
	linkReleaseProofInputs(t, link, cert, scalars[2])
	qualifyDirectGroth16(t, cert, scalars, link)
	qualifyDirectPedersen(t, cert, link)
	return link
}

// Only the key and instance enter the registration-side assembler. The
// generator placeholders provide typed frontend assignments and do not
// supply any of the shared wires to the public statement.
func buildPublicLinkedRelease(t *testing.T, key groth254.VerifyingKey, instance digest) *linkedRelease {
	t.Helper()
	_, _, g1, g2 := bn254.Generators()
	placeholder := releaseCertificate{key: key, instance: instance}
	placeholder.proof.Ar = g1
	placeholder.proof.Krs = g1
	placeholder.proof.Bs = g2
	placeholder.proof.Commitments = []bn254.G1Affine{g1}
	placeholder.proof.CommitmentPok = g1
	return buildLinkedRelease(t, &placeholder, true, true)
}

func TestRetainedReleaseProofLinked(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	link := buildLinkedRelease(t, &cert, false, false)
	link.qualifyPackedBooleanSystem(t, cert.instance)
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
}

func compileWideRelease(t *testing.T, link *linkedRelease) (map[*bn254cs.R1CS]constraint.ConstraintSystem, int) {
	t.Helper()
	wider := make(map[*bn254cs.R1CS]constraint.ConstraintSystem, len(link.shapes))
	rows := 0
	for _, stage := range link.stages {
		source, found := wider[stage.source]
		if !found {
			shape := link.shapes[stage.source]
			if shape == nil {
				t.Fatalf("missing circuit shape for %s", stage.name)
			}
			cs, err := compilePath(ecc.BW6_761, "wide-"+stage.name, shape)
			if err != nil {
				t.Fatal(err)
			}
			wide, ok := cs.(*bw6cs.R1CS)
			if !ok || len(wide.GetCommitments().CommitmentIndexes()) != 0 {
				t.Fatalf("%s requires a BW6-761 R1CS without backend commitments", stage.name)
			}
			if !slices.Equal(stage.source.Public, wide.Public) || !slices.Equal(stage.source.Secret, wide.Secret) {
				t.Fatalf("%s changed its original wire bindings", stage.name)
			}
			source, wider[stage.source] = wide, wide
		}
		rows += source.GetNbConstraints()
	}
	return wider, rows
}

func TestRetainedReleaseProofWideLinked(t *testing.T) {
	cert := retainedReleaseCertificate(t)
	link := buildLinkedRelease(t, &cert, true, false)
	wider, rows := compileWideRelease(t, link)

	started := time.Now()
	if err := link.checkUsing(cert.instance, link.values, wider); err != nil {
		t.Fatalf("the retained proof did not satisfy the wider field relation: %v", err)
	}
	validTime := time.Since(started)
	reject := func(instance [32]byte, values fr.Vector, expected string) {
		t.Helper()
		err := link.checkUsing(instance, values, wider)
		var stage *releaseStageError
		var row *bw6cs.UnsatisfiedConstraintError
		if !errors.As(err, &stage) || stage.stage != expected || !errors.As(err, &row) {
			t.Fatalf("expected rejection by %s over BW6-761: %v", expected, err)
		}
	}
	changed := cert.instance
	changed[31] ^= 1
	reject(changed, link.values, "challenge-window-0")
	values := slices.Clone(link.values)
	for _, control := range []struct{ wire, stage string }{
		{"transcript.challenge", "transcript"},
		{"pedersen.miller.result_C0_B0_A0_0", "pedersen-miller--1"},
	} {
		wire, ok := link.wires[control.wire]
		if !ok {
			t.Fatalf("missing control wire %s", control.wire)
		}
		one := fr.One()
		values[wire].Add(&values[wire], &one)
		reject(cert.instance, values, control.stage)
		values[wire] = link.values[wire]
	}
	point := directG1Assignment(cert.proof.Commitments[0])
	challenge := link.values[link.wires["transcript.challenge"]].BigInt(new(big.Int))
	challenge.Add(challenge, fr.Modulus())
	err := solveDirectRelation(t, wider[link.stages[0].source], &directReleaseTranscript{
		X: point.X, Y: point.Y, Curve: point.Curve, Challenge: challenge,
	})
	var row *bw6cs.UnsatisfiedConstraintError
	if !errors.As(err, &row) {
		t.Fatalf("the wider transcript must reject a noncanonical challenge: %v", err)
	}
	t.Logf("WIDE_RELEASE_VERIFIER stages=%d templates=%d rows=%d field_bits=%d solve_ms=%d backend_commitments=0 changed_instance=rejected changed_challenge=rejected noncanonical_challenge=rejected changed_pedersen_trace=rejected",
		len(link.stages), len(wider), rows, ecc.BW6_761.ScalarField().BitLen(), validTime.Milliseconds())
	bindingHasher := sha256.New()
	bindingHasher.Write([]byte("zenon-btc-vault/praxis/retained-proof-binding/v1"))
	bindingHasher.Write(cert.instance[:])
	if _, err := cert.key.WriteTo(bindingHasher); err != nil {
		t.Fatal(err)
	}
	binding := [32]byte(bindingHasher.Sum(nil))
	checkWidePackedRelease(t, link, cert.instance, changed, binding, wider, &cert.key)
}

func wideBooleanSystem(t *testing.T, link *linkedRelease, instance [32]byte,
	wider map[*bn254cs.R1CS]constraint.ConstraintSystem) (*bqs.WideLinkedSystem, bw6fr.Vector, []int) {
	t.Helper()
	blocks, values, indices, err := link.booleanBlocks(instance)
	if err != nil {
		t.Fatal(err)
	}
	wideBlocks := make([]bqs.WideLinkedBlock, len(blocks))
	var integer big.Int
	for i, block := range blocks {
		inputs := make([]bqs.WideLinkedInput, len(block.Inputs))
		for j, input := range block.Inputs {
			inputs[j].Shared = input.Shared
			if input.Shared == -1 {
				inputs[j].Fixed.SetBigInt(input.Fixed.BigInt(&integer))
			}
		}
		wideBlocks[i] = bqs.WideLinkedBlock{Source: wider[block.Source].(*bw6cs.R1CS), Inputs: inputs}
	}
	shared := make(bw6fr.Vector, len(values))
	for i, value := range values {
		shared[i].SetBigInt(value.BigInt(&integer))
	}
	system, err := bqs.NewWideLinkedSystem(len(shared), wideBlocks)
	if err != nil {
		t.Fatal(err)
	}
	return system, shared, indices
}

const wideReleaseProductBudget = 128

func checkWidePackedRelease(t *testing.T, link *linkedRelease, instance, changed, binding [32]byte,
	wider map[*bn254cs.R1CS]constraint.ConstraintSystem, key *groth254.VerifyingKey) {
	t.Helper()
	system, shared, indices := wideBooleanSystem(t, link, instance, wider)
	started := time.Now()
	packed, err := system.Pack(shared)
	if err != nil {
		t.Fatal(err)
	}
	packTime := time.Since(started)
	started = time.Now()
	if err := system.CheckRows(packed); err != nil {
		t.Fatal(err)
	}
	checkTime := time.Since(started)
	baseRows, baseBits := system.Constraints(), system.WitnessBits()
	t.Logf("WIDE_RELEASE_BOOLEAN rows_checked=%d witness_bits=%d witness_bytes=%d shared_bits=%d sha256=%x pack_ms=%d check_ms=%d",
		baseRows, baseBits, len(packed), len(shared)*bw6fr.Bits, sha256.Sum256(packed), packTime.Milliseconds(), checkTime.Milliseconds())
	started = time.Now()
	system, err = system.SubstituteProducts(wideReleaseProductBudget)
	if err != nil {
		t.Fatal(err)
	}
	if system.WitnessBits() >= baseBits || system.Constraints() >= baseRows {
		t.Fatal("the wider reduction did not remove any product wires")
	}
	substituteTime := time.Since(started)
	started = time.Now()
	packed, err = system.Pack(shared)
	if err != nil {
		t.Fatal(err)
	}
	packTime = time.Since(started)
	started = time.Now()
	if err := system.CheckRows(packed); err != nil {
		t.Fatal(err)
	}
	checkTime = time.Since(started)
	var row *bqs.RejectedRow
	wire, ok := link.wires["transcript.challenge"]
	if !ok || indices[wire] < 0 {
		t.Fatal("the transcript must have a shared wider-field challenge")
	}
	position := indices[wire] * bw6fr.Bits
	packed[position/8] ^= 1 << (position % 8)
	if err := system.CheckRows(packed); !errors.As(err, &row) {
		t.Fatalf("the packed wider relation must reject a changed challenge: %v", err)
	}
	packed[position/8] ^= 1 << (position % 8)
	alternate, _, _ := wideBooleanSystem(t, link, changed, wider)
	alternate, err = alternate.SubstituteProducts(wideReleaseProductBudget)
	if err != nil {
		t.Fatal(err)
	}
	if err := alternate.CheckRows(packed); !errors.As(err, &row) {
		t.Fatalf("the packed wider relation must reject a changed instance: %v", err)
	}
	if err := system.CheckRows(packed[:len(packed)-1]); err == nil {
		t.Fatal("the packed wider relation must reject a truncated witness")
	}
	t.Logf("WIDE_RELEASE_QUADRATIC coset=%d substituted=%d rows_checked=%d witness_bits=%d witness_bytes=%d sha256=%x substitute_ms=%d pack_ms=%d check_ms=%d changed_challenge=rejected changed_instance=rejected truncated=rejected",
		system.CosetSize(), baseRows-system.Constraints(), system.Constraints(), system.WitnessBits(), len(packed), sha256.Sum256(packed), substituteTime.Milliseconds(), packTime.Milliseconds(), checkTime.Milliseconds())
	if os.Getenv("RELEASE_RELATION_WIDE_QAP") == "true" {
		debug.FreeOSMemory()
		started := time.Now()
		point := *new(bw6fr.Element).SetUint64(5)
		qap, err := system.BuildUnpaddedKeyQuotient(packed, point)
		if err != nil {
			t.Fatal(err)
		}
		interpolationTime := time.Since(started)
		domain, rowPoints := bqs.QuadraticDomainSize(system.Constraints(), system.WitnessBits(), system.CosetSize())
		selected := rowPoints + system.WitnessBits() + 2
		if len(qap.Coefficients) != selected-1 || len(qap.Remainder) != rowPoints {
			t.Fatal("the wider quotients and remainder must cover their interpolation domains")
		}
		hash := sha256.New()
		for _, coefficient := range qap.Coefficients {
			encoded := coefficient.Bytes()
			hash.Write(encoded[:])
		}
		t.Logf("WIDE_RELEASE_QAP ambient=%d row_points=%d selected_points=%d coefficients=%d other_coefficients=%d remainder_coefficients=%d interpolate_ms=%d comparison_point=5 direct_evaluation=matched sha256=%x",
			domain, rowPoints, selected, len(qap.Coefficients), len(qap.Coefficients)+1, len(qap.Remainder), interpolationTime.Milliseconds(), hash.Sum(nil))
		qap.Coefficients = nil
		qap.Remainder = nil
		debug.FreeOSMemory()
		checkWideQAPFactors(t, system, alternate, packed, point, qap.Left, qap.Right)
	}
	if os.Getenv("RELEASE_RELATION_PRAXIS_WEIGHTS") == "true" {
		checkWidePraxisWeights(t, packed, system.WitnessBits(), instance)
	}
	if os.Getenv("RELEASE_RELATION_PRAXIS_ENCRYPT") == "true" {
		public := buildPublicLinkedRelease(t, *key, instance)
		publicTemplates, _ := compileWideRelease(t, public)
		publicSystem, _, _ := wideBooleanSystem(t, public, instance, publicTemplates)
		publicSystem, err := publicSystem.SubstituteProducts(wideReleaseProductBudget)
		if err != nil {
			t.Fatal(err)
		}
		witnessStatement, err := system.StatementDigest()
		if err != nil {
			t.Fatal(err)
		}
		publicStatement, err := publicSystem.StatementDigest()
		if err != nil || publicStatement != witnessStatement {
			t.Fatalf("public-only statement differs from the retained proof's verifier: %v", err)
		}
		if err := publicSystem.CheckRows(packed); err != nil {
			t.Fatal(err)
		}
		t.Logf("WIDE_RELEASE_PRAXIS_PUBLIC_STATEMENT coordinates=%d sha256=%x matches_witness_verifier=true", publicSystem.WitnessBits()+1, publicStatement)
		checkWidePraxisCiphertext(t, publicSystem, binding)
	}
}

func checkWideQAPFactors(t *testing.T, system, changed *bqs.WideLinkedSystem, packed []byte,
	point, expectedLeft, expectedRight bw6fr.Element) {
	t.Helper()
	hash := sha256.New()
	var left, right, constantLeft, constantRight bw6fr.Element
	coordinates := 0
	started := time.Now()
	err := system.EvaluateUnpaddedFactors(point, func(i int, a, b bw6fr.Element) error {
		if i != coordinates || i > system.WitnessBits() {
			return errors.New("unexpected wider QAP coordinate")
		}
		coordinates++
		if i == 0 {
			constantLeft, constantRight = a, b
		}
		if i == 0 || packed[(i-1)/8]&(1<<((i-1)%8)) != 0 {
			left.Add(&left, &a)
			right.Add(&right, &b)
		}
		aBytes, bBytes := a.Bytes(), b.Bytes()
		hash.Write(aBytes[:])
		hash.Write(bBytes[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(started)
	if coordinates != system.WitnessBits()+1 || left != expectedLeft || right != expectedRight {
		t.Fatal("summing the public factors differs from direct witness interpolation")
	}
	stop := errors.New("checked the constant coordinate")
	err = changed.EvaluateUnpaddedFactors(point, func(i int, a, b bw6fr.Element) error {
		if i != 0 || (a == constantLeft && b == constantRight) {
			return errors.New("the QAP constant coordinate must bind the selected instance")
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("changed-instance factor control: %v", err)
	}
	if err := system.EvaluateUnpaddedFactors(bw6fr.One(), func(int, bw6fr.Element, bw6fr.Element) error {
		return stop
	}); err == nil || errors.Is(err, stop) {
		t.Fatal("factor evaluation must reject a point in the interpolation subgroup")
	}
	t.Logf("WIDE_RELEASE_FACTORS coordinates=%d comparison_point=5 both_factors=matched changed_instance=bound domain_point=rejected factor_ms=%d sha256=%x",
		coordinates, elapsed.Milliseconds(), hash.Sum(nil))
}

func checkWidePraxisWeights(t *testing.T, packed []byte, witnessBits int, instance [32]byte) {
	t.Helper()
	const degree, rows, leftLegs = 64, 77, 104
	seed := sha256.Sum256(append([]byte("zenon-btc-vault/praxis/retained-proof-fixture/v1/"), instance[:]...))
	matrix, err := praxis.NewFormMatrix(seed, degree, rows)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	form, err := matrix.WitnessForm(packed, witnessBits)
	if err != nil {
		t.Fatal(err)
	}
	formTime := time.Since(started)
	started = time.Now()
	c0 := *new(bw6fr.Element).SetUint64(5)
	weights, err := praxis.BuildWeights(form, c0, leftLegs)
	if err != nil {
		t.Fatal(err)
	}
	weightsTime := time.Since(started)
	if len(form) != (rows+1)*degree || weights.U[0].IsZero() {
		t.Fatal("the retained proof requires a nonzero key weight in the selected form matrix")
	}
	hash := sha256.New()
	for _, vector := range []bw6fr.Vector{form, weights.U, weights.V, weights.Ties[0], weights.Ties[1], weights.Ties[2]} {
		for _, entry := range vector {
			encoded := entry.Bytes()
			hash.Write(encoded[:])
		}
	}
	t.Logf("WIDE_RELEASE_PRAXIS_WEIGHTS witness_bits=%d ring_degree=%d rows=%d columns=%d forms=%d form_ms=%d weights_ms=%d ties=3 nonzero_key_weight=true sha256=%x",
		witnessBits, degree, rows, (witnessBits+degree-1)/degree, len(form), formTime.Milliseconds(), weightsTime.Milliseconds(), hash.Sum(nil))
	upsilon := *new(bw6fr.Element).SetUint64(7)
	points, err := praxis.TieEvaluationPoints(c0, len(form), upsilon)
	if err != nil {
		t.Fatal(err)
	}
	started = time.Now()
	var selected [3]bw6fr.Element
	coordinates := 0
	err = matrix.EvaluateColumns(witnessBits, points, func(i int, values [3]bw6fr.Element) error {
		if i != coordinates || i > witnessBits {
			return errors.New("unexpected Praxis form coordinate")
		}
		coordinates++
		if i == 0 || packed[(i-1)/8]&(1<<((i-1)%8)) != 0 {
			for j := range values {
				selected[j].Add(&selected[j], &values[j])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(started)
	if coordinates != witnessBits+1 {
		t.Fatal("the Praxis form columns must cover the full witness")
	}
	for i, point := range points {
		if selected[i] != evaluatePraxisPolynomial(form, point) {
			t.Fatalf("Praxis form evaluations must match the witness form at argument %d", i)
		}
	}
	var omega bw6fr.Element
	omega.Div(&points[2], &points[1])
	checkPraxisMaskCancellation(t, weights, selected, c0, upsilon, omega, leftLegs)
	t.Logf("WIDE_RELEASE_PRAXIS_COLUMNS coordinates=%d points=3 evaluated_ms=%d direct_evaluation=matched mask_cells=%d mask_cancellation=matched",
		coordinates, elapsed.Milliseconds(), 3*len(form)/2)
}

func evaluatePraxisPolynomial(coefficients bw6fr.Vector, point bw6fr.Element) (value bw6fr.Element) {
	for i := len(coefficients) - 1; i >= 0; i-- {
		value.Mul(&value, &point).Add(&value, &coefficients[i])
	}
	return value
}

func checkPraxisMaskCancellation(t *testing.T, weights praxis.Weights, forms [3]bw6fr.Element, c0, upsilon, omega bw6fr.Element, leftLegs int) {
	t.Helper()
	one := bw6fr.One()
	epsilon := *new(bw6fr.Element).SetUint64(13)
	var inverseEpsilon, minusOmegaUpsilon bw6fr.Element
	inverseEpsilon.Inverse(&epsilon)
	minusOmegaUpsilon.Mul(&omega, &upsilon).Neg(&minusOmegaUpsilon)
	eta := [3]bw6fr.Element{*new(bw6fr.Element).SetUint64(11), *new(bw6fr.Element).SetUint64(17), *new(bw6fr.Element).SetUint64(19)}
	var positiveU, negativeU, maskV, term bw6fr.Element
	positiveU.Mul(&eta[0], &forms[1]).Add(&positiveU, term.Mul(&eta[1], &forms[2]))
	negativeU.Mul(&eta[1], &forms[0]).Add(&negativeU, term.Mul(&eta[2], &forms[1]))
	maskV.Mul(&eta[2], &forms[2]).Sub(&maskV, term.Mul(&eta[0], &forms[0]))
	var actual bw6fr.Element
	for k := range weights.U {
		left := 2 * ((k / 2) % leftLegs)
		right := big.NewInt(int64(k - left))
		var leftScalar, rightPower, rotatedPower, correction, mask bw6fr.Element
		leftScalar.Exp(omega, big.NewInt(int64(left))).Mul(&leftScalar, &epsilon).Add(&leftScalar, &one)
		leftScalar.Mul(&leftScalar, term.Exp(upsilon, big.NewInt(int64(left))))
		rightPower.Exp(upsilon, right)
		rotatedPower.Exp(minusOmegaUpsilon, right).Mul(&rotatedPower, &inverseEpsilon)
		correction.Mul(&rotatedPower, &negativeU)
		mask.Mul(&rightPower, &positiveU).Sub(&mask, &correction).Mul(&mask, &weights.U[k])
		correction.Mul(&rightPower, &maskV).Mul(&correction, &weights.V[k])
		mask.Add(&mask, &correction).Mul(&mask, &leftScalar)
		actual.Add(&actual, &mask)
	}
	var extension, expected bw6fr.Element
	extension.Exp(upsilon, big.NewInt(int64(len(weights.U)))).Sub(&extension, &c0)
	for i, tie := range weights.Ties {
		value := evaluatePraxisPolynomial(tie, upsilon)
		value.Mul(&value, &extension)
		plus := evaluatePraxisPolynomial(weights.CrossPlus[i], upsilon)
		value.Add(&value, plus.Mul(&plus, &epsilon))
		if i > 0 {
			minus := evaluatePraxisPolynomial(weights.CrossMinus[i-1], upsilon)
			value.Add(&value, minus.Mul(&minus, &inverseEpsilon))
		}
		expected.Add(&expected, value.Mul(&value, &eta[i]))
	}
	if actual != expected {
		t.Fatal("the Praxis grid masks must cancel across all ties and cross terms")
	}
}
