package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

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
	shapes      map[*bn254cs.R1CS]frontend.Circuit
	publicOnly     bool
	foldFixedLines bool
	variableAxis   bn254.E2
	millerWindow   *sp1MillerWindow
	lowRows        directfp.FoldedLowRowOptions
}

func compileReleaseRelation(label string, circuit frontend.Circuit) (*bn254cs.R1CS, error) {
	return compileReleaseRelationWithBuilder(label, circuit, r1cs.NewBuilder)
}

func compileReleaseRelationWithBuilder(label string, circuit frontend.Circuit, builder frontend.NewBuilder) (*bn254cs.R1CS, error) {
	var options []frontend.CompileOption
	switch circuit.(type) {
	case *directMillerStep, *directMillerResidue, *directCompactG2Line, *directG2MillerAxis,
		*directMillerWindowAddition, *directMillerWindowProduct:
		// The Boolean lowering can substitute products in the original
		// equality. Keep large linear sums in that equality instead of
		// making the prover supply a scalar for each compressed sum.
		options = append(options, frontend.WithCompressThreshold(0))
	}
	cs, err := compilePathWithBuilder(ecc.BN254, label, circuit, builder, options...)
	if err != nil {
		return nil, err
	}
	source, ok := cs.(*bn254cs.R1CS)
	if !ok || len(source.GetCommitments().CommitmentIndexes()) != 0 {
		return nil, fmt.Errorf("%s requires a BN254 R1CS without backend commitments", label)
	}
	return source, nil
}

func (r *linkedRelease) compileStage(label string, circuit frontend.Circuit) (constraint.ConstraintSystem, error) {
	var builder frontend.NewBuilder = r1cs.NewBuilder
	if r != nil && r.lowRows.MaxTerms != 0 {
		builder = directfp.PackFoldedLowRows(builder, r.lowRows)
	}
	source, err := compileReleaseRelationWithBuilder(label, circuit, builder)
	if err != nil {
		return nil, err
	}
	if r != nil && r.shapes != nil {
		r.shapes[source] = circuit
	}
	return source, nil
}

func solveReleaseRelation(cs constraint.ConstraintSystem, assignment frontend.Circuit) error {
	w, err := frontend.NewWitness(assignment, cs.Field())
	if err != nil {
		return err
	}
	_, err = cs.Solve(w)
	return err
}

func (r *linkedRelease) bindStage(name string, cs constraint.ConstraintSystem, assignment frontend.Circuit, ports ...releasePort) error {
	if r == nil {
		return solveReleaseRelation(cs, assignment)
	}
	return r.addStage(name, cs, assignment, ports...)
}

// addStage maps every public and private frontend input to a shared wire or
// a declared constant. gnark allocates public wires first, with wire 0 set to
// one. Each stage retains its own disjoint block of internal wires.
func (r *linkedRelease) addStage(name string, cs constraint.ConstraintSystem, assignment frontend.Circuit, ports ...releasePort) error {
	source, ok := cs.(*bn254cs.R1CS)
	if !ok || len(source.GetCommitments().CommitmentIndexes()) != 0 {
		return fmt.Errorf("%s requires a BN254 R1CS without backend commitments", name)
	}
	w, err := frontend.NewWitness(assignment, fr.Modulus())
	if err != nil {
		return fmt.Errorf("%s witness: %v", name, err)
	}
	fields := slices.Concat(source.Public[1:], source.Secret)
	values := w.Vector().(fr.Vector)
	if len(values) != len(fields) {
		return fmt.Errorf("%s witness length differs from the source input count", name)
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
				return fmt.Errorf("%s input %s has multiple bindings", name, field)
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
				return fmt.Errorf("%s input %s differs on shared wire %s", name, field, key)
			}
			stage.inputs[i].wire = wire
		}
		if !matched {
			return fmt.Errorf("%s input %s requires an explicit binding", name, field)
		}
	}
	for i, port := range ports {
		if !used[i] {
			return fmt.Errorf("%s binding %s did not select an input", name, port.field)
		}
	}
	r.stages = append(r.stages, stage)
	r.rows += source.GetNbConstraints()
	r.private += source.GetNbInternalVariables()
	return nil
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
	blocks, shared, sharedIndex := r.blocksWithFixedWires(values, public)
	return blocks, shared, sharedIndex, nil
}

func (r *linkedRelease) blocksWithFixedWires(values fr.Vector, public []bool) ([]bqs.LinkedBlock, fr.Vector, []int) {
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
	return blocks, shared, sharedIndex
}
