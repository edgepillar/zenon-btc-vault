package main

import (
	"errors"
	"fmt"
	"io"
	"runtime"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

func timer(label string) func() {
	fmt.Printf("SMT_STAGE_START %s\n", label)
	start := time.Now()
	return func() {
		fmt.Printf("SMT_STAGE_DONE %s milliseconds=%d\n", label, time.Since(start).Milliseconds())
	}
}

func compilePath(curve ecc.ID, label string, circuit frontend.Circuit, options ...frontend.CompileOption) (constraint.ConstraintSystem, error) {
	return compilePathWithBuilder(curve, label, circuit, r1cs.NewBuilder, options...)
}

func compilePathWithBuilder(curve ecc.ID, label string, circuit frontend.Circuit, builder frontend.NewBuilder, options ...frontend.CompileOption) (constraint.ConstraintSystem, error) {
	done := timer(label + "-compile")
	cs, err := frontend.Compile(curve.ScalarField(), builder, circuit, options...)
	done()
	if err == nil {
		fmt.Printf("SMT_R1CS %s constraints=%d internal=%d secret=%d public=%d\n", label,
			cs.GetNbConstraints(), cs.GetNbInternalVariables(), cs.GetNbSecretVariables(), cs.GetNbPublicVariables()-1)
	}
	return cs, err
}

func setupPath(label string, cs constraint.ConstraintSystem) (groth16.ProvingKey, groth16.VerifyingKey, error) {
	done := timer(label + "-setup")
	pk, vk, err := groth16.Setup(cs)
	done()
	if err != nil {
		return nil, nil, err
	}
	done = timer(label + "-key-serialization")
	keySize, err := pk.WriteTo(io.Discard)
	if err != nil {
		return nil, nil, err
	}
	vkSize, err := vk.WriteTo(io.Discard)
	if err != nil {
		return nil, nil, err
	}
	done()
	fmt.Printf("SMT_KEYS %s proving_key_bytes=%d verifying_key_bytes=%d\n", label, keySize, vkSize)
	return pk, vk, nil
}

func measureProof(label string, cs constraint.ConstraintSystem, pk groth16.ProvingKey, vk groth16.VerifyingKey,
	assignment, badPublic frontend.Circuit) (int64, error) {
	field := ecc.BN254.ScalarField()
	witness, err := frontend.NewWitness(assignment, field)
	if err != nil {
		return 0, err
	}
	done := timer(label + "-prove")
	proof, err := groth16.Prove(cs, pk, witness)
	done()
	if err != nil {
		return 0, err
	}
	if len(proof.(*bn254.Proof).Commitments) != 0 {
		return 0, errors.New("the benchmark proof used an additional commitment")
	}
	public, err := witness.Public()
	if err != nil {
		return 0, err
	}
	done = timer(label + "-verify")
	err = groth16.Verify(proof, vk, public)
	done()
	if err != nil {
		return 0, err
	}
	if badPublic != nil {
		changed, err := frontend.NewWitness(badPublic, field, frontend.PublicOnly())
		if err != nil {
			return 0, err
		}
		if err := groth16.Verify(proof, vk, changed); err == nil {
			return 0, errors.New("the proof accepted a changed public node")
		}
		fmt.Printf("SMT_CONTROL %s refused_changed_node=true\n", label)
	}
	size, err := proof.WriteTo(io.Discard)
	if err == nil {
		fmt.Printf("SMT_PROOF %s bytes=%d\n", label, size)
	}
	return size, err
}

func directBenchmark(m membership) error {
	c := &fullPathCircuit{Root: digestLimbs(m.nodes[treeDepth]), Path: digestLimbs(m.path)}
	assignBytes(c.PathBytes[:], m.path[:])
	assignBytes(c.Value[:], m.value)
	for i := range c.Siblings {
		assignBytes(c.Siblings[i][:], m.siblings[i][:])
	}
	cs, err := compilePath(ecc.BN254, "direct", &fullPathCircuit{})
	if err != nil {
		return err
	}
	pk, vk, err := setupPath("direct", cs)
	if err != nil {
		return err
	}
	bad := *c
	root := m.nodes[treeDepth]
	root[31] ^= 1
	bad.Root = digestLimbs(root)
	size, err := measureProof("direct", cs, pk, vk, c, &bad)
	if err == nil {
		fmt.Printf("SMT_BENCH_VERIFIED mode=direct depth=%d proofs=1 proof_bytes=%d\n", treeDepth, size)
	}
	return err
}

func measureLeaf(m membership) (int64, error) {
	c := &leafCircuit{Path: digestLimbs(m.path), Leaf: digestLimbs(m.nodes[0])}
	assignBytes(c.PathBytes[:], m.path[:])
	assignBytes(c.Value[:], m.value)
	cs, err := compilePath(ecc.BN254, "leaf", &leafCircuit{})
	if err != nil {
		return 0, err
	}
	pk, vk, err := setupPath("leaf", cs)
	if err != nil {
		return 0, err
	}
	changed := m.nodes[0]
	changed[0] ^= 1
	return measureProof("leaf", cs, pk, vk, c, &leafCircuit{Path: c.Path, Leaf: digestLimbs(changed)})
}

func segmentBenchmark(m membership) error {
	proofBytes, err := measureLeaf(m)
	if err != nil {
		return err
	}
	runtime.GC()
	cs, err := compilePath(ecc.BN254, "segment", &pathSegmentCircuit{})
	if err != nil {
		return err
	}
	pk, vk, err := setupPath("segment", cs)
	if err != nil {
		return err
	}
	for start := 0; start < treeDepth; start += segmentDepth {
		c := m.segment(start)
		var bad frontend.Circuit
		if start == 0 {
			changed := m.nodes[segmentDepth]
			changed[0] ^= 1
			bad = &pathSegmentCircuit{Start: c.Start, End: digestLimbs(changed), Route: c.Route}
		}
		size, err := measureProof(fmt.Sprintf("segment-%03d", start), cs, pk, vk, c, bad)
		if err != nil {
			return err
		}
		proofBytes += size
	}
	fmt.Printf("SMT_BENCH_VERIFIED mode=segments depth=%d proofs=%d proof_bytes=%d\n",
		treeDepth, 1+treeDepth/segmentDepth, proofBytes)
	return nil
}

func benchmark(mode, file string) error {
	capture, m, err := loadSettlement(file)
	if err != nil {
		return err
	}
	fmt.Printf("SMT_FIXTURE mode=%s sha256=%s chain=%d batch=%d momentum=%d entry_bytes=%d root=%s\n",
		mode, acceptanceSHA256, capture.ChainID, capture.Batch, capture.Eligible.Height, len(m.value), capture.Eligible.Root)
	if mode == "direct" {
		return directBenchmark(m)
	}
	return segmentBenchmark(m)
}
