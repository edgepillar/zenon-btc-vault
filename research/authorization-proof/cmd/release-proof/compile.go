package main

import (
	"fmt"
	"io"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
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

func compilePath(curve ecc.ID, label string, circuit frontend.Circuit) (constraint.ConstraintSystem, error) {
	done := timer(label + "-compile")
	cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, circuit)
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
