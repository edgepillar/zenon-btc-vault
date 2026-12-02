package directfp

import (
	"errors"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

// A torus point represents the class of x + (1-e)w modulo Fp6*.
// The flag e selects the identity representative x=1, e=1.
type torusSquareCircuit struct {
	Input, Output                 Fp6
	InputIdentity, OutputIdentity frontend.Variable
}

func (f field) checkTorusPoint(value Fp6, identity frontend.Variable) ([3]towerTerm, frontend.Variable) {
	f.api.AssertIsBoolean(identity)
	var terms [3]towerTerm
	var tail []frontend.Variable
	for i, coefficient := range [...]Fp2{value.B0, value.B1, value.B2} {
		for j, limbs := range [...]Limbs{coefficient.A0, coefficient.A1} {
			f.checkMillerInputs(true, limbs)
			start := 0
			if i == 0 && j == 0 {
				start = 1
			}
			tail = append(tail, limbs[start:]...)
		}
		terms[i] = towerTerm{power: i, value: coefficient}
	}
	// The sum covers 113 nonnegative, at most 14-bit limbs. Its
	// value in the scalar field is zero exactly when every limb is zero.
	sum := f.api.Add(tail[0], tail[1], tail[2:]...)
	f.api.AssertIsEqual(f.api.Mul(identity, sum), 0)
	f.api.AssertIsEqual(f.api.Mul(identity, f.api.Sub(value.B0.A0[0], 1)), 0)
	return terms, sum
}

func (c *torusSquareCircuit) Define(api frontend.API) error {
	f := field{api: api, compactFold: &foldedOperandCache{format: &millerNarrowFormat}}
	c.constrain(f)
	return nil
}

func (c *torusSquareCircuit) constrain(f field) [3]towerTerm {
	api := f.api
	e, d := c.InputIdentity, c.OutputIdentity
	before, beforeSum := f.checkTorusPoint(c.Input, e)
	after, _ := f.checkTorusPoint(c.Output, d)
	// An identity square requires x=e, covering both the identity
	// input and the class of w.
	api.AssertIsEqual(api.Mul(d, beforeSum), 0)
	api.AssertIsEqual(api.Mul(d, api.Sub(c.Input.B0.A0[0], e)), 0)

	// w²=v. Cross-multiplication verifies
	// 2y(x-e) = (1-d)(x²+v(1-e)). The identity condition above lets
	// d*x² be replaced by d*e, leaving six quadratic equalities.
	one, inputFlag, outputFlag := singleLimb(1), singleLimb(e), singleLimb(d)
	square := towerProducts(before[:], before[:], 3, true, false)
	product := towerProducts(after[:], before[:], 3, false, false)
	for i := range square {
		for j, left := range [2][]weightedProduct{product[i].real, product[i].imaginary} {
			right := [2][]weightedProduct{square[i].real, square[i].imaginary}[j]
			for k := range left {
				left[k].weight *= 2
			}
			for k := range right {
				right[k].weight = -right[k].weight
			}
			terms := append(left, right...)
			y := [2]Limbs{after[i].value.A0, after[i].value.A1}[j]
			terms = append(terms, weightedProduct{y, inputFlag, -2, nil})
			if j == 0 && i == 0 {
				terms = append(terms, weightedProduct{inputFlag, outputFlag, 1, nil})
			}
			if j == 0 && i == 1 {
				terms = append(terms, weightedProduct{one, one, -1, nil},
					weightedProduct{inputFlag, one, 1, nil},
					weightedProduct{outputFlag, one, 1, nil},
					weightedProduct{inputFlag, outputFlag, -1, nil})
			}
			f.reduceProductSum(terms, &zero, true)
		}
	}
	return after
}

type fullMillerSquareCircuit struct{ Input, Output Fp12 }

func (c *fullMillerSquareCircuit) Define(api frontend.API) error {
	f := field{api: api, compactFold: &foldedOperandCache{format: &millerNarrowFormat}}
	for _, term := range c.Input.powers() {
		f.checkMillerInputs(true, term.value.A0, term.value.A1)
	}
	f.convolveTower(c.Input.powers(), c.Input.powers(), 6, true, c.Output.powers(), true)
	return nil
}

func linkedMillerMeasurement(t *testing.T, circuit frontend.Circuit) (*bqs.LinkedSystem, *bqs.LinkedQuadraticSystem) {
	t.Helper()
	cs, err := frontend.Compile(fr.Modulus(), r1cs.NewBuilder, circuit, frontend.WithCompressThreshold(0))
	if err != nil {
		t.Fatal(err)
	}
	source := cs.(*bn254cs.R1CS)
	inputs := make([]bqs.LinkedInput, source.GetNbPublicVariables()+source.GetNbSecretVariables()-1)
	for i := range inputs {
		inputs[i].Shared = i
	}
	linked, err := bqs.NewLinkedSystem(len(inputs), []bqs.LinkedBlock{{Source: source, Inputs: inputs}})
	if err != nil {
		t.Fatal(err)
	}
	quadratic, err := linked.SubstituteProducts(1023)
	if err != nil {
		t.Fatal(err)
	}
	return linked, quadratic
}

func checkPackedMiller(system *bqs.LinkedQuadraticSystem, assignment frontend.Circuit) error {
	witness, err := frontend.NewWitness(assignment, fr.Modulus())
	if err != nil {
		return err
	}
	packed, err := system.Pack(witness.Vector().(fr.Vector))
	if err != nil {
		return err
	}
	return system.CheckRows(packed)
}

func requireMillerRejection(t *testing.T, err error) {
	t.Helper()
	var row *bqs.RejectedRow
	var constraint *bn254cs.UnsatisfiedConstraintError
	if !errors.As(err, &row) && !errors.As(err, &constraint) {
		t.Fatalf("changed Miller witness must fail its arithmetic check: %v", err)
	}
}

func torusEncoding(value bn254.E12) (Fp6, int) {
	if value.IsZero() {
		panic("zero has no multiplicative torus class")
	}
	if value.C1.IsZero() {
		var identity bn254.E12
		identity.SetOne()
		return ValueOfFp12(identity).C0, 1
	}
	var inverse, ratio bn254.E6
	inverse.Inverse(&value.C1)
	ratio.Mul(&value.C0, &inverse)
	return ValueOfFp12(bn254.E12{C0: ratio}).C0, 0
}

func TestMillerTorusSquare(t *testing.T) {
	torus, packedTorus := linkedMillerMeasurement(t, &torusSquareCircuit{})
	full, packedFull := linkedMillerMeasurement(t, &fullMillerSquareCircuit{})
	var ordinary, odd, identity, scaled bn254.E12
	ordinary.C0.SetString("2", "3", "5", "7", "11", "13")
	ordinary.C1.SetString("17", "19", "23", "29", "31", "37")
	odd.C1.SetOne()
	identity.SetOne()
	var scale bn254.E12
	scale.C0.SetString("41", "43", "47", "53", "59", "61")
	scaled.Mul(&ordinary, &scale)

	unscaled, unscaledFlag := torusEncoding(ordinary)
	rescaled, rescaledFlag := torusEncoding(scaled)
	if unscaled != rescaled || unscaledFlag != rescaledFlag {
		t.Fatal("multiplication by a nonzero Fp6 value changed the torus encoding")
	}
	for _, item := range []struct {
		name  string
		value bn254.E12
	}{{"finite", ordinary}, {"scaled-finite", scaled}, {"order-two", odd}, {"identity", identity}} {
		t.Run(item.name, func(t *testing.T) {
			var squared bn254.E12
			squared.Square(&item.value)
			before, beforeFlag := torusEncoding(item.value)
			after, afterFlag := torusEncoding(squared)
			assignment := torusSquareCircuit{before, after, beforeFlag, afterFlag}
			if err := checkPackedMiller(packedTorus, &assignment); err != nil {
				t.Fatalf("packed torus square differs from the native square: %v", err)
			}
			if err := checkPackedMiller(packedFull, &fullMillerSquareCircuit{ValueOfFp12(item.value), ValueOfFp12(squared)}); err != nil {
				t.Fatalf("packed extension-field square differs from the native square: %v", err)
			}
			changedFlag, changedCoefficient, changedTail := assignment, assignment, assignment
			changedFlag.OutputIdentity = 1 - afterFlag
			limb := &changedCoefficient.Output.B0.A0[0]
			*limb = (*limb).(uint64) ^ 1
			limb = &changedTail.Output.B2.A1[limbCount-1]
			*limb = (*limb).(uint64) ^ 1
			for _, changed := range []torusSquareCircuit{changedFlag, changedCoefficient, changedTail} {
				requireMillerRejection(t, checkPackedMiller(packedTorus, &changed))
			}
		})
	}
	t.Logf("MILLER_TORUS_SQUARE torus_bits=%d torus_shared=%d torus_rows=%d full_bits=%d full_shared=%d full_rows=%d",
		packedTorus.WitnessBits(), torus.SharedBits(), packedTorus.Constraints(),
		packedFull.WitnessBits(), full.SharedBits(), packedFull.Constraints())
}
