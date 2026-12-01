package main

import (
	"math/big"
	"os"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

// This expansion reuses just the two additional odd multiples 5Q and 7Q.
// The leading digit represents Q and the remaining digits are in bit order.
var sp1WindowDigits = [65]int8{
	64: 1, 61: 5, 55: -5, 48: -7, 44: 7, 35: 7, 30: 7,
	26: -1, 23: 5, 17: -5, 11: 7, 7: 7, 3: 5,
}

func TestSP1Groth16WindowedMiller(t *testing.T) {
	// Before the subgroup check, the circuit relies on the order of the
	// full twist to exclude exceptional affine additions.
	one := big.NewInt(1)
	r := fr.Modulus()
	order := new(big.Int).Lsh(fp.Modulus(), 1)
	order.Sub(order, r).Mul(order, r)
	requireUnit := func(multiple *big.Int) {
		if new(big.Int).GCD(nil, nil, order, multiple).Cmp(one) != 0 {
			t.Fatalf("exceptional Miller multiple %s", multiple)
		}
	}
	for _, multiple := range []int64{2, 3, 5, 7} {
		requireUnit(big.NewInt(multiple))
	}
	var referenceScalar big.Int
	for i := len(bn254.LoopCounter) - 1; i >= 0; i-- {
		referenceScalar.Lsh(&referenceScalar, 1).Add(&referenceScalar, big.NewInt(int64(bn254.LoopCounter[i])))
	}
	state := big.NewInt(1)
	additions := 0
	for i := len(sp1WindowDigits) - 2; i >= 0; i-- {
		d := big.NewInt(int64(sp1WindowDigits[i]))
		next := new(big.Int).Lsh(state, 1)
		next.Add(next, d)
		if d.Sign() != 0 {
			additions++
			requireUnit(new(big.Int).Sub(state, d))
			requireUnit(new(big.Int).Add(state, d))
			requireUnit(next)
		}
		state = next
	}
	if sp1WindowDigits[len(sp1WindowDigits)-1] != 1 || state.Cmp(&referenceScalar) != 0 {
		t.Fatalf("windowed Miller scalar %s, want %s", state, &referenceScalar)
	}
	if additions != 12 {
		t.Fatalf("expected 12 nonzero rounds, got %d", additions)
	}

	_, _, g1, g2 := bn254.Generators()
	var doubleG1 bn254.G1Affine
	var negativeG2 bn254.G2Affine
	doubleG1.Double(&g1)
	negativeG2.Neg(&g2)
	checkSP1MillerWindow(t, "generator", g1, g2, &referenceScalar)
	checkSP1MillerWindow(t, "signed-multiple", doubleG1, negativeG2, &referenceScalar)
	if path := os.Getenv("RELEASE_SP1_GROTH16_PROOF"); path != "" {
		statement := retainedSP1Statement(t)
		raw, err := readInput(path, sp1ProofBytes)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := statement.verifyOuterProof(raw)
		if err != nil {
			t.Fatal(err)
		}
		var deltaNeg bn254.G2Affine
		deltaNeg.Neg(&statement.key.G2.Delta)
		checkSP1MillerWindow(t, "verified-proof-A-B", proof.Ar, proof.Bs, &referenceScalar)
		checkSP1MillerWindow(t, "verified-proof-C-delta", proof.Krs, deltaNeg, &referenceScalar)
	}
	t.Logf("SP1_MILLER_WINDOW doublings=%d addition_rounds=%d extra_odd_multiples=2 table_lines=4", len(sp1WindowDigits)-1, additions)
}

// checkSP1MillerWindow compares representatives modulo Fp6* with the
// inverse-root factor folded into the same precomputation as each f_d.
func checkSP1MillerWindow(t *testing.T, name string, point bn254.G1Affine, base bn254.G2Affine, scalar *big.Int) {
	t.Helper()
	lines := bn254.PrecomputeLines(base)
	native, err := bn254.MillerLoopFixedQ([]bn254.G1Affine{point}, []millerLineTable{lines})
	if err != nil {
		t.Fatal(err)
	}
	scale := millerScaleOf(point)
	type entry struct {
		point    bn254.G2Affine
		function bn254.E12
	}
	var inverseRoot, expectedFactor bn254.E12
	inverseRoot.SetOne()
	inverseRoot.C1.B0.SetOne()
	expectedFactor.Exp(inverseRoot, scalar)
	native.Mul(&native, &expectedFactor)
	table := map[int8]entry{1: {point: base, function: inverseRoot}}
	for _, pair := range [][2]int8{{1, 1}, {2, 1}, {2, 3}, {2, 5}} {
		left, right := table[pair[0]], table[pair[1]]
		var value entry
		value.function.Mul(&left.function, &right.function)
		value.point = multiplySP1WindowLine(t, &value.function, scale, left.point, right.point, pair[0] == pair[1])
		table[pair[0]+pair[1]] = value
	}
	state, accumulator := base, inverseRoot
	for i := len(sp1WindowDigits) - 2; i >= 0; i-- {
		accumulator.Square(&accumulator)
		digit := sp1WindowDigits[i]
		if digit == 0 {
			state = multiplySP1WindowLine(t, &accumulator, scale, state, state, true)
			continue
		}
		addend := table[digit]
		if digit < 0 {
			addend = table[-digit]
			addend.point.Neg(&addend.point)
			// Conjugation represents inversion modulo Fp6*. The
			// vertical factor in f_{-d} is also in Fp6*.
			addend.function.Conjugate(&addend.function)
		}
		accumulator.Mul(&accumulator, &addend.function)
		middle := multiplySP1WindowLine(t, &accumulator, scale, state, addend.point, false)
		state = multiplySP1WindowLine(t, &accumulator, scale, state, middle, false)
	}
	var endpoint bn254.G2Affine
	endpoint.ScalarMultiplication(&base, scalar)
	if !state.Equal(&endpoint) {
		t.Fatalf("%s: windowed and native G2 endpoints differ", name)
	}
	last := len(bn254.LoopCounter) - 1
	for _, index := range []int{1, 0} {
		c3, c4 := scale.evaluate(lines[index][last])
		accumulator.MulBy34(&c3, &c4)
	}
	var ratio bn254.E12
	ratio.Inverse(&native).Mul(&ratio, &accumulator)
	if ratio.IsZero() || !ratio.C1.IsZero() {
		t.Fatalf("%s: windowed and native Miller functions differ modulo Fp6*", name)
	}
	t.Logf("SP1_MILLER_WINDOW_EQUIVALENT fixture=%s endpoint=matched shifted_fp6_class=matched", name)
}

func multiplySP1WindowLine(t *testing.T, accumulator *bn254.E12, scale millerPointScale, left, right bn254.G2Affine, double bool) bn254.G2Affine {
	t.Helper()
	var numerator, denominator bn254.E2
	if double {
		var xSquared bn254.E2
		xSquared.Square(&left.X)
		numerator.Double(&xSquared).Add(&numerator, &xSquared)
		denominator.Double(&left.Y)
	} else {
		numerator.Sub(&right.Y, &left.Y)
		denominator.Sub(&right.X, &left.X)
	}
	if denominator.IsZero() {
		t.Fatal("windowed Miller line has a zero denominator")
	}
	var line bn254.LineEvaluationAff
	line.R0.Div(&numerator, &denominator)
	line.R1.Mul(&line.R0, &left.X).Sub(&line.R1, &left.Y)
	c3, c4 := scale.evaluate(line)
	accumulator.MulBy34(&c3, &c4)
	var next bn254.G2Affine
	if double {
		next.Double(&left)
	} else {
		next.Add(&left, &right)
	}
	return next
}
