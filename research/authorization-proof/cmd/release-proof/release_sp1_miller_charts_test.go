package main

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	groth254 "github.com/consensys/gnark/backend/groth16/bn254"
)

type millerChartState struct {
	name     string
	value    bn254.E12
	exponent *big.Int
}

func checkSP1MillerResidueCharts(t *testing.T, s *sp1ReleaseStatement, proof *groth254.Proof, schedule *millerWindowSchedule) {
	t.Helper()
	var alphaNeg bn254.G1Affine
	var gammaNeg, deltaNeg bn254.G2Affine
	alphaNeg.Neg(&s.key.G1.Alpha)
	gammaNeg.Neg(&s.key.G2.Gamma)
	deltaNeg.Neg(&s.key.G2.Delta)
	fixed, err := bn254.MillerLoopFixedQ([]bn254.G1Affine{alphaNeg, s.publicKSum},
		[]millerLineTable{bn254.PrecomputeLines(s.key.G2.Beta), bn254.PrecomputeLines(gammaNeg)})
	if err != nil {
		t.Fatal(err)
	}
	points := []bn254.G1Affine{proof.Ar, proof.Krs}
	original := []millerLineTable{bn254.PrecomputeLines(proof.Bs), bn254.PrecomputeLines(deltaNeg)}
	full, err := bn254.MillerLoopFixedQ(points, append([]millerLineTable(nil), original...))
	if err != nil {
		t.Fatal(err)
	}
	full.Mul(&full, &fixed)
	base, err := prepareMillerResidueWitness(full)
	if err != nil {
		t.Fatal(err)
	}
	variable, err := buildMillerWindowPair(proof.Bs, schedule)
	if err != nil {
		t.Fatal(err)
	}
	constant, err := buildMillerWindowPair(deltaNeg, schedule)
	if err != nil {
		t.Fatal(err)
	}
	window := sp1MillerWindow{variable: variable, fixed: constant, schedule: schedule}
	tables := []millerLineTable{variable.lines, constant.lines}
	for i := range tables {
		tail := len(tables[i][0]) - 1
		tables[i][0][tail] = original[i][0][tail]
		tables[i][1][tail] = original[i][1][tail]
	}
	scales := []millerPointScale{millerScaleOf(points[0]), millerScaleOf(points[1])}
	var axis bn254.E2
	axis.SetOne()
	trace := func(root bn254.E12) []millerChartState {
		t.Helper()
		states, accumulator := windowMillerChartStates(window, tables, scales, axis, root, fixed)
		correction := millerResidueCorrection(accumulator, root, fixed)
		if correction.IsZero() || !correction.C1.IsZero() {
			t.Fatal("the shifted residue no longer selects the verified pairing class")
		}
		return states
	}

	_, _, g1, g2 := bn254.Generators()
	generator, err := bn254.Pair([]bn254.G1Affine{g1}, []bn254.G2Affine{g2})
	if err != nil {
		t.Fatal(err)
	}
	r := fr.Modulus()
	var orderCheck bn254.E12
	orderCheck.Exp(generator, r)
	if generator.IsZero() || generator.C1.IsZero() || !orderCheck.IsOne() {
		t.Fatal("the pairing generator lacks order r in the Miller quotient")
	}
	projectedGenerator := projectMillerCyclotomic(generator)
	orderCheck.Exp(projectedGenerator, r)
	if projectedGenerator.IsOne() || !orderCheck.IsOne() {
		t.Fatal("cyclotomic projection loses the prime-order kernel action")
	}
	baseline := trace(base.inverse)
	for _, state := range baseline {
		if new(big.Int).Mod(state.exponent, r).Sign() == 0 {
			t.Fatalf("shifting the residue cannot move the chart of %s", state.name)
		}
	}
	// Each visited state is a fixed class times a nonzero power of
	// the shifted root. It can exclude at most one shift in the
	// prime-order kernel. The terminal equality compares two classes
	// and does not require an affine encoding of their identity ratio.
	if big.NewInt(int64(len(baseline)+1)).Cmp(r) >= 0 {
		t.Fatal("the number of chart exclusions exceeds the residue kernel")
	}
	shift := generator
	for choice := 1; choice <= len(baseline)+1; choice++ {
		var root bn254.E12
		root.Mul(&base.inverse, &shift)
		shifted := trace(root)
		if len(shifted) != len(baseline) {
			t.Fatal("a residue shift changed the shape of the Miller trace")
		}
		finite := true
		projected := make([]bn254.E12, len(shifted))
		for i, state := range shifted {
			original := baseline[i]
			var expected, quotient bn254.E12
			expected.Exp(shift, original.exponent).Mul(&expected, &original.value)
			quotient.Inverse(&expected).Mul(&quotient, &state.value)
			if state.name != original.name || quotient.IsZero() || !quotient.C1.IsZero() {
				t.Fatalf("wrong residue kernel action at %s", state.name)
			}
			projected[i] = projectMillerCyclotomic(state.value)
			finite = finite && !state.value.C1.IsZero() && !projected[i].IsOne()
		}
		if finite {
			checkMillerCyclotomicCharts(t, shifted, projected)
			t.Logf("SP1_MILLER_RESIDUE_CHARTS checked_states=%d nonzero_kernel_actions=%d finite_shift=%d verified_outer_proof=true",
				len(shifted), len(baseline), choice)
			return
		}
		shift.Mul(&shift, &generator)
	}
	t.Fatal("no affine chart assignment found within the residue kernel bound")
}

// The exponent (p^6-1)(p^2+1) kills both Fp6* and Fp4*.
func projectMillerCyclotomic(value bn254.E12) bn254.E12 {
	var projected, p2 bn254.E12
	projected.Conjugate(&value)
	value.Inverse(&value)
	projected.Mul(&projected, &value)
	p2.FrobeniusSquare(&projected)
	projected.Mul(&projected, &p2)
	return projected
}

func checkMillerCyclotomicCharts(t *testing.T, states []millerChartState, projected []bn254.E12) {
	t.Helper()
	var one, w3, xi, fp4Scale bn254.E12
	one.SetOne()
	w3.C1.B1.SetOne()
	xi.Square(&w3)
	fp4Scale.Add(&one, &w3)
	var third bn254.E2
	third.A0.SetUint64(3)
	third.A0.Inverse(&third.A0)
	var terminalLeft, terminalRight bn254.E12
	for i, z := range projected {
		name := states[i].name
		var numerator, denominator, ratio bn254.E12
		numerator.Add(&z, &one).Mul(&numerator, &w3)
		denominator.Sub(&z, &one).Inverse(&denominator)
		ratio.Mul(&numerator, &denominator)
		if !ratio.C1.IsZero() || ratio.C0.B1.IsZero() {
			t.Fatalf("no two-coordinate cyclotomic chart at %s", name)
		}

		// For v=w², write ratio=t0+t1*v+t2*v². The norm to Fp4
		// gives t2=(t0²+xi/3)/(xi*t1), with xi=w^6.
		var numerator2, denominator2, t2 bn254.E2
		numerator2.Mul(&xi.C0.B0, &third)
		t2.Square(&ratio.C0.B0).Add(&t2, &numerator2)
		denominator2.Mul(&xi.C0.B0, &ratio.C0.B1).Inverse(&denominator2)
		t2.Mul(&t2, &denominator2)
		if !t2.Equal(&ratio.C0.B2) {
			t.Fatalf("cyclotomic chart norm mismatch at %s", name)
		}
		ratio.C0.B2 = t2
		numerator.Add(&ratio, &w3)
		denominator.Sub(&ratio, &w3).Inverse(&denominator)
		numerator.Mul(&numerator, &denominator)
		if !numerator.Equal(&z) {
			t.Fatalf("cyclotomic chart reconstruction mismatch at %s", name)
		}

		var scaled bn254.E12
		scaled.Mul(&states[i].value, &fp4Scale)
		scaled = projectMillerCyclotomic(scaled)
		if !scaled.Equal(&z) {
			t.Fatalf("cyclotomic chart changed under an Fp4 scale at %s", name)
		}
		switch name {
		case "terminal-left":
			terminalLeft = z
		case "terminal-right":
			terminalRight = z
		}
	}
	if terminalLeft.IsZero() || !terminalLeft.Equal(&terminalRight) {
		t.Fatal("cyclotomic projection changed the terminal pairing equality")
	}
	t.Logf("SP1_MILLER_CYCLOTOMIC_CHARTS checked_states=%d fp2_coordinates=2 fp4_scale_invariant=true terminal_equality=true",
		len(projected))
}

func windowMillerChartStates(window sp1MillerWindow, tables []millerLineTable, scales []millerPointScale,
	axis bn254.E2, root, fixed bn254.E12) ([]millerChartState, bn254.E12) {
	var states []millerChartState
	record := func(name string, value bn254.E12, exponent *big.Int) {
		states = append(states, millerChartState{name, value, new(big.Int).Set(exponent)})
	}
	rootPower := big.NewInt(1)
	record("inverse", root, rootPower)
	table := map[int8]bn254.E12{1: root}
	work := root
	last := len(window.schedule.digits) - 1
	for round := last - 1; round >= 0; round-- {
		if round == last-3 {
			for index, operands := range window.schedule.additions {
				multiple := operands[0] + operands[1]
				factor, _, _ := window.productLine(index, scales, axis)
				left, right := table[operands[0]], table[operands[1]]
				var value bn254.E12
				value.Mul(&left, &right).Mul(&value, &factor)
				table[multiple] = value
				record(fmt.Sprintf("window-%d", multiple), value, big.NewInt(int64(multiple)))
			}
		}
		rootPower.Lsh(rootPower, 1)
		var squared bn254.E12
		squared.Square(&work)
		record(fmt.Sprintf("square-%d", round), squared, rootPower)
		digit := window.schedule.digits[round]
		lineCount := 1
		var residue *bn254.E12
		if digit != 0 {
			factor := table[millerDigitMagnitude(digit)]
			if digit < 0 {
				factor.Conjugate(&factor)
			}
			residue, lineCount = &factor, 2
			rootPower.Add(rootPower, big.NewInt(int64(digit)))
			var inverse, middle bn254.E12
			inverse.Conjugate(residue).Inverse(&inverse)
			middle.Mul(&squared, &inverse)
			record(fmt.Sprintf("signed-square-%d", round), middle, rootPower)
		}
		work, _ = fusedMillerTransition(work, millerRoundFactors(tables, scales, round, lineCount, &axis), residue, true)
		record(fmt.Sprintf("round-%d", round), work, rootPower)
		if round >= last-2 {
			table[1<<(last-round)] = work
		}
	}
	work, _ = fusedMillerTransition(work, millerRoundFactors(tables, scales, -1, 2, &axis), nil, false)
	var rootP2, product, factor, left, right bn254.E12
	p := fp.Modulus()
	p2 := new(big.Int).Mul(p, p)
	productPower := new(big.Int).Add(p2, big.NewInt(1))
	factorPower := new(big.Int).Mul(productPower, p)
	rootP2.FrobeniusSquare(&root)
	product.Mul(&root, &rootP2)
	factor.Frobenius(&product)
	left.Mul(&work, &factor)
	right.Inverse(&fixed).Mul(&right, &rootP2)
	record("root-p2", rootP2, p2)
	record("root-product", product, productPower)
	record("terminal-factor", factor, factorPower)
	record("frobenius-tail", work, rootPower)
	record("terminal-left", left, new(big.Int).Add(rootPower, factorPower))
	record("terminal-right", right, p2)
	return states, work
}
