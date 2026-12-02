package directfp

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/frontend"
)

type cyclotomicSquareCircuit struct {
	Before, After [2]Fp2
	Gauge         Fp2
}

func (c *cyclotomicSquareCircuit) Define(api frontend.API) error {
	f := field{api: api, compactFold: &foldedOperandCache{format: &millerSplitFormat, preferNarrow: true}}
	c.constrain(f)
	return nil
}

func (c *cyclotomicSquareCircuit) constrain(f field) {
	input := f.cyclotomicChartTerms(c.Before)
	even, odd := f.cyclotomicGauge(c.After, c.Gauge)
	one := singleLimb(1)
	// With a=w³, the square of T+a has coefficients T²+xi and 2T
	// in the basis (1,a). Multiplication by 1+h*a yields ratio P
	// exactly when (T²+xi)*(1-h*P)+2T*(xi*h-P)=0.
	squared := towerProducts(input, input, 3, true, false)
	squared[0].real = append(squared[0].real, weightedProduct{one, one, 9, nil})
	squared[0].imaginary = append(squared[0].imaginary, weightedProduct{one, one, 1, nil})
	left := towerProducts(f.reduceCyclotomic(squared), even, 3, false, false)
	right := towerProducts(input, odd, 3, false, false)
	for i := range left {
		for _, terms := range [2][]weightedProduct{right[i].real, right[i].imaginary} {
			for j := range terms {
				terms[j].weight *= 2
			}
		}
		f.reduceProductSum(append(left[i].real, right[i].real...), &zero, true)
		f.reduceProductSum(append(left[i].imaginary, right[i].imaginary...), &zero, true)
	}
}

type cyclotomicMixedMillerCircuit struct {
	Square  cyclotomicSquareCircuit
	After   [2]Fp2
	Gauge   Fp2
	Lines   mixedMillerLines
}

func (c *cyclotomicMixedMillerCircuit) Define(api frontend.API) error {
	if err := c.Lines.check(api); err != nil {
		return err
	}
	f := field{api: api, compactFold: &foldedOperandCache{format: &millerSplitFormat, preferNarrow: true}}
	c.Square.constrain(f)
	squared := f.cyclotomicChartTerms(c.Square.After)
	e, o := f.cyclotomicGauge(c.After, c.Gauge)
	one := Fp2{singleLimb(1), zero}
	// For input T+a and the native pair of lines E+w*O, let
	// e=1-h*P and o=xi*h-P. Multiplying the ratio equality by v
	// gives E*v*(T*e+o)+O*(xi*e+T*o)=0.
	evenInner := towerProducts(squared, e, 3, false, false)
	oddInner := towerProducts(squared, o, 3, false, false)
	linear := towerProducts([]towerTerm{{value: one}}, o, 3, false, false)
	scaled := towerProducts([]towerTerm{{power: 3, value: one}}, e, 3, false, false)
	for i := range evenInner {
		evenInner[i].real = append(evenInner[i].real, linear[i].real...)
		evenInner[i].imaginary = append(evenInner[i].imaginary, linear[i].imaginary...)
		oddInner[i].real = append(oddInner[i].real, scaled[i].real...)
		oddInner[i].imaginary = append(oddInner[i].imaginary, scaled[i].imaginary...)
	}
	even := f.reduceCyclotomic(evenInner)
	for i := range even {
		even[i].power++
	}
	odd := f.reduceCyclotomic(oddInner)
	lineEven, lineOdd := c.Lines.factors(f)
	left := towerProducts(even, lineEven, 3, false, false)
	right := towerProducts(odd, lineOdd, 3, false, false)
	for i := range left {
		f.reduceProductSum(append(left[i].real, right[i].real...), &zero, true)
		f.reduceProductSum(append(left[i].imaginary, right[i].imaginary...), &zero, true)
	}
	return nil
}

func (f field) cyclotomicChartTerms(chart [2]Fp2) []towerTerm {
	for _, value := range chart {
		f.checkMillerInputs(true, value.A0, value.A1)
	}
	return []towerTerm{{value: chart[0]}, {power: 1, value: chart[1]}}
}

// cyclotomicGauge materializes 1-h*P. The terms of xi*h-P
// remain linear expressions for the adjoining products.
func (f field) cyclotomicGauge(chart [2]Fp2, gauge Fp2) (even, odd []towerTerm) {
	parts := f.cyclotomicChartTerms(chart)
	f.checkMillerInputs(true, gauge.A0, gauge.A1)
	minusOne := big.NewInt(-1)
	product := towerProducts(parts, []towerTerm{{value: gauge, multipliers: [2]*big.Int{minusOne, minusOne}}}, 2, false, false)
	one := singleLimb(1)
	product[0].real = append(product[0].real, weightedProduct{one, one, 1, nil})
	even = f.reduceCyclotomic(product)
	for i := range parts {
		parts[i].multipliers = [2]*big.Int{minusOne, minusOne}
	}
	odd = append(parts,
		towerTerm{value: Fp2{gauge.A0, gauge.A0}, multipliers: [2]*big.Int{big.NewInt(9), big.NewInt(1)}},
		towerTerm{value: Fp2{gauge.A1, gauge.A1}, multipliers: [2]*big.Int{minusOne, big.NewInt(9)}})
	return even, odd
}

func (f field) reduceCyclotomic(coefficients []towerCoefficient) []towerTerm {
	terms := make([]towerTerm, len(coefficients))
	for i, coefficient := range coefficients {
		terms[i] = towerTerm{power: i, value: Fp2{
			f.reduceProductSum(coefficient.real, nil, true),
			f.reduceProductSum(coefficient.imaginary, nil, true),
		}}
	}
	return terms
}

// finiteCyclotomicChart is an independent normalization by a native
// Fp4 multiplication followed by a native Fp6 division.
func finiteCyclotomicChart(t *testing.T, value bn254.E12) (bn254.E12, bn254.E2) {
	t.Helper()
	var a, numerator, denominator, ratio bn254.E12
	a.C1.B1.SetOne()
	numerator.C0 = value.C0
	denominator.C1 = value.C1
	if denominator.IsZero() {
		t.Fatal("fixture has no finite Fp6 ratio")
	}
	denominator.Inverse(&denominator)
	ratio.Mul(&numerator, &a).Mul(&ratio, &denominator)
	x, y, z := ratio.C0.B0, ratio.C0.B1, ratio.C0.B2
	var k, tmp, h bn254.E2
	k.Square(&y).Sub(&k, tmp.Mul(&x, &z))
	if k.IsZero() {
		t.Fatal("fixture requires the alternate Fp4 gauge")
	}
	h.Inverse(&k).Mul(&h, &z)

	var gauge, scaled bn254.E12
	gauge.SetOne()
	gauge.C1.B1 = h
	scaled.Mul(&value, &gauge)
	numerator.C0 = scaled.C0
	denominator = bn254.E12{C1: scaled.C1}
	if denominator.IsZero() {
		t.Fatal("scaled fixture has no finite Fp6 ratio")
	}
	denominator.Inverse(&denominator)
	ratio.Mul(&numerator, &a).Mul(&ratio, &denominator)
	if !ratio.C1.IsZero() || !ratio.C0.B2.IsZero() || ratio.C0.B1.IsZero() {
		t.Fatal("native quotient did not produce the degree-one chart")
	}
	ratio.C1 = a.C1
	return ratio, h
}

func TestMillerCyclotomicMixedStep(t *testing.T) {
	_, _, _, generator := bn254.Generators()
	lines := bn254.PrecomputeLines(generator)
	retained := lines[0][len(bn254.LoopCounter)-2]
	next := lines[0][len(bn254.LoopCounter)-3]
	fixed := FixedMillerLine{
		R0: [2]MillerCoefficient{ValueOfMillerCoefficient(retained.R0.A0), ValueOfMillerCoefficient(retained.R0.A1)},
		R1: [2]MillerCoefficient{ValueOfMillerCoefficient(retained.R1.A0), ValueOfMillerCoefficient(retained.R1.A1)},
	}
	square, packedSquare := linkedMillerMeasurement(t, &cyclotomicSquareCircuit{})
	mixed, packedMixed := linkedMillerMeasurement(t, &cyclotomicMixedMillerCircuit{Lines: mixedMillerLines{Fixed: fixed}})

	var x, y fp.Element
	x.SetUint64(2)
	y.SetUint64(3)
	var variableLine, fixedLine, before, scale4, scale6, rescaled bn254.E12
	fixedLine.SetOne()
	fixedLine.C1.B0.MulByElement(&retained.R0, &x)
	fixedLine.C1.B1.MulByElement(&retained.R1, &y)
	variableLine.C0.B0.SetString("5", "7")
	variableLine.C1.B0, variableLine.C1.B1 = next.R0, next.R1
	before.C0.SetString("11", "13", "17", "19", "23", "29")
	before.C1.SetString("31", "37", "41", "43", "47", "53")
	scale4.SetOne()
	scale4.C1.B1.SetOne()
	scale6.C0.SetString("59", "61", "67", "71", "73", "79")
	rescaled.Mul(&before, &scale4).Mul(&rescaled, &scale6)

	var factor bn254.E12
	factor.Mul(&variableLine, &fixedLine)
	var leadX, leadY bn254.E2
	leadX.MulByElement(&variableLine.C0.B0, &x)
	leadY.MulByElement(&variableLine.C0.B0, &y)
	lineInput := mixedMillerLines{
		Variable: MillerLine{ValueOfFp2(variableLine.C1.B0), ValueOfFp2(variableLine.C1.B1)},
		Fixed:    fixed,
		Scale:    MillerScale{ValueOfFp(big.NewInt(2)), ValueOfFp(big.NewInt(3))},
		Lead:     ValueOfFp2(variableLine.C0.B0),
		AxisWeights: [2]Fp2{ValueOfFp2(leadX), ValueOfFp2(leadY)},
	}
	toChart := func(value bn254.E12) [2]Fp2 {
		return [2]Fp2{ValueOfFp2(value.C0.B0), ValueOfFp2(value.C0.B1)}
	}
	for _, input := range []bn254.E12{before, rescaled} {
		initial, _ := finiteCyclotomicChart(t, input)
		var squaredRaw, outputRaw, unscaledOutput bn254.E12
		squaredRaw.Square(&initial)
		squared, squareGauge := finiteCyclotomicChart(t, squaredRaw)
		outputRaw.Mul(&squared, &factor)
		output, mixedGauge := finiteCyclotomicChart(t, outputRaw)
		unscaledOutput.Square(&before).Mul(&unscaledOutput, &factor)
		expected, _ := finiteCyclotomicChart(t, unscaledOutput)
		if !output.Equal(&expected) {
			t.Fatal("native chart changed under a subfield scale or split transition")
		}

		assignment := cyclotomicMixedMillerCircuit{
			Square: cyclotomicSquareCircuit{toChart(initial), toChart(squared), ValueOfFp2(squareGauge)},
			After:  toChart(output),
			Gauge:  ValueOfFp2(mixedGauge),
			Lines:  lineInput,
		}
		if err := checkPackedMiller(packedSquare, &assignment.Square); err != nil {
			t.Fatalf("packed square differs from the native chart: %v", err)
		}
		if err := checkPackedMiller(packedMixed, &assignment); err != nil {
			t.Fatalf("packed mixed step differs from the native chart: %v", err)
		}
		squareChanged, outputChanged, gaugeChanged, lineChanged := assignment, assignment, assignment, assignment
		fields := []*Limbs{&squareChanged.Square.After[0].A0, &outputChanged.After[1].A0,
			&gaugeChanged.Gauge.A0, &lineChanged.Lines.Variable.C3.A0}
		for _, limbs := range fields {
			limbs[0] = limbs[0].(uint64) ^ 1
		}
		requireMillerRejection(t, checkPackedMiller(packedSquare, &squareChanged.Square))
		for _, changed := range []cyclotomicMixedMillerCircuit{squareChanged, outputChanged, gaugeChanged, lineChanged} {
			requireMillerRejection(t, checkPackedMiller(packedMixed, &changed))
		}
	}
	t.Logf("MILLER_CYCLOTOMIC_COST square_bits=%d square_shared=%d square_rows=%d mixed_bits=%d mixed_shared=%d mixed_rows=%d",
		packedSquare.WitnessBits(), square.SharedBits(), packedSquare.Constraints(),
		packedMixed.WitnessBits(), mixed.SharedBits(), packedMixed.Constraints())
}
