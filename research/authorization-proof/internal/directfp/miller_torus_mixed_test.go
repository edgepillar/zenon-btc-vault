package directfp

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

type mixedMillerLines struct {
	Variable    MillerLine
	Fixed       FixedMillerLine `gnark:"-"`
	Scale       MillerScale
	Lead        Fp2
	AxisWeights [2]Fp2
}

func (c *mixedMillerLines) check(api frontend.API) error {
	assertCanonical(api, c.Lead.A0, c.Lead.A1)
	lead := append(c.Lead.A0[:], c.Lead.A1[:]...)
	field{api: api}.assertNonzeroLimbSum(api.Add(lead[0], lead[1], lead[2:]...), len(lead))
	return AssertMillerAxisScales(api, c.Lead, c.Scale, c.AxisWeights)
}

func (c *mixedMillerLines) factors(f field) (even, odd []towerTerm) {
	variable := c.Variable
	f.checkMillerInputs(true, variable.C3.A0, variable.C3.A1, variable.C4.A0, variable.C4.A1)
	factors := f.foldedMixedMillerFactors(c.Scale, variable, c.Fixed, []Fp2{c.Lead}, c.AxisWeights[:])
	for _, term := range factors {
		parity := term.power % 2
		term.power /= 2
		if parity == 0 {
			even = append(even, term)
		} else {
			odd = append(odd, term)
		}
	}
	return even, odd
}

type torusMixedMillerCircuit struct {
	Before, Squared, After                         Fp6
	BeforeIdentity, SquaredIdentity, AfterIdentity frontend.Variable
	Lines                                          mixedMillerLines
}

func (c *torusMixedMillerCircuit) Define(api frontend.API) error {
	if err := c.Lines.check(api); err != nil {
		return err
	}
	f := field{api: api, compactFold: &foldedOperandCache{format: &millerSplitFormat, preferNarrow: true}}
	square := torusSquareCircuit{
		Input: c.Before, Output: c.Squared,
		InputIdentity: c.BeforeIdentity, OutputIdentity: c.SquaredIdentity,
	}
	squared := square.constrain(f)
	after, _ := f.checkTorusPoint(c.After, c.AfterIdentity)
	even, odd := c.Lines.factors(f)

	// Let (x,b) be the squared class and (y,d) the output class,
	// with b and d equal to zero or one. The product with E+Ow is
	// equivalent to (y,d) exactly when E*(yb-dx)+O*(yx-vbd)=0.
	// Reduce only the two Fp6 factors of this determinant.
	b := singleLimb(api.Sub(1, c.SquaredIdentity))
	d := singleLimb(api.Sub(1, c.AfterIdentity))
	cross := towerProducts(after[:], squared[:], 3, false, false)
	cross[1].real = append(cross[1].real, weightedProduct{b, d, -1, nil})
	var h, k [3]towerTerm
	for i := range h {
		x, y := squared[i].value, after[i].value
		h[i] = towerTerm{power: i, value: Fp2{
			f.reduceProductSum([]weightedProduct{{y.A0, b, 1, nil}, {x.A0, d, -1, nil}}, nil, true),
			f.reduceProductSum([]weightedProduct{{y.A1, b, 1, nil}, {x.A1, d, -1, nil}}, nil, true),
		}}
		k[i] = towerTerm{power: i, value: Fp2{
			f.reduceProductSum(cross[i].real, nil, true),
			f.reduceProductSum(cross[i].imaginary, nil, true),
		}}
	}
	left, right := towerProducts(h[:], even, 3, false, false), towerProducts(k[:], odd, 3, false, false)
	for i := range left {
		f.reduceProductSum(append(left[i].real, right[i].real...), &zero, true)
		f.reduceProductSum(append(left[i].imaginary, right[i].imaginary...), &zero, true)
	}
	return nil
}

type fullMixedMillerCircuit struct {
	Before, After Fp12
	Lines         mixedMillerLines
	Digits        MillerDigits `gnark:"-"`
}

type affineMixedMillerCircuit struct {
	Before, Squared, After Fp6
	Lines                  mixedMillerLines
}

func (c *affineMixedMillerCircuit) Define(api frontend.API) error {
	if err := c.Lines.check(api); err != nil {
		return err
	}
	f := field{api: api, compactFold: &foldedOperandCache{format: &millerSplitFormat, preferNarrow: true}}
	terms := func(value Fp6) []towerTerm {
		for _, component := range [...]Fp2{value.B0, value.B1, value.B2} {
			f.checkMillerInputs(true, component.A0, component.A1)
		}
		return []towerTerm{{power: 0, value: value.B0}, {power: 1, value: value.B1}, {power: 2, value: value.B2}}
	}
	x, z, y := terms(c.Before), terms(c.Squared), terms(c.After)
	one := singleLimb(1)
	// Square of (x+w) has ratio z=(x²+v)/(2x). The equality
	// excludes x=0 because v is nonzero.
	square := towerProducts(x, x, 3, true, false)
	square[1].real = append(square[1].real, weightedProduct{one, one, 1, nil})
	doubled := towerProducts(x, z, 3, false, false)
	for i := range square {
		for j, positive := range [2][]weightedProduct{doubled[i].real, doubled[i].imaginary} {
			negative := [2][]weightedProduct{square[i].real, square[i].imaginary}[j]
			for k := range positive {
				positive[k].weight *= 2
			}
			for k := range negative {
				negative[k].weight = -negative[k].weight
			}
			f.reduceProductSum(append(positive, negative...), &zero, true)
		}
	}

	// The line product E+Ow gives E*(y-z)+O*(yz-v)=0.
	// Distribute the linear difference rather than reducing it
	// to a separate, six-coefficient witness.
	cross := towerProducts(y, z, 3, false, false)
	cross[1].real = append(cross[1].real, weightedProduct{one, one, -1, nil})
	var k [3]towerTerm
	for i, part := range cross {
		k[i] = towerTerm{power: i, value: Fp2{
			f.reduceProductSum(part.real, nil, true),
			f.reduceProductSum(part.imaginary, nil, true),
		}}
	}
	even, odd := c.Lines.factors(f)
	left := towerProducts(y, even, 3, false, false)
	right := towerProducts(z, even, 3, false, false)
	oddProduct := towerProducts(k[:], odd, 3, false, false)
	for i := range left {
		for j, positive := range [2][]weightedProduct{left[i].real, left[i].imaginary} {
			negative := [2][]weightedProduct{right[i].real, right[i].imaginary}[j]
			for k := range negative {
				negative[k].weight = -negative[k].weight
			}
			terms := append(positive, negative...)
			extra := [2][]weightedProduct{oddProduct[i].real, oddProduct[i].imaginary}[j]
			f.reduceProductSum(append(terms, extra...), &zero, true)
		}
	}
	return nil
}

func (c *fullMixedMillerCircuit) Define(api frontend.API) error {
	if err := c.Lines.check(api); err != nil {
		return err
	}
	return AssertMillerStep(api, c.Before, c.After, true, []MillerScale{c.Lines.Scale},
		[]MillerLine{c.Lines.Variable}, []FixedMillerLine{c.Lines.Fixed}, nil, nil, nil, nil,
		[]Fp2{c.Lines.Lead}, c.Lines.AxisWeights[:], true, true, false, c.Digits)
}

func TestMillerTorusMixedStep(t *testing.T) {
	_, _, _, generator := bn254.Generators()
	lines := bn254.PrecomputeLines(generator)
	retained := lines[0][len(bn254.LoopCounter)-2]
	next := lines[0][len(bn254.LoopCounter)-3]
	fixed := FixedMillerLine{
		R0: [2]MillerCoefficient{ValueOfMillerCoefficient(retained.R0.A0), ValueOfMillerCoefficient(retained.R0.A1)},
		R1: [2]MillerCoefficient{ValueOfMillerCoefficient(retained.R1.A0), ValueOfMillerCoefficient(retained.R1.A1)},
	}
	torus, packedTorus := linkedMillerMeasurement(t, &torusMixedMillerCircuit{Lines: mixedMillerLines{Fixed: fixed}})
	affine, packedAffine := linkedMillerMeasurement(t, &affineMixedMillerCircuit{Lines: mixedMillerLines{Fixed: fixed}})
	full, packedFull := linkedMillerMeasurement(t, &fullMixedMillerCircuit{Lines: mixedMillerLines{Fixed: fixed}, Digits: MillerAdaptiveDigits})
	_, packedGroupedPair := linkedMillerMeasurement(t, &fullMixedMillerCircuit{Lines: mixedMillerLines{Fixed: fixed}, Digits: MillerGroupedPairBounds})
	_, packedGroupedStep := linkedMillerMeasurement(t, &fullMixedMillerCircuit{Lines: mixedMillerLines{Fixed: fixed}, Digits: MillerGroupedStepBounds})

	var x, y fp.Element
	x.SetUint64(2)
	y.SetUint64(3)
	var constantLine, variableLine, ordinary, scaled, identity, inverseLine, conjugateLine bn254.E12
	constantLine.SetOne()
	constantLine.C1.B0.MulByElement(&retained.R0, &x)
	constantLine.C1.B1.MulByElement(&retained.R1, &y)
	variableLine.C0.B0.SetString("5", "7")
	variableLine.C1.B0 = next.R0
	variableLine.C1.B1 = next.R1
	ordinary.C0.SetString("11", "13", "17", "19", "23", "29")
	ordinary.C1.SetString("31", "37", "41", "43", "47", "53")
	identity.SetOne()
	var scale bn254.E12
	scale.C0.SetString("59", "61", "67", "71", "73", "79")
	scaled.Mul(&ordinary, &scale)
	inverseLine.Inverse(&constantLine)
	conjugateLine.Conjugate(&constantLine)

	for _, item := range []struct {
		name            string
		before, line    bn254.E12
		wantSquareClass int
		wantAfterClass  int
	}{
		{"finite", ordinary, variableLine, 0, 0},
		{"finite-rescaled", scaled, variableLine, 0, 0},
		{"identity-input", identity, variableLine, 1, 0},
		{"identity-output", inverseLine, constantLine, 0, 1},
		{"identity-through-norm", identity, conjugateLine, 1, 1},
	} {
		t.Run(item.name, func(t *testing.T) {
			var factor, conjugateInverse, squared, nativeAfter, fullAfter bn254.E12
			factor.Mul(&item.line, &constantLine)
			squared.Square(&item.before)
			nativeAfter.Mul(&squared, &factor)
			conjugateInverse.Conjugate(&factor).Inverse(&conjugateInverse)
			fullAfter.Mul(&squared, &conjugateInverse)
			before, beforeIdentity := torusEncoding(item.before)
			middle, middleIdentity := torusEncoding(squared)
			after, afterIdentity := torusEncoding(nativeAfter)
			fullClass, fullIdentity := torusEncoding(fullAfter)
			if after != fullClass || afterIdentity != fullIdentity ||
				middleIdentity != item.wantSquareClass || afterIdentity != item.wantAfterClass {
				t.Fatal("native mixed Miller transition differs from the selected quotient class")
			}
			lead := item.line.C0.B0
			var leadX, leadY bn254.E2
			leadX.MulByElement(&lead, &x)
			leadY.MulByElement(&lead, &y)
			lineInput := mixedMillerLines{
				Variable: MillerLine{ValueOfFp2(item.line.C1.B0), ValueOfFp2(item.line.C1.B1)},
				Fixed:    fixed,
				Scale: MillerScale{
					NegXOverY: ValueOfFp(x.BigInt(new(big.Int))),
					YInverse:  ValueOfFp(y.BigInt(new(big.Int))),
				},
				Lead:        ValueOfFp2(lead),
				AxisWeights: [2]Fp2{ValueOfFp2(leadX), ValueOfFp2(leadY)},
			}
			assignment := torusMixedMillerCircuit{
				Before: before, Squared: middle, After: after,
				BeforeIdentity: beforeIdentity, SquaredIdentity: middleIdentity, AfterIdentity: afterIdentity,
				Lines: lineInput,
			}
			if err := checkPackedMiller(packedTorus, &assignment); err != nil {
				t.Fatalf("packed torus mixed step differs from the native transition: %v", err)
			}
			fullAssignment := fullMixedMillerCircuit{Before: ValueOfFp12(item.before), After: ValueOfFp12(fullAfter), Lines: lineInput}
			if err := checkPackedMiller(packedFull, &fullAssignment); err != nil {
				t.Fatalf("packed full field mixed step differs from the native transition: %v", err)
			}
			changedPair := fullAssignment
			changed := &changedPair.Lines.Variable.C4.A1[0]
			*changed = (*changed).(uint64) ^ 1
			for _, grouped := range []*bqs.LinkedQuadraticSystem{packedGroupedPair, packedGroupedStep} {
				if err := checkPackedMiller(grouped, &fullAssignment); err != nil {
					t.Fatalf("packed mixed step with grouped bounds differs from the native transition: %v", err)
				}
				requireMillerRejection(t, checkPackedMiller(grouped, &changedPair))
			}
			middleChanged, afterChanged, flagChanged, lineChanged := assignment, assignment, assignment, assignment
			limb := &middleChanged.Squared.B0.A0[0]
			*limb = (*limb).(uint64) ^ 1
			limb = &afterChanged.After.B2.A1[limbCount-1]
			*limb = (*limb).(uint64) ^ 1
			flagChanged.AfterIdentity = 1 - afterIdentity
			limb = &lineChanged.Lines.Variable.C3.A0[0]
			*limb = (*limb).(uint64) ^ 1
			for _, change := range []torusMixedMillerCircuit{middleChanged, afterChanged, flagChanged, lineChanged} {
				requireMillerRejection(t, checkPackedMiller(packedTorus, &change))
			}
			zeroFactor := assignment
			zeroFp2 := ValueOfFp2(bn254.E2{})
			zeroFactor.Lines.Variable = MillerLine{zeroFp2, zeroFp2}
			zeroFactor.Lines.Lead = zeroFp2
			zeroFactor.Lines.AxisWeights = [2]Fp2{zeroFp2, zeroFp2}
			requireMillerRejection(t, checkPackedMiller(packedTorus, &zeroFactor))

			affineAssignment := affineMixedMillerCircuit{before, middle, after, lineInput}
			affineErr := checkPackedMiller(packedAffine, &affineAssignment)
			if beforeIdentity != 0 || middleIdentity != 0 || afterIdentity != 0 {
				requireMillerRejection(t, affineErr)
				return
			}
			if affineErr != nil {
				t.Fatalf("packed affine mixed step differs from the native transition: %v", affineErr)
			}
			for _, change := range []affineMixedMillerCircuit{
				{before, middleChanged.Squared, after, lineInput},
				{before, middle, afterChanged.After, lineInput},
				{before, middle, after, lineChanged.Lines},
				{before, middle, after, zeroFactor.Lines},
			} {
				requireMillerRejection(t, checkPackedMiller(packedAffine, &change))
			}
		})
	}
	t.Logf("MILLER_TORUS_MIXED_STEP torus_bits=%d torus_shared=%d torus_rows=%d full_bits=%d full_shared=%d full_rows=%d",
		packedTorus.WitnessBits(), torus.SharedBits(), packedTorus.Constraints(),
		packedFull.WitnessBits(), full.SharedBits(), packedFull.Constraints())
	t.Logf("MILLER_TORUS_AFFINE_STEP affine_bits=%d affine_shared=%d affine_rows=%d full_bits=%d full_shared=%d full_rows=%d",
		packedAffine.WitnessBits(), affine.SharedBits(), packedAffine.Constraints(),
		packedFull.WitnessBits(), full.SharedBits(), packedFull.Constraints())
	t.Logf("MILLER_GROUPED_PAIR_BOUNDS bits=%d rows=%d full_bits=%d full_rows=%d",
		packedGroupedPair.WitnessBits(), packedGroupedPair.Constraints(), packedFull.WitnessBits(), packedFull.Constraints())
	t.Logf("MILLER_GROUPED_STEP_BOUNDS bits=%d rows=%d full_bits=%d full_rows=%d",
		packedGroupedStep.WitnessBits(), packedGroupedStep.Constraints(), packedFull.WitnessBits(), packedFull.Constraints())
}
