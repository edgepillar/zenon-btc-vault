package directfp

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

func TestFoldedGroupedInterval(t *testing.T) {
	format := foldedDigitFormat{
		leftStride: 1, leftBounds: []int64{1, 2, 1, 1, 1}, rightBounds: []int64{1, 2},
	}
	powers := []*big.Int{
		big.NewInt(1), big.NewInt(-1), big.NewInt(1), big.NewInt(-1), big.NewInt(1), big.NewInt(-1),
	}
	format.bounds[0][0] = make([]int64, len(powers))
	for i, left := range format.leftBounds {
		for j, right := range format.rightBounds {
			format.bounds[0][0][format.columnIndex(i, j)] += left * right
		}
	}
	terms := []foldedTerm{{high: powers, bounds: &format.bounds[0][0]}}
	lo, hi := format.groupedFoldedSumInterval(terms, false)
	var exactLo, exactHi int64
	for leftCorner := 0; leftCorner < 1<<len(format.leftBounds); leftCorner++ {
		for rightCorner := 0; rightCorner < 1<<len(format.rightBounds); rightCorner++ {
			var sum int64
			for i, left := range format.leftBounds {
				for j, right := range format.rightBounds {
					if leftCorner&(1<<i) != 0 && rightCorner&(1<<j) != 0 {
						sum += left * right * powers[format.columnIndex(i, j)].Int64()
					}
				}
			}
			exactLo, exactHi = min(exactLo, sum), max(exactHi, sum)
		}
	}
	if lo.Int64() > exactLo || hi.Int64() < exactHi {
		t.Fatalf("grouped interval [%s,%s] misses extrema [%d,%d]", lo, hi, exactLo, exactHi)
	}
	oldLo, oldHi := foldedSumInterval(terms, false)
	if lo.Cmp(oldLo) < 0 || hi.Cmp(oldHi) > 0 || (lo.Cmp(oldLo) == 0 && hi.Cmp(oldHi) == 0) {
		t.Fatalf("grouped interval [%s,%s] did not tighten [%s,%s]", lo, hi, oldLo, oldHi)
	}
}

type foldedPackedProductsCircuit struct {
	Left, Right, Result [2]Limbs
}

func (c *foldedPackedProductsCircuit) Define(api frontend.API) error {
	f := field{api: api}
	for i := range c.Result {
		rangeLimbs(api, c.Left[i])
		rangeLimbs(api, c.Right[i])
		f.reduceProductSum([]weightedProduct{{c.Left[i], c.Right[i], 1, nil}}, &c.Result[i], true)
	}
	return nil
}

type signedPackedLowRowsCircuit struct{ First, Second, Deferred frontend.Variable }

func (c *signedPackedLowRowsCircuit) Define(api frontend.API) error {
	packed := api.(*foldedLowBuilder)
	for _, value := range []frontend.Variable{c.First, c.Second} {
		api.ToBinary(api.Add(value, 7), 4)
		packed.add(foldedLowRow{value: value, bits: 4})
	}
	api.Compiler().Defer(func(api frontend.API) error {
		api.ToBinary(api.Add(c.Deferred, 7), 4)
		packed.add(foldedLowRow{value: c.Deferred, bits: 4})
		return nil
	})
	return nil
}

func TestFoldedPackedLowRows(t *testing.T) {
	scalar := ecc.BN254.ScalarField()
	overBudget := PackFoldedLowRows(r1cs.NewBuilder, FoldedLowRowOptions{MaxTerms: 2047, NarrowOperands: 32})
	if _, err := frontend.Compile(scalar, overBudget, &foldedPackedProductsCircuit{}); err == nil {
		t.Fatal("accepted a narrow digit limit above the product budget")
	}
	builder := PackFoldedLowRows(r1cs.NewBuilder, FoldedLowRowOptions{MaxTerms: 2047})
	baseline, err := frontend.Compile(scalar, r1cs.NewBuilder, &foldedPackedProductsCircuit{}, frontend.WithCompressThreshold(0))
	if err != nil {
		t.Fatal(err)
	}
	packed, err := frontend.Compile(scalar, builder, &foldedPackedProductsCircuit{}, frontend.WithCompressThreshold(0))
	if err != nil {
		t.Fatal(err)
	}
	if packed.GetNbConstraints()+1 != baseline.GetNbConstraints() {
		t.Fatalf("packed products used %d constraints, baseline %d", packed.GetNbConstraints(), baseline.GetNbConstraints())
	}
	valid := foldedPackedProductsCircuit{
		Left: [2]Limbs{ValueOfFp(big.NewInt(2)), ValueOfFp(big.NewInt(7))},
		Right: [2]Limbs{ValueOfFp(big.NewInt(3)), ValueOfFp(big.NewInt(11))},
		Result: [2]Limbs{ValueOfFp(big.NewInt(6)), ValueOfFp(big.NewInt(77))},
	}
	changed := valid
	changed.Result[1] = ValueOfFp(big.NewInt(78))
	signed, err := frontend.Compile(scalar, builder, &signedPackedLowRowsCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		label      string
		system     constraint.ConstraintSystem
		assignment frontend.Circuit
		accept     bool
	}{
		{"valid products", packed, &valid, true},
		{"changed product", packed, &changed, false},
		{"zero residuals", signed, &signedPackedLowRowsCircuit{0, 0, 0}, true},
		{"opposite residuals", signed, &signedPackedLowRowsCircuit{-1, 1, 0}, false},
		{"radix cancellation outside range", signed, &signedPackedLowRowsCircuit{-16, 1, 0}, false},
		{"changed deferred residual", signed, &signedPackedLowRowsCircuit{0, 0, 1}, false},
	} {
		input, err := frontend.NewWitness(fixture.assignment, scalar)
		if err != nil {
			t.Fatal(err)
		}
		if err := fixture.system.IsSolved(input); (err == nil) != fixture.accept {
			t.Fatalf("%s: acceptance=%t: %v", fixture.label, fixture.accept, err)
		}
	}
}

type boundedProductSumCircuit struct {
	Left, Right, Result Limbs
}

func (c *boundedProductSumCircuit) Define(api frontend.API) error {
	rangeLimbs(api, c.Left)
	rangeLimbs(api, c.Right)
	one := singleLimb(1)
	f := field{api: api}
	f.reduceProductSum([]weightedProduct{
		{c.Left, c.Right, -1, nil}, {c.Left, one, 1, nil}, {c.Right, one, 1, nil},
	}, &c.Result, true)
	return nil
}

func TestBoundedProductSum(t *testing.T) {
	one := big.NewInt(1)
	maximum := new(big.Int).Lsh(one, fp.Bits)
	maximum.Sub(maximum, one)
	result := new(big.Int).Mul(maximum, maximum)
	result.Neg(result).Add(result, maximum).Add(result, maximum).Mod(result, fp.Modulus())

	for _, curve := range []ecc.ID{ecc.BN254, ecc.BW6_761} {
		t.Run(curve.String(), func(t *testing.T) {
			cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &boundedProductSumCircuit{})
			if err != nil {
				t.Fatal(err)
			}
			solve := func(assignment *boundedProductSumCircuit) error {
				t.Helper()
				witness, err := frontend.NewWitness(assignment, curve.ScalarField())
				if err != nil {
					t.Fatal(err)
				}
				return cs.IsSolved(witness)
			}
			valid := boundedProductSumCircuit{
				Left: ValueOfFp(maximum), Right: ValueOfFp(maximum), Result: ValueOfFp(result),
			}
			if err := solve(&valid); err != nil {
				t.Fatalf("the maximum bounded representative failed: %v", err)
			}
			changed := valid
			changed.Result = ValueOfFp(new(big.Int).Mod(new(big.Int).Add(result, one), fp.Modulus()))
			if err := solve(&changed); err == nil {
				t.Fatal("an incorrect canonical remainder was accepted")
			}
			changed = valid
			changed.Left = ValueOfFp(new(big.Int).Add(maximum, one))
			if err := solve(&changed); err == nil {
				t.Fatal("a representative outside the 254-bit bound was accepted")
			}
		})
	}
}

type foldedZeroProductSumCircuit struct {
	Left, Right, Result Limbs
	Sign                int64 `gnark:"-"`
	Format              int   `gnark:"-"`
}

func (c *foldedZeroProductSumCircuit) Define(api frontend.API) error {
	rangeLimbs(api, c.Left)
	rangeLimbs(api, c.Right)
	assertCanonical(api, c.Result)
	f := field{api: api}
	switch c.Format {
	case millerFoldedBits:
		f.compactFold = &foldedOperandCache{format: &millerFoldedFormat}
	case g2FoldedBits:
		f.compactFold = &foldedOperandCache{format: &g2FoldedFormat}
	case millerWindowBits:
		f.compactFold = &foldedOperandCache{format: &millerWindowFormat}
	case millerSplitFormatCode:
		f.compactFold = &foldedOperandCache{format: &millerSplitFormat}
	case millerNarrowFormatCode:
		f.compactFold = &foldedOperandCache{format: &millerNarrowFormat}
	}
	f.reduceProductSum([]weightedProduct{
		{c.Left, c.Right, 255 * c.Sign, nil}, {c.Result, singleLimb(1), -c.Sign, nil},
	}, &zero, true)
	return nil
}

func TestFoldedZeroProductSum(t *testing.T) {
	one := big.NewInt(1)
	maximum := new(big.Int).Sub(new(big.Int).Lsh(one, fp.Bits), one)
	result := new(big.Int).Mul(maximum, maximum)
	result.Mul(result, big.NewInt(255)).Mod(result, fp.Modulus())
	modulus := ecc.BN254.ScalarField()
	for _, format := range []int{limbBits, millerFoldedBits, g2FoldedBits, millerWindowBits, millerSplitFormatCode, millerNarrowFormatCode} {
		for _, sign := range []int64{1, -1} {
			cs, err := frontend.Compile(modulus, r1cs.NewBuilder, &foldedZeroProductSumCircuit{Sign: sign, Format: format})
			if err != nil {
				t.Fatal(err)
			}
			solve := func(value *big.Int) error {
				witness, err := frontend.NewWitness(&foldedZeroProductSumCircuit{
					Left: ValueOfFp(maximum), Right: ValueOfFp(maximum), Result: ValueOfFp(value), Sign: sign, Format: format,
				}, modulus)
				if err != nil {
					t.Fatal(err)
				}
				return cs.IsSolved(witness)
			}
			if err := solve(result); err != nil {
				t.Fatalf("folded product at maximum weight and sign %d (format %d): %v", sign, format, err)
			}
			changed := new(big.Int).Mod(new(big.Int).Add(result, one), fp.Modulus())
			if err := solve(changed); err == nil {
				t.Fatalf("folded product accepted the changed remainder at sign %d (format %d)", sign, format)
			}
		}
	}
}

type foldedLiteralCancellationCircuit struct {
	Input, Result Limbs
}

func (c *foldedLiteralCancellationCircuit) Define(api frontend.API) error {
	rangeLimbs(api, c.Input)
	f := field{api: api}
	pMinusOne := new(big.Int).Sub(fp.Modulus(), big.NewInt(1))
	f.assertProductSum([]weightedProduct{
		{c.Input, ValueOfFp(pMinusOne), 1, nil},
		{c.Input, singleLimb(1), 1, nil},
	}, c.Result)
	return nil
}

func TestFoldedLiteralCancellation(t *testing.T) {
	modulus := ecc.BN254.ScalarField()
	cs, err := frontend.Compile(modulus, r1cs.NewBuilder, &foldedLiteralCancellationCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	maximum := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), fp.Bits), big.NewInt(1))
	assignment := foldedLiteralCancellationCircuit{Input: ValueOfFp(maximum), Result: zero}
	witness, err := frontend.NewWitness(&assignment, modulus)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.IsSolved(witness); err != nil {
		t.Fatal(err)
	}
	assignment.Result = singleLimb(1)
	changed, err := frontend.NewWitness(&assignment, modulus)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.IsSolved(changed); err == nil {
		t.Fatal("folded literal cancellation accepted a nonzero result")
	}
}

type boundedMillerInterceptCircuit struct {
	Before, After  G2Point
	Line           MillerLine
	InterceptScale Limbs
}

func (c *boundedMillerInterceptCircuit) Define(api frontend.API) error {
	assertCanonical(api, c.Before.X.A0, c.Before.X.A1, c.Before.Y.A0, c.Before.Y.A1,
		c.Line.C3.A0, c.Line.C3.A1, c.InterceptScale)
	(field{api: api}).assertG2LineStep(c.Before, c.Before.X, c.After, c.Line, c.InterceptScale)
	return nil
}

func TestBoundedMillerIntercept(t *testing.T) {
	one := big.NewInt(1)
	pMinusOne := new(big.Int).Sub(fp.Modulus(), one)
	pPlusOne := new(big.Int).Add(fp.Modulus(), one)
	valid := boundedMillerInterceptCircuit{
		Before: G2Point{X: Fp2{singleLimb(1), zero}, Y: Fp2{zero, zero}},
		After: G2Point{X: Fp2{ValueOfFp(pMinusOne), zero}, Y: Fp2{singleLimb(2), zero}},
		Line: MillerLine{C3: Fp2{singleLimb(1), zero}, C4: Fp2{ValueOfFp(pPlusOne), zero}},
		InterceptScale: singleLimb(1),
	}
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BW6_761} {
		t.Run(curve.String(), func(t *testing.T) {
			cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &boundedMillerInterceptCircuit{})
			if err != nil {
				t.Fatal(err)
			}
			solve := func(assignment boundedMillerInterceptCircuit) error {
				w, err := frontend.NewWitness(&assignment, curve.ScalarField())
				if err != nil {
					t.Fatal(err)
				}
				return cs.IsSolved(w)
			}
			if err := solve(valid); err != nil {
				t.Fatalf("an equivalent bounded intercept was rejected: %v", err)
			}
			changed := valid
			changed.Line.C4.A0 = ValueOfFp(new(big.Int).Add(pPlusOne, one))
			if err := solve(changed); err == nil {
				t.Fatal("a changed intercept residue was accepted")
			}
			changed = valid
			changed.Line.C4.A0 = ValueOfFp(new(big.Int).Lsh(one, fp.Bits))
			if err := solve(changed); err == nil {
				t.Fatal("an intercept outside the 254-bit range was accepted")
			}
		})
	}
}

func TestProductSumCarryBounds(t *testing.T) {
	for weight := int64(1); weight <= maxProductSumWeight; weight++ {
		for _, weights := range []productSumWeights{
			{positive: weight}, {negative: weight}, {positive: weight / 2, negative: weight - weight/2},
		} {
			for _, bounded := range []bool{false, true} {
				checkProductSumCarryIntervals(t, weights, bounded, ecc.BN254.ScalarField())
				checkProductSumCarryIntervals(t, weights, bounded, ecc.BW6_761.ScalarField())
			}
		}
	}
}

type millerWideProductCircuit struct {
	Left, Scale, Result Limbs
	Shifted             MillerShiftedScale
	Coefficient         MillerCoefficient
	Sign                int64 `gnark:"-"`
	ProduceRemainder    bool  `gnark:"-"`
}

func (c *millerWideProductCircuit) Define(api frontend.API) error {
	for _, value := range []Limbs{c.Left, c.Scale, c.Result} {
		rangeLimbs(api, value)
	}
	f := field{api: api}
	f.assertMillerShiftedScale(c.Scale, c.Shifted)
	wide := f.millerFixedWide(c.Scale, c.Shifted, c.Coefficient, true, false)
	if c.ProduceRemainder {
		result := f.reduceMillerWideProductSum([]weightedProduct{{c.Left, wide, 256 * c.Sign, nil}}, 0, true)
		for i := range result {
			api.AssertIsEqual(result[i], c.Result[i])
		}
		return nil
	}
	f.reduceMillerWideProductSum([]weightedProduct{
		{c.Result, singleLimb(1), -c.Sign, nil},
		{c.Left, wide, 255 * c.Sign, nil},
	}, 1, false)
	return nil
}

func checkProductSumCarryIntervals(t *testing.T, weights productSumWeights, bounded bool, scalar *big.Int) {
	t.Helper()
	one, p := big.NewInt(1), fp.Modulus()
	shape := newProductSumShape(weights, bounded, widerScalarField(scalar))
	lowColumns := limbCount
	if weights.widePositive+weights.wideNegative > 0 {
		lowColumns = millerWideLowColumns
	}
	if widerScalarField(scalar) {
		lowColumns = millerWideBlockColumns
	}
	crt := new(big.Int).Lsh(scalar, uint(lowColumns*limbBits))
	difference := new(big.Int).Lsh(p, uint(shape.quotientBits))
	difference.Add(difference, new(big.Int).Lsh(one, fp.Bits))
	if difference.Cmp(crt) >= 0 {
		t.Fatalf("product sum CRT interval exceeds its modulus: %+v", weights)
	}
	var lower, upper big.Int
	start := 0
	for _, carry := range shape.carries {
		for j := range carry.columns {
			l, u := shape.columnBounds(p, weights, start+j)
			shift := uint(j * limbBits)
			lower.Add(&lower, new(big.Int).Lsh(big.NewInt(l), shift))
			upper.Add(&upper, new(big.Int).Lsh(big.NewInt(u), shift))
		}
		shift := uint(carry.columns * limbBits)
		allowedLow := big.NewInt(carry.lower)
		allowedHigh := new(big.Int).Lsh(one, uint(carry.bits))
		allowedHigh.Sub(allowedHigh, one).Add(allowedHigh, allowedLow)
		exactLow := new(big.Int).Rsh(&lower, shift)
		exactHigh := new(big.Int).Rsh(&upper, shift)
		if allowedLow.Cmp(exactLow) > 0 || allowedHigh.Cmp(exactHigh) < 0 {
			t.Fatalf("product sum carry does not cover its interval: %+v", weights)
		}
		liftLow := new(big.Int).Lsh(allowedLow, shift)
		liftHigh := new(big.Int).Lsh(allowedHigh, shift)
		if liftHigh.Sub(liftHigh, &lower).Cmp(scalar) >= 0 || liftLow.Sub(&upper, liftLow).Cmp(scalar) >= 0 {
			t.Fatalf("product sum carry equality can wrap in the scalar field: %+v", weights)
		}
		lower.Set(allowedLow)
		upper.Set(allowedHigh)
		start += carry.columns
	}
}

func TestMillerWideProduct(t *testing.T) {
	t.Run("carry and CRT bounds", func(t *testing.T) {
		for _, limb := range millerWideLimbMax {
			if limb < 0 || limb >= 1<<36 {
				t.Fatal("the fixed Miller limb exceeds its signed-column arithmetic bound")
			}
		}
		for _, weight := range []int64{1, 2, 3, 8, 16, 31, 63, 127, 191, 255, 256} {
			for wide := int64(0); wide <= weight; wide++ {
				for _, weights := range []productSumWeights{
					{positive: weight, widePositive: wide},
					{negative: weight, wideNegative: wide},
					{positive: wide, negative: weight-wide, widePositive: wide},
					{positive: weight-wide, negative: wide, wideNegative: wide},
					{weight/2, weight-weight/2, wide/2, wide-wide/2},
				} {
					checkProductSumCarryIntervals(t, weights, true, ecc.BN254.ScalarField())
					checkProductSumCarryIntervals(t, weights, true, ecc.BW6_761.ScalarField())
				}
			}
		}
	})

	const maxDigit = 1<<millerChunkBits - 1
	one, p := big.NewInt(1), fp.Modulus()
	maxValue := new(big.Int).Sub(new(big.Int).Lsh(one, fp.Bits), one)
	maxScale := new(big.Int).Sub(p, one)
	coefficient := new(big.Int).Sub(new(big.Int).Lsh(one, millerChunkCount*millerChunkBits), one)
	wide := new(big.Int).Mul(maxScale, coefficient)
	wide.Add(wide, one)
	result := new(big.Int).Mul(maxValue, wide)
	result.Mul(result, big.NewInt(255)).Mod(result, p)
	valid := millerWideProductCircuit{Left: ValueOfFp(maxValue), Scale: ValueOfFp(maxScale), Result: ValueOfFp(result)}
	var scale fp.Element
	scale.SetBigInt(maxScale)
	valid.Shifted = ValueOfMillerShiftedScale(scale)
	for i := range valid.Coefficient {
		valid.Coefficient[i] = uint64(maxDigit)
	}
	changed := valid
	changed.Result = ValueOfFp(new(big.Int).Mod(new(big.Int).Add(result, one), p))
	t.Run("wide remainder with a negative quotient", func(t *testing.T) {
		modulus := ecc.BN254.ScalarField()
		shape := millerWideProductCircuit{Sign: -1, ProduceRemainder: true}
		cs, err := frontend.Compile(modulus, r1cs.NewBuilder, &shape)
		if err != nil {
			t.Fatal(err)
		}
		remainder := new(big.Int).Mul(maxValue, wide)
		remainder.Mul(remainder, big.NewInt(-256)).Mod(remainder, p)
		assignment := valid
		assignment.Result = ValueOfFp(remainder)
		witness, err := frontend.NewWitness(&assignment, modulus)
		if err != nil {
			t.Fatal(err)
		}
		if err := cs.IsSolved(witness); err != nil {
			t.Fatal(err)
		}
		assignment.Result = ValueOfFp(new(big.Int).Mod(new(big.Int).Add(remainder, one), p))
		witness, err = frontend.NewWitness(&assignment, modulus)
		if err != nil {
			t.Fatal(err)
		}
		if err := cs.IsSolved(witness); err == nil {
			t.Fatal("wide product emitted an incorrect bounded remainder")
		}
	})
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BW6_761} {
		t.Run(curve.String(), func(t *testing.T) {
			for _, sign := range []int64{-1, 1} {
				cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &millerWideProductCircuit{Sign: sign})
				if err != nil {
					t.Fatal(err)
				}
				solve := func(assignment *millerWideProductCircuit) error {
					w, err := frontend.NewWitness(assignment, curve.ScalarField())
					if err != nil {
						t.Fatal(err)
					}
					return cs.IsSolved(w)
				}
				if err := solve(&valid); err != nil {
					t.Fatalf("maximum wide coefficient failed at sign %d: %v", sign, err)
				}
				if err := solve(&changed); err == nil {
					t.Fatalf("wide product accepted a changed modular result at sign %d", sign)
				}
			}
		})
	}
}
