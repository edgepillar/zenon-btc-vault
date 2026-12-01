package directfp

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type boundedProductSumCircuit struct {
	Left, Right, Result Limbs
}

func (c *boundedProductSumCircuit) Define(api frontend.API) error {
	rangeLimbs(api, c.Left)
	rangeLimbs(api, c.Right)
	one := singleLimb(1)
	f := field{api}
	f.reduceProductSum([]weightedProduct{
		{c.Left, c.Right, -1}, {c.Left, one, 1}, {c.Right, one, 1},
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

type boundedMillerInterceptCircuit struct {
	Before, After  G2Point
	Line           MillerLine
	InterceptScale Limbs
}

func (c *boundedMillerInterceptCircuit) Define(api frontend.API) error {
	assertCanonical(api, c.Before.X.A0, c.Before.X.A1, c.Before.Y.A0, c.Before.Y.A1,
		c.Line.C3.A0, c.Line.C3.A1, c.InterceptScale)
	(field{api}).assertG2LineStep(c.Before, c.Before.X, c.After, c.Line, c.InterceptScale)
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
	one := big.NewInt(1)
	radix := new(big.Int).Lsh(one, limbBits)
	maxLimb := new(big.Int).Sub(radix, one)
	limbProduct := new(big.Int).Mul(maxLimb, maxLimb)
	p := fp.Modulus()
	for weight := int64(1); weight <= 256; weight++ {
		shape := newProductSumShape(weight, weight, true)
		// Each column accumulates up to limbCount products from each
		// weighted factor, the modulus times the quotient, and a
		// difference of two individual limbs for the bias and result.
		columnBound := new(big.Int).Mul(limbProduct, big.NewInt(int64(limbCount)*(weight+1)))
		columnBound.Add(columnBound, maxLimb)
		offset := new(big.Int).Lsh(one, uint(shape.carryBits-1))
		coefficientBound := new(big.Int).Lsh(one, uint(shape.quotientBits))
		coefficientBound.Add(coefficientBound, one).Mul(coefficientBound, p)
		for _, curve := range []ecc.ID{ecc.BN254, ecc.BW6_761} {
			modulus := curve.ScalarField()
			columns := limbCount
			if widerScalarField(modulus) {
				columns = carryBlockColumns
			}
			crt := new(big.Int).Lsh(modulus, uint(columns*limbBits))
			if coefficientBound.Cmp(crt) >= 0 {
				t.Fatalf("weight %d over %s exceeds the exact reduction interval", weight, curve)
			}
			for start := 0; start < columns; start += carryBlockColumns {
				count := min(carryBlockColumns, columns-start)
				blockRadix := new(big.Int).Lsh(one, uint(count*limbBits))
				factor := new(big.Int).Sub(blockRadix, one)
				factor.Quo(factor, maxLimb)
				left := factor.Mul(factor, columnBound).Add(factor, offset)
				right := new(big.Int).Mul(blockRadix, offset)
				if left.Cmp(right) >= 0 || left.Add(left, right).Cmp(modulus) >= 0 {
					t.Fatalf("weight %d over %s exceeds the carry bound at column %d", weight, curve, start)
				}
			}
		}
	}
}

type millerWideProductCircuit struct {
	Left, Scale, Result Limbs
	Shifted             MillerShiftedScale
	Coefficient         MillerCoefficient
	Sign                int64 `gnark:"-"`
}

func (c *millerWideProductCircuit) Define(api frontend.API) error {
	for _, value := range []Limbs{c.Left, c.Scale, c.Result} {
		rangeLimbs(api, value)
	}
	f := field{api}
	f.assertMillerShiftedScale(c.Scale, c.Shifted)
	wide := f.millerFixedWide(c.Scale, c.Shifted, c.Coefficient, true, false)
	f.reduceMillerWideProductSum([]weightedProduct{
		{c.Result, singleLimb(1), -c.Sign},
		{c.Left, wide, 127 * c.Sign}, {c.Left, wide, 128 * c.Sign},
	}, 1, false)
	return nil
}

func checkMillerWideCarryIntervals(t *testing.T, weights millerWideWeights, scalar *big.Int) {
	t.Helper()
	one, p := big.NewInt(1), fp.Modulus()
	shape := newMillerWideShape(weights, widerScalarField(scalar))
	lowColumns := millerWideLowColumns
	if widerScalarField(scalar) {
		lowColumns = millerWideBlockColumns
	}
	crt := new(big.Int).Lsh(scalar, uint(lowColumns*limbBits))
	difference := new(big.Int).Lsh(p, uint(shape.quotientBits))
	difference.Add(difference, new(big.Int).Lsh(one, fp.Bits))
	if difference.Cmp(crt) >= 0 {
		t.Fatalf("wide Miller CRT interval exceeds its modulus: %+v", weights)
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
			t.Fatalf("wide Miller carry does not cover its interval: %+v", weights)
		}
		liftLow := new(big.Int).Lsh(allowedLow, shift)
		liftHigh := new(big.Int).Lsh(allowedHigh, shift)
		if liftHigh.Sub(liftHigh, &lower).Cmp(scalar) >= 0 || liftLow.Sub(&upper, liftLow).Cmp(scalar) >= 0 {
			t.Fatalf("wide Miller carry equality can wrap in the scalar field: %+v", weights)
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
				for _, weights := range []millerWideWeights{
					{positive: weight, widePositive: wide},
					{negative: weight, wideNegative: wide},
					{positive: wide, negative: weight-wide, widePositive: wide},
					{positive: weight-wide, negative: wide, wideNegative: wide},
					{weight/2, weight-weight/2, wide/2, wide-wide/2},
				} {
					checkMillerWideCarryIntervals(t, weights, ecc.BN254.ScalarField())
					checkMillerWideCarryIntervals(t, weights, ecc.BW6_761.ScalarField())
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
