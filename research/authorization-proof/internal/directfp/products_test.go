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
}

func (c *millerWideProductCircuit) Define(api frontend.API) error {
	for _, value := range []Limbs{c.Left, c.Scale, c.Result} {
		rangeLimbs(api, value)
	}
	f := field{api}
	f.assertMillerShiftedScale(c.Scale, c.Shifted)
	wide := f.millerFixedWide(c.Scale, c.Shifted, c.Coefficient, true, false)
	f.assertMillerWideProductSum([]weightedProduct{{c.Left, wide, 255}, {c.Result, singleLimb(1), -1}})
	return nil
}

func TestMillerWideProduct(t *testing.T) {
	t.Run("carry and CRT bounds", func(t *testing.T) {
		one := big.NewInt(1)
		p, scalar := fp.Modulus(), ecc.BN254.ScalarField()
		mask := new(big.Int).Sub(new(big.Int).Lsh(one, limbBits), one)
		wideMask := new(big.Int).Sub(new(big.Int).Lsh(one, millerWideLimbBits), one)
		block := new(big.Int).Lsh(one, millerWideBlockColumns*limbBits)
		factor := new(big.Int).Sub(block, one)
		factor.Quo(factor, mask)
		crt := new(big.Int).Lsh(scalar, millerWideBlocks*millerWideBlockColumns*limbBits)
		for weight := int64(1); weight <= 256; weight++ {
			for wide := int64(0); wide <= weight; wide++ {
				shape := newMillerWideShape(weight, wide)
				column := new(big.Int).Mul(wideMask, big.NewInt(wide))
				column.Add(column, new(big.Int).Mul(mask, big.NewInt(weight-wide+1)))
				column.Mul(column, big.NewInt(limbCount)).Mul(column, mask).Add(column, mask)
				offset := new(big.Int).Lsh(one, uint(shape.carryBits-1))
				left := new(big.Int).Mul(factor, column)
				left.Add(left, offset)
				right := new(big.Int).Mul(block, offset)
				difference := new(big.Int).Lsh(p, uint(shape.quotientBits))
				difference.Add(difference, new(big.Int).Lsh(one, fp.Bits))
				if left.Cmp(right) >= 0 || left.Add(left, right).Cmp(scalar) >= 0 || difference.Cmp(crt) >= 0 {
					t.Fatalf("wide Miller bounds fail at weight %d with %d wide", weight, wide)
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
			cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &millerWideProductCircuit{})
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
				t.Fatalf("maximum wide coefficient failed: %v", err)
			}
			if err := solve(&changed); err == nil {
				t.Fatal("wide product accepted a changed modular result")
			}
		})
	}
}
