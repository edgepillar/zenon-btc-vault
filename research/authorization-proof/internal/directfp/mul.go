// Package directfp provides research circuits for BN254 base-field arithmetic
// with deterministic equations over the BN254 or BW6-761 scalar field.
package directfp

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bw6fr "github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

const (
	limbCount        = 4
	limbBits         = 64
	carryBlockBits   = 2 * limbBits
	carryBlocks      = limbCount / 2
	carryBits        = limbBits + 4
	mulAuxiliaryLen  = limbCount + carryBlocks
	windowBits       = 16
	canonicalWindows = (fp.Bits + windowBits - 1) / windowBits
)

// Limbs holds a base-field integer in little-endian radix 2^64.
type Limbs [limbCount]frontend.Variable

func init() {
	solver.RegisterHint(mulWitness, canonicalWindowWitness)
}

// AssertMul constrains a*b = output in the base field, with all three
// operands encoded canonically. The quotient and carry hints are checked by
// two coprime congruences expressed entirely in the circuit's rows.
func AssertMul(api frontend.API, a, b, output Limbs) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	assertCanonical(api, a, b, output)
	return assertMulCanonical(api, a, b, output)
}

func requireScalarField(api frontend.API) error {
	modulus := api.Compiler().Field()
	if modulus.Cmp(fr.Modulus()) != 0 && modulus.Cmp(bw6fr.Modulus()) != 0 {
		return errors.New("direct base-field arithmetic requires the BN254 or BW6-761 scalar field")
	}
	return nil
}

func widerScalarField(modulus *big.Int) bool { return modulus.Cmp(bw6fr.Modulus()) == 0 }

func multiplicationHintSize(modulus *big.Int) int {
	if widerScalarField(modulus) {
		return limbCount
	}
	return mulAuxiliaryLen
}

func combineLimbs(api frontend.API, limbs []frontend.Variable) frontend.Variable {
	value := limbs[len(limbs)-1]
	radix := new(big.Int).Lsh(big.NewInt(1), limbBits)
	for i := len(limbs) - 2; i >= 0; i-- {
		value = api.Add(api.Mul(radix, value), limbs[i])
	}
	return value
}

func assertCanonical(api frontend.API, elements ...Limbs) {
	limit := new(big.Int).Sub(fp.Modulus(), big.NewInt(1))
	radix := 1 << windowBits
	f := field{api}
	for _, element := range elements {
		var windows [canonicalWindows]frontend.Variable
		for i, limb := range element {
			digits := api.ToBinary(limb, min(limbBits, fp.Bits-i*limbBits))
			for offset := 0; offset < len(digits); offset += windowBits {
				windows[(i*limbBits+offset)/windowBits] = api.FromBinary(digits[offset:min(offset+windowBits, len(digits))]...)
			}
		}
		selected := f.hint(canonicalWindowWitness, canonicalWindows, element[:]...)
		var prefixGap, gap, count frontend.Variable = 0, 0, 0
		for i := canonicalWindows - 1; i >= 0; i-- {
			prefixGap = api.Add(api.Mul(radix, prefixGap), api.Sub(canonicalWindow(limit, i), windows[i]))
			minimum := 0
			if i > 0 {
				minimum = 1
			}
			api.AssertIsBoolean(selected[i])
			count = api.Add(count, selected[i])
			gap = api.Add(gap, api.Mul(selected[i], api.Sub(prefixGap, minimum)))
		}
		api.AssertIsEqual(count, 1)
		// For a larger element every adjusted prefix gap is negative.
		// The full gap is bounded by 2^254-p and shorter ones by
		// 2^238; neither can wrap into the 16-bit range.
		api.ToBinary(gap, windowBits)
	}
}

func canonicalWindow(value *big.Int, index int) uint64 {
	return new(big.Int).Rsh(value, uint(index*windowBits)).Uint64() & (1<<windowBits - 1)
}

// assertMulCanonical uses limb bounds established by assertCanonical.
func assertMulCanonical(api frontend.API, a, b, output Limbs) error {
	inputs := [2 * limbCount]frontend.Variable{}
	copy(inputs[:limbCount], a[:])
	copy(inputs[limbCount:], b[:])
	witness, err := api.Compiler().NewHint(mulWitness, multiplicationHintSize(api.Compiler().Field()), inputs[:]...)
	if err != nil {
		return err
	}
	checkMulCongruences(api, a, b, output, witness)
	return nil
}

func checkMulCongruences(api frontend.API, a, b, output Limbs, witness []frontend.Variable) {
	quotient := Limbs(witness[:limbCount])
	rangeLimbs(api, quotient)

	modulus := fp.Modulus()
	modulusLimbs := words(modulus)
	api.AssertIsEqual(api.Mul(combineLimbs(api, a[:]), combineLimbs(api, b[:])),
		api.Add(combineLimbs(api, output[:]), api.Mul(modulus, combineLimbs(api, quotient[:]))))

	columnSum := func(column int) frontend.Variable {
		sum := api.Sub(0, output[column])
		for i := range column + 1 {
			j := column - i
			sum = api.Add(sum, api.Mul(a[i], b[j]), api.Mul(quotient[i], new(big.Int).Neg(modulusLimbs[j])))
		}
		return sum
	}
	if widerScalarField(api.Compiler().Field()) {
		checkWideLowColumns(api, columnSum, carryBits)
		return
	}
	radix := new(big.Int).Lsh(big.NewInt(1), limbBits)
	blockRadix := new(big.Int).Lsh(big.NewInt(1), carryBlockBits)
	offset := new(big.Int).Lsh(big.NewInt(1), carryBits-1)
	var carry frontend.Variable = 0
	for block := range carryBlocks {
		shifted := witness[limbCount+block]
		api.ToBinary(shifted, carryBits)
		next := api.Sub(shifted, offset)
		low, high := columnSum(2*block), columnSum(2*block+1)
		// Each column has at most four products on each side. Two
		// columns and the signed carries stay below 2^197 in magnitude,
		// so the field equation is an integer equality.
		api.AssertIsEqual(api.Add(carry, low, api.Mul(radix, high)), api.Mul(blockRadix, next))
		carry = next
	}
	// The two block equations certify divisibility by 2^256. The first
	// equation certifies divisibility by the circuit field modulus. Both
	// supported moduli exceed 2^253, so the combined modulus exceeds the
	// bound 2^508 on the difference.
}

// checkWideLowColumns enforces divisibility by 2^192 in one equation.
// Both sides of the bounded carry equation fit as signed integers in the
// wider field. The product of the two moduli exceeds 2^568.
func checkWideLowColumns(api frontend.API, columnSum func(int) frontend.Variable, width int) {
	low := [...]frontend.Variable{columnSum(0), columnSum(1), columnSum(2)}
	radix := new(big.Int).Lsh(big.NewInt(1), uint(len(low)*limbBits))
	inverse := new(big.Int).ModInverse(radix, api.Compiler().Field())
	carry := api.Mul(combineLimbs(api, low[:]), inverse)
	offset := new(big.Int).Lsh(big.NewInt(1), uint(width-1))
	api.ToBinary(api.Add(carry, offset), width)
}

func rangeLimbs(api frontend.API, element Limbs) {
	for i, limb := range element {
		api.ToBinary(limb, min(limbBits, fp.Bits-i*limbBits))
	}
}

func words(value *big.Int) [limbCount]*big.Int {
	var out [limbCount]*big.Int
	for i := range out {
		word := new(big.Int).Rsh(value, uint(i*limbBits))
		out[i] = new(big.Int).SetUint64(word.Uint64())
	}
	return out
}

func fromWords(in []*big.Int) *big.Int {
	value := new(big.Int)
	for i := len(in) - 1; i >= 0; i-- {
		value.Lsh(value, limbBits).Add(value, in[i])
	}
	return value
}

func canonicalWindowWitness(_ *big.Int, in, out []*big.Int) error {
	if len(in) != limbCount || len(out) != canonicalWindows {
		return errors.New("unexpected canonical window hint shape")
	}
	limit := new(big.Int).Sub(fp.Modulus(), big.NewInt(1))
	value := fromWords(in)
	selected := 0
	for i := canonicalWindows - 1; i > 0; i-- {
		if canonicalWindow(value, i) != canonicalWindow(limit, i) {
			selected = i
			break
		}
	}
	for _, digit := range out {
		digit.SetUint64(0)
	}
	out[selected].SetUint64(1)
	return nil
}

func mulWitness(fieldModulus *big.Int, in, out []*big.Int) error {
	hintSize := multiplicationHintSize(fieldModulus)
	if len(in) != 2*limbCount || (len(out) != hintSize && len(out) != hintSize+limbCount) {
		return errors.New("unexpected base-field multiplication hint shape")
	}
	a, b := in[:limbCount], in[limbCount:]
	product := new(big.Int).Mul(fromWords(a), fromWords(b))
	modulus := fp.Modulus()
	var quotient, remainder big.Int
	quotient.QuoRem(product, modulus, &remainder)
	q, r, p := words(&quotient), words(&remainder), words(modulus)
	if len(out) == hintSize+limbCount {
		for i := range r {
			out[i].Set(r[i])
		}
		out = out[limbCount:]
	}
	for i := range q {
		out[i].Set(q[i])
	}
	if widerScalarField(fieldModulus) {
		return nil
	}
	offset := new(big.Int).Lsh(big.NewInt(1), carryBits-1)
	var carry, sum, term big.Int
	for block := range carryBlocks {
		for column := 2 * block; column < 2*block+2; column++ {
			sum.Neg(r[column])
			for i := range column + 1 {
				j := column - i
				sum.Add(&sum, term.Mul(a[i], b[j]))
				sum.Sub(&sum, term.Mul(q[i], p[j]))
			}
			sum.Lsh(&sum, uint(column%2*limbBits))
			carry.Add(&carry, &sum)
		}
		carry.Rsh(&carry, carryBlockBits)
		out[limbCount+block].Add(&carry, offset)
	}
	return nil
}
