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
	limbBits          = 14
	limbCount         = (fp.Bits + limbBits - 1) / limbBits
	carryBlockColumns = 16
	carryBlocks       = (limbCount + carryBlockColumns - 1) / carryBlockColumns
	carryBits         = limbBits + 6
	windowBits        = 16
	canonicalWindows = (fp.Bits + windowBits - 1) / windowBits
)

// Limbs holds a base-field integer in little-endian radix 2^14.
type Limbs [limbCount]frontend.Variable

// ValueOfFp splits an integer into limbs without reducing it modulo p.
func ValueOfFp(value *big.Int) (out Limbs) {
	for i := range out {
		out[i] = limbAt(value, i)
	}
	return out
}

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

func carryHintCount(modulus *big.Int) int {
	if widerScalarField(modulus) {
		return 0
	}
	return carryBlocks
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
	f := field{api: api}
	for _, element := range elements {
		var windows [canonicalWindows]frontend.Variable
		digits := Decompose(api, element)
		for i := range windows {
			start := i * windowBits
			windows[i] = api.FromBinary(digits[start:min(start+windowBits, len(digits))]...)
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
	witness, err := api.Compiler().NewHint(mulWitness, limbCount+carryHintCount(api.Compiler().Field()), inputs[:]...)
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
	modulusLimbs := ValueOfFp(modulus)
	api.AssertIsEqual(api.Mul(combineLimbs(api, a[:]), combineLimbs(api, b[:])),
		api.Add(combineLimbs(api, output[:]), api.Mul(modulus, combineLimbs(api, quotient[:]))))

	block := func(start, count int) frontend.Variable {
		return api.Sub(productBlock(api, a[:], b[:], start, count),
			productBlock(api, quotient[:], modulusLimbs[:], start, count), combineLimbs(api, output[start:start+count]))
	}
	checkLowBlocks(api, block, witness[limbCount:], carryBits)
}

// productBlock evaluates consecutive columns of the schoolbook product,
// grouping all the contributions with the same left limb in one product.
func productBlock(api frontend.API, left, right []frontend.Variable, start, count int) frontend.Variable {
	var sum frontend.Variable = 0
	for i := max(0, start-len(right)+1); i < min(len(left), start+count); i++ {
		first := max(0, start-i)
		end := min(len(right), start+count-i)
		shift := i + first - start
		packed := combineLimbs(api, right[first:end])
		if shift > 0 {
			packed = api.Mul(packed, new(big.Int).Lsh(big.NewInt(1), uint(shift*limbBits)))
		}
		sum = api.Add(sum, api.Mul(left[i], packed))
	}
	return sum
}

// checkLowBlocks certifies a second divisibility alongside the scalar
// congruence. BN254 checks 266 low bits in blocks of 224 and 42. At the
// largest supported coefficient weight the absolute difference in either
// carry equation is below 2^252. BW6-761 needs just the 224-bit block.
func checkLowBlocks(api frontend.API, block func(int, int) frontend.Variable, carries []frontend.Variable, width int) {
	offset := new(big.Int).Lsh(big.NewInt(1), uint(width-1))
	if widerScalarField(api.Compiler().Field()) {
		checkSingleLowBlock(api, block(0, carryBlockColumns), width)
		return
	}
	var carry frontend.Variable = 0
	for i, shifted := range carries {
		start := i * carryBlockColumns
		count := min(carryBlockColumns, limbCount-start)
		api.ToBinary(shifted, width)
		next := api.Sub(shifted, offset)
		radix := new(big.Int).Lsh(big.NewInt(1), uint(count*limbBits))
		api.AssertIsEqual(api.Add(carry, block(start, count)), api.Mul(radix, next))
		carry = next
	}
}

func checkSingleLowBlock(api frontend.API, value frontend.Variable, width int) {
	radix := new(big.Int).Lsh(big.NewInt(1), carryBlockColumns*limbBits)
	inverse := new(big.Int).ModInverse(radix, api.Compiler().Field())
	offset := new(big.Int).Lsh(big.NewInt(1), uint(width-1))
	api.ToBinary(api.Add(api.Mul(value, inverse), offset), width)
}

func rangeLimbs(api frontend.API, element Limbs) {
	Decompose(api, element)
}

// Decompose range-checks the limbs and returns 254 little-endian bits.
func Decompose(api frontend.API, element Limbs) (digits [fp.Bits]frontend.Variable) {
	for i, limb := range element {
		start := i * limbBits
		copy(digits[start:], api.ToBinary(limb, min(limbBits, fp.Bits-start)))
	}
	return digits
}

func words(value *big.Int) [limbCount]*big.Int {
	var out [limbCount]*big.Int
	for i := range out {
		out[i] = new(big.Int).SetUint64(limbAt(value, i))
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
	hintSize := limbCount + carryHintCount(fieldModulus)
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
		start := carryBlockColumns * block
		count := min(carryBlockColumns, limbCount-start)
		for column := start; column < start+count; column++ {
			sum.Neg(r[column])
			for i := range column + 1 {
				j := column - i
				sum.Add(&sum, term.Mul(a[i], b[j]))
				sum.Sub(&sum, term.Mul(q[i], p[j]))
			}
			sum.Lsh(&sum, uint((column-start)*limbBits))
			carry.Add(&carry, &sum)
		}
		carry.Rsh(&carry, uint(count*limbBits))
		out[limbCount+block].Add(&carry, offset)
	}
	return nil
}
