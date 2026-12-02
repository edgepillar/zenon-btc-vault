package directfp

import (
	"errors"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

var zero = ValueOfFp(new(big.Int))

func singleLimb(low frontend.Variable) Limbs {
	value := zero
	value[0] = low
	return value
}

// field is used after the initial inputs have been checked for canonicality.
// Each operation supplies and checks the canonical result of its own hint.
type field struct {
	api               frontend.API
	compactFold       *foldedOperandCache
	groupFoldedBounds bool
}

func init() {
	solver.RegisterHint(sumWitness, diffWitness)
}

func (f field) hint(h solver.Hint, size int, inputs ...frontend.Variable) []frontend.Variable {
	output, err := f.api.Compiler().NewHint(h, size, inputs...)
	if err != nil {
		// frontend.Compile reports this as a circuit definition error.
		panic(err)
	}
	return output
}

// sum is already known to be an integer sum of n range-checked limbs.
// A positive sum fits the same bit bound after subtracting one. A zero
// sum gives scalarField-1, which cannot fit that bound.
func (f field) assertNonzeroLimbSum(sum frontend.Variable, n int) {
	f.api.ToBinary(f.api.Sub(sum, 1), limbBits+bits.Len(uint(n-1)))
}

func inputsFor(a, b Limbs) [2 * limbCount]frontend.Variable {
	var inputs [2 * limbCount]frontend.Variable
	copy(inputs[:limbCount], a[:])
	copy(inputs[limbCount:], b[:])
	return inputs
}

func (f field) mul(a, b Limbs) Limbs {
	inputs := inputsFor(a, b)
	w := f.hint(mulWitness, 2*limbCount+carryHintCount(f.api.Compiler().Field()), inputs[:]...)
	product := Limbs(w[:limbCount])
	assertCanonical(f.api, product)
	checkMulCongruences(f.api, a, b, product, w[limbCount:])
	return product
}

func (f field) add(a, b Limbs) Limbs {
	inputs := inputsFor(a, b)
	w := f.hint(sumWitness, limbCount+1, inputs[:]...)
	result := Limbs(w[:limbCount])
	assertCanonical(f.api, result)
	assertSumCanonical(f.api, a, b, result, w[limbCount])
	return result
}

func (f field) sub(a, b Limbs) Limbs {
	inputs := inputsFor(a, b)
	w := f.hint(diffWitness, limbCount+1, inputs[:]...)
	result := Limbs(w[:limbCount])
	assertCanonical(f.api, result)
	assertSumCanonical(f.api, result, b, a, w[limbCount])
	return result
}

// assertSumCanonical checks a+b=result+wrap*p using bounded carries.
func assertSumCanonical(api frontend.API, a, b, result Limbs, wrap frontend.Variable) {
	api.AssertIsBoolean(wrap)
	if widerScalarField(api.Compiler().Field()) {
		// Canonical operands and the one-bit wrap put both sides below 2p.
		api.AssertIsEqual(api.Add(combineLimbs(api, a[:]), combineLimbs(api, b[:])),
			api.Add(combineLimbs(api, result[:]), api.Mul(wrap, fp.Modulus())))
		return
	}
	radix := new(big.Int).Lsh(big.NewInt(1), limbBits)
	inverse := new(big.Int).ModInverse(radix, api.Compiler().Field())
	modulus := words(fp.Modulus())
	var carry frontend.Variable = 0
	for i := range limbCount {
		difference := api.Sub(api.Add(a[i], b[i], carry), api.Mul(wrap, modulus[i]), result[i])
		if i == limbCount-1 {
			api.AssertIsEqual(difference, 0)
			break
		}
		carry = api.Mul(difference, inverse)
		// The shifted range bounds the carry in [-1, 2]. Each column
		// has magnitude far below the scalar modulus, so it is exact.
		api.ToBinary(api.Add(carry, 1), 2)
	}
}

func sumWitness(_ *big.Int, in, out []*big.Int) error {
	if len(in) != 2*limbCount || len(out) != limbCount+1 {
		return errors.New("unexpected base-field sum hint shape")
	}
	value := new(big.Int).Add(fromWords(in[:limbCount]), fromWords(in[limbCount:]))
	modulus := fp.Modulus()
	out[limbCount].SetUint64(0)
	if value.Cmp(modulus) >= 0 {
		value.Sub(value, modulus)
		out[limbCount].SetUint64(1)
	}
	for i, limb := range words(value) {
		out[i].Set(limb)
	}
	return nil
}

func diffWitness(_ *big.Int, in, out []*big.Int) error {
	if len(in) != 2*limbCount || len(out) != limbCount+1 {
		return errors.New("unexpected base-field difference hint shape")
	}
	value := new(big.Int).Sub(fromWords(in[:limbCount]), fromWords(in[limbCount:]))
	out[limbCount].SetUint64(0)
	if value.Sign() < 0 {
		value.Add(value, fp.Modulus())
		out[limbCount].SetUint64(1)
	}
	for i, limb := range words(value) {
		out[i].Set(limb)
	}
	return nil
}
