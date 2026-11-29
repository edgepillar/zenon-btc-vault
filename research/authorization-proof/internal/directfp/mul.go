// Package directfp provides research circuits for BN254 base-field arithmetic
// with deterministic equations over the BN254 scalar field.
package directfp

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

const (
	limbCount       = 4
	limbBits        = 64
	carryBlockBits  = 2 * limbBits
	carryBlocks     = limbCount / 2
	carryBits       = limbBits + 4
	mulAuxiliaryLen = limbCount + carryBlocks
)

// Limbs holds a base-field integer in little-endian radix 2^64.
type Limbs [limbCount]frontend.Variable

func init() {
	solver.RegisterHint(mulWitness, canonicalSlackWitness)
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
	if api.Compiler().Field().Cmp(fr.Modulus()) != 0 {
		return errors.New("direct base-field arithmetic requires the BN254 scalar field")
	}
	return nil
}

func assertCanonical(api frontend.API, elements ...Limbs) {
	limit := words(new(big.Int).Sub(fp.Modulus(), big.NewInt(1)))
	radix := new(big.Int).Lsh(big.NewInt(1), limbBits)
	f := field{api}
	for _, element := range elements {
		rangeLimbs(api, element)
		w := f.hint(canonicalSlackWitness, fp.Bits+limbCount-1, element[:]...)
		var carry frontend.Variable = 0
		for i := range limbCount {
			slack := api.FromBinary(w[i*limbBits : min((i+1)*limbBits, fp.Bits)]...)
			var next frontend.Variable = 0
			if i < limbCount-1 {
				next = w[fp.Bits+i]
				api.AssertIsBoolean(next)
			}
			// Summing the columns as integers proves element + slack = p-1.
			// The limb bounds keep each side below the scalar modulus.
			api.AssertIsEqual(api.Add(element[i], slack, carry), api.Add(limit[i], api.Mul(radix, next)))
			carry = next
		}
	}
}

// assertMulCanonical uses limb bounds established by assertCanonical.
func assertMulCanonical(api frontend.API, a, b, output Limbs) error {
	inputs := [2 * limbCount]frontend.Variable{}
	copy(inputs[:limbCount], a[:])
	copy(inputs[limbCount:], b[:])
	witness, err := api.Compiler().NewHint(mulWitness, mulAuxiliaryLen, inputs[:]...)
	if err != nil {
		return err
	}
	checkMulCongruences(api, a, b, output, witness)
	return nil
}

func checkMulCongruences(api frontend.API, a, b, output Limbs, witness []frontend.Variable) {
	quotient := Limbs(witness[:limbCount])
	rangeLimbs(api, quotient)

	radix := new(big.Int).Lsh(big.NewInt(1), limbBits)
	blockRadix := new(big.Int).Lsh(big.NewInt(1), carryBlockBits)
	offset := new(big.Int).Lsh(big.NewInt(1), carryBits-1)
	modulus := fp.Modulus()
	modulusLimbs := words(modulus)
	residue := func(word Limbs) frontend.Variable {
		value := word[limbCount-1]
		for i := limbCount - 2; i >= 0; i-- {
			value = api.Add(api.Mul(radix, value), word[i])
		}
		return value
	}
	api.AssertIsEqual(api.Mul(residue(a), residue(b)), api.Add(residue(output), api.Mul(modulus, residue(quotient))))

	columnSum := func(column int) frontend.Variable {
		sum := api.Sub(0, output[column])
		for i := range column + 1 {
			j := column - i
			sum = api.Add(sum, api.Mul(a[i], b[j]), api.Mul(quotient[i], new(big.Int).Neg(modulusLimbs[j])))
		}
		return sum
	}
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
	// equation certifies divisibility by Fr. Both a*b and p*quotient+out
	// are below 2^508, so the difference is zero by coprimality.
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

func canonicalSlackWitness(_ *big.Int, in, out []*big.Int) error {
	if len(in) != limbCount || len(out) != fp.Bits+limbCount-1 {
		return errors.New("unexpected canonical slack hint shape")
	}
	limit := new(big.Int).Sub(fp.Modulus(), big.NewInt(1))
	slack := new(big.Int).Sub(limit, fromWords(in))
	if slack.Sign() < 0 {
		for _, limb := range out {
			limb.SetUint64(0)
		}
		return nil
	}
	for i := range fp.Bits {
		out[i].SetUint64(uint64(slack.Bit(i)))
	}
	var sum big.Int
	limbs := words(slack)
	for i := range limbCount - 1 {
		sum.Add(&sum, in[i]).Add(&sum, limbs[i]).Rsh(&sum, limbBits)
		out[fp.Bits+i].Set(&sum)
	}
	return nil
}

func mulWitness(_ *big.Int, in, out []*big.Int) error {
	if len(in) != 2*limbCount || (len(out) != mulAuxiliaryLen && len(out) != mulAuxiliaryLen+limbCount) {
		return errors.New("unexpected base-field multiplication hint shape")
	}
	a, b := in[:limbCount], in[limbCount:]
	product := new(big.Int).Mul(fromWords(a), fromWords(b))
	modulus := fp.Modulus()
	var quotient, remainder big.Int
	quotient.QuoRem(product, modulus, &remainder)
	q, r, p := words(&quotient), words(&remainder), words(modulus)
	if len(out) == mulAuxiliaryLen+limbCount {
		for i := range r {
			out[i].Set(r[i])
		}
		out = out[limbCount:]
	}
	for i := range q {
		out[i].Set(q[i])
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
