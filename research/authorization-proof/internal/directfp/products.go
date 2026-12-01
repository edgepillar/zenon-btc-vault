package directfp

import (
	"errors"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

type weightedProduct struct {
	left, right Limbs
	weight      int64
}

type productSumShape struct {
	bias         *big.Int
	quotientBits int
	carryBits    int
	columns      int
}

func init() { solver.RegisterHint(productSumWitness, productSumQuotientWitness) }

func newProductSumShape(weight, negativeWeight int64) productSumShape {
	// The largest tower coefficient uses at most 120 unit-weight products.
	// This also bounds every integer equality well below the scalar modulus.
	if weight < 1 || weight > 128 || negativeWeight < 0 || negativeWeight > weight {
		panic("invalid base-field product sum weights")
	}
	quotientBits := fp.Bits + bits.Len64(uint64(weight-1))
	columns := limbCount
	if quotientBits > 255 {
		columns++
	}
	p := fp.Modulus()
	bias := new(big.Int).Mul(p, p)
	bias.Mul(bias, big.NewInt(negativeWeight))
	return productSumShape{bias, quotientBits, limbBits + bits.Len64(uint64(8*(weight+1)-1)) + 1, columns}
}

func (s productSumShape) quotientLimbs() int { return (s.quotientBits + limbBits - 1) / limbBits }

func (s productSumShape) carryHints(modulus *big.Int) int {
	if widerScalarField(modulus) {
		return 0
	}
	return (s.columns + 1) / 2
}

func (f field) productSum(terms []weightedProduct) Limbs {
	shape, inputs := productSumInputs(terms)
	quotientLimbs := shape.quotientLimbs()
	w := f.hint(productSumWitness, limbCount+quotientLimbs+shape.carryHints(f.api.Compiler().Field()), inputs...)
	result := Limbs(w[:limbCount])
	assertCanonical(f.api, result)
	checkProductSum(f.api, terms, result, w[limbCount:limbCount+quotientLimbs], w[limbCount+quotientLimbs:], shape)
	return result
}

// assertProductSum uses the output's existing limb representation. The
// quotient and carry witnesses are constrained against that output.
func (f field) assertProductSum(terms []weightedProduct, result Limbs) {
	assertCanonical(f.api, result)
	shape, inputs := productSumInputs(terms)
	n := shape.quotientLimbs()
	w := f.hint(productSumQuotientWitness, n+shape.carryHints(f.api.Compiler().Field()), inputs...)
	checkProductSum(f.api, terms, result, w[:n], w[n:], shape)
}

func productSumInputs(terms []weightedProduct) (productSumShape, []frontend.Variable) {
	var weight, negativeWeight int64
	inputs := make([]frontend.Variable, 0, len(terms)*(1+2*limbCount))
	for _, term := range terms {
		abs := term.weight
		if term.weight < 0 {
			abs = -abs
			negativeWeight += abs
		}
		weight += abs
		inputs = append(inputs, term.weight+128)
		inputs = append(inputs, term.left[:]...)
		inputs = append(inputs, term.right[:]...)
	}
	return newProductSumShape(weight, negativeWeight), inputs
}

func checkProductSum(api frontend.API, terms []weightedProduct, result Limbs, quotient, carries []frontend.Variable, shape productSumShape) {
	for i, limb := range quotient {
		api.ToBinary(limb, min(limbBits, shape.quotientBits-i*limbBits))
	}
	p := fp.Modulus()
	var scalarSum frontend.Variable = shape.bias
	for _, term := range terms {
		product := api.Mul(combineLimbs(api, term.left[:]), combineLimbs(api, term.right[:]))
		scalarSum = api.Add(scalarSum, api.Mul(term.weight, product))
	}
	api.AssertIsEqual(scalarSum, api.Add(api.Mul(p, combineLimbs(api, quotient)), combineLimbs(api, result[:])))

	modulus := words(p)
	columnSum := func(column int) frontend.Variable {
		var sum frontend.Variable = limbAt(shape.bias, column)
		if column < len(result) {
			sum = api.Sub(sum, result[column])
		}
		for i := max(0, column-limbCount+1); i <= min(column, limbCount-1); i++ {
			j := column - i
			for _, term := range terms {
				sum = api.Add(sum, api.Mul(term.weight, api.Mul(term.left[i], term.right[j])))
			}
		}
		for i := max(0, column-limbCount+1); i <= min(column, len(quotient)-1); i++ {
			sum = api.Sub(sum, api.Mul(quotient[i], modulus[column-i]))
		}
		return sum
	}
	if widerScalarField(api.Compiler().Field()) {
		// The discrepancy is below p*2^quotientBits, with at most 261
		// quotient bits. The wider field and 2^192 suffice to recover it.
		checkWideLowColumns(api, columnSum, shape.carryBits)
		return
	}
	radix := new(big.Int).Lsh(big.NewInt(1), limbBits)
	offset := new(big.Int).Lsh(big.NewInt(1), uint(shape.carryBits-1))
	var carry frontend.Variable = 0
	for i, shifted := range carries {
		api.ToBinary(shifted, shape.carryBits)
		next := api.Sub(shifted, offset)
		width := min(2, shape.columns-2*i)
		sum := api.Add(carry, columnSum(2*i))
		if width == 2 {
			sum = api.Add(sum, api.Mul(radix, columnSum(2*i+1)))
		}
		api.AssertIsEqual(sum, api.Mul(new(big.Int).Lsh(big.NewInt(1), uint(width*limbBits)), next))
		carry = next
	}
	// The bias makes the integer sum nonnegative and at most weight*p^2.
	// The discrepancy is below p*2^quotientBits. The low columns enforce
	// divisibility by 2^256 or 2^320, so the scalar congruence is exact.
}

func limbAt(value *big.Int, index int) uint64 {
	return new(big.Int).Rsh(value, uint(limbBits*index)).Uint64()
}

// The carry calculation still uses the canonical remainder from division.
// The circuit independently requires its bound output to satisfy both
// congruences with the supplied quotient and carries.
func productSumQuotientWitness(fieldModulus *big.Int, in, out []*big.Int) error {
	var remainder [limbCount]big.Int
	values := make([]*big.Int, limbCount+len(out))
	for i := range remainder {
		values[i] = &remainder[i]
	}
	copy(values[limbCount:], out)
	return productSumWitness(fieldModulus, in, values)
}

func productSumWitness(fieldModulus *big.Int, in, out []*big.Int) error {
	const termWidth = 1 + 2*limbCount
	if len(in) == 0 || len(in)%termWidth != 0 {
		return errors.New("unexpected base-field product sum hint input")
	}
	var weight, negativeWeight int64
	var sum, term big.Int
	for i := 0; i < len(in); i += termWidth {
		factor := in[i].Int64() - 128
		weight += factor
		if factor < 0 {
			weight -= 2 * factor
			negativeWeight -= factor
		}
		term.Mul(fromWords(in[i+1:i+1+limbCount]), fromWords(in[i+1+limbCount:i+termWidth]))
		term.Mul(&term, big.NewInt(factor))
		sum.Add(&sum, &term)
	}
	shape := newProductSumShape(weight, negativeWeight)
	n := shape.quotientLimbs()
	if len(out) != limbCount+n+shape.carryHints(fieldModulus) {
		return errors.New("unexpected base-field product sum hint output")
	}
	p := fp.Modulus()
	sum.Add(&sum, shape.bias)
	var quotient, result big.Int
	quotient.QuoRem(&sum, p, &result)
	for i := range limbCount {
		out[i].SetUint64(limbAt(&result, i))
	}
	for i := range n {
		out[limbCount+i].SetUint64(limbAt(&quotient, i))
	}
	if widerScalarField(fieldModulus) {
		return nil
	}

	var carry, digit, factor big.Int
	offset := new(big.Int).Lsh(big.NewInt(1), uint(shape.carryBits-1))
	for column := range shape.columns {
		digit.SetUint64(limbAt(shape.bias, column))
		if column < limbCount {
			digit.Sub(&digit, out[column])
		}
		for i := max(0, column-limbCount+1); i <= min(column, limbCount-1); i++ {
			j := column - i
			for k := 0; k < len(in); k += termWidth {
				term.Mul(in[k+1+i], in[k+1+limbCount+j])
				factor.SetInt64(in[k].Int64() - 128)
				digit.Add(&digit, term.Mul(&term, &factor))
			}
		}
		for i := max(0, column-limbCount+1); i <= min(column, n-1); i++ {
			factor.SetUint64(limbAt(p, column-i))
			digit.Sub(&digit, term.Mul(out[limbCount+i], &factor))
		}
		digit.Lsh(&digit, uint(column%2*limbBits))
		carry.Add(&carry, &digit)
		if column%2 == 1 || column == shape.columns-1 {
			carry.Rsh(&carry, uint((column%2+1)*limbBits))
			out[limbCount+n+column/2].Add(&carry, offset)
		}
	}
	return nil
}
