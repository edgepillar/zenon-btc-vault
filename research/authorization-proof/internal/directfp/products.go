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

func init() {
	solver.RegisterHint(productSumWitness, productSumQuotientWitness, boundedProductSumWitness, boundedProductSumQuotientWitness)
}

// Integers in [0, 2^254) need not be canonical. This is an upper
// bound for floor(x*y/p) throughout that interval.
var boundedProductQuotient = func() *big.Int {
	p, one := fp.Modulus(), big.NewInt(1)
	maximum := new(big.Int).Lsh(one, fp.Bits)
	maximum.Sub(maximum, one).Mul(maximum, maximum)
	maximum.Add(maximum, p).Sub(maximum, one)
	return maximum.Quo(maximum, p)
}()

func newProductSumShape(weight, negativeWeight int64, bounded bool) productSumShape {
	// An equality of two tower products uses at most 240 unit-weight
	// terms per coefficient. The block carry equations stay below the
	// scalar modulus throughout the rounded bound.
	if weight < 1 || weight > 256 || negativeWeight < 0 || negativeWeight > weight {
		panic("invalid base-field product sum weights")
	}
	p := fp.Modulus()
	quotientBits := fp.Bits + bits.Len64(uint64(weight-1))
	quotientBound := p
	if bounded {
		quotientBound = boundedProductQuotient
		quotientBits = new(big.Int).Mul(quotientBound, big.NewInt(weight)).BitLen()
	}
	columns := limbCount
	if quotientBits > 255 {
		columns++
	}
	bias := new(big.Int).Mul(p, quotientBound)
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
	return f.reduceProductSum(terms, nil, false)
}

// assertProductSum uses the output's existing limb representation. The
// quotient and carry witnesses are constrained against that output.
func (f field) assertProductSum(terms []weightedProduct, result Limbs) {
	f.reduceProductSum(terms, &result, false)
}

// A bounded internal Miller value represents a residue using at most
// 254 bits. A linked output supplied by the caller is still canonical.
func (f field) reduceProductSum(terms []weightedProduct, target *Limbs, bounded bool) Limbs {
	shape, inputs := productSumInputs(terms, bounded)
	n := shape.quotientLimbs()
	hintSize := n + shape.carryHints(f.api.Compiler().Field())
	if target != nil {
		hint := productSumQuotientWitness
		if bounded {
			hint = boundedProductSumQuotientWitness
		}
		if target != &zero {
			assertCanonical(f.api, *target)
		}
		w := f.hint(hint, hintSize, inputs...)
		checkProductSum(f.api, terms, *target, w[:n], w[n:], shape)
		return *target
	}
	hint := productSumWitness
	if bounded {
		hint = boundedProductSumWitness
	}
	w := f.hint(hint, limbCount+hintSize, inputs...)
	result := Limbs(w[:limbCount])
	if bounded {
		rangeLimbs(f.api, result)
	} else {
		assertCanonical(f.api, result)
	}
	checkProductSum(f.api, terms, result, w[limbCount:limbCount+n], w[limbCount+n:], shape)
	return result
}

func productSumInputs(terms []weightedProduct, bounded bool) (productSumShape, []frontend.Variable) {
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
	return newProductSumShape(weight, negativeWeight, bounded), inputs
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
		// The discrepancy is below p*(2^quotientBits+1), with at most
		// 263 quotient bits. The wider field and 2^192 suffice.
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
	// The bias makes the signed sum nonnegative. The discrepancy is
	// below p*(2^quotientBits+1), including a 254-bit remainder.
	// With at most 255 quotient bits, p*(2^255+1) < r*2^256 for
	// BN254. Larger quotients use divisibility by 2^320.
}

func limbAt(value *big.Int, index int) uint64 {
	return new(big.Int).Rsh(value, uint(limbBits*index)).Uint64()
}

// The carry calculation still uses the canonical remainder from division.
// The circuit independently requires its bound output to satisfy both
// congruences with the supplied quotient and carries.
func productSumQuotientWitness(fieldModulus *big.Int, in, out []*big.Int) error {
	return productSumQuotient(fieldModulus, in, out, false)
}

func boundedProductSumQuotientWitness(fieldModulus *big.Int, in, out []*big.Int) error {
	return productSumQuotient(fieldModulus, in, out, true)
}

func productSumQuotient(fieldModulus *big.Int, in, out []*big.Int, bounded bool) error {
	var remainder [limbCount]big.Int
	values := make([]*big.Int, limbCount+len(out))
	for i := range remainder {
		values[i] = &remainder[i]
	}
	copy(values[limbCount:], out)
	return productSumWithBounds(fieldModulus, in, values, bounded)
}

func productSumWitness(fieldModulus *big.Int, in, out []*big.Int) error {
	return productSumWithBounds(fieldModulus, in, out, false)
}

func boundedProductSumWitness(fieldModulus *big.Int, in, out []*big.Int) error {
	return productSumWithBounds(fieldModulus, in, out, true)
}

func productSumWithBounds(fieldModulus *big.Int, in, out []*big.Int, bounded bool) error {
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
	shape := newProductSumShape(weight, negativeWeight, bounded)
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
