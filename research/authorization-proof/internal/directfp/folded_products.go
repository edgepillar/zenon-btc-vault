package directfp

import (
	"errors"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func init() { solver.RegisterHint(foldedProductSumWitness) }

// Centered representatives of the radix powers keep the integer
// polynomial small while preserving every monomial modulo the base field.
var foldedRadixPowers = func() (powers [2*limbCount - 1]*big.Int) {
	p := fp.Modulus()
	half := new(big.Int).Rsh(p, 1)
	power := big.NewInt(1)
	for i := range powers {
		powers[i] = new(big.Int).Set(power)
		if power.Cmp(half) > 0 {
			powers[i].Sub(powers[i], p)
		}
		power.Lsh(power, limbBits).Mod(power, p)
	}
	return powers
}()

type foldedProductShape struct {
	quotientBits, carryBits int
	quotientBias, carryBias *big.Int
	lowRadix, lowPrime      *big.Int
	lowPowers              [2*limbCount - 1]*big.Int
}

func newFoldedProductShape(weight int64) foldedProductShape {
	if weight < 1 || weight > maxProductSumWeight {
		panic("invalid folded product sum weight")
	}
	// Each digit product is below 2^(2*limbBits), and each centered
	// coefficient has absolute value below p/2. Thus |S| < 2^m*p.
	m := bits.Len64(uint64(limbCount*limbCount)*uint64(weight)) + 2*limbBits - 1
	one := big.NewInt(1)
	shape := foldedProductShape{
		quotientBits: m + 1,
		carryBits:    m + 3,
		quotientBias: new(big.Int).Lsh(one, uint(m)),
		carryBias:    new(big.Int).Lsh(one, uint(m+2)),
		lowRadix:     new(big.Int).Lsh(one, uint(m+2)),
	}
	shape.lowPrime = new(big.Int).Mod(fp.Modulus(), shape.lowRadix)
	for i, power := range foldedRadixPowers {
		shape.lowPowers[i] = new(big.Int).Mod(power, shape.lowRadix)
	}
	return shape
}

// assertFoldedZeroProductSum checks an ordinary bounded sum over Fp in
// the BN254 scalar field. The quotient carries its offset in the witness.
func (f field) assertFoldedZeroProductSum(terms []weightedProduct, inputs []frontend.Variable, weight int64) {
	api := f.api
	shape := newFoldedProductShape(weight)
	w := f.hint(foldedProductSumWitness, 2, inputs...)
	api.ToBinary(w[0], shape.quotientBits)
	api.ToBinary(w[1], shape.carryBits)
	quotient := api.Sub(w[0], shape.quotientBias)
	carry := api.Sub(w[1], shape.carryBias)

	terms = groupProductTerms(api, terms)
	sum := foldedProductSum(api, terms, foldedRadixPowers)
	api.AssertIsEqual(sum, api.Mul(fp.Modulus(), quotient))

	// The low polynomial has |E| < 2^(m+2)*lowRadix. The admitted
	// carry has absolute value <= 2^(m+2). Both sides and their
	// difference fit below the scalar modulus, so this check is exact
	// over the integers. The other congruence gives scalar divisibility.
	// Since p < 2r and |S-p*quotient| < 2^(m+1)*p < r*lowRadix,
	// CRT forces S-p*quotient = 0.
	low := foldedProductSum(api, terms, shape.lowPowers)
	api.AssertIsEqual(api.Sub(low, api.Mul(shape.lowPrime, quotient)), api.Mul(shape.lowRadix, carry))
}

func foldedProductSum(api frontend.API, terms []weightedProduct, powers [2*limbCount - 1]*big.Int) frontend.Variable {
	var sum frontend.Variable = 0
	for _, term := range terms {
		for i, left := range term.left {
			// Group each row of the radix-power matrix into one linear
			// form. This uses at most limbCount variable products per term.
			var right frontend.Variable = 0
			for j, digit := range term.right {
				right = api.Add(right, api.Mul(powers[i+j], digit))
			}
			sum = api.Add(sum, api.Mul(term.weight, api.Mul(left, right)))
		}
	}
	return sum
}

func foldedProductSumWitness(_ *big.Int, in, out []*big.Int) error {
	const termWidth = 1 + 2*limbCount
	if len(in) <= 2 || (len(in)-2)%termWidth != 0 || len(out) != 2 {
		return errors.New("unexpected folded product sum hint shape")
	}
	terms := in[2:]
	var weights productSumWeights
	for i := 0; i < len(terms); i += termWidth {
		weights.add(terms[i].Int64()-maxProductSumWeight, false)
	}
	shape := newFoldedProductShape(weights.positive + weights.negative)
	var sum, low, product, weighted big.Int
	for i := 0; i < len(terms); i += termWidth {
		weight := big.NewInt(terms[i].Int64() - maxProductSumWeight)
		for left := range limbCount {
			for right := range limbCount {
				product.Mul(terms[i+1+left], terms[i+1+limbCount+right]).Mul(&product, weight)
				sum.Add(&sum, weighted.Mul(&product, foldedRadixPowers[left+right]))
				low.Add(&low, weighted.Mul(&product, shape.lowPowers[left+right]))
			}
		}
	}

	var quotient, carry big.Int
	quotient.Div(&sum, fp.Modulus())
	low.Sub(&low, product.Mul(shape.lowPrime, &quotient))
	carry.Div(&low, shape.lowRadix)
	out[0].Add(&quotient, shape.quotientBias)
	out[1].Add(&carry, shape.carryBias)
	return nil
}
