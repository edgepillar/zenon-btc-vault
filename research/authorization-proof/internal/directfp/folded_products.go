package directfp

import (
	"errors"
	"math/big"
	"reflect"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func init() { solver.RegisterHint(foldedProductSumWitness) }

// Centered representatives of the radix powers keep the integer
// polynomial small while preserving every monomial modulo the base field.
var foldedRadixPowers = foldRadixPowers(big.NewInt(1))

type foldedMultiplier struct {
	digits Limbs
	powers [2*limbCount - 1]*big.Int
}

func foldRadixPowers(coefficient *big.Int) (powers [2*limbCount - 1]*big.Int) {
	p := fp.Modulus()
	half := new(big.Int).Rsh(p, 1)
	power := new(big.Int).Mod(coefficient, p)
	for i := range powers {
		powers[i] = new(big.Int).Set(power)
		if power.Cmp(half) > 0 {
			powers[i].Sub(powers[i], p)
		}
		power.Lsh(power, limbBits).Mod(power, p)
	}
	return powers
}

var foldedDigitSums = func() (sums [2]int64) {
	for i := range boundedLimbMax {
		sums[0] += boundedLimbMax[i]
		sums[1] += millerWideLimbMax[i]
	}
	return sums
}()

type foldedProductShape struct {
	quotientBits, carryBits int
	quotientBias            *big.Int
	lowRadix, lowPrime      *big.Int
	lowColumns             int
	lowPowers              [2*limbCount - 1]*big.Int
}

func newFoldedProductShape(weights productSumWeights) foldedProductShape {
	weight := weights.positive + weights.negative
	wide := weights.widePositive + weights.wideNegative
	if weight < 1 || weight > maxProductSumWeight || wide < 0 || wide > weight {
		panic("invalid folded product sum weights")
	}
	// A bounds the sum of the absolute weighted digit products.
	// |S| < A*p/2, while the remainder is bounded by 2*p.
	rightDigits := (weight-wide)*foldedDigitSums[0] + wide*foldedDigitSums[1]
	bound := new(big.Int).Mul(big.NewInt(foldedDigitSums[0]), big.NewInt(rightDigits))
	bound.Add(bound, big.NewInt(4))
	m := max(limbBits, bound.BitLen()-1)
	lowBits := m + 2
	one := big.NewInt(1)
	shape := foldedProductShape{
		quotientBits: m + 1,
		carryBits:    m + 3,
		quotientBias: new(big.Int).Lsh(one, uint(m)),
		lowRadix:     new(big.Int).Lsh(one, uint(lowBits)),
		lowColumns:   (lowBits + limbBits - 1) / limbBits,
	}
	shape.lowPrime = new(big.Int).Mod(fp.Modulus(), shape.lowRadix)
	for i, power := range foldedRadixPowers {
		shape.lowPowers[i] = new(big.Int).Mod(power, shape.lowRadix)
	}
	return shape
}

// reduceFoldedProductSum checks a sum over Fp in the BN254 scalar field.
// Its inputs are bounded digits, with the wider limit on the indicated
// right operands. Keep the established canonicality rules for remainders.
func (f field) reduceFoldedProductSum(terms []weightedProduct, inputs []frontend.Variable,
	weights productSumWeights, target *Limbs, bounded bool) Limbs {
	api := f.api
	shape := newFoldedProductShape(weights)
	size := 2
	if target == nil {
		size += limbCount
	}
	witness := f.hint(foldedProductSumWitness, size, inputs...)
	if target == nil {
		result := Limbs(witness[:limbCount])
		witness = witness[limbCount:]
		target = &result
		if bounded {
			rangeLimbs(api, result)
		} else {
			assertCanonical(api, result)
		}
	} else if target != &zero {
		assertCanonical(api, *target)
	}
	api.ToBinary(witness[0], shape.quotientBits)
	api.ToBinary(witness[1], shape.carryBits)
	quotient := api.Sub(witness[0], shape.quotientBias)
	carry := api.Sub(witness[1], shape.lowRadix)

	terms = groupProductTerms(api, terms)
	sum := foldedProductSum(api, terms, foldedRadixPowers, nil)
	api.AssertIsEqual(sum, api.Add(combineLimbs(api, target[:]), api.Mul(fp.Modulus(), quotient)))

	// Let M=2^(m+2). The low polynomial before subtracting M*carry
	// has magnitude below M*(A+2^m+2^limbBits) <= M^2. The signed
	// carry lies in [-M, M), and 2*M^2 is below the scalar modulus.
	// This makes the low equation exact as an integer. The other
	// congruence gives divisibility by the scalar modulus r. Since
	// |S-R-p*quotient| < 2^(m+1)*p < r*M, CRT forces equality.
	low := foldedProductSum(api, terms, shape.lowPowers, shape.lowRadix)
	remainder := combineLimbs(api, target[:shape.lowColumns])
	api.AssertIsEqual(api.Sub(low, remainder, api.Mul(shape.lowPrime, quotient)), api.Mul(shape.lowRadix, carry))
	return *target
}

func foldedProductSum(api frontend.API, terms []weightedProduct,
	powers [2*limbCount - 1]*big.Int, lowRadix *big.Int) frontend.Variable {
	// A fixed multiplier changes the radix weights, but terms with the
	// same left operand can still share a right linear form per digit.
	type productRows struct{ left, right Limbs }
	var groups []productRows
	for _, term := range terms {
		termPowers := powers
		if term.multiplier != nil {
			termPowers = term.multiplier.powers
			if lowRadix != nil {
				for i, power := range termPowers {
					termPowers[i] = new(big.Int).Mod(power, lowRadix)
				}
			}
		}
		index := len(groups)
		for i, group := range groups {
			if reflect.DeepEqual(group.left, term.left) {
				index = i
				break
			}
		}
		if index == len(groups) {
			groups = append(groups, productRows{left: term.left, right: zero})
		}
		group := &groups[index]
		for i := range term.left {
			var right frontend.Variable = 0
			for j, digit := range term.right {
				right = api.Add(right, api.Mul(termPowers[i+j], digit))
			}
			group.right[i] = api.Add(group.right[i], api.Mul(term.weight, right))
		}
	}
	var sum frontend.Variable = 0
	for _, group := range groups {
		for i, left := range group.left {
			sum = api.Add(sum, api.Mul(left, group.right[i]))
		}
	}
	return sum
}

func foldedProductSumWitness(_ *big.Int, in, out []*big.Int) error {
	hasRemainder := len(out) == limbCount+2
	if len(in) <= 2 || (len(out) != 2 && !hasRemainder) {
		return errors.New("unexpected folded product sum hint shape")
	}
	hasMultipliers := in[1].Int64() == 2
	termWidth := 1 + 2*limbCount
	if hasMultipliers {
		termWidth += limbCount
	}
	terms := in[2:]
	wideStart := in[0].Int64()
	if len(terms)%termWidth != 0 || wideStart < 0 || wideStart > int64(len(terms)/termWidth) {
		return errors.New("invalid folded product partition")
	}
	var weights productSumWeights
	for i := 0; i < len(terms); i += termWidth {
		weights.add(terms[i].Int64()-maxProductSumWeight, int64(i/termWidth) >= wideStart)
	}
	shape := newFoldedProductShape(weights)
	var sum, low, product, weight big.Int
	for i := 0; i < len(terms); i += termWidth {
		power, lowPower := foldedRadixPowers, shape.lowPowers
		if hasMultipliers {
			coefficient := fromWords(terms[i+1+2*limbCount : i+termWidth])
			if coefficient.Cmp(big.NewInt(1)) != 0 {
				power = foldRadixPowers(coefficient)
				for j, value := range power {
					lowPower[j] = new(big.Int).Mod(value, shape.lowRadix)
				}
			}
		}
		var columns [2*limbCount - 1]big.Int
		weight.SetInt64(terms[i].Int64() - maxProductSumWeight)
		for left := range limbCount {
			for right := range limbCount {
				product.Mul(terms[i+1+left], terms[i+1+limbCount+right]).Mul(&product, &weight)
				columns[left+right].Add(&columns[left+right], &product)
			}
		}
		for j := range columns {
			sum.Add(&sum, product.Mul(&columns[j], power[j]))
			low.Add(&low, product.Mul(&columns[j], lowPower[j]))
		}
	}

	var quotient, remainder, carry big.Int
	quotient.DivMod(&sum, fp.Modulus(), &remainder)
	if hasRemainder {
		for i := range limbCount {
			out[i].SetUint64(limbAt(&remainder, i))
		}
		out = out[limbCount:]
	}
	// Keep the same whole low columns as the circuit.
	remainder.Mod(&remainder, product.Lsh(big.NewInt(1), uint(shape.lowColumns*limbBits)))
	low.Sub(&low, &remainder).Sub(&low, product.Mul(shape.lowPrime, &quotient))
	carry.Div(&low, shape.lowRadix)
	out[0].Add(&quotient, shape.quotientBias)
	out[1].Add(&carry, shape.lowRadix)
	return nil
}
