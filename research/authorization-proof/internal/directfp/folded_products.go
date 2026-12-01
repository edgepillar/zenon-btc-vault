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

const foldedColumns = 2*limbCount - 1

// Centered representatives preserve the monomials modulo the base field.
func foldRadixPowers(coefficient *big.Int) (powers [foldedColumns]*big.Int) {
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

func centeredResidue(value, modulus *big.Int) *big.Int {
	result := new(big.Int).Mod(value, modulus)
	if doubled := new(big.Int).Lsh(result, 1); doubled.Cmp(modulus) >= 0 {
		result.Sub(result, modulus)
	}
	return result
}

// Column bounds for a regular or unit left operand and a regular, wide
// or unit right operand. A literal is absorbed into a radix coefficient
// before using the unit operand.
var foldedColumnBounds = func() (bounds [2][3][foldedColumns]int64) {
	unit := [limbCount]int64{1}
	for i, left := range [2][limbCount]int64{boundedLimbMax, unit} {
		for j, right := range [3][limbCount]int64{boundedLimbMax, millerWideLimbMax, unit} {
			for k, a := range left {
				for l, b := range right {
					bounds[i][j][k+l] += a * b
				}
			}
		}
	}
	return bounds
}()

type foldedTerm struct {
	left, right Limbs
	coefficient *big.Int
	bounds      *[foldedColumns]int64
	high, low   [foldedColumns]*big.Int
}

func literalLimbs(api frontend.API, digits Limbs) (*big.Int, bool) {
	value := new(big.Int)
	for i := len(digits) - 1; i >= 0; i-- {
		digit, ok := api.Compiler().ConstantValue(digits[i])
		if !ok {
			return nil, false
		}
		value.Lsh(value, limbBits).Add(value, digit)
	}
	return value, true
}

func prepareFoldedTerms(api frontend.API, terms []weightedProduct, wideStart int) []foldedTerm {
	p := fp.Modulus()
	one := singleLimb(1)
	folded := make([]foldedTerm, 0, len(terms))
	for i, term := range terms {
		coefficient := big.NewInt(term.weight)
		if term.multiplier != nil {
			coefficient.Mul(coefficient, term.multiplier)
		}
		left, right := term.left, term.right
		leftKind, rightKind := 0, 0
		if i >= wideStart {
			rightKind = 1
		}
		if value, ok := literalLimbs(api, left); ok {
			coefficient.Mul(coefficient, value)
			left, leftKind = one, 1
		}
		if value, ok := literalLimbs(api, right); ok {
			coefficient.Mul(coefficient, value)
			right, rightKind = one, 2
		}
		coefficient.Mod(coefficient, p)
		if coefficient.Sign() == 0 {
			continue
		}
		bounds := &foldedColumnBounds[leftKind][rightKind]
		index := len(folded)
		for j, previous := range folded {
			if previous.bounds == bounds && reflect.DeepEqual(previous.left, left) && reflect.DeepEqual(previous.right, right) {
				index = j
				break
			}
		}
		if index == len(folded) {
			folded = append(folded, foldedTerm{left: left, right: right, coefficient: coefficient, bounds: bounds})
		} else {
			combined := folded[index].coefficient
			combined.Add(combined, coefficient).Mod(combined, p)
		}
	}
	result := folded[:0]
	for _, term := range folded {
		if term.coefficient.Sign() != 0 {
			term.high = foldRadixPowers(term.coefficient)
			result = append(result, term)
		}
	}
	return result
}

type foldedProductShape struct {
	quotientBits, carryBits int
	quotientBias, carryBias *big.Int
	lowRadix, lowPrime      *big.Int
	lowBits, lowColumns     int
}

func foldedSumInterval(terms []foldedTerm, low bool) (lower, upper *big.Int) {
	lower, upper = new(big.Int), new(big.Int)
	var digit, contribution big.Int
	for _, term := range terms {
		powers := term.high
		if low {
			powers = term.low
		}
		for i, value := range powers {
			contribution.Mul(value, digit.SetInt64(term.bounds[i]))
			if contribution.Sign() < 0 {
				lower.Add(lower, &contribution)
			} else {
				upper.Add(upper, &contribution)
			}
		}
	}
	return lower, upper
}

// Choose both witness intervals from the signed sums that the circuit
// evaluates. Include every quotient and carry admitted by the bit widths.
func newFoldedProductShape(terms []foldedTerm, remainderMax, scalar *big.Int) foldedProductShape {
	one, p := big.NewInt(1), fp.Modulus()
	lower, upper := foldedSumInterval(terms, false)
	lower.Sub(lower, remainderMax)
	qLower := new(big.Int).Div(lower, p)
	qUpper := new(big.Int).Div(upper, p)
	qBits := max(1, new(big.Int).Sub(qUpper, qLower).BitLen())
	qUpper.Lsh(one, uint(qBits)).Sub(qUpper, one).Add(qUpper, qLower)

	discrepancyLow := new(big.Int).Sub(lower, new(big.Int).Mul(p, qUpper))
	discrepancyHigh := new(big.Int).Sub(upper, new(big.Int).Mul(p, qLower))
	bound := new(big.Int).Abs(discrepancyLow)
	if discrepancyHigh.Cmp(bound) > 0 {
		bound.Set(discrepancyHigh)
	}
	lowBits := max(1, bound.Div(bound, scalar).BitLen())
	if lowBits > fp.Bits || new(big.Int).Lsh(one, uint(qBits)).Cmp(scalar) >= 0 {
		panic("the folded quotient interval exceeds the field bounds")
	}
	lowRadix := new(big.Int).Lsh(one, uint(lowBits))
	lowPrime := centeredResidue(p, lowRadix)
	for i := range terms {
		for j, power := range terms[i].high {
			terms[i].low[j] = centeredResidue(power, lowRadix)
		}
	}
	lowColumns := (lowBits + limbBits - 1) / limbBits
	lowRemainderMax := new(big.Int).Lsh(one, uint(lowColumns*limbBits))
	lowRemainderMax.Sub(lowRemainderMax, one)
	if remainderMax.Cmp(lowRemainderMax) < 0 {
		lowRemainderMax.Set(remainderMax)
	}
	lowLower, lowUpper := foldedSumInterval(terms, true)
	qProductLow := new(big.Int).Mul(qLower, lowPrime)
	qProductHigh := new(big.Int).Mul(qUpper, lowPrime)
	if lowPrime.Sign() < 0 {
		qProductLow, qProductHigh = qProductHigh, qProductLow
	}
	lowLower.Sub(lowLower, lowRemainderMax).Sub(lowLower, qProductHigh)
	lowUpper.Sub(lowUpper, qProductLow)
	carryLower := new(big.Int).Div(lowLower, lowRadix)
	carryUpper := new(big.Int).Div(lowUpper, lowRadix)
	carryBits := max(1, new(big.Int).Sub(carryUpper, carryLower).BitLen())
	carryUpper.Lsh(one, uint(carryBits)).Sub(carryUpper, one).Add(carryUpper, carryLower)
	deviationLow := new(big.Int).Mul(carryUpper, lowRadix)
	deviationLow.Sub(deviationLow, lowLower)
	deviationHigh := new(big.Int).Mul(carryLower, lowRadix)
	deviationHigh.Sub(lowUpper, deviationHigh)
	if deviationLow.Cmp(scalar) >= 0 || deviationHigh.Cmp(scalar) >= 0 ||
		new(big.Int).Lsh(one, uint(carryBits)).Cmp(scalar) >= 0 {
		panic("the folded low equation exceeds the scalar field")
	}
	return foldedProductShape{
		quotientBits: qBits,
		carryBits:    carryBits,
		quotientBias: new(big.Int).Neg(qLower),
		carryBias:    new(big.Int).Neg(carryLower),
		lowRadix:     lowRadix,
		lowPrime:     lowPrime,
		lowBits:      lowBits,
		lowColumns:   lowColumns,
	}
}

// reduceFoldedProductSum checks a sum over Fp in the BN254 scalar field.
func (f field) reduceFoldedProductSum(products []weightedProduct, wideStart int, target *Limbs, bounded bool) Limbs {
	api := f.api
	if wideStart < 0 || wideStart > len(products) {
		panic("invalid folded product partition")
	}
	terms := prepareFoldedTerms(api, products, wideStart)
	if len(terms) == 0 {
		if target != nil {
			for _, digit := range target {
				api.AssertIsEqual(digit, 0)
			}
		}
		return zero
	}
	remainderMax := new(big.Int)
	if target != &zero {
		remainderMax.Sub(fp.Modulus(), big.NewInt(1))
		if target == nil && bounded {
			remainderMax.Lsh(big.NewInt(1), fp.Bits).Sub(remainderMax, big.NewInt(1))
		}
	}
	shape := newFoldedProductShape(terms, remainderMax, api.Compiler().Field())
	inputs := make([]frontend.Variable, 0, 3+len(terms)*3*limbCount)
	inputs = append(inputs, shape.quotientBias, shape.carryBias, shape.lowBits)
	for _, term := range terms {
		coefficient := ValueOfFp(term.coefficient)
		inputs = append(inputs, coefficient[:]...)
		inputs = append(inputs, term.left[:]...)
		inputs = append(inputs, term.right[:]...)
	}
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
	carry := api.Sub(witness[1], shape.carryBias)
	sum := foldedProductSum(api, terms, false)
	api.AssertIsEqual(sum, api.Add(combineLimbs(api, target[:]), api.Mul(fp.Modulus(), quotient)))

	// The low equality is exact over the integers by the selected
	// interval. Together with scalar divisibility, CRT forces equality
	// since the product of the two moduli exceeds the discrepancy bound.
	low := foldedProductSum(api, terms, true)
	remainder := combineLimbs(api, target[:shape.lowColumns])
	api.AssertIsEqual(api.Sub(low, remainder, api.Mul(shape.lowPrime, quotient)), api.Mul(shape.lowRadix, carry))
	return *target
}

func foldedProductSum(api frontend.API, terms []foldedTerm, low bool) frontend.Variable {
	// Terms with the same left operand share a right linear form per digit.
	type productRows struct{ left, right Limbs }
	var groups []productRows
	for _, term := range terms {
		powers := term.high
		if low {
			powers = term.low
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
			for j, digit := range term.right {
				group.right[i] = api.Add(group.right[i], api.Mul(powers[i+j], digit))
			}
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
	const termWidth = 3 * limbCount
	hasRemainder := len(out) == limbCount+2
	if len(in) <= 3 || (len(in)-3)%termWidth != 0 || (len(out) != 2 && !hasRemainder) {
		return errors.New("unexpected folded product sum hint shape")
	}
	lowBits := in[2].Int64()
	if lowBits < 1 || lowBits > fp.Bits {
		return errors.New("invalid folded low modulus")
	}
	p := fp.Modulus()
	lowRadix := new(big.Int).Lsh(big.NewInt(1), uint(lowBits))
	terms := in[3:]
	var sum, low, product big.Int
	for i := 0; i < len(terms); i += termWidth {
		powers := foldRadixPowers(fromWords(terms[i : i+limbCount]))
		var columns [foldedColumns]big.Int
		for left := range limbCount {
			for right := range limbCount {
				product.Mul(terms[i+limbCount+left], terms[i+2*limbCount+right])
				columns[left+right].Add(&columns[left+right], &product)
			}
		}
		for j := range columns {
			sum.Add(&sum, product.Mul(&columns[j], powers[j]))
			low.Add(&low, product.Mul(&columns[j], centeredResidue(powers[j], lowRadix)))
		}
	}
	var quotient, remainder, carry big.Int
	quotient.DivMod(&sum, p, &remainder)
	if hasRemainder {
		for i := range limbCount {
			out[i].SetUint64(limbAt(&remainder, i))
		}
		out = out[limbCount:]
	}
	lowColumns := (int(lowBits) + limbBits - 1) / limbBits
	remainder.Mod(&remainder, product.Lsh(big.NewInt(1), uint(lowColumns*limbBits)))
	low.Sub(&low, &remainder).Sub(&low, product.Mul(centeredResidue(p, lowRadix), &quotient))
	carry.Div(&low, lowRadix)
	out[0].Add(&quotient, in[0])
	out[1].Add(&carry, in[1])
	return nil
}
