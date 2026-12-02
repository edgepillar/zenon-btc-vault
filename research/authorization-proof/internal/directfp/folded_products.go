package directfp

import (
	"errors"
	"math/big"
	"reflect"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func init() { solver.RegisterHint(foldedProductSumWitness, foldedWordWitness) }

const (
	millerFoldedBits     = 5
	g2FoldedBits         = 4
	millerWindowBits     = 8
	millerSplitLeftBits  = 6
	millerSplitRightBits = 2
	millerNarrowLeftBits = 4
	millerFiveLeftBits   = 5
	millerFiveRightBits  = 1
	// A nonzero upper byte selects a different right digit width.
	millerSplitFormatCode     = millerSplitRightBits<<8 | millerSplitLeftBits
	millerNarrowFormatCode    = millerSplitRightBits<<8 | millerNarrowLeftBits
	millerFiveByOneFormatCode = millerFiveRightBits<<8 | millerFiveLeftBits
)

// Centered representatives preserve the monomials modulo the base field.
func foldRadixPowers(coefficient *big.Int, digitBits, columns int) []*big.Int {
	p := fp.Modulus()
	half := new(big.Int).Rsh(p, 1)
	power := new(big.Int).Mod(coefficient, p)
	powers := make([]*big.Int, columns)
	for i := range powers {
		powers[i] = new(big.Int).Set(power)
		if power.Cmp(half) > 0 {
			powers[i].Sub(powers[i], p)
		}
		power.Lsh(power, uint(digitBits)).Mod(power, p)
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

type foldedDigitFormat struct {
	bits, digits             int
	rightBits, rightDigits   int
	leftStride               int
	code                     int
	leftBounds, rightBounds []int64
	bounds                   [2][3][]int64
}

var (
	regularFoldedFormat  = newFoldedDigitFormat(limbBits, millerWideLimbMax[:])
	millerFoldedFormat   = newFoldedDigitFormat(millerFoldedBits, nil)
	g2FoldedFormat       = newFoldedDigitFormat(g2FoldedBits, nil)
	millerWindowFormat   = newFoldedDigitFormat(millerWindowBits, nil)
	millerSplitFormat    = newSplitFoldedDigitFormat(millerSplitLeftBits, millerSplitRightBits, millerSplitFormatCode, nil)
	millerNarrowFormat    = newSplitFoldedDigitFormat(millerNarrowLeftBits, millerSplitRightBits, millerNarrowFormatCode, nil)
	millerFiveByOneFormat = newSplitFoldedDigitFormat(millerFiveLeftBits, millerFiveRightBits, millerFiveByOneFormatCode, nil)
)

// The left operand is bounded or literal one. The right operand may
// also use the wider fixed-line encoding of the original limb format.
func newFoldedDigitFormat(bits int, wide []int64) foldedDigitFormat {
	return newSplitFoldedDigitFormat(bits, bits, bits, wide)
}

// Right digit widths divide the left digit width in every supported format.
// A coarse left digit can still multiply a whole right linear form in one row.
func newSplitFoldedDigitFormat(leftBits, rightBits, code int, wide []int64) foldedDigitFormat {
	format := foldedDigitFormat{
		bits: leftBits, digits: (fp.Bits + leftBits - 1) / leftBits,
		rightBits: rightBits, rightDigits: (fp.Bits + rightBits - 1) / rightBits,
		leftStride: leftBits / rightBits, code: code,
	}
	format.leftBounds = foldedDigitBounds(leftBits, format.digits)
	format.rightBounds = foldedDigitBounds(rightBits, format.rightDigits)
	unit := []int64{1}
	for i, left := range [2][]int64{format.leftBounds, unit} {
		for j, right := range [3][]int64{format.rightBounds, wide, unit} {
			columns := make([]int64, format.columnCount())
			for k, a := range left {
				for l, b := range right {
					columns[format.columnIndex(k, l)] += a * b
				}
			}
			format.bounds[i][j] = columns
		}
	}
	return format
}

func foldedDigitBounds(bits, count int) []int64 {
	result := make([]int64, count)
	for i := range result {
		result[i] = (1 << min(bits, fp.Bits-i*bits)) - 1
	}
	return result
}

func (f *foldedDigitFormat) columnIndex(left, right int) int { return f.leftStride*left + right }
func (f *foldedDigitFormat) columnCount() int { return f.columnIndex(f.digits-1, f.rightDigits-1) + 1 }

type foldedOperand struct {
	limbs Limbs
	bits  []frontend.Variable
	words map[int][]frontend.Variable
}

type foldedOperandCache struct {
	format       *foldedDigitFormat
	preferNarrow bool
	narrowLimit  int
	values       []foldedOperand
}

func (f field) foldedWords(limbs Limbs, bits, count int) []frontend.Variable {
	if f.compactFold == nil {
		return limbs[:]
	}
	index := len(f.compactFold.values)
	for i, operand := range f.compactFold.values {
		if reflect.DeepEqual(operand.limbs, limbs) {
			index = i
			break
		}
	}
	if index == len(f.compactFold.values) {
		bits := Decompose(f.api, limbs)
		f.compactFold.values = append(f.compactFold.values, foldedOperand{
			limbs: limbs, bits: bits[:], words: make(map[int][]frontend.Variable),
		})
	}
	operand := &f.compactFold.values[index]
	if words := operand.words[bits]; words != nil {
		return words
	}
	words := make([]frontend.Variable, count)
	var expressions []frontend.Variable
	var positions []int
	for i := range words {
		start := i * bits
		end := min(start+bits, len(operand.bits))
		words[i] = f.api.FromBinary(operand.bits[start:end]...)
		if _, constant := f.api.Compiler().ConstantValue(words[i]); !constant && end-start > 1 {
			expressions = append(expressions, words[i])
			positions = append(positions, i)
		}
	}
	if len(expressions) != 0 {
		// Keep one circuit wire per digit when expanding large product
		// rows. The Boolean lowering then substitutes its checked bits.
		aliases := f.hint(foldedWordWitness, len(expressions), expressions...)
		for j, i := range positions {
			f.api.AssertIsEqual(aliases[j], words[i])
			words[i] = aliases[j]
		}
	}
	operand.words[bits] = words
	return words
}

func foldedWordWitness(_ *big.Int, in, out []*big.Int) error {
	if len(in) != len(out) {
		return errors.New("unexpected folded digit alias shape")
	}
	for i, value := range in {
		out[i].Set(value)
	}
	return nil
}

func (f field) rangeFoldedLimbs(limbs Limbs) {
	if f.compactFold == nil {
		rangeLimbs(f.api, limbs)
	} else {
		format := f.compactFold.format
		f.foldedWords(limbs, format.bits, format.digits)
	}
}

type foldedTerm struct {
	left, right []frontend.Variable
	coefficient *big.Int
	bounds      *[]int64
	high, low   []*big.Int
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

func fitsNarrowMillerProducts(api frontend.API, products []weightedProduct, maxOperands int) bool {
	lefts := make([]Limbs, 0, maxOperands)
	for _, product := range products {
		if _, literal := literalLimbs(api, product.left); literal {
			continue
		}
		if _, literal := literalLimbs(api, product.right); literal {
			continue
		}
		found := false
		for _, left := range lefts {
			if reflect.DeepEqual(left, product.left) {
				found = true
				break
			}
		}
		if !found {
			if len(lefts) == maxOperands {
				return false
			}
			lefts = append(lefts, product.left)
		}
	}
	return true
}

func (f field) prepareFoldedTerms(terms []weightedProduct, wideStart int, format *foldedDigitFormat) []foldedTerm {
	api := f.api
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
		bounds := &format.bounds[leftKind][rightKind]
		leftWords := f.foldedWords(left, format.bits, format.digits)
		rightWords := f.foldedWords(right, format.rightBits, format.rightDigits)
		index := len(folded)
		for j, previous := range folded {
			if previous.bounds == bounds && reflect.DeepEqual(previous.left, leftWords) && reflect.DeepEqual(previous.right, rightWords) {
				index = j
				break
			}
		}
		if index == len(folded) {
			folded = append(folded, foldedTerm{left: leftWords, right: rightWords, coefficient: coefficient, bounds: bounds})
		} else {
			combined := folded[index].coefficient
			combined.Add(combined, coefficient).Mod(combined, p)
		}
	}
	result := folded[:0]
	for _, term := range folded {
		if term.coefficient.Sign() != 0 {
			term.high = foldRadixPowers(term.coefficient, format.rightBits, format.columnCount())
			term.low = make([]*big.Int, len(term.high))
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
	lowResidualBits         int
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
			contribution.Mul(value, digit.SetInt64((*term.bounds)[i]))
			if contribution.Sign() < 0 {
				lower.Add(lower, &contribution)
			} else {
				upper.Add(upper, &contribution)
			}
		}
	}
	return lower, upper
}

// Bound rows in groups of four so terms that share a right digit
// cannot independently place that digit at opposite endpoints.
// For a group of left digits, a bilinear form on a box attains
// its extrema at corners. At each left corner the right extrema
// follow from the signs of the combined coefficients.
func (f *foldedDigitFormat) groupedFoldedSumInterval(terms []foldedTerm, low bool) (lower, upper *big.Int) {
	const groupSize = 4
	lower, upper = new(big.Int), new(big.Int)
	var leftWeights [groupSize]big.Int
	var corners, lows, highs [1 << groupSize]big.Int
	var digit big.Int
	for i, term := range terms {
		if term.bounds != &f.bounds[0][0] {
			lo, hi := foldedSumInterval(terms[i:i+1], low)
			lower.Add(lower, lo)
			upper.Add(upper, hi)
			continue
		}
		powers := term.high
		if low {
			powers = term.low
		}
		for start := 0; start < len(f.leftBounds); start += groupSize {
			size := min(groupSize, len(f.leftBounds)-start)
			count := 1 << size
			for corner := 1; corner < count; corner++ {
				lows[corner].SetInt64(0)
				highs[corner].SetInt64(0)
			}
			for right, rightMax := range f.rightBounds {
				for i := 0; i < size; i++ {
					column := f.columnIndex(start+i, right)
					digit.SetInt64(f.leftBounds[start+i] * rightMax)
					leftWeights[i].Mul(powers[column], &digit)
				}
				for i := 0; i < size; i++ {
					for previous := 0; previous < 1<<i; previous++ {
						corner := previous | 1<<i
						value := corners[corner].Add(&corners[previous], &leftWeights[i])
						if value.Sign() < 0 {
							lows[corner].Add(&lows[corner], value)
						} else {
							highs[corner].Add(&highs[corner], value)
						}
					}
				}
			}
			lo, hi := &lows[0], &highs[0]
			for corner := 1; corner < count; corner++ {
				if lows[corner].Cmp(lo) < 0 {
					lo = &lows[corner]
				}
				if highs[corner].Cmp(hi) > 0 {
					hi = &highs[corner]
				}
			}
			lower.Add(lower, lo)
			upper.Add(upper, hi)
		}
	}
	return lower, upper
}

// Choose both witness intervals from the signed sums that the circuit
// evaluates. Include every quotient and carry admitted by the bit widths.
func newFoldedProductShape(terms []foldedTerm, remainderMax, scalar *big.Int, interval func([]foldedTerm, bool) (*big.Int, *big.Int)) foldedProductShape {
	one, p := big.NewInt(1), fp.Modulus()
	lower, upper := interval(terms, false)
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
	lowLower, lowUpper := interval(terms, true)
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
		lowResidualBits: max(deviationLow.BitLen(), deviationHigh.BitLen()),
	}
}

// reduceFoldedProductSum checks a sum over Fp in the BN254 scalar field.
func (f field) reduceFoldedProductSum(products []weightedProduct, wideStart int, target *Limbs, bounded bool) Limbs {
	api := f.api
	if wideStart < 0 || wideStart > len(products) {
		panic("invalid folded product partition")
	}
	format := &regularFoldedFormat
	if f.compactFold != nil {
		if wideStart != len(products) {
			panic("compact folded products require bounded operands")
		}
		format = f.compactFold.format
		if f.compactFold.preferNarrow {
			limit := f.compactFold.narrowLimit
			if limit == 0 {
				// Fifteen operands with 64 digits each fit the
				// registered 1,023-product budget.
				limit = 15
			}
			if fitsNarrowMillerProducts(api, products, limit) {
				format = &millerNarrowFormat
			}
		}
	}
	terms := f.prepareFoldedTerms(products, wideStart, format)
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
	interval := foldedSumInterval
	if f.groupFoldedBounds {
		interval = format.groupedFoldedSumInterval
	}
	shape := newFoldedProductShape(terms, remainderMax, api.Compiler().Field(), interval)
	inputs := make([]frontend.Variable, 0, 4+len(terms)*(limbCount+format.digits+format.rightDigits))
	inputs = append(inputs, shape.quotientBias, shape.carryBias, shape.lowBits, format.code)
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
			f.rangeFoldedLimbs(result)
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
	sum, _ := foldedProductSum(api, terms, format, false)
	api.AssertIsEqual(sum, api.Add(combineLimbs(api, target[:]), api.Mul(fp.Modulus(), quotient)))

	// The low equality is exact over the integers by the selected
	// interval. Together with scalar divisibility, CRT forces equality
	// since the product of the two moduli exceeds the discrepancy bound.
	low, productCount := foldedProductSum(api, terms, format, true)
	remainder := combineLimbs(api, target[:shape.lowColumns])
	left := api.Sub(low, remainder, api.Mul(shape.lowPrime, quotient))
	right := api.Mul(shape.lowRadix, carry)
	if builder, packed := api.(*foldedLowBuilder); packed {
		builder.add(foldedLowRow{api.Sub(left, right), shape.lowResidualBits, productCount})
	} else {
		api.AssertIsEqual(left, right)
	}
	return *target
}

func foldedProductSum(api frontend.API, terms []foldedTerm, format *foldedDigitFormat, low bool) (frontend.Variable, int) {
	// Terms with the same left operand share a right linear form per digit.
	type productRows struct {
		left  []frontend.Variable
		terms []foldedTerm
	}
	var groups []productRows
	for _, term := range terms {
		index := len(groups)
		for i, group := range groups {
			if reflect.DeepEqual(group.left, term.left) {
				index = i
				break
			}
		}
		if index == len(groups) {
			groups = append(groups, productRows{left: term.left})
		}
		groups[index].terms = append(groups[index].terms, term)
	}
	var summands, products []frontend.Variable
	for _, group := range groups {
		for i, left := range group.left {
			if value, constant := api.Compiler().ConstantValue(left); constant && value.Sign() == 0 {
				continue
			}
			summands = summands[:0]
			for _, term := range group.terms {
				powers := term.high
				if low {
					powers = term.low
				}
				for j, digit := range term.right {
					power := powers[format.columnIndex(i, j)]
					if power.Sign() != 0 {
						summands = append(summands, api.Mul(power, digit))
					}
				}
			}
			products = append(products, api.Mul(left, api.Add(0, 0, summands...)))
		}
	}
	return api.Add(0, 0, products...), len(products)
}

func foldedProductSumWitness(_ *big.Int, in, out []*big.Int) error {
	hasRemainder := len(out) == limbCount+2
	if len(in) <= 4 || (len(out) != 2 && !hasRemainder) {
		return errors.New("unexpected folded product sum hint shape")
	}
	lowBits := in[2].Int64()
	if lowBits < 1 || lowBits > fp.Bits {
		return errors.New("invalid folded low modulus")
	}
	code := int(in[3].Int64())
	var format *foldedDigitFormat
	switch code {
	case limbBits:
		format = &regularFoldedFormat
	case millerFoldedBits:
		format = &millerFoldedFormat
	case g2FoldedBits:
		format = &g2FoldedFormat
	case millerWindowBits:
		format = &millerWindowFormat
	case millerSplitFormatCode:
		format = &millerSplitFormat
	case millerNarrowFormatCode:
		format = &millerNarrowFormat
	case millerFiveByOneFormatCode:
		format = &millerFiveByOneFormat
	default:
		return errors.New("invalid folded digit width")
	}
	termWidth := limbCount + format.digits + format.rightDigits
	if (len(in)-4)%termWidth != 0 {
		return errors.New("unexpected folded product sum hint inputs")
	}
	p := fp.Modulus()
	lowRadix := new(big.Int).Lsh(big.NewInt(1), uint(lowBits))
	terms := in[4:]
	var sum, low, product big.Int
	for i := 0; i < len(terms); i += termWidth {
		powers := foldRadixPowers(fromWords(terms[i:i+limbCount]), format.rightBits, format.columnCount())
		columns := make([]big.Int, len(powers))
		for left := range format.digits {
			a := terms[i+limbCount+left]
			if a.Sign() == 0 {
				continue
			}
			for right, b := range terms[i+limbCount+format.digits : i+termWidth] {
				if b.Sign() == 0 {
					continue
				}
				product.Mul(a, b)
				column := &columns[format.columnIndex(left, right)]
				column.Add(column, &product)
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
