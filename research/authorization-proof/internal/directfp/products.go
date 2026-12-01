package directfp

import (
	"errors"
	"math/big"
	"math/bits"
	"reflect"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

type weightedProduct struct {
	left, right Limbs
	weight      int64
	multiplier  *foldedMultiplier
}

const maxProductSumWeight = 256

func init() { solver.RegisterHint(productSumWitness) }

// Integers in [0, 2^254) need not be canonical. This is an upper
// bound for floor(x*y/p) throughout that interval.
var boundedProductQuotient = func() *big.Int {
	p, one := fp.Modulus(), big.NewInt(1)
	maximum := new(big.Int).Lsh(one, fp.Bits)
	maximum.Sub(maximum, one).Mul(maximum, maximum)
	maximum.Add(maximum, p).Sub(maximum, one)
	return maximum.Quo(maximum, p)
}()

type productSumWeights struct {
	positive, negative, widePositive, wideNegative int64
}

func (w *productSumWeights) add(weight int64, wide bool) {
	if weight < 0 {
		w.negative -= weight
		if wide {
			w.wideNegative -= weight
		}
		return
	}
	w.positive += weight
	if wide {
		w.widePositive += weight
	}
}

type productSumCarry struct {
	columns int
	bits    int
	lower   int64
}

type productSumShape struct {
	bias          *big.Int
	quotientBits  int
	quotientLimbs int
	carries       []productSumCarry
}

func productSumQuotientBound(weight, wide int64, bounded bool) *big.Int {
	limit := fp.Modulus()
	if bounded {
		limit = boundedProductQuotient
	}
	bound := new(big.Int).Mul(limit, big.NewInt(weight-wide))
	return bound.Add(bound, new(big.Int).Mul(millerWideProductQuotient, big.NewInt(wide)))
}

func newProductSumShape(w productSumWeights, bounded, widerField bool) productSumShape {
	if w.positive+w.negative < 1 || w.positive+w.negative > maxProductSumWeight ||
		w.widePositive < 0 || w.widePositive > w.positive || w.wideNegative < 0 || w.wideNegative > w.negative {
		panic("invalid base-field product sum weights")
	}
	negative := productSumQuotientBound(w.negative, w.wideNegative, bounded)
	positive := productSumQuotientBound(w.positive, w.widePositive, bounded)
	quotientBits := positive.Add(positive, negative).BitLen()
	shape := productSumShape{
		bias:          negative.Mul(negative, fp.Modulus()),
		quotientBits:  quotientBits,
		quotientLimbs: (quotientBits + limbBits - 1) / limbBits,
	}
	// The scalar congruence needs 266 low bits for ordinary sums and
	// 280 for wide terms on BN254. On BW6-761, 154 low bits suffice.
	blocks := []int{carryBlockColumns, limbCount - carryBlockColumns}
	if w.widePositive+w.wideNegative > 0 {
		blocks = []int{millerWideBlockColumns, millerWideTailColumns}
	}
	if widerField {
		blocks = []int{millerWideBlockColumns}
	}
	p := fp.Modulus()
	var start int
	var lower, upper int64
	for _, count := range blocks {
		for j := start; j < start+count; j++ {
			low, high := shape.columnBounds(p, w, j)
			// A signed shift is floor division. Applying it once per
			// column bounds the quotient of the entire block.
			lower = (low + lower) >> limbBits
			upper = (high + upper) >> limbBits
		}
		width := max(1, bits.Len64(uint64(upper-lower)))
		shape.carries = append(shape.carries, productSumCarry{columns: count, bits: width, lower: lower})
		upper = lower + 1<<width - 1
		start += count
	}
	return shape
}

func (s productSumShape) columnBounds(p *big.Int, w productSumWeights, column int) (lower, upper int64) {
	var bounded, wide, quotient int64
	// At most 19 terms of 14 by 36 bits, with total weight at most
	// 256. The column bounds and all admitted carries fit int64.
	for i := max(0, column-limbCount+1); i < min(limbCount, column+1); i++ {
		j := column - i
		bounded += boundedLimbMax[i] * boundedLimbMax[j]
		wide += boundedLimbMax[i] * millerWideLimbMax[j]
	}
	for i := max(0, column-limbCount+1); i < min(s.quotientLimbs, column+1); i++ {
		maximum := int64(1<<min(limbBits, s.quotientBits-i*limbBits) - 1)
		quotient += maximum * int64(limbAt(p, column-i))
	}
	digit := int64(limbAt(s.bias, column))
	var remainder int64
	if column < limbCount {
		remainder = boundedLimbMax[column]
	}
	lower = digit - remainder - quotient - (w.negative-w.wideNegative)*bounded - w.wideNegative*wide
	upper = digit + (w.positive-w.widePositive)*bounded + w.widePositive*wide
	return lower, upper
}

func (f field) productSum(terms []weightedProduct) Limbs {
	return f.reduceProductSum(terms, nil, false)
}

// assertProductSum binds both congruences to the caller's canonical output.
func (f field) assertProductSum(terms []weightedProduct, result Limbs) {
	f.reduceProductSum(terms, &result, false)
}

// A bounded internal value represents a residue using at most 254 bits.
// A linked output supplied by the caller uses a canonical representation.
func (f field) reduceProductSum(terms []weightedProduct, target *Limbs, bounded bool) Limbs {
	return f.reducePartitionedProductSum(terms, len(terms), target, bounded)
}

// Terms starting at wideStart can use the unreduced fixed Miller
// coefficients on the right. A reduction without a remainder binds zero.
func (f field) reduceMillerWideProductSum(terms []weightedProduct, wideStart int, hasRemainder bool) Limbs {
	var target *Limbs
	if !hasRemainder {
		target = &zero
	}
	return f.reducePartitionedProductSum(terms, wideStart, target, true)
}

func (f field) reducePartitionedProductSum(terms []weightedProduct, wideStart int, target *Limbs, bounded bool) Limbs {
	mode := 0
	if bounded {
		mode = 1
	}
	termWidth := 1 + 2*limbCount
	for _, term := range terms {
		if term.multiplier != nil {
			mode = 2
			termWidth += limbCount
			break
		}
	}
	var weights productSumWeights
	inputs := make([]frontend.Variable, 0, 2+len(terms)*termWidth)
	inputs = append(inputs, wideStart, mode)
	for i, term := range terms {
		weights.add(term.weight, i >= wideStart)
		inputs = append(inputs, term.weight+maxProductSumWeight)
		inputs = append(inputs, term.left[:]...)
		inputs = append(inputs, term.right[:]...)
		if mode == 2 {
			coefficient := singleLimb(1)
			if term.multiplier != nil {
				coefficient = term.multiplier.digits
			}
			inputs = append(inputs, coefficient[:]...)
		}
	}

	api := f.api
	if !widerScalarField(api.Compiler().Field()) {
		return f.reduceFoldedProductSum(terms, inputs, weights, target, bounded)
	}
	if mode == 2 {
		panic("folded fixed coefficients require the BN254 scalar field")
	}
	shape := newProductSumShape(weights, bounded, true)
	n := shape.quotientLimbs
	hintSize := n + len(shape.carries)
	if target == nil {
		w := f.hint(productSumWitness, limbCount+hintSize, inputs...)
		result := Limbs(w[:limbCount])
		if bounded {
			rangeLimbs(api, result)
		} else {
			assertCanonical(api, result)
		}
		checkProductSum(api, terms, result, w[limbCount:limbCount+n], w[limbCount+n:], shape)
		return result
	}
	if target != &zero {
		assertCanonical(api, *target)
	}
	w := f.hint(productSumWitness, hintSize, inputs...)
	checkProductSum(api, terms, *target, w[:n], w[n:], shape)
	return *target
}

func checkProductSum(api frontend.API, terms []weightedProduct, result Limbs, quotient, carries []frontend.Variable, shape productSumShape) {
	for i, limb := range quotient {
		api.ToBinary(limb, min(limbBits, shape.quotientBits-i*limbBits))
	}
	p := fp.Modulus()
	terms = groupProductTerms(api, terms)
	var sum frontend.Variable = shape.bias
	for _, term := range terms {
		product := api.Mul(combineLimbs(api, term.left[:]), combineLimbs(api, term.right[:]))
		sum = api.Add(sum, api.Mul(term.weight, product))
	}
	api.AssertIsEqual(sum, api.Add(api.Mul(p, combineLimbs(api, quotient)), combineLimbs(api, result[:])))

	modulus := ValueOfFp(p)
	var carry frontend.Variable = 0
	start := 0
	for i, shifted := range carries {
		bound := shape.carries[i]
		count := bound.columns
		var buffer [carryBlockColumns]frontend.Variable
		words := buffer[:count]
		for j := range words {
			column := start + j
			words[j] = limbAt(shape.bias, column)
			if column < limbCount {
				words[j] = api.Sub(words[j], result[column])
			}
		}
		low := api.Add(carry, combineLimbs(api, words))
		for _, term := range terms {
			product := productBlock(api, term.left[:], term.right[:], start, count)
			low = api.Add(low, api.Mul(term.weight, product))
		}
		low = api.Sub(low, productBlock(api, quotient, modulus[:], start, count))
		api.ToBinary(shifted, bound.bits)
		carry = api.Add(shifted, bound.lower)
		radix := new(big.Int).Lsh(big.NewInt(1), uint(count*limbBits))
		api.AssertIsEqual(low, api.Mul(radix, carry))
		start += count
	}
}

// Group products with an identical left input into one product
// of that input and a linear form. The hint and integer bounds use the
// original terms, including their individual signs.
func groupProductTerms(api frontend.API, terms []weightedProduct) []weightedProduct {
	grouped := make([]weightedProduct, 0, len(terms))
nextTerm:
	for _, term := range terms {
		for i := range grouped {
			group := &grouped[i]
			if group.multiplier != term.multiplier || !reflect.DeepEqual(group.left, term.left) {
				continue
			}
			for j := range group.right {
				group.right[j] = api.Add(api.Mul(group.weight, group.right[j]), api.Mul(term.weight, term.right[j]))
			}
			group.weight = 1
			continue nextTerm
		}
		grouped = append(grouped, term)
	}
	return grouped
}

func limbAt(value *big.Int, index int) uint64 {
	return new(big.Int).Rsh(value, uint(limbBits*index)).Uint64() & (1<<limbBits - 1)
}

func productSumWitness(fieldModulus *big.Int, in, out []*big.Int) error {
	const termWidth = 1 + 2*limbCount
	if len(in) <= 2 || (len(in)-2)%termWidth != 0 {
		return errors.New("unexpected base-field product sum hint shape")
	}
	wideStart, mode, terms := in[0].Int64(), in[1].Int64(), in[2:]
	if wideStart < 0 || wideStart > int64(len(terms)/termWidth) || (mode != 0 && mode != 1) {
		return errors.New("invalid base-field product sum bounds")
	}
	var weights productSumWeights
	for i := 0; i < len(terms); i += termWidth {
		weights.add(terms[i].Int64()-maxProductSumWeight, int64(i/termWidth) >= wideStart)
	}
	shape := newProductSumShape(weights, mode == 1, widerScalarField(fieldModulus))
	size := shape.quotientLimbs + len(shape.carries)
	hasRemainder := len(out) == size+limbCount
	if len(out) != size && !hasRemainder {
		return errors.New("unexpected base-field product sum output count")
	}
	sum := new(big.Int).Set(shape.bias)
	var term, weight big.Int
	for i := 0; i < len(terms); i += termWidth {
		weight.SetInt64(terms[i].Int64() - maxProductSumWeight)
		term.Mul(fromWords(terms[i+1:i+1+limbCount]), fromWords(terms[i+1+limbCount:i+termWidth]))
		sum.Add(sum, term.Mul(&term, &weight))
	}
	p := fp.Modulus()
	var quotient, remainder big.Int
	quotient.QuoRem(sum, p, &remainder)
	if hasRemainder {
		for i := range limbCount {
			out[i].SetUint64(limbAt(&remainder, i))
		}
		out = out[limbCount:]
	}
	for i := range shape.quotientLimbs {
		out[i].SetUint64(limbAt(&quotient, i))
	}
	var carry, digit big.Int
	var start int
	for block, bound := range shape.carries {
		for j := range bound.columns {
			column := start + j
			digit.SetInt64(int64(limbAt(shape.bias, column)) - int64(limbAt(&remainder, column)))
			for i := max(0, column-limbCount+1); i <= min(column, limbCount-1); i++ {
				right := column - i
				for k := 0; k < len(terms); k += termWidth {
					weight.SetInt64(terms[k].Int64() - maxProductSumWeight)
					term.Mul(terms[k+1+i], terms[k+1+limbCount+right])
					digit.Add(&digit, term.Mul(&term, &weight))
				}
			}
			for i := max(0, column-limbCount+1); i <= min(column, shape.quotientLimbs-1); i++ {
				weight.SetUint64(limbAt(p, column-i))
				digit.Sub(&digit, term.Mul(out[i], &weight))
			}
			digit.Lsh(&digit, uint(j*limbBits))
			carry.Add(&carry, &digit)
		}
		carry.Rsh(&carry, uint(bound.columns*limbBits))
		out[shape.quotientLimbs+block].Sub(&carry, weight.SetInt64(bound.lower))
		start += bound.columns
	}
	return nil
}
