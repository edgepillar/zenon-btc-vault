package directfp

import (
	"errors"
	"math/big"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

const (
	millerWideBlockColumns = 11
	millerWideTailColumns  = 9
	millerWideLowColumns   = millerWideBlockColumns + millerWideTailColumns
)

var boundedLimbMax = func() (maximum [limbCount]int64) {
	for i := range maximum {
		maximum[i] = 1<<min(limbBits, fp.Bits-i*limbBits) - 1
	}
	return maximum
}()

// Fixed coefficients multiply nonnegative shifted-scale columns. Sum the
// exact modulus digits that can occur in each column to bound each limb.
var millerWideLimbMax = func() (maximum [limbCount]int64) {
	const radix = 1 << millerChunkBits
	p := fp.Modulus()
	column := func(index, words int) int64 {
		var sum int64
		if index < millerChunkCount {
			sum = 1<<min(millerChunkBits, fp.Bits-index*millerChunkBits) - 1
		}
		for i := max(0, index-millerChunkCount+1); i < min(words, index+1); i++ {
			sum += (radix - 1) * int64(millerWordAt(p, index-i))
		}
		return sum
	}
	for j, digit := range boundedLimbMax {
		sum := digit
		for k := 0; k < millerShiftWords; k++ {
			low := 2*j + k
			sum += column(low, k) + radix*column(low+1, k)
			if j == 0 && k != 0 {
				sum += 1<<millerShiftCarryBits - 1
			}
		}
		maximum[j] = (radix - 1) * sum
	}
	maximum[0]++ // The constant term may include one.
	return maximum
}()

var millerWideProductQuotient = func() *big.Int {
	one, p := big.NewInt(1), fp.Modulus()
	maximum := new(big.Int).Sub(new(big.Int).Lsh(one, fp.Bits), one)
	difference := new(big.Int).Sub(maximum, p)
	// A shift with k low quotient digits is at most
	// floor((p*(B^k-1) + maximum)/B^k).
	value := new(big.Int).Set(maximum)
	for k := range millerShiftWords {
		shift := new(big.Int).Rsh(difference, uint(k*millerChunkBits))
		value.Add(value, shift.Add(shift, p))
	}
	value.Mul(value, big.NewInt(1<<millerChunkBits-1)).Add(value, one)
	bound := value.Mul(value, maximum)
	bound.Add(bound, p).Sub(bound, one)
	return bound.Quo(bound, p)
}()

type millerWideWeights struct {
	positive, negative, widePositive, wideNegative int64
}

func (w *millerWideWeights) add(weight int64, wide bool) {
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

type millerWideCarry struct {
	columns int
	bits    int
	lower   int64
}

type millerWideShape struct {
	bias          *big.Int
	quotientBits  int
	quotientLimbs int
	carries       []millerWideCarry
}

func millerWideQuotientBound(weight, wide int64) *big.Int {
	bound := new(big.Int).Mul(boundedProductQuotient, big.NewInt(weight-wide))
	return bound.Add(bound, new(big.Int).Mul(millerWideProductQuotient, big.NewInt(wide)))
}

func newMillerWideShape(w millerWideWeights, widerField bool) millerWideShape {
	if w.positive+w.negative < 1 || w.positive+w.negative > 256 ||
		w.widePositive < 0 || w.widePositive > w.positive || w.wideNegative < 0 || w.wideNegative > w.negative {
		panic("invalid wide Miller coefficient weights")
	}
	negative := millerWideQuotientBound(w.negative, w.wideNegative)
	positive := millerWideQuotientBound(w.positive, w.widePositive)
	quotientBits := positive.Add(positive, negative).BitLen()
	shape := millerWideShape{
		bias:          negative.Mul(negative, fp.Modulus()),
		quotientBits:  quotientBits,
		quotientLimbs: (quotientBits + limbBits - 1) / limbBits,
	}
	blocks := []int{millerWideBlockColumns, millerWideTailColumns}
	if widerField {
		blocks = blocks[:1]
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
		shape.carries = append(shape.carries, millerWideCarry{columns: count, bits: width, lower: lower})
		upper = lower + 1<<width - 1
		start += count
	}
	return shape
}

func (s millerWideShape) columnBounds(p *big.Int, w millerWideWeights, column int) (lower, upper int64) {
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

func init() { solver.RegisterHint(millerWideProductWitness) }

// reduceMillerWideProductSum checks an exact product sum. Terms starting
// at wideStart can use unreduced fixed Miller coefficients on the right.
func (f field) reduceMillerWideProductSum(terms []weightedProduct, wideStart int, hasRemainder bool) Limbs {
	var weights millerWideWeights
	for i, term := range terms {
		weights.add(term.weight, i >= wideStart)
	}
	shape := newMillerWideShape(weights, widerScalarField(f.api.Compiler().Field()))
	_, inputs := productSumInputs(terms, true)
	hintSize := shape.quotientLimbs + len(shape.carries)
	if hasRemainder {
		hintSize += limbCount
	}
	w := f.hint(millerWideProductWitness, hintSize, append([]frontend.Variable{wideStart}, inputs...)...)
	result := zero
	if hasRemainder {
		result = Limbs(w[:limbCount])
		rangeLimbs(f.api, result)
		w = w[limbCount:]
	}
	quotient, carries := w[:shape.quotientLimbs], w[shape.quotientLimbs:]
	for i, limb := range quotient {
		f.api.ToBinary(limb, min(limbBits, shape.quotientBits-i*limbBits))
	}
	p := fp.Modulus()
	terms = groupProductTerms(f.api, terms)
	var sum frontend.Variable = shape.bias
	for _, term := range terms {
		product := f.api.Mul(combineLimbs(f.api, term.left[:]), combineLimbs(f.api, term.right[:]))
		sum = f.api.Add(sum, f.api.Mul(term.weight, product))
	}
	f.api.AssertIsEqual(sum, f.api.Add(f.api.Mul(p, combineLimbs(f.api, quotient)), combineLimbs(f.api, result[:])))

	modulus := ValueOfFp(p)
	var carry frontend.Variable = 0
	start := 0
	for i, shifted := range carries {
		bound := shape.carries[i]
		count := bound.columns
		var buffer [millerWideBlockColumns]frontend.Variable
		words := buffer[:count]
		for j := range words {
			column := start + j
			words[j] = limbAt(shape.bias, column)
			if column < limbCount {
				words[j] = f.api.Sub(words[j], result[column])
			}
		}
		low := f.api.Add(carry, combineLimbs(f.api, words))
		for _, term := range terms {
			product := productBlock(f.api, term.left[:], term.right[:], start, count)
			low = f.api.Add(low, f.api.Mul(term.weight, product))
		}
		low = f.api.Sub(low, productBlock(f.api, quotient, modulus[:], start, count))
		f.api.ToBinary(shifted, bound.bits)
		carry = f.api.Add(shifted, bound.lower)
		radix := new(big.Int).Lsh(big.NewInt(1), uint(count*limbBits))
		f.api.AssertIsEqual(low, f.api.Mul(radix, carry))
		start += count
	}
	return result
}

func millerWideProductWitness(fieldModulus *big.Int, in, out []*big.Int) error {
	const termWidth = 1 + 2*limbCount
	if len(in) <= 1 || (len(in)-1)%termWidth != 0 {
		return errors.New("unexpected wide Miller reduction hint shape")
	}
	wideStart, terms := in[0].Int64(), in[1:]
	if wideStart < 0 || wideStart > int64(len(terms)/termWidth) {
		return errors.New("invalid wide Miller operand partition")
	}
	var weights millerWideWeights
	for i := 0; i < len(terms); i += termWidth {
		weights.add(terms[i].Int64()-128, int64(i/termWidth) >= wideStart)
	}
	shape := newMillerWideShape(weights, widerScalarField(fieldModulus))
	size := shape.quotientLimbs + len(shape.carries)
	hasRemainder := len(out) == size+limbCount
	if len(out) != size && !hasRemainder {
		return errors.New("unexpected wide Miller reduction output count")
	}
	sum := new(big.Int).Set(shape.bias)
	var term, weight big.Int
	for i := 0; i < len(terms); i += termWidth {
		weight.SetInt64(terms[i].Int64() - 128)
		term.Mul(fromWords(terms[i+1:i+1+limbCount]), fromWords(terms[i+1+limbCount:i+termWidth]))
		sum.Add(sum, term.Mul(&term, &weight))
	}
	p := fp.Modulus()
	var quotient, remainder big.Int
	if hasRemainder {
		quotient.QuoRem(sum, p, &remainder)
		for i := range limbCount {
			out[i].SetUint64(limbAt(&remainder, i))
		}
		out = out[limbCount:]
	} else {
		quotient.Quo(sum, p)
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
					weight.SetInt64(terms[k].Int64() - 128)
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
