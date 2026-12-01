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
	millerWideBlockColumns = (154 + limbBits - 1) / limbBits
	millerWideBlocks       = 2
	millerWideValueBits    = 267
	millerWideLimbBits     = 39
)

var millerWideProductQuotient = func() *big.Int {
	one, p := big.NewInt(1), fp.Modulus()
	left := new(big.Int).Sub(new(big.Int).Lsh(one, fp.Bits), one)
	right := new(big.Int).Sub(new(big.Int).Lsh(one, millerWideValueBits), one)
	bound := new(big.Int).Mul(left, right)
	bound.Add(bound, p).Sub(bound, one)
	return bound.Quo(bound, p)
}()

type millerWideShape struct {
	bias          *big.Int
	quotientBits  int
	quotientLimbs int
	carryBits     int
}

func newMillerWideShape(weight, wideWeight int64) millerWideShape {
	if weight < 1 || weight > 256 || wideWeight < 0 || wideWeight > weight {
		panic("invalid wide Miller coefficient weights")
	}
	normal := weight - wideWeight
	bound := new(big.Int).Mul(millerWideProductQuotient, big.NewInt(wideWeight))
	bound.Add(bound, new(big.Int).Mul(boundedProductQuotient, big.NewInt(normal)))
	quotientBits := bound.BitLen() + 1
	// Each convolution column has at most limbCount products. The
	// following bound on its carry includes the modulus contribution
	// and the separate bias and remainder digits.
	carryBound := uint64(limbCount)*((uint64(wideWeight)<<millerWideLimbBits)+(uint64(normal+1)<<limbBits)) + 2
	return millerWideShape{
		bias:          new(big.Int).Lsh(fp.Modulus(), uint(quotientBits-1)),
		quotientBits:  quotientBits,
		quotientLimbs: (quotientBits + limbBits - 1) / limbBits,
		carryBits:     bits.Len64(carryBound) + 1,
	}
}

func millerProductWeight(terms []weightedProduct) (weight int64) {
	for _, term := range terms {
		weight += absMillerWeight(term.weight)
	}
	return weight
}

func absMillerWeight(weight int64) int64 {
	if weight < 0 {
		return -weight
	}
	return weight
}

func init() { solver.RegisterHint(millerWideProductWitness) }

// assertMillerWideProductSum takes normal bounded left operands and
// right operands that can include an unreduced fixed Miller coefficient.
// A wide coefficient is below 2^267 and each of its limbs is below
// 2^39. The absolute coefficient weight is at most 256, so
// the product sum has magnitude below 2^529. Both congruences imply
// exact equality to p times the biased quotient.
func (f field) assertMillerWideProductSum(terms []weightedProduct) {
	f.reduceMillerWideProductSum(terms, millerProductWeight(terms), false)
}

// reduceMillerWideProductSum checks a mix of bounded products and
// products with a wide right operand. The caller supplies the absolute
// coefficient weight of the wide terms from the fixed tower equation.
// Without a remainder, the reduction checks equality to zero.
func (f field) reduceMillerWideProductSum(terms []weightedProduct, wideWeight int64, hasRemainder bool) Limbs {
	shape := newMillerWideShape(millerProductWeight(terms), wideWeight)
	_, inputs := productSumInputs(terms, true)
	hintSize := shape.quotientLimbs + millerWideBlocks
	if hasRemainder {
		hintSize += limbCount
	}
	w := f.hint(millerWideProductWitness, hintSize, append([]frontend.Variable{wideWeight}, inputs...)...)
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
	offset := new(big.Int).Lsh(big.NewInt(1), uint(shape.carryBits-1))
	radix := new(big.Int).Lsh(big.NewInt(1), millerWideBlockColumns*limbBits)
	var carry frontend.Variable = 0
	for i, shifted := range carries {
		start := i * millerWideBlockColumns
		var words [millerWideBlockColumns]frontend.Variable
		for j := range words {
			column := start + j
			words[j] = limbAt(shape.bias, column)
			if column < limbCount {
				words[j] = f.api.Sub(words[j], result[column])
			}
		}
		low := f.api.Add(carry, combineLimbs(f.api, words[:]))
		for _, term := range terms {
			product := productBlock(f.api, term.left[:], term.right[:], start, millerWideBlockColumns)
			low = f.api.Add(low, f.api.Mul(term.weight, product))
		}
		low = f.api.Sub(low, productBlock(f.api, quotient, modulus[:], start, millerWideBlockColumns))
		f.api.ToBinary(shifted, shape.carryBits)
		carry = f.api.Sub(shifted, offset)
		f.api.AssertIsEqual(low, f.api.Mul(radix, carry))
	}
	return result
}

func millerWideProductWitness(_ *big.Int, in, out []*big.Int) error {
	const termWidth = 1 + 2*limbCount
	if len(in) <= 1 || (len(in)-1)%termWidth != 0 {
		return errors.New("unexpected wide Miller reduction hint shape")
	}
	wideWeight, terms := in[0].Int64(), in[1:]
	var totalWeight int64
	for i := 0; i < len(terms); i += termWidth {
		totalWeight += absMillerWeight(terms[i].Int64() - 128)
	}
	shape := newMillerWideShape(totalWeight, wideWeight)
	size := shape.quotientLimbs + millerWideBlocks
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
	offset := new(big.Int).Lsh(big.NewInt(1), uint(shape.carryBits-1))
	for column := range millerWideBlocks * millerWideBlockColumns {
		digit.SetInt64(int64(limbAt(shape.bias, column)) - int64(limbAt(&remainder, column)))
		for i := max(0, column-limbCount+1); i <= min(column, limbCount-1); i++ {
			j := column - i
			for k := 0; k < len(terms); k += termWidth {
				weight.SetInt64(terms[k].Int64() - 128)
				term.Mul(terms[k+1+i], terms[k+1+limbCount+j])
				digit.Add(&digit, term.Mul(&term, &weight))
			}
		}
		for i := max(0, column-limbCount+1); i <= min(column, shape.quotientLimbs-1); i++ {
			weight.SetUint64(limbAt(p, column-i))
			digit.Sub(&digit, term.Mul(out[i], &weight))
		}
		width := column%millerWideBlockColumns + 1
		digit.Lsh(&digit, uint((width-1)*limbBits))
		carry.Add(&carry, &digit)
		if width == millerWideBlockColumns {
			carry.Rsh(&carry, uint(width*limbBits))
			out[shape.quotientLimbs+column/millerWideBlockColumns].Add(&carry, offset)
		}
	}
	return nil
}
