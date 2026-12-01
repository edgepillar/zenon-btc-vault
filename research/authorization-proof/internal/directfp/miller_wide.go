package directfp

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

const (
	millerWideQuotientBits  = 299
	millerWideQuotientLimbs = (millerWideQuotientBits + limbBits - 1) / limbBits
	millerWideCarryBits     = 65
	millerWideBlockColumns  = (154 + limbBits - 1) / limbBits
	millerWideBlocks        = 2
)

var millerWideBias = new(big.Int).Lsh(fp.Modulus(), millerWideQuotientBits-1)

func init() { solver.RegisterHint(millerWideQuotientWitness) }

// assertMillerWideProductSum takes normal bounded left operands and
// right operands that can include an unreduced fixed Miller coefficient.
// A wide coefficient is below 2^289 and each of its limbs is below
// 2^(limbBits+35). The absolute coefficient weight is at most 256, so
// the product sum has magnitude below 2^551. Both congruences imply
// exact equality to p times the biased quotient.
func (f field) assertMillerWideProductSum(terms []weightedProduct) {
	_, inputs := productSumInputs(terms, true)
	w := f.hint(millerWideQuotientWitness, millerWideQuotientLimbs+millerWideBlocks, inputs...)
	quotient, carries := w[:millerWideQuotientLimbs], w[millerWideQuotientLimbs:]
	for i, limb := range quotient {
		f.api.ToBinary(limb, min(limbBits, millerWideQuotientBits-i*limbBits))
	}
	p := fp.Modulus()
	terms = groupProductTerms(f.api, terms)
	var sum frontend.Variable = millerWideBias
	for _, term := range terms {
		product := f.api.Mul(combineLimbs(f.api, term.left[:]), combineLimbs(f.api, term.right[:]))
		sum = f.api.Add(sum, f.api.Mul(term.weight, product))
	}
	f.api.AssertIsEqual(sum, f.api.Mul(p, combineLimbs(f.api, quotient)))

	modulus := ValueOfFp(p)
	offset := new(big.Int).Lsh(big.NewInt(1), millerWideCarryBits-1)
	radix := new(big.Int).Lsh(big.NewInt(1), millerWideBlockColumns*limbBits)
	var carry frontend.Variable = 0
	for i, shifted := range carries {
		start := i * millerWideBlockColumns
		var bias [millerWideBlockColumns]frontend.Variable
		for j := range bias {
			bias[j] = limbAt(millerWideBias, start+j)
		}
		low := f.api.Add(carry, combineLimbs(f.api, bias[:]))
		for _, term := range terms {
			product := productBlock(f.api, term.left[:], term.right[:], start, millerWideBlockColumns)
			low = f.api.Add(low, f.api.Mul(term.weight, product))
		}
		low = f.api.Sub(low, productBlock(f.api, quotient, modulus[:], start, millerWideBlockColumns))
		f.api.ToBinary(shifted, millerWideCarryBits)
		carry = f.api.Sub(shifted, offset)
		f.api.AssertIsEqual(low, f.api.Mul(radix, carry))
	}
}

func millerWideQuotientWitness(_ *big.Int, in, out []*big.Int) error {
	const termWidth = 1 + 2*limbCount
	if len(in) == 0 || len(in)%termWidth != 0 || len(out) != millerWideQuotientLimbs+millerWideBlocks {
		return errors.New("unexpected wide Miller reduction hint shape")
	}
	sum := new(big.Int).Set(millerWideBias)
	var term, weight big.Int
	for i := 0; i < len(in); i += termWidth {
		weight.SetInt64(in[i].Int64() - 128)
		term.Mul(fromWords(in[i+1:i+1+limbCount]), fromWords(in[i+1+limbCount:i+termWidth]))
		sum.Add(sum, term.Mul(&term, &weight))
	}
	p := fp.Modulus()
	quotient := sum.Quo(sum, p)
	for i := range millerWideQuotientLimbs {
		out[i].SetUint64(limbAt(quotient, i))
	}
	var carry, digit big.Int
	offset := new(big.Int).Lsh(big.NewInt(1), millerWideCarryBits-1)
	for column := range millerWideBlocks * millerWideBlockColumns {
		digit.SetUint64(limbAt(millerWideBias, column))
		for i := max(0, column-limbCount+1); i <= min(column, limbCount-1); i++ {
			j := column - i
			for k := 0; k < len(in); k += termWidth {
				weight.SetInt64(in[k].Int64() - 128)
				term.Mul(in[k+1+i], in[k+1+limbCount+j])
				digit.Add(&digit, term.Mul(&term, &weight))
			}
		}
		for i := max(0, column-limbCount+1); i <= min(column, millerWideQuotientLimbs-1); i++ {
			weight.SetUint64(limbAt(p, column-i))
			digit.Sub(&digit, term.Mul(out[i], &weight))
		}
		width := column%millerWideBlockColumns + 1
		digit.Lsh(&digit, uint((width-1)*limbBits))
		carry.Add(&carry, &digit)
		if width == millerWideBlockColumns {
			carry.Rsh(&carry, uint(width*limbBits))
			out[millerWideQuotientLimbs+column/millerWideBlockColumns].Add(&carry, offset)
		}
	}
	return nil
}
