package directfp

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

const (
	millerChunkBits    = 16
	millerChunkCount   = (fp.Bits + millerChunkBits - 1) / millerChunkBits
	millerQuotientBits = 21
	millerCarryBits    = 22
	millerCheckLimbs   = (28 + limbBits - 1) / limbBits
)

// MillerCoefficient is a fixed verifying-key coefficient in radix 2^16.
// The release relation binds its digits as constants from the key's lines.
type MillerCoefficient [millerChunkCount]frontend.Variable

// MillerShiftedScale holds x*2^(16*i) mod p for i=1 through 15.
type MillerShiftedScale [millerChunkCount - 1]Limbs

func init() { solver.RegisterHint(millerLinearWitness, millerLinearQuotient) }

func ValueOfMillerCoefficient(value fp.Element) (out MillerCoefficient) {
	digits := value.BigInt(new(big.Int))
	mask := big.NewInt(1<<millerChunkBits - 1)
	var low big.Int
	for i := range out {
		out[i] = low.And(digits, mask).Uint64()
		digits.Rsh(digits, millerChunkBits)
	}
	return out
}

func ValueOfMillerShiftedScale(value fp.Element) (out MillerShiftedScale) {
	var radix fp.Element
	radix.SetUint64(1 << millerChunkBits)
	for i := range out {
		value.Mul(&value, &radix)
		out[i] = ValueOfFp(value.BigInt(new(big.Int)))
	}
	return out
}

// AssertMillerShiftedScales binds the linear bases to the checked scales
// in the order x, y, x^2, y^2, xy. The caller bounds the starting scales.
// A single line uses the first two.
func AssertMillerShiftedScales(api frontend.API, scale MillerScale, powers MillerScalePowers, shifts []MillerShiftedScale) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	if len(shifts) != 2 && len(shifts) != 5 {
		return errors.New("expected two or five bases for the fixed Miller scales")
	}
	f := field{api}
	bases := [5]Limbs{scale.NegXOverY, scale.YInverse, powers.XSquared, powers.YSquared, powers.XY}
	for i, basis := range shifts {
		previous := bases[i]
		for _, next := range basis {
			f.reduceMillerLinear([]Limbs{previous}, []frontend.Variable{1 << millerChunkBits}, false, &next)
			previous = next
		}
	}
	return nil
}

func (f field) millerFixedMul(value Limbs, shifted MillerShiftedScale, coefficient MillerCoefficient, addOne, linked bool) Limbs {
	f.checkMillerCoefficient(coefficient, linked)
	values := [millerChunkCount]Limbs{value}
	copy(values[1:], shifted[:])
	return f.reduceMillerLinear(values[:], coefficient[:], addOne, nil)
}

func (f field) checkMillerCoefficient(coefficient MillerCoefficient, linked bool) {
	if !linked {
		for _, digit := range coefficient {
			f.api.ToBinary(digit, millerChunkBits)
		}
	}
}

// millerFixedWide keeps the limbs as linear combinations of shifted
// scales. Its result is used only by the wide product equality.
func (f field) millerFixedWide(value Limbs, shifted MillerShiftedScale, coefficient MillerCoefficient, addOne, linked bool) Limbs {
	f.checkMillerCoefficient(coefficient, linked)
	values := [millerChunkCount]Limbs{value}
	copy(values[1:], shifted[:])
	result := zero
	if addOne {
		result[0] = 1
	}
	for i, scale := range values {
		for j, limb := range scale {
			result[j] = f.api.Add(result[j], f.api.Mul(coefficient[i], limb))
		}
	}
	return result
}

// reduceMillerLinear checks sum(c[i]*x[i])+e = p*q+result. The coefficient
// digits and shifts bound the weighted sum by 2^274 and the integer
// discrepancy by 2^276. The wide scalar field suffices by itself.
// BN254 pairs its scalar congruence with
// at least 28 low bits. Each side of the low equation is below the
// scalar modulus because the low slice occupies at most 28+limbBits bits.
func (f field) reduceMillerLinear(values []Limbs, coefficients []frontend.Variable, addOne bool, target *Limbs) Limbs {
	add := 0
	if addOne {
		add = 1
	}
	inputs := make([]frontend.Variable, 1, 1+len(values)*(limbCount+1))
	inputs[0] = add
	var sum, low frontend.Variable = add, add
	wide := widerScalarField(f.api.Compiler().Field())
	for i, value := range values {
		coefficient := coefficients[i]
		inputs = append(inputs, coefficient)
		inputs = append(inputs, value[:]...)
		sum = f.api.Add(sum, f.api.Mul(coefficient, combineLimbs(f.api, value[:])))
		if !wide {
			low = f.api.Add(low, f.api.Mul(coefficient, combineLimbs(f.api, value[:millerCheckLimbs])))
		}
	}
	var result Limbs
	var quotient frontend.Variable
	if target == nil {
		w := f.hint(millerLinearWitness, limbCount+1, inputs...)
		result, quotient = Limbs(w[:limbCount]), w[limbCount]
	} else {
		result = *target
		quotient = f.hint(millerLinearQuotient, 1, inputs...)[0]
	}
	rangeLimbs(f.api, result)
	f.api.ToBinary(quotient, millerQuotientBits)
	p := fp.Modulus()
	f.api.AssertIsEqual(sum, f.api.Add(f.api.Mul(p, quotient), combineLimbs(f.api, result[:])))
	if !wide {
		radix := new(big.Int).Lsh(big.NewInt(1), millerCheckLimbs*limbBits)
		pLow := new(big.Int).Mod(p, radix)
		difference := f.api.Sub(low, f.api.Mul(pLow, quotient), combineLimbs(f.api, result[:millerCheckLimbs]))
		inverse := new(big.Int).ModInverse(radix, f.api.Compiler().Field())
		f.api.ToBinary(f.api.Add(f.api.Mul(inverse, difference), 1<<(millerCarryBits-1)), millerCarryBits)
	}
	return result
}

func millerLinearTotal(in []*big.Int) (*big.Int, error) {
	const width = 1 + limbCount
	if len(in) < 1+width || (len(in)-1)%width != 0 {
		return nil, errors.New("unexpected fixed Miller reduction inputs")
	}
	sum := new(big.Int).Set(in[0])
	var term big.Int
	for i := 1; i < len(in); i += width {
		term.Mul(in[i], fromWords(in[i+1:i+width]))
		sum.Add(sum, &term)
	}
	return sum, nil
}

func millerLinearWitness(_ *big.Int, in, out []*big.Int) error {
	if len(out) != limbCount+1 {
		return errors.New("unexpected fixed Miller remainder output count")
	}
	sum, err := millerLinearTotal(in)
	if err != nil {
		return err
	}
	var result big.Int
	out[limbCount].QuoRem(sum, fp.Modulus(), &result)
	for i := range limbCount {
		out[i].SetUint64(limbAt(&result, i))
	}
	return nil
}

func millerLinearQuotient(_ *big.Int, in, out []*big.Int) error {
	if len(out) != 1 {
		return errors.New("unexpected fixed Miller quotient output count")
	}
	sum, err := millerLinearTotal(in)
	if err != nil {
		return err
	}
	out[0].Quo(sum, fp.Modulus())
	return nil
}
