package directfp

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

func init() { solver.RegisterHint(rescaledMillerPairWitness) }

// AssertMillerAxisScales moves the axis multiplier into the two shared G1
// scales used by the fixed line's odd powers in mixed Miller rounds.
func AssertMillerAxisScales(api frontend.API, lead Fp2, scale MillerScale, coefficients [2]Fp2) error {
	if err := requireScalarField(api); err != nil {
		return err
	}
	f := field{api: api, compactFold: &foldedOperandCache{format: &compactFoldedFormat}}
	f.checkMillerInputs(true, lead.A0, lead.A1, scale.NegXOverY, scale.YInverse)
	for i, value := range [2]Limbs{scale.NegXOverY, scale.YInverse} {
		f.assertProductSum([]weightedProduct{{lead.A0, value, 1, nil}}, coefficients[i].A0)
		f.assertProductSum([]weightedProduct{{lead.A1, value, 1, nil}}, coefficients[i].A1)
	}
	return nil
}

// For two lines with leading coefficient e, divide the pair by e, which
// preserves its Fp12/Fp6 multiplicative class. Its odd powers are then
// sums of the respective line coefficients. Only the even powers need
// witness values. Each is checked by multiplying back by e.
func (f field) rescaledMillerPair(lead Fp2, first, second MillerLine) []towerTerm {
	a, b := first.powers(), second.powers()
	a[0].value, b[0].value = lead, lead
	coefficients := towerProducts(a, b, 6, false, false)
	const width = 2 * limbCount
	witness := f.hint(rescaledMillerPairWitness, 3*width, fp2Inputs(lead, first.C3, first.C4, second.C3, second.C4)...)
	result := []towerTerm{a[1], a[2], b[1], b[2]}
	for i, power := range [...]int{0, 2, 4} {
		value := Fp2{Limbs(witness[i*width : i*width+limbCount]), Limbs(witness[i*width+limbCount : (i+1)*width])}
		f.checkMillerInputs(true, value.A0, value.A1)
		product := fp2ProductTerms(value, lead, -1)
		f.reduceProductSum(append(coefficients[power].real, product[0]...), &zero, true)
		f.reduceProductSum(append(coefficients[power].imaginary, product[1]...), &zero, true)
		result = append(result, towerTerm{power: power, value: value})
	}
	return result
}

func rescaledMillerPairWitness(_ *big.Int, in, out []*big.Int) error {
	const width = 2 * limbCount
	if len(in) != 5*width || len(out) != 3*width {
		return errors.New("unexpected rescaled Miller pair hint shape")
	}
	lead := fp2Words(in[:width])
	if lead.IsZero() {
		return errors.New("zero rescaled Miller pair leading coefficient")
	}
	a, b := fp2Words(in[width:2*width]), fp2Words(in[2*width:3*width])
	c, d := fp2Words(in[3*width:4*width]), fp2Words(in[4*width:])
	var inverse, xi, cross bn254.E2
	inverse.Inverse(&lead)
	xi.A0.SetUint64(9)
	xi.A1.SetOne()
	var values [3]bn254.E2
	values[0].Square(&lead).Add(&values[0], cross.Mul(&b, &d).Mul(&cross, &xi))
	values[1].Mul(&a, &c)
	values[2].Mul(&a, &d).Add(&values[2], cross.Mul(&b, &c))
	for i, value := range values {
		assignFp2Words(out[i*width:(i+1)*width], *value.Mul(&value, &inverse))
	}
	return nil
}
