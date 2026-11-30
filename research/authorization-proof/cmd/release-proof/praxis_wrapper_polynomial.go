package main

import (
	"errors"
	"math/big"

	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	blsfp "github.com/consensys/gnark-crypto/ecc/bls12-377/fp"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	fields "github.com/consensys/gnark/std/algebra/native/fields_bls12377"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
)

const bls377EvaluationCount = 24

type bls377EvaluationTable struct {
	evaluate [bls377EvaluationCount][12]*big.Int
	recover  [12][bls377EvaluationCount]*big.Int
}

var bls377Evaluations = newBLS377EvaluationTable()

var bls377TwistFrobenius = func() [2]*big.Int {
	// The D-twist embeds (X,Y) as (w²X,w³Y), where w¹²=-5.
	// Since p = 1 mod 12, the untwisted Frobenius scales are in Fp.
	modulus := blsfp.Modulus()
	order := new(big.Int).Sub(modulus, big.NewInt(1))
	nonresidue := big.NewInt(-5)
	return [2]*big.Int{
		new(big.Int).Exp(nonresidue, new(big.Int).Quo(order, big.NewInt(6)), modulus),
		new(big.Int).Exp(nonresidue, new(big.Int).Quo(order, big.NewInt(4)), modulus),
	}
}()

func newBLS377EvaluationTable() bls377EvaluationTable {
	var basis bls377EvaluationTable
	modulus := blsfp.Modulus()
	count := big.NewInt(bls377EvaluationCount)
	order := new(big.Int).Sub(modulus, big.NewInt(1))
	root := new(big.Int).Exp(big.NewInt(5), order.Quo(order, count), modulus)
	one := big.NewInt(1)
	var power big.Int
	if power.Exp(root, count, modulus).Cmp(one) != 0 || power.Exp(root, big.NewInt(12), modulus).Cmp(one) == 0 ||
		power.Exp(root, big.NewInt(8), modulus).Cmp(one) == 0 {
		panic("the BLS12-377 interpolation basis requires a primitive 24th root of unity")
	}
	scale := new(big.Int).ModInverse(count, modulus)
	for point := range bls377EvaluationCount {
		forward := new(big.Int).Exp(root, big.NewInt(int64(point)), modulus)
		backward := new(big.Int).ModInverse(forward, modulus)
		evaluation := big.NewInt(1)
		// The high half of the inverse transform is multiplied by -5
		// when reducing modulo X^12 + 5. At each point X^12 is ±1.
		weight := new(big.Int).Mul(scale, big.NewInt(-4))
		if point%2 != 0 {
			weight.Mul(scale, big.NewInt(6))
		}
		for coefficient := range 12 {
			basis.evaluate[point][coefficient] = new(big.Int).Set(evaluation)
			basis.recover[coefficient][point] = new(big.Int).Mod(weight, modulus)
			evaluation.Mul(evaluation, forward).Mod(evaluation, modulus)
			weight.Mul(weight, backward).Mod(weight, modulus)
		}
	}
	return basis
}

func init() { solver.RegisterHint(copyBLS377Coefficients, bls377SquareThroughLineHint) }

func copyBLS377Coefficients(_ *big.Int, inputs, outputs []*big.Int) error {
	if len(inputs) != len(outputs) {
		return errors.New("the input and output coefficient counts differ")
	}
	for i, output := range outputs {
		output.Set(inputs[i])
	}
	return nil
}

func evaluateBLS377Polynomial(api frontend.API, coordinates [12]*frontend.Variable, weights [12]*big.Int) frontend.Variable {
	var terms [12]frontend.Variable
	for i, coordinate := range coordinates {
		terms[i] = api.Mul(*coordinate, weights[i])
	}
	return api.Add(terms[0], terms[1], terms[2:]...)
}

// The pinned tower has w²=v, v³=u and u²=-5. Multiplying its degree-11
// polynomials needs at most degree 22. The 24 evaluations therefore
// determine the product and its reduction without an evaluation challenge.
func bls377ProductCoefficients(api frontend.API, left, right *sw_bls12377.GT) [12]frontend.Variable {
	leftCoefficients, rightCoefficients := bls377GTCoordinates(left), bls377GTCoordinates(right)
	var products [bls377EvaluationCount]frontend.Variable
	for point, weights := range bls377Evaluations.evaluate {
		a := evaluateBLS377Polynomial(api, leftCoefficients, weights)
		b := a
		if left != right {
			b = evaluateBLS377Polynomial(api, rightCoefficients, weights)
		}
		products[point] = api.Mul(a, b)
	}
	var coefficients [12]frontend.Variable
	for coefficient, weights := range bls377Evaluations.recover {
		var terms [bls377EvaluationCount]frontend.Variable
		for point, product := range products {
			terms[point] = api.Mul(product, weights[point])
		}
		coefficients[coefficient] = api.Add(terms[0], terms[1], terms[2:]...)
	}
	return coefficients
}

func multiplyBLS377Polynomials(api frontend.API, left, right *sw_bls12377.GT) (sw_bls12377.GT, error) {
	coefficients := bls377ProductCoefficients(api, left, right)
	// Give each result coefficient one wire. The Boolean reduction can
	// eliminate the evaluation products from these defining equations.
	wires, err := api.Compiler().NewHint(copyBLS377Coefficients, len(coefficients), coefficients[:]...)
	if err != nil {
		return sw_bls12377.GT{}, err
	}
	var result sw_bls12377.GT
	for i, coefficient := range bls377GTCoordinates(&result) {
		api.AssertIsEqual(wires[i], coefficients[i])
		*coefficient = wires[i]
	}
	return result, nil
}

func bls377SquareThroughLineHint(_ *big.Int, input, output []*big.Int) error {
	if len(input) != 24 || len(output) != 12 {
		return errors.New("invalid BLS12-377 fused Miller step dimensions")
	}
	var acc, line bls12377.GT
	for i, coordinate := range nativeBLS377GTCoordinates(&acc) {
		coordinate.SetBigInt(input[i])
	}
	for i, coordinate := range nativeBLS377GTCoordinates(&line) {
		coordinate.SetBigInt(input[12+i])
	}
	if line.IsZero() {
		return errors.New("the BLS12-377 Miller line must be nonzero")
	}
	line.Conjugate(&line).Inverse(&line)
	acc.Square(&acc).Mul(&acc, &line)
	for i, coordinate := range nativeBLS377GTCoordinates(&acc) {
		coordinate.BigInt(output[i])
	}
	return nil
}

// The line is a nonzero 1 + w*h or a product of two such lines, with h
// in Fp6. Enforce next*conj(line) = acc^2 as quadratic equations. The
// omitted line norm lies in Fp6 and maps to one in the pairing residue check.
func bls377SquareThroughLine(api frontend.API, acc, line *sw_bls12377.GT) (sw_bls12377.GT, error) {
	var input [24]frontend.Variable
	for i, coordinate := range bls377GTCoordinates(acc) {
		input[i] = *coordinate
	}
	for i, coordinate := range bls377GTCoordinates(line) {
		input[12+i] = *coordinate
	}
	wires, err := api.Compiler().NewHint(bls377SquareThroughLineHint, 12, input[:]...)
	if err != nil {
		return sw_bls12377.GT{}, err
	}
	var next, conjugate sw_bls12377.GT
	for i, coordinate := range bls377GTCoordinates(&next) {
		*coordinate = wires[i]
	}
	conjugate.Conjugate(api, *line)
	product := bls377ProductCoefficients(api, &next, &conjugate)
	square := bls377ProductCoefficients(api, acc, acc)
	for i := range product {
		api.AssertIsEqual(product[i], square[i])
	}
	return next, nil
}

type affineBLS377Twist struct{ x, y fields.E2 }

func advanceBLS377Line(api frontend.API, left, right affineBLS377Twist, doubling bool) (affineBLS377Twist, fields.E2, fields.E2) {
	var numerator, denominator, reciprocal fields.E2
	if doubling {
		numerator.Square(api, left.x).MulByFp(api, numerator, 3)
		denominator.MulByFp(api, left.y, 2)
	} else {
		numerator.Sub(api, right.y, left.y)
		denominator.Sub(api, right.x, left.x)
	}
	var slope, intercept fields.E2
	reciprocal.Inverse(api, denominator)
	slope.Mul(api, numerator, reciprocal)
	intercept.Mul(api, slope, left.x).Sub(api, intercept, left.y)
	var result affineBLS377Twist
	result.x.Square(api, slope).Sub(api, result.x, left.x).Sub(api, result.x, right.x)
	result.y.Mul(api, slope, result.x).Sub(api, intercept, result.y)
	return result, slope, intercept
}

func bls377LineValue(api frontend.API, slope, intercept fields.E2, negXOverY, invY frontend.Variable) sw_bls12377.GT {
	var line sw_bls12377.GT
	line.SetOne()
	line.C1.B0.MulByFp(api, slope, negXOverY)
	line.C1.B1.MulByFp(api, intercept, invY)
	return line
}

// Each line is 1 + a*s + b*t. For two fixed G2 points, a and b are
// constants. Their product is linear in s, t and four shared products
// of the G1 coordinates. The constant coefficients are multiplied in
// Fp12 before being embedded in the circuit.
func bls377FixedLineProduct(api frontend.API, monomials [8]frontend.Variable, lines [4]fields.E2) (sw_bls12377.GT, error) {
	var coefficients [8]bls12377.GT
	components := [4][2]*blsfp.Element{
		{&coefficients[0].C1.B0.A0, &coefficients[0].C1.B0.A1},
		{&coefficients[1].C1.B1.A0, &coefficients[1].C1.B1.A1},
		{&coefficients[2].C1.B0.A0, &coefficients[2].C1.B0.A1},
		{&coefficients[3].C1.B1.A0, &coefficients[3].C1.B1.A1},
	}
	for i, line := range lines {
		for j, component := range []frontend.Variable{line.A0, line.A1} {
			value, ok := api.Compiler().ConstantValue(component)
			if !ok {
				return sw_bls12377.GT{}, errors.New("the combined BLS12-377 Miller lines require fixed coefficients")
			}
			components[i][j].SetBigInt(value)
		}
	}
	for i := range 2 {
		for j := range 2 {
			coefficients[4+2*i+j].Mul(&coefficients[i], &coefficients[2+j])
		}
	}
	var result sw_bls12377.GT
	result.SetOne()
	for i, variable := range monomials {
		constant := nativeBLS377GTCoordinates(&coefficients[i])
		for j, output := range bls377GTCoordinates(&result) {
			*output = api.Add(*output, api.Mul(variable, constant[j].BigInt(new(big.Int))))
		}
	}
	return result, nil
}

// Only the first G2 point may need line evaluation in the circuit. Its
// curve and order checks can share the trace below. The caller supplies
// fixed tables and checks the other points.
func bls377PolynomialMiller(api frontend.API, g1 []*sw_bls12377.G1Affine, g2 []*sw_bls12377.G2Affine,
	options compactPairingOptions, seed *sw_bls12377.GT) (sw_bls12377.GT, error) {
	if len(g1) == 0 || len(g1) != len(g2) {
		return sw_bls12377.GT{}, errors.New("the polynomial Miller loop requires matching nonempty point lists")
	}
	for _, q := range g2[1:] {
		if q.Lines == nil {
			return sw_bls12377.GT{}, errors.New("only the first pairing may use variable G2 lines")
		}
	}
	negXOverY := make([]frontend.Variable, len(g1))
	inverseY := make([]frontend.Variable, len(g1))
	for i, p := range g1 {
		isInfinity := api.IsZero(p.Y)
		inverseY[i] = api.Mul(api.Sub(1, isInfinity), api.Inverse(api.Select(isInfinity, 1, p.Y)))
	}
	var point affineBLS377Twist
	variableLines := g2[0].Lines == nil
	checkOrder := variableLines && options.reuseMillerG2
	if variableLines {
		q := &g2[0].P
		infinity := api.And(q.X.IsZero(api), q.Y.IsZero(api))
		if checkOrder {
			sw_bls12377.NewPairing(api).AssertIsOnTwist(g2[0])
			api.AssertIsEqual(infinity, 0)
			point = affineBLS377Twist{x: q.X, y: q.Y}
		} else {
			_, _, _, generator := bls12377.Generators()
			finite := sw_bls12377.NewG2Affine(generator)
			point.x.Select(api, infinity, finite.P.X, q.X)
			point.y.Select(api, infinity, finite.P.Y, q.Y)
			inverseY[0] = api.Mul(api.Sub(1, infinity), inverseY[0])
		}
	}
	for i, p := range g1 {
		negXOverY[i] = api.Neg(api.Mul(p.X, inverseY[i]))
	}
	var monomials [8]frontend.Variable
	steps := len(g1)
	if options.groupFixedLines {
		if steps < 2 || g2[steps-2].Lines == nil || g2[steps-1].Lines == nil {
			return sw_bls12377.GT{}, errors.New("the combined Miller step requires two fixed G2 tables")
		}
		steps--
		monomials[0], monomials[1] = negXOverY[steps-1], inverseY[steps-1]
		monomials[2], monomials[3] = negXOverY[steps], inverseY[steps]
		for i := range 2 {
			for j := range 2 {
				monomials[4+2*i+j] = api.Mul(monomials[i], monomials[2+j])
			}
		}
	}
	var acc sw_bls12377.GT
	acc.SetOne()
	if seed != nil {
		acc = *seed
	}
	current := point
	for bit := 62; bit >= 0; bit-- {
		var err error
		square := bit < 62 || seed != nil
		fused := square && options.fuseMillerSquare
		if square && !fused {
			acc, err = multiplyBLS377Polynomials(api, &acc, &acc)
			if err != nil {
				return sw_bls12377.GT{}, err
			}
		}
		add := bls377Seed&(1<<bit) != 0
		if add && seed != nil && !fused {
			acc, err = multiplyBLS377Polynomials(api, &acc, seed)
			if err != nil {
				return sw_bls12377.GT{}, err
			}
		}
		lines := 1
		var slope, intercept [2]fields.E2
		if add {
			lines = 2
		}
		if variableLines {
			if add {
				intermediate, s, b := advanceBLS377Line(api, current, point, false)
				slope[0], intercept[0] = s, b
				current, slope[1], intercept[1] = advanceBLS377Line(api, current, intermediate, false)
			} else {
				current, slope[0], intercept[0] = advanceBLS377Line(api, current, current, true)
			}
		}
		for i := range steps {
			for j := range lines {
				var line sw_bls12377.GT
				if options.groupFixedLines && i == steps-1 {
					a, b := (*g2[i].Lines)[j][bit], (*g2[i+1].Lines)[j][bit]
					line, err = bls377FixedLineProduct(api, monomials, [4]fields.E2{a.R0, a.R1, b.R0, b.R1})
					if err != nil {
						return sw_bls12377.GT{}, err
					}
				} else {
					s, b := slope[j], intercept[j]
					if g2[i].Lines != nil {
						fixed := (*g2[i].Lines)[j][bit]
						s, b = fixed.R0, fixed.R1
					}
					line = bls377LineValue(api, s, b, negXOverY[i], inverseY[i])
				}
				if fused && i == 0 && j == 0 {
					acc, err = bls377SquareThroughLine(api, &acc, &line)
				} else {
					acc, err = multiplyBLS377Polynomials(api, &acc, &line)
				}
				if err != nil {
					return sw_bls12377.GT{}, err
				}
			}
		}
		if add && seed != nil && fused {
			acc, err = multiplyBLS377Polynomials(api, &acc, seed)
			if err != nil {
				return sw_bls12377.GT{}, err
			}
		}
	}
	if checkOrder {
		// Checked affine operations leave current = [x]Q. On the twist,
		// psi(Q) = [x]Q is the BLS12-377 G2 prime-order criterion.
		var x, y fields.E2
		x.Conjugate(api, point.x).MulByFp(api, x, bls377TwistFrobenius[0])
		y.Conjugate(api, point.y).MulByFp(api, y, bls377TwistFrobenius[1])
		current.x.AssertIsEqual(api, x)
		current.y.AssertIsEqual(api, y)
	}
	return acc, nil
}
