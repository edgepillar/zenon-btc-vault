package main

import (
	"errors"
	"math/big"

	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	blsfp "github.com/consensys/gnark-crypto/ecc/bls12-377/fp"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-377/fr"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
)

func init() { solver.RegisterHint(bls377MillerSeedHint) }

func bls377MillerSeedHint(_ *big.Int, inputs, outputs []*big.Int) error {
	const pairCoordinates, gtCoordinates = 6, 12
	pointInputs := len(inputs) - gtCoordinates
	if pointInputs < pairCoordinates || pointInputs%pairCoordinates != 0 || len(outputs) != gtCoordinates {
		return errors.New("invalid BLS12-377 Miller seed hint dimensions")
	}
	g1 := make([]bls12377.G1Affine, 0, pointInputs/pairCoordinates)
	lines := make([][2][len(bls12377.LoopCounter) - 1]bls12377.LineEvaluationAff, 0, cap(g1))
	for offset := 0; offset < pointInputs; offset += pairCoordinates {
		var p bls12377.G1Affine
		var q bls12377.G2Affine
		p.X.SetBigInt(inputs[offset])
		p.Y.SetBigInt(inputs[offset+1])
		q.X.A0.SetBigInt(inputs[offset+2])
		q.X.A1.SetBigInt(inputs[offset+3])
		q.Y.A0.SetBigInt(inputs[offset+4])
		q.Y.A1.SetBigInt(inputs[offset+5])
		if !p.IsInfinity() && !q.IsInfinity() {
			g1 = append(g1, p)
			lines = append(lines, bls12377.PrecomputeLines(q))
		}
	}
	var miller, fixed bls12377.GT
	miller.SetOne()
	if len(g1) != 0 {
		value, err := bls12377.MillerLoopFixedQ(g1, lines)
		if err != nil {
			return err
		}
		miller = value
	}
	for i, coefficient := range nativeBLS377GTCoordinates(&fixed) {
		coefficient.SetBigInt(inputs[pointInputs+i])
	}
	miller.Mul(&miller, &fixed)
	if miller.IsZero() {
		return errors.New("the BLS12-377 Miller value must be nonzero")
	}

	p, r := blsfp.Modulus(), blsfr.Modulus()
	one := big.NewInt(1)
	var p2, order, cofactor, remainder, easy, seedPower big.Int
	p2.Mul(p, p)
	order.Mul(&p2, &p2).Sub(&order, &p2).Add(&order, one)
	cofactor.QuoRem(&order, r, &remainder)
	seedPower.Sub(p, new(big.Int).SetUint64(bls377Seed))
	if remainder.Sign() != 0 || new(big.Int).GCD(nil, nil, &seedPower, &order).Cmp(r) != 0 {
		return errors.New("the BLS12-377 residue exponent must select the scalar-order kernel")
	}
	easy.Exp(p, big.NewInt(6), nil).Sub(&easy, one)
	easy.Mul(&easy, p2.Add(&p2, one))
	seedPower.Mul(&seedPower, &easy)
	inverse := new(big.Int).ModInverse(&seedPower, &cofactor)
	if inverse == nil {
		return errors.New("the BLS12-377 Miller seed exponent must be invertible modulo the cyclotomic cofactor")
	}
	var seed bls12377.GT
	seed.Exp(miller, easy.Mul(&easy, inverse))
	for i, coefficient := range nativeBLS377GTCoordinates(&seed) {
		coefficient.BigInt(outputs[i])
	}
	return nil
}

func bls377MillerSeed(api frontend.API, g1 []*sw_bls12377.G1Affine, g2 []*sw_bls12377.G2Affine,
	fixed *sw_bls12377.GT) (*sw_bls12377.GT, error) {
	if len(g1) == 0 || len(g1) != len(g2) {
		return nil, errors.New("the seeded Miller loop requires matching nonempty point lists")
	}
	var one sw_bls12377.GT
	if fixed == nil {
		one.SetOne()
		fixed = &one
	}
	inputs := make([]frontend.Variable, 0, 6*len(g1)+12)
	for i, p := range g1 {
		q := g2[i].P
		inputs = append(inputs, p.X, p.Y, q.X.A0, q.X.A1, q.Y.A0, q.Y.A1)
	}
	for _, coefficient := range bls377GTCoordinates(fixed) {
		inputs = append(inputs, *coefficient)
	}
	hint, err := api.Compiler().NewHint(bls377MillerSeedHint, 12, inputs...)
	if err != nil {
		return nil, err
	}
	var seed sw_bls12377.GT
	for i, coefficient := range bls377GTCoordinates(&seed) {
		*coefficient = hint[i]
	}
	return &seed, nil
}

// accumulator is M*H^x, with H the seed and M the original Miller
// product. The checked inverse enforces M != 0 and H != 0. With
// S=H^p/(M*H^x), S^((p^6-1)(p^2+1))=1 iff S^(p^2+1) is fixed by
// conjugation. This is M^e=(H^e)^(p-x) for e=(p^6-1)(p^2+1).
func assertBLS377SeededMiller(api frontend.API, accumulator, seed sw_bls12377.GT) {
	var inverse, ratio, power, conjugate sw_bls12377.GT
	inverse.Inverse(api, accumulator)
	ratio.Frobenius(api, seed).Mul(api, ratio, inverse)
	power.FrobeniusSquare(api, ratio).Mul(api, power, ratio)
	conjugate.Conjugate(api, power).AssertIsEqual(api, power)
}
