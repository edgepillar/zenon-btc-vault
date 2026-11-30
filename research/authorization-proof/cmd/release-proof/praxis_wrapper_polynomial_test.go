package main

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	"github.com/consensys/gnark/frontend"
	fields "github.com/consensys/gnark/std/algebra/native/fields_bls12377"
	"github.com/consensys/gnark/std/algebra/native/sw_bls12377"
)

type bls377ProductCircuit struct{ Left, Right, Product sw_bls12377.GT }

func (c *bls377ProductCircuit) Define(api frontend.API) error {
	product, err := multiplyBLS377Polynomials(api, &c.Left, &c.Right)
	if err != nil {
		return err
	}
	product.AssertIsEqual(api, c.Product)
	return nil
}

type bls377FixedLinesCircuit struct{ Coordinates [4]frontend.Variable }

func (c *bls377FixedLinesCircuit) Define(api frontend.API) error {
	lines := [4]fields.E2{{A0: 3, A1: 5}, {A0: 7, A1: -11}, {A0: 13, A1: 17}, {A0: -19, A1: 23}}
	var monomials [8]frontend.Variable
	copy(monomials[:], c.Coordinates[:])
	for i := range 2 {
		for j := range 2 {
			monomials[4+2*i+j] = api.Mul(monomials[i], monomials[2+j])
		}
	}
	grouped, err := bls377FixedLineProduct(api, monomials, lines)
	if err != nil {
		return err
	}
	first := bls377LineValue(api, lines[0], lines[1], monomials[0], monomials[1])
	second := bls377LineValue(api, lines[2], lines[3], monomials[2], monomials[3])
	var separate sw_bls12377.GT
	separate.Mul(api, first, second)
	grouped.AssertIsEqual(api, separate)
	return nil
}

func TestPraxisBLS377FixedLineProduct(t *testing.T) {
	cs, err := compilePath(ecc.BW6_761, "praxis-bls377-fixed-lines", &bls377FixedLinesCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	for _, coordinates := range [][4]frontend.Variable{{41, -43, 47, 53}, {0, 0, 47, 53}, {41, -43, 0, 0}, {0, 0, 0, 0}} {
		witness, err := frontend.NewWitness(&bls377FixedLinesCircuit{Coordinates: coordinates}, ecc.BW6_761.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		if err := cs.IsSolved(witness); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPraxisBLS377PolynomialMultiplication(t *testing.T) {
	cs, err := compilePath(ecc.BW6_761, "praxis-bls377-polynomial", &bls377ProductCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	var left, right, product bls12377.GT
	for i, coefficient := range nativeBLS377GTCoordinates(&left) {
		coefficient.SetUint64(uint64(i + 3))
	}
	for i, coefficient := range nativeBLS377GTCoordinates(&right) {
		coefficient.SetUint64(uint64(19 - i))
	}
	product.Mul(&left, &right)
	assignment := &bls377ProductCircuit{sw_bls12377.NewGTEl(left), sw_bls12377.NewGTEl(right), sw_bls12377.NewGTEl(product)}
	witness, err := frontend.NewWitness(assignment, ecc.BW6_761.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.IsSolved(witness); err != nil {
		t.Fatal(err)
	}
	assignment.Product.C1.B2.A1 = 1
	wrong, err := frontend.NewWitness(assignment, ecc.BW6_761.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.IsSolved(wrong); err == nil {
		t.Fatal("the polynomial multiplication accepted a changed product coefficient")
	}
}
