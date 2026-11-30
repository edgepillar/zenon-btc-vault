package main

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bls12377 "github.com/consensys/gnark-crypto/ecc/bls12-377"
	"github.com/consensys/gnark/frontend"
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
