package praxis

import (
	"bytes"
	"errors"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fp"
)

var bw6G2CubeRoot = func() fp.Element {
	var root fp.Element
	root.Square(&bw6G1CubeRoot)
	return root
}()

func decodeCoordinateG2(encoded []byte, point *bw6.G2Affine) error {
	// Decode the representation before evaluating the pinned exact
	// subgroup equation with repeated Jacobian doubling.
	decoder := bw6.NewDecoder(bytes.NewReader(encoded), bw6.NoSubgroupChecks())
	if err := decoder.Decode(point); err != nil {
		return err
	}
	canonical := point.Bytes()
	if !bytes.Equal(canonical[:], encoded) {
		return errors.New("noncanonical Praxis G2 point")
	}
	if !point.IsOnCurve() || !checkCoordinateG2Subgroup(point) {
		return errors.New("Praxis G2 point is outside the required subgroup")
	}
	return nil
}

func doubleG2Repeated(point *bw6.G2Jac, count int) {
	// Substitute V = 2Y in dbl-2009-l for a=0. With B=V² and
	// D=X*B, the update becomes X'=M²-2D, V'=M*(2D-2X')-B²,
	// Z'=V*Z, with M=3X². Keep V through the consecutive doublings.
	point.Y.Double(&point.Y)
	var tangent, ySquare, yFourth, twiceProduct, twiceX fp.Element
	for range count {
		tangent.Square(&point.X)
		ySquare.Square(&point.Y)
		yFourth.Square(&ySquare)
		twiceProduct.Add(&point.X, &ySquare).Square(&twiceProduct).
			Sub(&twiceProduct, &tangent).Sub(&twiceProduct, &yFourth)
		fp.MulBy3(&tangent)
		point.Z.Mul(&point.Z, &point.Y)
		point.X.Square(&tangent).Sub(&point.X, &twiceProduct)
		twiceX.Double(&point.X)
		point.Y.Sub(&twiceProduct, &twiceX).Mul(&point.Y, &tangent).Sub(&point.Y, &yFourth)
	}
	point.Y.Halve()
}

func multiplyG2ByW(point *bw6.G2Jac) bw6.G2Jac {
	// w=(x-1)/3=((11*(2^7+1)*2^5)+1)*2^46.
	var triple bw6.G2Jac
	triple.Triple(point)
	product := *point
	doubleG2Repeated(&product, 3)
	product.AddAssign(&triple)
	eleven := product
	doubleG2Repeated(&product, 7)
	product.AddAssign(&eleven)
	doubleG2Repeated(&product, 5)
	product.AddAssign(point)
	doubleG2Repeated(&product, 46)
	return product
}

func multiplyG2BySeed(point *bw6.G2Jac) bw6.G2Jac {
	// x=3w+1. Use group operations valid before subgroup membership.
	product := multiplyG2ByW(point)
	var result bw6.G2Jac
	result.Triple(&product).AddAssign(point)
	return result
}

func checkCoordinateG2Subgroup(point *bw6.G2Affine) bool {
	// The pinned test checks [w]([x²](phi(P)-P)+[2]P+phi(P)) = phi²(P).
	var original, twice bw6.G2Jac
	original.FromAffine(point)
	image := original
	image.X.Mul(&image.X, &bw6G2CubeRoot)
	result := image
	result.SubAssign(&original)
	result = multiplyG2BySeed(&result)
	result = multiplyG2BySeed(&result)
	twice.Double(&original).AddAssign(&image)
	result.AddAssign(&twice)
	result = multiplyG2ByW(&result)
	image.X.Mul(&image.X, &bw6G2CubeRoot)
	return result.Equal(&image)
}
