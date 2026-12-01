package main

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark/frontend"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/directfp"
)

func baseFieldLimbs(value *big.Int) directfp.Limbs {
	return directfp.ValueOfFp(value)
}

type directG1Membership struct {
	X, Y  directfp.Limbs
	Curve directfp.G1Witness
}

func (c *directG1Membership) Define(api frontend.API) error {
	return directfp.AssertFiniteG1(api, c.X, c.Y, c.Curve)
}

func directG1Assignment(point bn254.G1Affine) *directG1Membership {
	var square, cube, ySquare fp.Element
	square.Square(&point.X)
	cube.Mul(&square, &point.X)
	ySquare.Square(&point.Y)
	cubeInteger := cube.BigInt(new(big.Int))
	wrap := 0
	if new(big.Int).Add(cubeInteger, big.NewInt(3)).Cmp(fp.Modulus()) >= 0 {
		wrap = 1
	}
	return &directG1Membership{
		X: baseFieldLimbs(point.X.BigInt(new(big.Int))),
		Y: baseFieldLimbs(point.Y.BigInt(new(big.Int))),
		Curve: directfp.G1Witness{
			XSquare: baseFieldLimbs(square.BigInt(new(big.Int))),
			XCube:   baseFieldLimbs(cubeInteger),
			YSquare: baseFieldLimbs(ySquare.BigInt(new(big.Int))),
			Wrap:    wrap,
		},
	}
}

type directG2Membership struct{ Point directfp.G2Point }

func (c *directG2Membership) Define(api frontend.API) error {
	return directfp.AssertFiniteG2(api, c.Point)
}

type directTargetMultiplication struct{ Left, Right, Product directfp.Fp12 }

func (c *directTargetMultiplication) Define(api frontend.API) error {
	return directfp.AssertTargetMul(api, c.Left, c.Right, c.Product)
}

func directG1Point(p bn254.G1Affine) directfp.G1Point {
	return directfp.G1Point{X: baseFieldLimbs(p.X.BigInt(new(big.Int))), Y: baseFieldLimbs(p.Y.BigInt(new(big.Int)))}
}

// releaseInstancePoint fixes the public contribution to the G1 combination
// from the selected verifying key and the exact 32-byte instance.
func releaseInstancePoint(key [3]bn254.G1Affine, instance [32]byte) bn254.G1Affine {
	result := key[0]
	var term bn254.G1Affine
	for i := range 2 {
		scalar := new(big.Int).SetBytes(instance[16*i : 16*(i+1)])
		term.ScalarMultiplication(&key[i+1], scalar)
		result.Add(&result, &term)
	}
	return result
}

func directG2Point(p bn254.G2Affine) directfp.G2Point {
	return directfp.G2Point{X: directfp.ValueOfFp2(p.X), Y: directfp.ValueOfFp2(p.Y)}
}

type millerPointScale struct{ negXOverY, yInverse fp.Element }

func millerScaleOf(point bn254.G1Affine) (scale millerPointScale) {
	scale.yInverse.Inverse(&point.Y)
	scale.negXOverY.Mul(&scale.yInverse, &point.X).Neg(&scale.negXOverY)
	return scale
}

func (s millerPointScale) evaluate(line bn254.LineEvaluationAff) (c3, c4 bn254.E2) {
	c3.MulByElement(&line.R0, &s.negXOverY)
	c4.MulByElement(&line.R1, &s.yInverse)
	return c3, c4
}

func directMillerLine(c3, c4 bn254.E2) directfp.MillerLine {
	return directfp.MillerLine{C3: directfp.ValueOfFp2(c3), C4: directfp.ValueOfFp2(c4)}
}
