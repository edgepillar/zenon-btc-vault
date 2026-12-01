package praxis

import (
	"context"
	"runtime"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

type signedAffinePoint[A, J any] interface {
	affinePoint[A, J]
	Neg(*A) *A
}

const bn254FixedBaseWindowBits = 12

// A ciphertext uses the same two generators for every coordinate.
// Retain the shifted windows so each batch needs only mixed additions.
func bn254FixedBaseMultiplier[A, J any, AP signedAffinePoint[A, J], JP jacobianPoint[A, J]](
	ctx context.Context, base A, normalize func([]J) []A,
) (func([]fr.Element) []A, error) {
	windows, err := fixedBaseWindows[A, J, AP, JP](ctx, base, normalize, fr.Bits, bn254FixedBaseWindowBits)
	if err != nil {
		return nil, err
	}
	return func(scalars []fr.Element) []A {
		points := make([]J, len(scalars))
		workers := min(runtime.GOMAXPROCS(0), len(scalars))
		var done sync.WaitGroup
		for worker := range workers {
			start, end := worker*len(scalars)/workers, (worker+1)*len(scalars)/workers
			done.Go(func() {
				for i := start; i < end; i++ {
					words := scalars[i].Bits()
					carry := 0
					for j, table := range windows {
						digit, next := signedWindowDigit(words[:], j*bn254FixedBaseWindowBits, bn254FixedBaseWindowBits, carry)
						carry = next
						if digit < 0 {
							var negative A
							AP(&negative).Neg(&table[-digit])
							JP(&points[i]).AddMixed(&negative)
						} else if digit != 0 {
							JP(&points[i]).AddMixed(&table[digit])
						}
					}
				}
			})
		}
		done.Wait()
		return normalize(points)
	}, nil
}

func batchBN254AffineG2(points []bn254.G2Jac) []bn254.G2Affine {
	products := make([]bn254.E2, len(points))
	var inverse bn254.E2
	inverse.SetOne()
	for i := range points {
		products[i] = inverse
		if !points[i].Z.IsZero() {
			inverse.Mul(&inverse, &points[i].Z)
		}
	}
	inverse.Inverse(&inverse)
	result := make([]bn254.G2Affine, len(points))
	for i := len(points) - 1; i >= 0; i-- {
		point := &points[i]
		if point.Z.IsZero() {
			continue
		}
		var inverseZ, square bn254.E2
		inverseZ.Mul(&inverse, &products[i])
		inverse.Mul(&inverse, &point.Z)
		square.Square(&inverseZ)
		result[i].X.Mul(&point.X, &square)
		result[i].Y.Mul(&point.Y, &square).Mul(&result[i].Y, &inverseZ)
	}
	return result
}
