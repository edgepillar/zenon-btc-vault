package praxis

import (
	"context"
	"runtime"
	"sync"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fp"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
)

type affinePoint[A, J any] interface {
	*A
	FromJacobian(*J) *A
}

type jacobianPoint[A, J any] interface {
	*J
	FromAffine(*A) *J
	AddMixed(*A) *J
	DoubleAssign() *J
}

// Each window stores the multiples of the generator shifted to its byte
// position. Ciphertext batches reuse the same tables for every scalar.
func fixedBaseMultiplier[A, J any, AP affinePoint[A, J], JP jacobianPoint[A, J]](
	ctx context.Context, base A, normalize func([]J) []A,
) (func(fr.Vector) []A, error) {
	windows := new([fr.Bytes][256]A)
	var shifted J
	JP(&shifted).FromAffine(&base)
	var multiples [256]J
	for i := len(windows) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for digit := 1; digit < len(multiples); digit++ {
			multiples[digit] = multiples[digit-1]
			JP(&multiples[digit]).AddMixed(&base)
		}
		copy(windows[i][:], normalize(multiples[:]))
		for range 8 {
			JP(&shifted).DoubleAssign()
		}
		AP(&base).FromJacobian(&shifted)
	}

	return func(scalars fr.Vector) []A {
		points := make([]J, len(scalars))
		workers := min(runtime.GOMAXPROCS(0), len(scalars))
		var done sync.WaitGroup
		for worker := range workers {
			start := worker * len(scalars) / workers
			end := (worker + 1) * len(scalars) / workers
			done.Go(func() {
				for i := start; i < end; i++ {
					for j, digit := range scalars[i].Bytes() {
						if digit != 0 {
							JP(&points[i]).AddMixed(&windows[j][digit])
						}
					}
				}
			})
		}
		done.Wait()
		return normalize(points)
	}, nil
}

func batchAffineG2(points []bw6.G2Jac) []bw6.G2Affine {
	z := make([]fp.Element, len(points))
	for i := range points {
		z[i] = points[i].Z
	}
	inverses := fp.BatchInvert(z)
	result := make([]bw6.G2Affine, len(points))
	for i := range points {
		var square fp.Element
		square.Square(&inverses[i])
		result[i].X.Mul(&points[i].X, &square)
		result[i].Y.Mul(&points[i].Y, &square).Mul(&result[i].Y, &inverses[i])
	}
	return result
}
