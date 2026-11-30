package praxis

import (
	"context"
	"errors"
	"runtime"
	"sync"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fp"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
)

type affinePoint[A, J any] interface {
	*A
	FromJacobian(*J) *A
	Neg(*A) *A
}

type jacobianPoint[A, J any] interface {
	*J
	FromAffine(*A) *J
	AddMixed(*A) *J
	DoubleAssign() *J
}

const fixedBaseWindowBits = 14

// Each window stores positive multiples of the shifted generator. Signed
// digits use point negation for the other half of the window.
func fixedBaseMultiplier[A, J any, AP affinePoint[A, J], JP jacobianPoint[A, J]](
	ctx context.Context, base A, normalize func([]J) []A, windowBits int,
) (func(fr.Vector) []A, error) {
	if windowBits < 8 || windowBits > 14 {
		return nil, errors.New("unsupported Praxis fixed-base window width")
	}
	radius := 1 << (windowBits - 1)
	mask := uint64(2*radius - 1)
	// Allow for the carry from the most significant scalar digit.
	windows := make([][]A, (fr.Bits+windowBits)/windowBits)
	var shifted J
	JP(&shifted).FromAffine(&base)
	multiples := make([]J, radius+1)
	for i := range windows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for digit := 1; digit < len(multiples); digit++ {
			multiples[digit] = multiples[digit-1]
			JP(&multiples[digit]).AddMixed(&base)
		}
		windows[i] = normalize(multiples)
		for range windowBits {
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
				var opposite A
				for i := start; i < end; i++ {
					words := scalars[i].Bits()
					carry := 0
					for j, table := range windows {
						offset := j * windowBits
						word, shift := offset/64, offset%64
						value := words[word] >> shift
						if shift+windowBits > 64 && word+1 < len(words) {
							value |= words[word+1] << (64 - shift)
						}
						digit := int(value&mask) + carry
						carry = 0
						if digit >= radius {
							digit -= 2 * radius
							carry = 1
						}
						if digit < 0 {
							JP(&points[i]).AddMixed(AP(&opposite).Neg(&table[-digit]))
						} else if digit > 0 {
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
