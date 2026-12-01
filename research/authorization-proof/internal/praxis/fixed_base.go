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
}

type jacobianPoint[A, J any] interface {
	*J
	FromAffine(*A) *J
	AddMixed(*A) *J
	DoubleAssign() *J
}

const fixedBaseWindowBits = 14

type bw6AffineCoordinates struct{ X, Y fp.Element }

// Each window stores positive multiples of the shifted generator. Signed
// digits use point negation for the other half of the window.
func fixedBaseMultiplier[A ~struct{ X, Y fp.Element }, J any, AP affinePoint[A, J], JP jacobianPoint[A, J]](
	ctx context.Context, base A, normalize func([]J) []A, windowBits int,
) (func(fr.Vector) []A, error) {
	windows, err := fixedBaseWindows[A, J, AP, JP](ctx, base, normalize, fr.Bits, windowBits)
	if err != nil {
		return nil, err
	}
	return func(scalars fr.Vector) []A {
		points := make([]A, len(scalars))
		workers := min(runtime.GOMAXPROCS(0), len(scalars))
		var done sync.WaitGroup
		for worker := range workers {
			start := worker * len(scalars) / workers
			end := (worker + 1) * len(scalars) / workers
			done.Go(func() {
				count := end - start
				words := make([][fr.Limbs]uint64, count)
				carries := make([]int, count)
				sums := make([]bw6AffineCoordinates, count)
				addends := make([]bw6AffineCoordinates, count)
				additions := make([]affineAddition, 0, count)
				for i := range words {
					words[i] = scalars[start+i].Bits()
				}
				for j, table := range windows {
					for i, scalar := range words {
						digit, carry := signedWindowDigit(scalar[:], j*windowBits, windowBits, carries[i])
						carries[i] = carry
						if digit < 0 {
							addends[i] = bw6AffineCoordinates(table[-digit])
							addends[i].Y.Neg(&addends[i].Y)
						} else {
							addends[i] = bw6AffineCoordinates(table[digit])
						}
					}
					addAffineBatch(sums, addends, additions)
				}
				for i, sum := range sums {
					points[start+i] = A(sum)
				}
			})
		}
		done.Wait()
		return points
	}, nil
}

func fixedBaseWindows[A, J any, AP affinePoint[A, J], JP jacobianPoint[A, J]](
	ctx context.Context, base A, normalize func([]J) []A, scalarBits, windowBits int,
) ([][]A, error) {
	if windowBits < 8 || windowBits > 14 {
		return nil, errors.New("unsupported Praxis fixed-base window width")
	}
	radius := 1 << (windowBits - 1)
	// Allow for the carry from the most significant scalar digit.
	windows := make([][]A, (scalarBits+windowBits)/windowBits)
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
	return windows, nil
}

func signedWindowDigit(words []uint64, offset, width, carry int) (digit, nextCarry int) {
	word, shift := offset/64, offset%64
	var value uint64
	if word < len(words) {
		value = words[word] >> shift
	}
	if shift+width > 64 && word+1 < len(words) {
		value |= words[word+1] << (64 - shift)
	}
	radix := 1 << width
	digit = int(value&uint64(radix-1)) + carry
	if digit >= radix/2 {
		return digit - radix, 1
	}
	return digit, 0
}

type affineAddition struct {
	index                          int
	numerator, denominator, prefix fp.Element
}

// addAffineBatch applies one window to each scalar. The two BW6-761 curves
// have a zero linear coefficient, so their affine addition and doubling use
// the same formulas. One inversion serves every nonzero denominator.
func addAffineBatch(points, addends []bw6AffineCoordinates, additions []affineAddition) {
	additions = additions[:0]
	product := fp.One()
	for i := range points {
		left, right := &points[i], &addends[i]
		if right.X.IsZero() && right.Y.IsZero() {
			continue
		}
		if left.X.IsZero() && left.Y.IsZero() {
			*left = *right
			continue
		}
		step := affineAddition{index: i, prefix: product}
		step.denominator.Sub(&right.X, &left.X)
		if step.denominator.IsZero() {
			if !left.Y.Equal(&right.Y) || left.Y.IsZero() {
				*left = bw6AffineCoordinates{}
				continue
			}
			var square fp.Element
			square.Square(&left.X)
			step.numerator.Double(&square).Add(&step.numerator, &square)
			step.denominator.Double(&left.Y)
		} else {
			step.numerator.Sub(&right.Y, &left.Y)
		}
		product.Mul(&product, &step.denominator)
		additions = append(additions, step)
	}
	if len(additions) == 0 {
		return
	}
	product.Inverse(&product)
	for i := len(additions) - 1; i >= 0; i-- {
		step := &additions[i]
		left, right := &points[step.index], &addends[step.index]
		var slope, x, y fp.Element
		slope.Mul(&product, &step.prefix).Mul(&slope, &step.numerator)
		product.Mul(&product, &step.denominator)
		x.Square(&slope).Sub(&x, &left.X).Sub(&x, &right.X)
		y.Sub(&left.X, &x).Mul(&y, &slope).Sub(&y, &left.Y)
		*left = bw6AffineCoordinates{X: x, Y: y}
	}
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
