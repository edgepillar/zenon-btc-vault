package directfp

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
)

const (
	millerWideBlockColumns = 11
	millerWideTailColumns  = 9
	millerWideLowColumns   = millerWideBlockColumns + millerWideTailColumns
)

var boundedLimbMax = func() (maximum [limbCount]int64) {
	for i := range maximum {
		maximum[i] = 1<<min(limbBits, fp.Bits-i*limbBits) - 1
	}
	return maximum
}()

// Fixed coefficients multiply nonnegative shifted-scale columns. Sum the
// exact modulus digits that can occur in each column to bound each limb.
var millerWideLimbMax = func() (maximum [limbCount]int64) {
	const radix = 1 << millerChunkBits
	p := fp.Modulus()
	column := func(index, words int) int64 {
		var sum int64
		if index < millerChunkCount {
			sum = 1<<min(millerChunkBits, fp.Bits-index*millerChunkBits) - 1
		}
		for i := max(0, index-millerChunkCount+1); i < min(words, index+1); i++ {
			sum += (radix - 1) * int64(millerWordAt(p, index-i))
		}
		return sum
	}
	for j, digit := range boundedLimbMax {
		sum := digit
		for k := 0; k < millerShiftWords; k++ {
			low := 2*j + k
			sum += column(low, k) + radix*column(low+1, k)
			if j == 0 && k != 0 {
				sum += 1<<millerShiftCarryBits - 1
			}
		}
		maximum[j] = (radix - 1) * sum
	}
	maximum[0]++ // The constant term may include one.
	return maximum
}()

var millerWideProductQuotient = func() *big.Int {
	one, p := big.NewInt(1), fp.Modulus()
	maximum := new(big.Int).Sub(new(big.Int).Lsh(one, fp.Bits), one)
	difference := new(big.Int).Sub(maximum, p)
	// A shift with k low quotient digits is at most
	// floor((p*(B^k-1) + maximum)/B^k).
	value := new(big.Int).Set(maximum)
	for k := range millerShiftWords {
		shift := new(big.Int).Rsh(difference, uint(k*millerChunkBits))
		value.Add(value, shift.Add(shift, p))
	}
	value.Mul(value, big.NewInt(1<<millerChunkBits-1)).Add(value, one)
	bound := value.Mul(value, maximum)
	bound.Add(bound, p).Sub(bound, one)
	return bound.Quo(bound, p)
}()
