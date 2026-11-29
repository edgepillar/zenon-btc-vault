// Package bitsha256 constrains FIPS 180-4 SHA-256 using Boolean arithmetic.
package bitsha256

import (
	"encoding/binary"
	"math/bits"

	"github.com/consensys/gnark/frontend"
)

// Byte stores the bits of an octet, starting with the least significant bit.
type Byte [8]frontend.Variable

type word [32]frontend.Variable

var initial = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

var roundConstants = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

func Constant(value byte) (out Byte) {
	for i := range out {
		out[i] = (value >> i) & 1
	}
	return out
}

func constantWord(value uint32) (out word) {
	for i := range out {
		out[i] = (value >> i) & 1
	}
	return out
}

// Sum returns the 32 digest bytes in SHA-256 order. The frontend field must
// represent the sums of up to five 32-bit words without reduction.
func Sum(api frontend.API, message []Byte) (out [32]Byte) {
	if api.Compiler().FieldBitLen() < 36 {
		panic("SHA-256 binary arithmetic needs a field with at least 36 bits")
	}
	for _, octet := range message {
		for _, bit := range octet {
			api.AssertIsBoolean(bit)
		}
	}
	padded := make([]Byte, 0, len(message)+72)
	padded = append(padded, message...)
	padded = append(padded, Constant(0x80))
	for len(padded)%64 != 56 {
		padded = append(padded, Constant(0))
	}
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(message))*8)
	for _, octet := range length {
		padded = append(padded, Constant(octet))
	}
	var state [8]word
	for i, value := range initial {
		state[i] = constantWord(value)
	}
	for i := 0; i < len(padded); i += 64 {
		compress(api, &state, padded[i:i+64])
	}
	for i, value := range state {
		for j := range 4 {
			copy(out[4*i+j][:], value[8*(3-j):8*(4-j)])
		}
	}
	return out
}

func compress(api frontend.API, state *[8]word, block []Byte) {
	var schedule [64]word
	for i := range 16 {
		for j := range 4 {
			copy(schedule[i][8*(3-j):8*(4-j)], block[4*i+j][:])
		}
	}
	for i := 16; i < len(schedule); i++ {
		a, b := schedule[i-15], schedule[i-2]
		sigma0 := xor3(api, rotate(a, 7), rotate(a, 18), shift(a, 3))
		sigma1 := xor3(api, rotate(b, 17), rotate(b, 19), shift(b, 10))
		schedule[i] = add(api, schedule[i-16], sigma0, schedule[i-7], sigma1)
	}
	a, b, c, d, e, f, g, h := state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]
	for i, step := range roundConstants {
		big1 := xor3(api, rotate(e, 6), rotate(e, 11), rotate(e, 25))
		big0 := xor3(api, rotate(a, 2), rotate(a, 13), rotate(a, 22))
		var choose, majority word
		for j := range choose {
			// The two terms of choose are disjoint Boolean products.
			choose[j] = api.Add(api.And(e[j], f[j]), api.And(api.Sub(1, e[j]), g[j]))
			majority[j] = api.ToBinary(api.Add(a[j], b[j], c[j]), 2)[1]
		}
		temp := add(api, h, big1, choose, constantWord(step), schedule[i])
		a, b, c, d, e, f, g, h = add(api, temp, big0, majority), a, b, c, add(api, d, temp), e, f, g
	}
	for i, value := range [8]word{a, b, c, d, e, f, g, h} {
		state[i] = add(api, state[i], value)
	}
}

func rotate(in word, offset int) (out word) {
	for i := range out {
		out[i] = in[(i+offset)%32]
	}
	return out
}

func shift(in word, offset int) (out word) {
	for i := range out {
		out[i] = 0
		if i+offset < len(in) {
			out[i] = in[i+offset]
		}
	}
	return out
}

func xor3(api frontend.API, a, b, c word) (out word) {
	for i := range out {
		// The parity of a sum in [0, 3] is its low Boolean digit.
		out[i] = api.ToBinary(api.Add(a[i], b[i], c[i]), 2)[0]
	}
	return out
}

// XorByte computes the parity of each pair of already constrained input bits.
func XorByte(api frontend.API, a, b Byte) (out Byte) {
	for i := range out {
		out[i] = api.ToBinary(api.Add(a[i], b[i]), 2)[0]
	}
	return out
}

func add(api frontend.API, in ...word) word {
	var total frontend.Variable = 0
	for _, value := range in {
		total = api.Add(total, api.FromBinary(value[:]...))
	}
	return word(api.ToBinary(total, 32+bits.Len(uint(len(in)-1)))[:32])
}
