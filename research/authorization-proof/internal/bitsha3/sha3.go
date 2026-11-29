// Package bitsha3 provides the fixed-length SHA3 relation used by both proofs.
package bitsha3

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/uints"
	"github.com/consensys/gnark/std/permutation/keccakf"
)

// Bytes uses bit decomposition for width checks. All packed bytes
// feed the upstream Keccak-f circuit without byte lookup commitments.
func Bytes(api frontend.API, b *uints.Bytes, src []frontend.Variable) []uints.U8 {
	result := make([]uints.U8, len(src))
	for i, v := range src {
		result[i] = b.FromBits(api.ToBinary(v, 8)...)
	}
	return result
}

// Sum256 uses fixed-length FIPS 202 padding and bitwise absorption with
// gnark's Keccak-f permutation. It keeps the relation in ordinary R1CS.
func Sum256(api frontend.API, b *uints.Bytes, u *uints.BinaryField[uints.U64], parts ...[]uints.U8) []uints.U8 {
	const rate = 136
	var message []uints.U8
	for _, part := range parts {
		message = append(message, part...)
	}
	padding := make([]byte, rate-len(message)%rate)
	padding[0] = 0x06
	padding[len(padding)-1] |= 0x80
	message = append(message, uints.NewU8Array(padding)...)

	var state [25]uints.U64
	for lane := range state {
		state[lane] = uints.NewU64(0)
	}
	for offset := 0; offset < len(message); offset += rate {
		for lane := 0; lane < rate/8; lane++ {
			bits := u.ToBits(state[lane])
			for j := 0; j < 8; j++ {
				in := b.ToBits(message[offset+lane*8+j])
				for k := range in {
					bits[j*8+k] = api.Xor(bits[j*8+k], in[k])
				}
			}
			state[lane] = u.FromBits(bits...)
		}
		state = keccakf.Permute(u, state)
	}
	out := make([]uints.U8, 0, 32)
	for _, lane := range state[:4] {
		out = append(out, u.UnpackLSB(lane)...)
	}
	return out
}
