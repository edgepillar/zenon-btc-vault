package bqs

import (
	"errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func checkPackedLength(packed []byte, bits int) error {
	if len(packed) != (bits+7)/8 {
		return errors.New("unexpected packed Boolean witness length")
	}
	if used := uint(bits % 8); used != 0 && packed[len(packed)-1]>>used != 0 {
		return errors.New("nonzero packed Boolean witness padding")
	}
	return nil
}

// The two supported widths encode a Boolean wire or an entire scalar field
// word. Both are written least significant bit first at any bit position.
func packWord(packed []byte, position, width int, value fr.Element) bool {
	if width == 1 {
		if value.IsOne() {
			packed[position/8] |= 1 << (position % 8)
			return true
		}
		return value.IsZero()
	}
	word := value.Bytes()
	for j := range word {
		chunkWidth := min(8, fr.Bits-j*8)
		chunk := word[len(word)-1-j]
		index, shift := position/8, uint(position%8)
		packed[index] |= chunk << shift
		if int(shift)+chunkWidth > 8 {
			packed[index+1] |= chunk >> (8 - shift)
		}
		position += chunkWidth
	}
	return true
}

func unpackWord(packed []byte, position, width int) (value fr.Element) {
	if width == 1 {
		value.SetUint64(uint64(packed[position/8]>>(position%8)) & 1)
		return value
	}
	var word [fr.Bytes]byte
	for j := range word {
		chunkWidth := min(8, fr.Bits-j*8)
		index, shift := position/8, uint(position%8)
		chunk := packed[index] >> shift
		if int(shift)+chunkWidth > 8 {
			chunk |= packed[index+1] << (8 - shift)
		}
		word[len(word)-1-j] = chunk & byte((1<<chunkWidth)-1)
		position += chunkWidth
	}
	value.SetBytes(word[:])
	return value
}
