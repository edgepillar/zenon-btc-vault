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

// Packed words are written least significant bit first at any bit position.
func packWord(packed []byte, position, width int, value fr.Element) bool {
	if width == 1 {
		if value.IsOne() {
			packed[position/8] |= 1 << (position % 8)
			return true
		}
		return value.IsZero()
	}
	word := value.Bytes()
	if !fitsWordWidth(word, width) {
		return false
	}
	packBinaryWord(packed, position, width, word[:])
	return true
}

func packBinaryWord(packed []byte, position, width int, word []byte) {
	for j := range (width + 7) / 8 {
		chunkWidth := min(8, width-j*8)
		chunk := word[len(word)-1-j]
		index, shift := position/8, uint(position%8)
		packed[index] |= chunk << shift
		if int(shift)+chunkWidth > 8 {
			packed[index+1] |= chunk >> (8 - shift)
		}
		position += chunkWidth
	}
}

func fitsWordWidth(word [fr.Bytes]byte, width int) bool {
	if width == fr.Bits {
		return true
	}
	index := len(word) - width/8 - 1
	for _, high := range word[:index] {
		if high != 0 {
			return false
		}
	}
	return word[index]>>(width%8) == 0
}

func unpackWord(packed []byte, position, width int) (value fr.Element) {
	if width == 1 {
		value.SetUint64(uint64(packed[position/8]>>(position%8)) & 1)
		return value
	}
	var word [fr.Bytes]byte
	unpackBinaryWord(packed, position, width, word[:])
	value.SetBytes(word[:])
	return value
}

func unpackBinaryWord(packed []byte, position, width int, word []byte) {
	for j := range (width + 7) / 8 {
		chunkWidth := min(8, width-j*8)
		index, shift := position/8, uint(position%8)
		chunk := packed[index] >> shift
		if int(shift)+chunkWidth > 8 {
			chunk |= packed[index+1] << (8 - shift)
		}
		word[len(word)-1-j] = chunk & byte((1<<chunkWidth)-1)
		position += chunkWidth
	}
}
