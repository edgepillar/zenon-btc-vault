package praxis

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"runtime"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr/fft"
)

// FormMatrix is the seeded Module-SIS matrix of Praxis Definition 5.1.
// It samples each ring element in the evaluation basis of Y^degree+1,
// which is invertible over this field. Only row accumulators are stored.
type FormMatrix struct {
	seed     [32]byte
	modulus  [fr.Bytes]byte
	rows     int
	degree   int
	evaluate *fft.Domain
}

func NewFormMatrix(seed [32]byte, degree, rows int) (*FormMatrix, error) {
	const maxForms = 1 << 20
	if degree <= 0 || degree&(degree-1) != 0 || rows <= 0 || rows >= maxForms/degree {
		return nil, errors.New("invalid Praxis form matrix dimensions")
	}
	shift, err := fft.Generator(uint64(2 * degree))
	if err != nil {
		return nil, err
	}
	matrix := &FormMatrix{seed: seed, rows: rows, degree: degree, evaluate: fft.NewDomain(uint64(degree), fft.WithShift(shift))}
	fr.Modulus().FillBytes(matrix.modulus[:])
	return matrix, nil
}

// WitnessForm computes all coefficients of z(w). Packed stores the
// coordinates w1 through wN, least significant bit first in each byte.
// The implicit coordinate w0 is one.
func (m *FormMatrix) WitnessForm(packed []byte, witnessBits int) (fr.Vector, error) {
	if witnessBits < 0 || (witnessBits+7)/8 != len(packed) ||
		(witnessBits%8 != 0 && packed[len(packed)-1]>>(witnessBits%8) != 0) {
		return nil, errors.New("invalid Praxis Boolean witness")
	}
	form := make(fr.Vector, (m.rows+1)*m.degree)
	form[0].SetOne()
	workers := min(runtime.GOMAXPROCS(0), m.rows)
	var group sync.WaitGroup
	for worker := range workers {
		first, end := m.rows*worker/workers+1, m.rows*(worker+1)/workers+1
		group.Go(func() { m.applyRows(form, packed, witnessBits, first, end) })
	}
	group.Wait()
	return form, nil
}

func (m *FormMatrix) applyRows(form fr.Vector, packed []byte, witnessBits, first, end int) {
	d := m.degree
	multiplier, entry := make(fr.Vector, d), make(fr.Vector, d)
	for row := first; row < end; row++ {
		m.ringEvaluations(row, 0, form[row*d:(row+1)*d])
	}
	for start := 0; start < witnessBits; start += d {
		clear(multiplier)
		nonzero := false
		for i := range min(d, witnessBits-start) {
			input := start + i
			if packed[input/8]&(1<<(input%8)) != 0 {
				nonzero = true
				multiplier[i].SetOne()
			}
		}
		if !nonzero {
			continue
		}
		m.evaluate.FFT(multiplier, fft.DIF, fft.OnCoset(), fft.WithNbTasks(1))
		for row := first; row < end; row++ {
			m.ringEvaluations(row, start/d+1, entry)
			sum := form[row*d : (row+1)*d]
			for i := range sum {
				var term fr.Element
				sum[i].Add(&sum[i], term.Mul(&entry[i], &multiplier[i]))
			}
		}
	}
	for row := first; row < end; row++ {
		m.evaluate.FFTInverse(form[row*d:(row+1)*d], fft.DIT, fft.OnCoset(), fft.WithNbTasks(1))
	}
}

// ringEvaluations returns values in the bit-reversed coset order used
// by the FFT. Rejection sampling keeps the entries uniform in Fr.
func (m *FormMatrix) ringEvaluations(row, column int, dst fr.Vector) {
	stream := sha3.NewSHAKE256()
	stream.Write([]byte("zenon-btc-vault/praxis/bw6-761/forms/v1"))
	stream.Write(m.seed[:])
	var address [24]byte
	binary.BigEndian.PutUint64(address[:8], uint64(m.degree))
	binary.BigEndian.PutUint64(address[8:16], uint64(row))
	binary.BigEndian.PutUint64(address[16:], uint64(column))
	stream.Write(address[:])
	var candidate [fr.Bytes]byte
	for i := range dst {
		for {
			stream.Read(candidate[:])
			candidate[0] &= byte(0xff >> (fr.Bytes*8 - fr.Bits))
			if bytes.Compare(candidate[:], m.modulus[:]) < 0 {
				dst[i].SetBytes(candidate[:])
				break
			}
		}
	}
}
