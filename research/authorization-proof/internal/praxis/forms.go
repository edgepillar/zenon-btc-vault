package praxis

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math/bits"
	"runtime"
	"sync"

	bnfr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bnfft "github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr/fft"
)

// FormMatrix is the seeded Module-SIS matrix of Praxis Definition 5.1.
// It samples each ring element in the evaluation basis of Y^degree+1,
// which is invertible over this field. Only row accumulators are stored.
type FormMatrix = curveFormMatrix[fr.Element, *fr.Element]

type curveFormMatrix[E any, P encryptionScalar[E]] struct {
	seed           [32]byte
	modulus        []byte
	samplingMask   byte
	domainLabel     string
	rows, degree   int
	shift, root    E
	forward        func([]E)
	forwardCoset   func([]E)
	inverseCoset   func([]E)
}

func NewFormMatrix(seed [32]byte, degree, rows int) (*FormMatrix, error) {
	if !validFormDimensions(degree, rows) {
		return nil, errors.New("invalid Praxis form matrix dimensions")
	}
	shift, err := fft.Generator(uint64(2 * degree))
	if err != nil {
		return nil, err
	}
	domain := fft.NewDomain(uint64(degree), fft.WithShift(shift))
	return &FormMatrix{
		seed: seed, modulus: fr.Modulus().Bytes(), samplingMask: byte(0xff >> (fr.Bytes*8 - fr.Bits)),
		domainLabel: "zenon-btc-vault/praxis/bw6-761/forms/v1", rows: rows, degree: degree,
		shift: domain.FrMultiplicativeGen, root: domain.Generator,
		forward: func(values []fr.Element) { domain.FFT(values, fft.DIT, fft.WithNbTasks(1)) },
		forwardCoset: func(values []fr.Element) { domain.FFT(values, fft.DIF, fft.OnCoset(), fft.WithNbTasks(1)) },
		inverseCoset: func(values []fr.Element) { domain.FFTInverse(values, fft.DIT, fft.OnCoset(), fft.WithNbTasks(1)) },
	}, nil
}

func newBN254FormMatrix(seed [32]byte, degree, rows int) (*curveFormMatrix[bnfr.Element, *bnfr.Element], error) {
	if !validFormDimensions(degree, rows) {
		return nil, errors.New("invalid Praxis form matrix dimensions")
	}
	shift, err := bnfft.Generator(uint64(2 * degree))
	if err != nil {
		return nil, err
	}
	domain := bnfft.NewDomain(uint64(degree), bnfft.WithShift(shift))
	return &curveFormMatrix[bnfr.Element, *bnfr.Element]{
		seed: seed, modulus: bnfr.Modulus().Bytes(), samplingMask: byte(0xff >> (bnfr.Bytes*8 - bnfr.Bits)),
		domainLabel: "zenon-btc-vault/praxis/bn254/forms/v1", rows: rows, degree: degree,
		shift: domain.FrMultiplicativeGen, root: domain.Generator,
		forward: func(values []bnfr.Element) { domain.FFT(values, bnfft.DIT, bnfft.WithNbTasks(1)) },
		forwardCoset: func(values []bnfr.Element) { domain.FFT(values, bnfft.DIF, bnfft.OnCoset(), bnfft.WithNbTasks(1)) },
		inverseCoset: func(values []bnfr.Element) { domain.FFTInverse(values, bnfft.DIT, bnfft.OnCoset(), bnfft.WithNbTasks(1)) },
	}, nil
}

func validFormDimensions(degree, rows int) bool {
	const maxForms = 1 << 20
	return degree > 0 && degree&(degree-1) == 0 && rows > 0 && rows < maxForms/degree
}

// WitnessForm computes all coefficients of z(w). Packed stores the
// coordinates w1 through wN, least significant bit first in each byte.
// The implicit coordinate w0 is one.
func (m *curveFormMatrix[E, P]) WitnessForm(packed []byte, witnessBits int) ([]E, error) {
	if witnessBits < 0 || (witnessBits+7)/8 != len(packed) ||
		(witnessBits%8 != 0 && packed[len(packed)-1]>>(witnessBits%8) != 0) {
		return nil, errors.New("invalid Praxis Boolean witness")
	}
	form := make([]E, (m.rows+1)*m.degree)
	P(&form[0]).SetOne()
	workers := min(runtime.GOMAXPROCS(0), m.rows)
	var group sync.WaitGroup
	for worker := range workers {
		first, end := m.rows*worker/workers+1, m.rows*(worker+1)/workers+1
		group.Go(func() { m.applyRows(form, packed, witnessBits, first, end) })
	}
	group.Wait()
	return form, nil
}

func (m *curveFormMatrix[E, P]) applyRows(form []E, packed []byte, witnessBits, first, end int) {
	d := m.degree
	if d == 1 {
		m.applyScalarRows(form, packed, first, end)
		return
	}
	multiplier, entry := make([]E, d), make([]E, d)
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
				P(&multiplier[i]).SetOne()
			}
		}
		if !nonzero {
			continue
		}
		m.forwardCoset(multiplier)
		for row := first; row < end; row++ {
			m.ringEvaluations(row, start/d+1, entry)
			sum := form[row*d : (row+1)*d]
			for i := range sum {
				var term E
				P(&term).Mul(&entry[i], &multiplier[i])
				P(&sum[i]).Add(&sum[i], &term)
			}
		}
	}
	for row := first; row < end; row++ {
		m.inverseCoset(form[row*d:(row+1)*d])
	}
}

func (m *curveFormMatrix[E, P]) applyScalarRows(form []E, packed []byte, first, end int) {
	// In F[Y]/(Y+1) each entry is a scalar. A set witness bit
	// selects a whole column, and the implicit first bit is one.
	for row := first; row < end; row++ {
		m.ringEvaluations(row, 0, form[row:row+1])
	}
	var sample [1]E
	for offset, selected := range packed {
		for selected != 0 {
			column := 8*offset + bits.TrailingZeros8(selected) + 1
			for row := first; row < end; row++ {
				m.ringEvaluations(row, column, sample[:])
				P(&form[row]).Add(&form[row], &sample[0])
			}
			selected &= selected - 1
		}
	}
}

// ringEvaluations returns values in the bit-reversed coset order used
// by the FFT. Rejection sampling keeps the entries uniform in Fr.
func (m *curveFormMatrix[E, P]) ringEvaluations(row, column int, dst []E) {
	stream := sha3.NewSHAKE256()
	stream.Write([]byte(m.domainLabel))
	stream.Write(m.seed[:])
	var address [24]byte
	binary.BigEndian.PutUint64(address[:8], uint64(m.degree))
	binary.BigEndian.PutUint64(address[8:16], uint64(row))
	binary.BigEndian.PutUint64(address[16:], uint64(column))
	stream.Write(address[:])
	var storage [fr.Bytes]byte
	candidate := storage[:len(m.modulus)]
	for i := range dst {
		for {
			stream.Read(candidate)
			candidate[0] &= m.samplingMask
			if bytes.Compare(candidate, m.modulus) < 0 {
				P(&dst[i]).SetBytes(candidate)
				break
			}
		}
	}
}
