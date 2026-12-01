package praxis

import (
	"errors"
	"math/big"
	"math/bits"
	"runtime"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
)

// TieEvaluationPoints are the three arguments used for the masks of
// Praxis Figure 9, in the order z^-, z^circ, z^+.
func TieEvaluationPoints(c0 fr.Element, n int, upsilon fr.Element) ([3]fr.Element, error) {
	omega, err := extensionRoot(c0, n)
	if err != nil {
		return [3]fr.Element{}, err
	}
	return tieEvaluationPoints[fr.Element, *fr.Element](omega, upsilon), nil
}

func tieEvaluationPoints[E any, P encryptionScalar[E]](omega, upsilon E) (points [3]E) {
	P(&points[1]).Neg(&upsilon)
	P(&points[0]).Div(&points[1], &omega)
	P(&points[2]).Mul(&points[1], &omega)
	return points
}

// EvaluateColumns visits the three evaluations of each coefficient
// z_i, from i=0 to i=N. The inputs are the statement's Boolean width
// and the public form seed. It uses only a bounded window of columns.
func (m *curveFormMatrix[E, P]) EvaluateColumns(witnessBits int, points [3]E, visit func(int, [3]E) error) error {
	if witnessBits < 0 || visit == nil {
		return errors.New("invalid Praxis form evaluation request")
	}
	weights := m.columnWeights(points)
	first := makeColumn[E](m.degree)
	m.evaluateColumn(0, weights, make([]E, m.degree), first)
	var constant [3]E
	var one E
	P(&one).SetOne()
	for i := range constant {
		P(&constant[i]).Add(&first[i][0], &one)
	}
	if err := visit(0, constant); err != nil {
		return err
	}
	if witnessBits == 0 {
		return nil
	}
	columns := 1 + (witnessBits-1)/m.degree
	workers := min(runtime.GOMAXPROCS(0), columns)
	const columnsPerWorker = 16
	window := make([][3][]E, workers*columnsPerWorker)
	for i := range window {
		window[i] = makeColumn[E](m.degree)
	}
	for start := 1; start <= columns; start += len(window) {
		count := min(len(window), columns-start+1)
		var group sync.WaitGroup
		for lo := 0; lo < count; lo += columnsPerWorker {
			hi := min(lo+columnsPerWorker, count)
			group.Go(func() {
				entry := make([]E, m.degree)
				for j := lo; j < hi; j++ {
					m.evaluateColumn(start+j, weights, entry, window[j])
				}
			})
		}
		group.Wait()
		for j := range count {
			base := (start+j-1)*m.degree + 1
			for i := range min(m.degree, witnessBits-base+1) {
				values := [3]E{window[j][0][i], window[j][1][i], window[j][2][i]}
				if err := visit(base+i, values); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

type columnWeights[E any] struct {
	ringPoints [3][]E
	rowScales  [3][]E
	shiftPower []E
}

func (m *curveFormMatrix[E, P]) columnWeights(points [3]E) columnWeights[E] {
	d := m.degree
	weights := columnWeights[E]{shiftPower: make([]E, d)}
	roots := make([]E, d)
	shift, root := m.shift, m.root
	width := bits.Len(uint(d - 1))
	var one E
	P(&one).SetOne()
	power, twist := one, one
	for i := range roots {
		j := int(bits.Reverse64(uint64(i)) >> (64 - width))
		P(&roots[j]).Mul(&shift, &power)
		P(&power).Mul(&power, &root)
		weights.shiftPower[i] = twist
		P(&twist).Mul(&twist, &shift)
	}
	var inverseDegree E
	P(&inverseDegree).SetUint64(uint64(d))
	P(&inverseDegree).Inverse(&inverseDegree)
	for i, point := range points {
		var radix, prefactor E
		P(&radix).Exp(point, big.NewInt(int64(d)))
		P(&prefactor).Add(&radix, &one)
		P(&prefactor).Mul(&prefactor, &inverseDegree)
		P(&prefactor).Neg(&prefactor)
		weights.rowScales[i] = make([]E, m.rows)
		scale := radix
		for j := range weights.rowScales[i] {
			weights.rowScales[i][j] = scale
			P(&scale).Mul(&scale, &radix)
		}
		weights.ringPoints[i] = make([]E, d)
		if P(&prefactor).IsZero() {
			for j, y := range roots {
				var gap E
				P(&gap).Sub(&y, &point)
				if P(&gap).IsZero() {
					P(&weights.ringPoints[i][j]).SetOne()
				}
			}
			continue
		}
		for j, y := range roots {
			var delta, numerator E
			P(&numerator).Mul(&prefactor, &y)
			P(&delta).Sub(&point, &y)
			P(&weights.ringPoints[i][j]).Div(&numerator, &delta)
		}
	}
	return weights
}

func makeColumn[E any](degree int) [3][]E {
	return [3][]E{make([]E, degree), make([]E, degree), make([]E, degree)}
}

func (m *curveFormMatrix[E, P]) evaluateColumn(column int, weights columnWeights[E], entry []E, output [3][]E) {
	for _, vector := range output {
		clear(vector)
	}
	for row := 1; row <= m.rows; row++ {
		m.ringEvaluations(row, column, entry)
		for i, vector := range output {
			scale := &weights.rowScales[i][row-1]
			for j := range vector {
				var term E
				P(&term).Mul(&entry[j], scale)
				P(&vector[j]).Add(&vector[j], &term)
			}
		}
	}
	for i, vector := range output {
		for j := range vector {
			P(&vector[j]).Mul(&vector[j], &weights.ringPoints[i][j])
		}
		// A basis shift Y^s multiplies the sampled ring values by
		// (shift*g^j)^s. The DIT multiplies by the g part for every s.
		m.forward(vector)
		for j := range vector {
			P(&vector[j]).Mul(&vector[j], &weights.shiftPower[j])
		}
	}
}
