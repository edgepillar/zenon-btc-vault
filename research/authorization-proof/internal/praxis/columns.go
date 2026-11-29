package praxis

import (
	"errors"
	"math/big"
	"math/bits"
	"runtime"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr/fft"
)

// TieEvaluationPoints are the three arguments used for the masks of
// Praxis Figure 9, in the order z^-, z^circ, z^+.
func TieEvaluationPoints(c0 fr.Element, n int, upsilon fr.Element) ([3]fr.Element, error) {
	omega, err := extensionRoot(c0, n)
	if err != nil {
		return [3]fr.Element{}, err
	}
	var points [3]fr.Element
	points[1].Neg(&upsilon)
	points[0].Div(&points[1], &omega)
	points[2].Mul(&points[1], &omega)
	return points, nil
}

// EvaluateColumns visits the three evaluations of each coefficient
// z_i, from i=0 to i=N. The inputs are the statement's Boolean width
// and the public form seed. It uses only a bounded window of columns.
func (m *FormMatrix) EvaluateColumns(witnessBits int, points [3]fr.Element, visit func(int, [3]fr.Element) error) error {
	if witnessBits < 0 || visit == nil {
		return errors.New("invalid Praxis form evaluation request")
	}
	weights := m.columnWeights(points)
	first := makeColumn(m.degree)
	m.evaluateColumn(0, weights, make(fr.Vector, m.degree), first)
	var constant [3]fr.Element
	one := fr.One()
	for i := range constant {
		constant[i].Add(&first[i][0], &one)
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
	window := make([][3]fr.Vector, workers*columnsPerWorker)
	for i := range window {
		window[i] = makeColumn(m.degree)
	}
	for start := 1; start <= columns; start += len(window) {
		count := min(len(window), columns-start+1)
		var group sync.WaitGroup
		for lo := 0; lo < count; lo += columnsPerWorker {
			hi := min(lo+columnsPerWorker, count)
			group.Go(func() {
				entry := make(fr.Vector, m.degree)
				for j := lo; j < hi; j++ {
					m.evaluateColumn(start+j, weights, entry, window[j])
				}
			})
		}
		group.Wait()
		for j := range count {
			base := (start+j-1)*m.degree + 1
			for i := range min(m.degree, witnessBits-base+1) {
				values := [3]fr.Element{window[j][0][i], window[j][1][i], window[j][2][i]}
				if err := visit(base+i, values); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

type columnWeights struct {
	ringPoints [3]fr.Vector
	rowScales  [3]fr.Vector
	shiftPower fr.Vector
}

func (m *FormMatrix) columnWeights(points [3]fr.Element) columnWeights {
	d := m.degree
	weights := columnWeights{shiftPower: make(fr.Vector, d)}
	roots := make(fr.Vector, d)
	shift, root := m.evaluate.FrMultiplicativeGen, m.evaluate.Generator
	width := bits.Len(uint(d - 1))
	one := fr.One()
	power, twist := one, one
	for i := range roots {
		j := int(bits.Reverse64(uint64(i)) >> (64 - width))
		roots[j].Mul(&shift, &power)
		power.Mul(&power, &root)
		weights.shiftPower[i] = twist
		twist.Mul(&twist, &shift)
	}
	var inverseDegree fr.Element
	inverseDegree.SetUint64(uint64(d)).Inverse(&inverseDegree)
	for i, point := range points {
		var radix, prefactor fr.Element
		radix.Exp(point, big.NewInt(int64(d)))
		prefactor.Add(&radix, &one).Mul(&prefactor, &inverseDegree).Neg(&prefactor)
		weights.rowScales[i] = make(fr.Vector, m.rows)
		scale := radix
		for j := range weights.rowScales[i] {
			weights.rowScales[i][j] = scale
			scale.Mul(&scale, &radix)
		}
		weights.ringPoints[i] = make(fr.Vector, d)
		if prefactor.IsZero() {
			for j, y := range roots {
				if y == point {
					weights.ringPoints[i][j].SetOne()
				}
			}
			continue
		}
		for j, y := range roots {
			var delta, numerator fr.Element
			numerator.Mul(&prefactor, &y)
			weights.ringPoints[i][j].Div(&numerator, delta.Sub(&point, &y))
		}
	}
	return weights
}

func makeColumn(degree int) [3]fr.Vector {
	return [3]fr.Vector{make(fr.Vector, degree), make(fr.Vector, degree), make(fr.Vector, degree)}
}

func (m *FormMatrix) evaluateColumn(column int, weights columnWeights, entry fr.Vector, output [3]fr.Vector) {
	for _, vector := range output {
		clear(vector)
	}
	for row := 1; row <= m.rows; row++ {
		m.ringEvaluations(row, column, entry)
		for i, vector := range output {
			scale := &weights.rowScales[i][row-1]
			for j := range vector {
				var term fr.Element
				vector[j].Add(&vector[j], term.Mul(&entry[j], scale))
			}
		}
	}
	for i, vector := range output {
		for j := range vector {
			vector[j].Mul(&vector[j], &weights.ringPoints[i][j])
		}
		// A basis shift Y^s multiplies the sampled ring values by
		// (shift*g^j)^s. The DIT multiplies by the g part for every s.
		m.evaluate.FFT(vector, fft.DIT, fft.WithNbTasks(1))
		for j := range vector {
			vector[j].Mul(&vector[j], &weights.shiftPower[j])
		}
	}
}
