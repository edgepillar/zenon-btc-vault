package praxis

import (
	"math/big"
	"math/bits"
	"slices"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr/fft"
)

func TestSeededFormMatchesNegacyclicProducts(t *testing.T) {
	const degree, rows, witnessBits = 4, 2, 9
	seed := [32]byte{29}
	matrix, err := NewFormMatrix(seed, degree, rows)
	if err != nil {
		t.Fatal(err)
	}
	packed := []byte{0x56, 1}
	form, err := matrix.WitnessForm(packed, witnessBits)
	if err != nil {
		t.Fatal(err)
	}
	want := make(fr.Vector, len(form))
	want[0].SetOne()
	root, err := fft.Generator(2 * degree)
	if err != nil {
		t.Fatal(err)
	}
	var inverseDegree fr.Element
	inverseDegree.SetUint64(degree).Inverse(&inverseDegree)
	for row := 1; row <= rows; row++ {
		for column := 0; column <= (witnessBits+degree-1)/degree; column++ {
			evaluations := make(fr.Vector, degree)
			matrix.ringEvaluations(row, column, evaluations)
			for monomial := range degree {
				if column == 0 {
					if monomial != 0 {
						continue
					}
				} else {
					at := (column-1)*degree + monomial
					if at >= witnessBits || packed[at/8]&(1<<(at%8)) == 0 {
						continue
					}
				}
				for power := range degree {
					var coeff, point, term fr.Element
					for j, value := range evaluations {
						reverse := bits.Reverse64(uint64(j)) >> (64 - bits.Len(uint(degree-1)))
						exponent := (2*degree - (int(2*reverse+1)*power)%(2*degree)) % (2 * degree)
						point.Exp(root, big.NewInt(int64(exponent)))
						coeff.Add(&coeff, term.Mul(&point, &value))
					}
					coeff.Mul(&coeff, &inverseDegree)
					if power+monomial >= degree {
						coeff.Neg(&coeff)
					}
					index := row*degree + (power+monomial)%degree
					want[index].Add(&want[index], &coeff)
				}
			}
		}
	}
	if !slices.Equal(form, want) {
		t.Fatal("seeded forms differ from direct products in the coefficient basis")
	}
	points := [3]fr.Element{{}, root, *new(fr.Element).SetUint64(19)}
	var selected [3]fr.Element
	coordinates := 0
	if err := matrix.EvaluateColumns(witnessBits, points, func(i int, value [3]fr.Element) error {
		if i != coordinates || i > witnessBits {
			t.Fatalf("unexpected form coordinate %d", i)
		}
		coordinates++
		if i == 0 || packed[(i-1)/8]&(1<<((i-1)%8)) != 0 {
			for j := range value {
				selected[j].Add(&selected[j], &value[j])
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if coordinates != witnessBits+1 {
		t.Fatal("form evaluation did not visit the whole Boolean width")
	}
	for i, point := range points {
		var direct fr.Element
		for j := len(want) - 1; j >= 0; j-- {
			direct.Mul(&direct, &point).Add(&direct, &want[j])
		}
		if direct != selected[i] {
			t.Fatalf("the form columns differ from direct evaluation at point %d", i)
		}
	}
	if _, err := matrix.WitnessForm([]byte{0x56, 3}, witnessBits); err == nil {
		t.Fatal("the seeded forms must reject nonzero witness padding")
	}
	c0 := *new(fr.Element).SetUint64(5)
	weights, err := BuildWeights(form, c0, 2)
	if err != nil {
		t.Fatal(err)
	}
	for i, tie := range weights.Ties {
		if len(tie) != len(form)-1 {
			t.Fatalf("tie %d has an unexpected quotient length", i+1)
		}
	}
	if _, err := BuildWeights(form, fr.One(), 2); err == nil {
		t.Fatal("the weights must reject a reducible extension binomial")
	}
}
