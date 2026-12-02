package praxis

import (
	"crypto/sha256"
	"crypto/sha3"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func TestBN254DegreeOneWitnessForm(t *testing.T) {
	const rows = 7
	matrix, err := newBN254FormMatrix([32]byte{29}, 1, rows)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		name      string
		packed    []byte
		bitLength int
	}{
		{"constant", nil, 0},
		{"zero", []byte{0, 0}, 11},
		{"sparse", []byte{0x50, 5}, 11},
		{"dense", []byte{0xff, 7}, 11},
	} {
		t.Run(item.name, func(t *testing.T) {
			got, err := matrix.WitnessForm(item.packed, item.bitLength)
			if err != nil {
				t.Fatal(err)
			}
			want := make([]fr.Element, rows+1)
			want[0].SetOne()
			for row := 1; row <= rows; row++ {
				for column := 0; column <= item.bitLength; column++ {
					index := column - 1
					if column != 0 && item.packed[index/8]&(1<<(index%8)) == 0 {
						continue
					}
					var sample [1]fr.Element
					matrix.ringEvaluations(row, column, sample[:])
					want[row].Add(&want[row], &sample[0])
				}
			}
			if !slices.Equal(got, want) {
				t.Fatal("degree-one form differs from the selected column sum")
			}
		})
	}
	if _, err := matrix.WitnessForm([]byte{0, 8}, 11); err == nil {
		t.Fatal("degree-one form accepted a bit in the padding")
	}
}

func TestBN254FrontierWitnessForms(t *testing.T) {
	if os.Getenv("PRAXIS_MEASURE_BN254_FRONTIER_FORMS") != "true" {
		t.Skip("full-size form measurement is opt-in")
	}
	const witnessBits, forms = 519_509, 4_176
	seed := sha256.Sum256([]byte("zenon-btc-vault/praxis/bn254/frontier-form-matrix"))
	stream := sha3.NewSHAKE256()
	stream.Write([]byte("zenon-btc-vault/praxis/bn254/frontier-form-witness"))
	packed := make([]byte, (witnessBits+7)/8)
	stream.Read(packed)
	packed[len(packed)-1] &= (1 << (witnessBits % 8)) - 1
	for _, degree := range []int{1, 8} {
		t.Run(fmt.Sprintf("degree-%d", degree), func(t *testing.T) {
			rows := forms/degree - 1
			matrix, err := newBN254FormMatrix(seed, degree, rows)
			if err != nil {
				t.Fatal(err)
			}
			// Include the constant column and count the nonzero blocks
			// of the exact witness passed to the production form code.
			columns := 1
			for start := 0; start < witnessBits; start += degree {
				for bit := start; bit < min(witnessBits, start+degree); bit++ {
					if packed[bit/8]&(1<<(bit%8)) != 0 {
						columns++
						break
					}
				}
			}
			started := time.Now()
			form, err := matrix.WitnessForm(packed, witnessBits)
			elapsed := time.Since(started)
			if err != nil {
				t.Fatal(err)
			}
			if len(form) != forms || !form[0].IsOne() || form[len(form)-1].IsZero() {
				t.Fatal("frontier form has an unexpected shape")
			}
			digest := sha256.New()
			for i := range form {
				encoded := form[i].Bytes()
				digest.Write(encoded[:])
			}
			t.Logf("BN254_FRONTIER_WITNESS_FORM ring_degree=%d rows=%d witness_bits=%d forms=%d field_samples=%d elapsed_seconds=%.3f sha256=%x",
				degree, rows, witnessBits, len(form), rows*degree*columns, elapsed.Seconds(), digest.Sum(nil))
		})
	}
}
