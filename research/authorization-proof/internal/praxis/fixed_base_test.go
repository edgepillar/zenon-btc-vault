package praxis

import (
	"crypto/sha512"
	"encoding/binary"
	"math/big"
	"testing"
	"time"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
)

func TestFixedBaseGroupEncoding(t *testing.T) {
	scalars := fr.Vector{fr.Element{}, fr.One()}
	var power big.Int
	power.SetUint64(1)
	for range fr.Bits {
		scalars = append(scalars, *new(fr.Element).SetBigInt(&power))
		power.Lsh(&power, 1)
	}
	last := new(big.Int).Sub(fr.Modulus(), big.NewInt(1))
	scalars = append(scalars, *new(fr.Element).SetBigInt(last))
	for i := range 4096 {
		seed := binary.BigEndian.AppendUint64([]byte("Praxis fixed-base comparison"), uint64(i))
		sample := sha512.Sum512(seed)
		scalars = append(scalars, *new(fr.Element).SetBytes(sample[:]))
	}
	_, _, g1, g2 := bw6.Generators()
	ctx := t.Context()
	started := time.Now()
	mulG1, err := fixedBaseMultiplier[bw6.G1Affine, bw6.G1Jac, *bw6.G1Affine, *bw6.G1Jac](ctx, g1, bw6.BatchJacobianToAffineG1)
	if err != nil {
		t.Fatal(err)
	}
	mulG2, err := fixedBaseMultiplier[bw6.G2Affine, bw6.G2Jac, *bw6.G2Affine, *bw6.G2Jac](ctx, g2, batchAffineG2)
	if err != nil {
		t.Fatal(err)
	}
	setup := time.Since(started)
	started = time.Now()
	wantG1 := bw6.BatchScalarMultiplicationG1(&g1, scalars)
	wantG2 := bw6.BatchScalarMultiplicationG2(&g2, scalars)
	reference := time.Since(started)
	started = time.Now()
	gotG1, gotG2 := mulG1(scalars), mulG2(scalars)
	measured := time.Since(started)
	for i := range scalars {
		if gotG1[i].Bytes() != wantG1[i].Bytes() || gotG2[i].Bytes() != wantG2[i].Bytes() {
			t.Fatalf("fixed-base encoding differs from gnark-crypto at scalar %d", i)
		}
	}
	t.Logf("PRAXIS_FIXED_BASE_COMPARISON scalars=%d groups=2 encodings_equal=true table_ms=%d reference_ms=%d fixed_base_ms=%d",
		len(scalars), setup.Milliseconds(), reference.Milliseconds(), measured.Milliseconds())
}
