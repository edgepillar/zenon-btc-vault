package praxis

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func TestBN254FixedBase(t *testing.T) {
	const count = 4096
	scalars := make(fr.Vector, count)
	one := big.NewInt(1)
	scalars[1].SetBigInt(new(big.Int).Sub(fr.Modulus(), one))
	for i := range fr.Bits {
		scalars[i+2].SetBigInt(new(big.Int).Lsh(one, uint(i)))
	}
	for i := fr.Bits + 2; i < len(scalars); i++ {
		seed := sha256.Sum256(binary.BigEndian.AppendUint64(nil, uint64(i)))
		scalars[i].SetBytes(seed[:])
	}
	start := time.Now()
	writer, err := newBN254PointWriter(t.Context(), io.Discard, 0, fr.One())
	if err != nil {
		t.Fatal(err)
	}
	setup := time.Since(start)
	start = time.Now()
	wantG1 := bn254.BatchScalarMultiplicationG1(&writer.g1, scalars)
	wantG2 := bn254.BatchScalarMultiplicationG2(&writer.g2, scalars)
	reference := time.Since(start)
	start = time.Now()
	gotG1, gotG2 := writer.mulG1(scalars), writer.mulG2(scalars)
	reused := time.Since(start)
	for i := range scalars {
		if gotG1[i].Bytes() != wantG1[i].Bytes() || gotG2[i].Bytes() != wantG2[i].Bytes() {
			t.Fatalf("fixed-base BN254 encoding differs at scalar %d", i)
		}
	}
	t.Logf("BN254_FIXED_BASE scalars=%d groups=2 setup_ms=%d reference_ms=%d reused_ms=%d encodings_equal=true",
		count, setup.Milliseconds(), reference.Milliseconds(), reused.Milliseconds())
}
