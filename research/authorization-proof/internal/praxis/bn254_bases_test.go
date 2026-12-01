package praxis

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

func bn254Fixture(t *testing.T) (*bqs.LinkedQuadraticSystem, BN254Parameters) {
	t.Helper()
	return bn254RepeatedFixture(t, 1), BN254Parameters{RingDegree: 2, MatrixRows: 1, LeftLegs: 1, RightLegs: 2,
		QuotientChunks: 2, RemainderChunks: 1, ExtensionConstant: *new(fr.Element).SetUint64(5), SearchRange: 16}
}

func bn254RepeatedFixture(t *testing.T, repetitions int) *bqs.LinkedQuadraticSystem {
	t.Helper()
	source, err := frontend.Compile(fr.Modulus(), r1cs.NewBuilder, &ciphertextFixture{})
	if err != nil {
		t.Fatal(err)
	}
	block := bqs.LinkedBlock{Source: source.(*bn254cs.R1CS),
		Inputs: []bqs.LinkedInput{{Shared: 0}, {Shared: -1, Fixed: fr.One()}},
	}
	blocks := make([]bqs.LinkedBlock, repetitions)
	for i := range blocks {
		blocks[i] = block
	}
	linked, err := bqs.NewLinkedSystem(1, blocks)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := linked.SubstituteProducts(2)
	if err != nil {
		t.Fatal(err)
	}
	return statement
}

func TestBN254AuxiliaryBases(t *testing.T) {
	statement, p := bn254Fixture(t)
	layout, err := bn254CipherLayout(p, statement)
	if err != nil {
		t.Fatal(err)
	}
	coins, err := newBN254Coins(t.Context(), layout, statement)
	if err != nil {
		t.Fatal(err)
	}
	g1, g2 := layout.auxiliaryPointCounts()
	size := g1*bn254.SizeOfG1AffineCompressed + g2*bn254.SizeOfG2AffineCompressed
	var encoded bytes.Buffer
	writer, err := newBN254PointWriter(t.Context(), &encoded, size, coins.alpha)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeCurveBases[fr.Element, *fr.Element](layout, coins, writer.writeG1, writer.writeG2); err != nil {
		t.Fatal(err)
	}
	if writer.written != size || int64(encoded.Len()) != size {
		t.Fatalf("wrote %d bytes, expected %d", writer.written, size)
	}
	readG1 := func(scalar fr.Element) {
		t.Helper()
		var got, want bn254.G1Affine
		n, err := got.SetBytes(encoded.Next(bn254.SizeOfG1AffineCompressed))
		want.ScalarMultiplicationBase(scalar.BigInt(new(big.Int)))
		if err != nil || n != bn254.SizeOfG1AffineCompressed || got != want {
			t.Fatalf("unexpected BN254 G1 base: %v", err)
		}
	}
	for i := range layout.quotientWidth {
		var scalar fr.Element
		scalar.Exp(coins.tau, big.NewInt(int64(i))).Mul(&scalar, &coins.zeta)
		readG1(scalar)
	}
	for i := 1; i < layout.remainderWidth; i++ {
		if i%layout.coset != 0 {
			var scalar fr.Element
			scalar.Exp(coins.tau, big.NewInt(int64(i))).Mul(&scalar, &coins.zetaRem)
			readG1(scalar)
		}
	}
	for i := range g2 / 2 {
		var ordinary, scaled, want bn254.G2Affine
		_, ordinaryErr := ordinary.SetBytes(encoded.Next(bn254.SizeOfG2AffineCompressed))
		_, scaledErr := scaled.SetBytes(encoded.Next(bn254.SizeOfG2AffineCompressed))
		want.ScalarMultiplication(&ordinary, coins.alpha.BigInt(new(big.Int)))
		if ordinaryErr != nil || scaledErr != nil || scaled != want {
			t.Fatalf("invalid BN254 G2 pair at %d: %v, %v", i, ordinaryErr, scaledErr)
		}
		if i == int64(layout.legs) {
			var exponent fr.Element
			exponent.Div(&coins.domain.KeyVanishing, &coins.zeta).Mul(&exponent, &coins.left[0]).Mul(&exponent, &coins.right[0].scale)
			want.ScalarMultiplicationBase(exponent.BigInt(new(big.Int)))
			if ordinary != want {
				t.Fatal("the first quotient base must use the key vanishing polynomial")
			}
		}
	}
	if encoded.Len() != 0 {
		t.Fatal("unexpected trailing auxiliary bytes")
	}
	if n, pin, err := MeasureBN254Auxiliary(t.Context(), p, statement, size-1); n != 0 || pin != [32]byte{} || !errors.Is(err, ErrCiphertextBudget) {
		t.Fatalf("expected a preflight budget refusal, got %d bytes and %v", n, err)
	}
}
