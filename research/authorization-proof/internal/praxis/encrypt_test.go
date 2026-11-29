package praxis

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	bw6cs "github.com/consensys/gnark/constraint/bw6-761"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

type ciphertextFixture struct {
	Secret frontend.Variable
}

func (c *ciphertextFixture) Define(api frontend.API) error {
	api.AssertIsBoolean(c.Secret)
	api.AssertIsEqual(c.Secret, 1)
	return nil
}

func cipherFixture(t *testing.T) (*bqs.WideLinkedSystem, Parameters, [32]byte) {
	t.Helper()
	cs, err := frontend.Compile(fr.Modulus(), r1cs.NewBuilder, &ciphertextFixture{})
	if err != nil {
		t.Fatal(err)
	}
	statement, err := bqs.NewWideLinkedSystem(1, []bqs.WideLinkedBlock{
		{Source: cs.(*bw6cs.R1CS), Inputs: []bqs.WideLinkedInput{{Shared: 0}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	p := Parameters{
		RingDegree: 2, MatrixRows: 3, LeftLegs: 2, RightLegs: 2, QuotientChunks: 3, RemainderChunks: 1,
		ExtensionConstant: *new(fr.Element).SetUint64(5), SearchRange: 16,
	}
	return statement, p, sha256.Sum256([]byte("Praxis ciphertext test statement"))
}

func TestPraxisCiphertextLayout(t *testing.T) {
	statement, p, binding := cipherFixture(t)
	message := []byte("ciphertext layout fixture")
	size, err := CiphertextSize(p, statement, len(message))
	if err != nil {
		t.Fatal(err)
	}
	var encoded bytes.Buffer
	n, err := Encrypt(t.Context(), p, statement, binding, message, &encoded, size-1)
	if n != 0 || encoded.Len() != 0 || !errors.Is(err, ErrCiphertextBudget) {
		t.Fatalf("insufficient budget must fail before writing, got %d bytes and %v", n, err)
	}
	n, err = Encrypt(t.Context(), p, statement, binding, message, &encoded, size)
	if err != nil || n != size || encoded.Len() != int(size) {
		t.Fatalf("ciphertext size %d, expected %d: %v", n, size, err)
	}
	changed := binding
	changed[0] ^= 1
	if _, err := OpenCiphertext(p, statement, changed, len(message), bytes.NewReader(encoded.Bytes()), size); err == nil {
		t.Fatal("a changed statement binding was accepted")
	}
	input := bytes.NewReader(encoded.Bytes())
	opened, err := OpenCiphertext(p, statement, binding, len(message), input, size)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= statement.WitnessBits(); i++ {
		g1, g2, err := opened.ReadCoordinate()
		if err != nil {
			t.Fatal(err)
		}
		if len(g1) != 2*p.LeftLegs+1 || len(g2) != 12*p.RightLegs {
			t.Fatal("wrong Praxis coordinate point counts")
		}
	}
	if _, _, err := opened.ReadCoordinate(); !errors.Is(err, io.EOF) {
		t.Fatal("coordinate boundary must end before the auxiliary bases")
	}
	l := opened.layout
	for range l.quotientWidth + l.remainderWidth - l.remainderWidth/l.coset {
		var point bw6.G1Affine
		if err := readG1(input, &point); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 * (l.legs + l.cells*(p.QuotientChunks+p.RemainderChunks) + 3*(l.forms-1) + 5*(2*l.forms-1)) {
		var point bw6.G2Affine
		if err := readG2(input, &point); err != nil {
			t.Fatal(err)
		}
	}
	if input.Len() != 0 {
		t.Fatal("unexpected bytes after the complete ciphertext")
	}
}
