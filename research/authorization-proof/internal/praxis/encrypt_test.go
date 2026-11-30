package praxis

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"math/big"
	"testing"

	bw6 "github.com/consensys/gnark-crypto/ecc/bw6-761"
	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	bw6cs "github.com/consensys/gnark/constraint/bw6-761"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
)

type ciphertextFixture struct {
	Secret, Expected frontend.Variable
}

func (c *ciphertextFixture) Define(api frontend.API) error {
	api.AssertIsBoolean(c.Secret)
	api.AssertIsEqual(c.Secret, c.Expected)
	return nil
}

func cipherFixture(t *testing.T) (*bqs.WideLinkedSystem, Parameters, [32]byte) {
	t.Helper()
	statement := fixedCipherStatement(t, fr.One())
	p := Parameters{
		RingDegree: 2, MatrixRows: 3, LeftLegs: 2, RightLegs: 2, QuotientChunks: 3, RemainderChunks: 1,
		ExtensionConstant: *new(fr.Element).SetUint64(5), SearchRange: 16,
	}
	return statement, p, sha256.Sum256([]byte("Praxis ciphertext test statement"))
}

func fixedCipherStatement(t *testing.T, expected fr.Element) *bqs.WideLinkedSystem {
	t.Helper()
	cs, err := frontend.Compile(fr.Modulus(), r1cs.NewBuilder, &ciphertextFixture{})
	if err != nil {
		t.Fatal(err)
	}
	statement, err := bqs.NewWideLinkedSystem(1, []bqs.WideLinkedBlock{
		{Source: cs.(*bw6cs.R1CS), Inputs: []bqs.WideLinkedInput{{Shared: 0}, {Shared: -1, Fixed: expected}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return statement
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
	other := fixedCipherStatement(t, fr.Element{})
	otherSize, err := CiphertextSize(p, other, len(message))
	if err != nil || otherSize != size {
		t.Fatalf("the changed fixed value should retain its ciphertext dimensions: %v", err)
	}
	if _, err := OpenCiphertext(p, other, binding, len(message), bytes.NewReader(encoded.Bytes()), size); err == nil {
		t.Fatal("a different equation with the same dimensions and binding was accepted")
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
	packed, err := statement.Pack(fr.Vector{fr.One()})
	if err != nil {
		t.Fatal(err)
	}
	search := SearchBudget{BabySteps: 32, GiantSteps: 256}
	recovered, err := Decrypt(t.Context(), p, statement, binding, packed, len(message),
		bytes.NewReader(encoded.Bytes()), size, search)
	if err != nil || !bytes.Equal(recovered, message) {
		t.Fatalf("valid witness did not authenticate the original payload: %v", err)
	}
	pin := sha256.Sum256(encoded.Bytes())
	recovered, err = DecryptPinned(t.Context(), p, statement, binding, packed, len(message), bytes.NewReader(encoded.Bytes()), size, search, pin)
	if err != nil || !bytes.Equal(recovered, message) {
		t.Fatalf("the complete ciphertext digest did not authenticate the original payload: %v", err)
	}
	wrongPin := pin
	wrongPin[0] ^= 1
	if _, err := DecryptPinned(t.Context(), p, statement, binding, packed, len(message), bytes.NewReader(encoded.Bytes()), size,
		search, wrongPin); !errors.Is(err, ErrCiphertextDigest) {
		t.Fatalf("the changed ciphertext digest must refuse opening: %v", err)
	}
	skipped := 0
	for skipped < l.bits && packed[skipped/8]&(1<<(skipped%8)) != 0 {
		skipped++
	}
	if skipped == l.bits {
		t.Fatal("the fixture needs an unselected coordinate")
	}
	changedUnselected := bytes.Clone(encoded.Bytes())
	changedUnselected[headerBytes+len(message)+payloadTag+(skipped+1)*len(opened.record)] ^= 1
	if _, err := DecryptPinned(t.Context(), p, statement, binding, packed, len(message), bytes.NewReader(changedUnselected),
		size, search, pin); !errors.Is(err, ErrCiphertextDigest) {
		t.Fatalf("the digest must include unselected coordinate bytes: %v", err)
	}
	truncated := bytes.NewReader(encoded.Bytes()[:encoded.Len()-1])
	if _, err := Decrypt(t.Context(), p, statement, binding, packed, len(message), truncated, size, search); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a truncated auxiliary section must fail to open: %v", err)
	}
	trailing := io.MultiReader(bytes.NewReader(encoded.Bytes()), bytes.NewReader([]byte{0}))
	if _, err := Decrypt(t.Context(), p, statement, binding, packed, len(message), trailing, size, search); err == nil {
		t.Fatal("trailing bytes after the auxiliary section were accepted")
	}
	invalid := make([]byte, len(packed))
	if _, err := Decrypt(t.Context(), p, statement, binding, invalid, len(message),
		bytes.NewReader(encoded.Bytes()), size, search); err == nil {
		t.Fatal("an invalid witness opened the ciphertext")
	}
	badPoint := bytes.Clone(encoded.Bytes())
	firstG2 := headerBytes + len(message) + payloadTag + l.g1PerCoordinate*bw6.SizeOfG1AffineCompressed
	for i := range bw6.SizeOfG2AffineCompressed {
		badPoint[firstG2+i] = 0xff
	}
	malformed, err := OpenCiphertext(p, statement, binding, len(message), bytes.NewReader(badPoint), size)
	if err != nil {
		t.Fatal(err)
	}
	if left, right, err := malformed.ReadCoordinate(); err == nil || left != nil || right != nil {
		t.Fatal("a malformed coordinate returned group points")
	}
	if _, _, err := malformed.ReadCoordinate(); err == nil {
		t.Fatal("coordinate reads continued after a decoding error")
	}
	encoded.Bytes()[headerBytes] ^= 1
	if _, err := Decrypt(t.Context(), p, statement, binding, packed, len(message),
		bytes.NewReader(encoded.Bytes()), size, search); err == nil {
		t.Fatal("an altered authenticated payload opened")
	}
}

func TestSignedSearch(t *testing.T) {
	_, _, g1, g2 := bw6.Generators()
	base, err := bw6.Pair([]bw6.G1Affine{g1}, []bw6.G2Affine{g2})
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int64{-90, -64, -1, 0, 1, 77, 90} {
		var target bw6.GT
		target.Exp(base, big.NewInt(offset))
		found, err := searchSigned(t.Context(), base, target, big.NewInt(90), SearchBudget{BabySteps: 11, GiantSteps: 10})
		if err != nil || found.Cmp(big.NewInt(offset)) != 0 {
			t.Fatalf("offset %d, recovered %v: %v", offset, found, err)
		}
	}
	var target bw6.GT
	target.Exp(base, big.NewInt(-91))
	if _, err := searchSigned(t.Context(), base, target, big.NewInt(90), SearchBudget{BabySteps: 11, GiantSteps: 10}); !errors.Is(err, ErrSearchBudget) {
		t.Fatalf("out-of-range logarithm should be refused: %v", err)
	}
}
