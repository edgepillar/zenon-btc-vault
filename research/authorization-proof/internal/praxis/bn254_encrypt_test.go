package praxis

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func TestBN254CiphertextStream(t *testing.T) {
	statement, p := bn254Fixture(t)
	binding := sha256.Sum256([]byte("bound BN254 fixture"))
	payload := []byte("BN254 fixture payload")
	size, err := BN254CiphertextSize(p, statement, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	var encoded bytes.Buffer
	if n, err := EncryptBN254(t.Context(), p, statement, binding, payload, &encoded, size-1); !errors.Is(err, ErrCiphertextBudget) || n != 0 || encoded.Len() != 0 {
		t.Fatalf("expected a preflight budget refusal: %d, %v", n, err)
	}
	if n, err := EncryptBN254(t.Context(), p, statement, binding, payload, &encoded, size); err != nil || n != size || int64(encoded.Len()) != size {
		t.Fatalf("expected a complete BN254 ciphertext: %d, %v", n, err)
	}
	header := encoded.Next(bn254HeaderBytes)
	const magicBytes = len(bn254StreamMagic)
	if string(header[:magicBytes]) != bn254StreamMagic || !bytes.Equal(header[magicBytes:magicBytes+sha256.Size], binding[:]) {
		t.Fatal("the BN254 header differs from the registered binding")
	}
	layout, err := bn254CipherLayout(p, statement)
	if err != nil {
		t.Fatal(err)
	}
	statementID, err := statement.StatementDigest()
	if err != nil {
		t.Fatal(err)
	}
	extension := p.ExtensionConstant.Bytes()
	digest := layout.layoutDigest(statementID, "zenon-btc-vault/praxis/bn254/layout/v1", extension[:])
	if !bytes.Equal(header[magicBytes+sha256.Size:magicBytes+2*sha256.Size], digest[:]) {
		t.Fatal("the BN254 header does not bind the exact layout")
	}
	var alphaKey bn254.GT
	if err := alphaKey.SetBytes(header[magicBytes+3*sha256.Size : len(header)-nonceBytes-4]); err != nil || !alphaKey.IsInSubGroup() {
		t.Fatalf("invalid BN254 GT encoding: %v", err)
	}
	sealed := int(binary.BigEndian.Uint32(header[len(header)-4:]))
	if sealed != len(payload)+payloadTag || bytes.Equal(encoded.Next(sealed), payload) {
		t.Fatal("the payload does not have the expected authenticated framing")
	}
	checkG1 := func(count int) {
		t.Helper()
		for range count {
			var point bn254.G1Affine
			n, err := point.SetBytes(encoded.Next(bn254.SizeOfG1AffineCompressed))
			if err != nil || n != bn254.SizeOfG1AffineCompressed {
				t.Fatalf("invalid BN254 G1 encoding: %v", err)
			}
		}
	}
	checkG2 := func(count int) {
		t.Helper()
		for range count {
			var point bn254.G2Affine
			n, err := point.SetBytes(encoded.Next(bn254.SizeOfG2AffineCompressed))
			if err != nil || n != bn254.SizeOfG2AffineCompressed {
				t.Fatalf("invalid BN254 G2 encoding: %v", err)
			}
		}
	}
	for range statement.WitnessBits() + 1 {
		checkG1(layout.g1PerCoordinate)
		checkG2(layout.g2PerCoordinate)
	}
	g1, g2 := layout.auxiliaryPointCounts()
	checkG1(int(g1))
	checkG2(int(g2))
	if encoded.Len() != 0 {
		t.Fatal("unexpected bytes after the full BN254 ciphertext")
	}
	checkBN254FormColumns(t, [32]byte(header[magicBytes+2*sha256.Size:magicBytes+3*sha256.Size]), layout)
	t.Logf("BN254_CIPHERTEXT_FIXTURE bytes=%d witness_bits=%d", size, statement.WitnessBits())
}

func checkBN254FormColumns(t *testing.T, seed [32]byte, layout streamLayout[fr.Element]) {
	t.Helper()
	matrix, err := newBN254FormMatrix(seed, layout.RingDegree, layout.MatrixRows)
	if err != nil {
		t.Fatal(err)
	}
	const witnessBits = 5
	const witness = 0b10101
	form, err := matrix.WitnessForm([]byte{witness}, witnessBits)
	if err != nil {
		t.Fatal(err)
	}
	points := tieEvaluationPoints[fr.Element, *fr.Element](layout.omega, *new(fr.Element).SetUint64(17))
	var got [3]fr.Element
	if err := matrix.EvaluateColumns(witnessBits, points, func(index int, column [3]fr.Element) error {
		if index == 0 || witness&(1<<(index-1)) != 0 {
			for i := range got {
				got[i].Add(&got[i], &column[i])
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i, point := range points {
		var want fr.Element
		for j := len(form) - 1; j >= 0; j-- {
			want.Mul(&want, &point).Add(&want, &form[j])
		}
		if got[i] != want {
			t.Fatalf("BN254 columns differ from the witness form at point %d", i)
		}
	}
}
