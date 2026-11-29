package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bw6-761/fr"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

var errPraxisPrefix = errors.New("retained the first Praxis coordinate batch")

type praxisPrefix struct {
	bytes.Buffer
	writes int
}

func (p *praxisPrefix) Write(data []byte) (int, error) {
	if p.writes == 3 {
		return 0, errPraxisPrefix
	}
	if p.Len()+len(data) > 1<<20 {
		return 0, errors.New("Praxis qualification exceeds the prefix cap")
	}
	p.writes++
	return p.Buffer.Write(data)
}

func checkWidePraxisCiphertext(t *testing.T, system *bqs.WideLinkedSystem, binding [32]byte) {
	t.Helper()
	p := praxis.Parameters{
		RingDegree: 64, MatrixRows: 77, LeftLegs: 104, RightLegs: 24,
		QuotientChunks: 11, RemainderChunks: 8, ExtensionConstant: *new(fr.Element).SetUint64(5),
		SearchRange: 1_736_375_024_658_487,
	}
	payload := []byte("retained Proof B ciphertext fixture")
	budget, err := praxis.CiphertextSize(p, system, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	var prefix praxisPrefix
	started := time.Now()
	written, err := praxis.Encrypt(t.Context(), p, system, binding, payload, &prefix, budget)
	if !errors.Is(err, errPraxisPrefix) || written != int64(prefix.Len()) {
		t.Fatalf("expected the prefix writer to stop the stream, got %d bytes and %v", written, err)
	}
	elapsed := time.Since(started)
	input := bytes.NewReader(prefix.Bytes())
	opened, err := praxis.OpenCiphertext(p, system, binding, len(payload), input, budget)
	if err != nil {
		t.Fatal(err)
	}
	coordinates := 0
	for input.Len() > 0 {
		g1, g2, err := opened.ReadCoordinate()
		if err != nil {
			t.Fatal(err)
		}
		if len(g1) != 2*p.LeftLegs+1 || len(g2) != 12*p.RightLegs || g1[0].IsInfinity() {
			t.Fatal("invalid Praxis coordinate batch")
		}
		coordinates++
	}
	if coordinates != 16 {
		t.Fatalf("wrong number of encoded coordinates %d", coordinates)
	}
	t.Logf("WIDE_RELEASE_PRAXIS_ENCRYPT_PREFIX witness_bits=%d coordinates=%d group_points=%d bytes=%d full_size=%d elapsed_ms=%d sha256=%x complete=false",
		system.WitnessBits(), coordinates, coordinates*(2*p.LeftLegs+1+12*p.RightLegs), written, budget,
		elapsed.Milliseconds(), sha256.Sum256(prefix.Bytes()))
}
