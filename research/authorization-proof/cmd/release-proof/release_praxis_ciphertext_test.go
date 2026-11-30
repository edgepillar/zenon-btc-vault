package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/bqs"
	"github.com/edgepillar/zenon-btc-vault/research/authorization-proof/internal/praxis"
)

const maxPraxisSampleBatches = 64

var registeredPraxisSampleBatches = flag.Int("praxis-registered-sample-batches", 8, "coordinate batches measured after the retained prefix")

func TestRegisteredPraxisCiphertext(t *testing.T) {
	directory := os.Getenv("RELEASE_PRAXIS_REGISTRATION")
	if directory == "" {
		t.Skip("The hosted job supplies the pinned registration archive")
	}
	if *registeredPraxisSampleBatches < 1 || *registeredPraxisSampleBatches > maxPraxisSampleBatches {
		t.Fatal("the registered Praxis sample batch count exceeds its limits")
	}
	pin := os.Getenv("REGISTRATION_RECORD_SHA")
	selection, err := loadPraxisRegistration(directory, pin)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := selection.publicStatement()
	if err != nil {
		t.Fatal(err)
	}
	statementID, err := statement.StatementDigest()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("WIDE_RELEASE_PRAXIS_REGISTERED instance=%x registration_sha256=%x verifying_key_sha256=%s statement_sha256=%x",
		selection.instance, selection.binding, selection.record.VerifyingKeySHA256, statementID)
	prefix := checkWidePraxisCiphertext(t, statement, selection.parameters(), [32]byte(selection.binding), *registeredPraxisSampleBatches)
	if selection.record.Schema == fusedPraxisRegistration {
		header := prefix[:min(len(prefix), 32<<10)]
		tool := exec.CommandContext(t.Context(), os.Getenv("RELEASE_PRAXIS_PROOF_TOOL"), "praxis-check-header", directory, pin, "35")
		tool.Stdin = bytes.NewReader(header)
		output, err := tool.Output()
		if err != nil {
			t.Fatal(err)
		}
		marker := []byte("PRAXIS_PLAN instance=" + selection.record.Instance + " registration_sha256=" + pin + " ")
		if bytes.Count(output, marker) != 1 {
			t.Fatal("the Praxis header command did not report the selected registration once")
		}
		legacy := selection
		legacy.record.Schema = optimizedPraxisRegistration
		oldStatement, err := legacy.publicStatement()
		if err != nil {
			t.Fatal(err)
		}
		oldSize, err := praxis.CiphertextSize(legacy.parameters(), oldStatement, 35)
		if err != nil {
			t.Fatal(err)
		}
		_, err = praxis.OpenCiphertext(legacy.parameters(), oldStatement, [32]byte(selection.binding), 35,
			bytes.NewReader(header), oldSize)
		if err == nil || !strings.Contains(err.Error(), "equations or parameters differ from the selected statement") {
			t.Fatalf("expected the schema 4 statement to refuse the schema 5 header: %v", err)
		}
		t.Log("PRAXIS_REGISTRATION_HEADER schema=5 selected_header=accepted schema_4_statement=rejected")
	}
}

var errPraxisPrefix = errors.New("finished the bounded Praxis coordinate sample")

type praxisPrefix struct {
	bytes.Buffer
	writes, sampleBatches   int
	batchBytes, sampleBytes int
	firstBatch, lastBatch   time.Time
}

func (p *praxisPrefix) Write(data []byte) (int, error) {
	if p.writes == 3+p.sampleBatches {
		return 0, errPraxisPrefix
	}
	if p.writes >= 3 {
		if len(data) != p.batchBytes || p.sampleBytes+len(data) > 56<<20 {
			return 0, errors.New("invalid size in the bounded Praxis sample")
		}
		p.writes++
		p.sampleBytes += len(data)
		p.lastBatch = time.Now()
		return len(data), nil
	}
	if p.Len()+len(data) > 1<<20 {
		return 0, errors.New("Praxis qualification exceeds the prefix cap")
	}
	p.writes++
	n, err := p.Buffer.Write(data)
	if p.writes == 3 {
		p.batchBytes = n
		p.firstBatch = time.Now()
	}
	return n, err
}

func checkWidePraxisCiphertext(t *testing.T, system *bqs.WideLinkedSystem, p praxis.Parameters, binding [32]byte, sampleBatches int) []byte {
	t.Helper()
	payload := []byte("retained Proof B ciphertext fixture")
	budget, err := praxis.CiphertextSize(p, system, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	prefix := praxisPrefix{sampleBatches: sampleBatches}
	started := time.Now()
	written, err := praxis.Encrypt(t.Context(), p, system, binding, payload, &prefix, budget)
	if !errors.Is(err, errPraxisPrefix) || written != int64(prefix.Len()+prefix.sampleBytes) ||
		prefix.sampleBytes != prefix.batchBytes*sampleBatches {
		t.Fatalf("expected the prefix writer to stop the stream, got %d bytes and %v", written, err)
	}
	elapsed := prefix.firstBatch.Sub(started)
	coordinates, decodeTime := readPraxisPrefix(t, p, system, binding, len(payload), prefix.Bytes(), budget)
	if coordinates != 16 {
		t.Fatalf("wrong number of encoded coordinates %d", coordinates)
	}
	t.Logf("WIDE_RELEASE_PRAXIS_ENCRYPT_PREFIX witness_bits=%d coordinates=%d group_points=%d bytes=%d full_size=%d elapsed_ms=%d sha256=%x complete=false",
		system.WitnessBits(), coordinates, coordinates*(2*p.LeftLegs+1+12*p.RightLegs), prefix.Len(), budget,
		elapsed.Milliseconds(), sha256.Sum256(prefix.Bytes()))
	if sampleBatches > 0 {
		sampleCoordinates := coordinates * sampleBatches
		t.Logf("WIDE_RELEASE_PRAXIS_COORDINATE_RATE coordinates=%d group_points=%d bytes=%d elapsed_ms=%d retained_bytes=0",
			sampleCoordinates, sampleCoordinates*(2*p.LeftLegs+1+12*p.RightLegs), prefix.sampleBytes,
			prefix.lastBatch.Sub(prefix.firstBatch).Milliseconds())
		workers := runtime.GOMAXPROCS(1)
		defer runtime.GOMAXPROCS(workers)
		serialCoordinates, serialTime := readPraxisPrefix(t, p, system, binding, len(payload), prefix.Bytes(), budget)
		if serialCoordinates != coordinates {
			t.Fatal("parallel decoding changed the coordinate count")
		}
		t.Logf("WIDE_RELEASE_PRAXIS_DECODE group_points=%d workers=%d serial_ms=%d parallel_ms=%d",
			coordinates*(2*p.LeftLegs+1+12*p.RightLegs), workers, serialTime.Milliseconds(), decodeTime.Milliseconds())
	}
	return prefix.Bytes()
}

func readPraxisPrefix(t *testing.T, p praxis.Parameters, system *bqs.WideLinkedSystem, binding [32]byte,
	payloadBytes int, data []byte, budget int64) (int, time.Duration) {
	t.Helper()
	input := bytes.NewReader(data)
	opened, err := praxis.OpenCiphertext(p, system, binding, payloadBytes, input, budget)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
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
	return coordinates, time.Since(started)
}
