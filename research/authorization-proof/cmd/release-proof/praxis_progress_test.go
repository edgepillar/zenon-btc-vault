package main

import (
	"bytes"
	"reflect"
	"regexp"
	"testing"
)

func TestPraxisStreamProgressReportsOnlyBoundedCounts(t *testing.T) {
	var output bytes.Buffer
	progress := newPraxisProgress(&output, "read", 200)
	for _, data := range [][]byte{[]byte("z"), []byte("z"), bytes.Repeat([]byte("z"), 241), []byte("z")} {
		if n, err := progress.Write(data); err != nil || n != len(data) {
			t.Fatalf("progress did not report the write: %d, %v", n, err)
		}
	}
	lines := bytes.Split(bytes.TrimSuffix(output.Bytes(), []byte("\n")), []byte("\n"))
	format := regexp.MustCompile(`^PRAXIS_STREAM_PROGRESS direction=read transferred_bytes=([0-9]+) total_bytes=200 elapsed_seconds=[0-9]+$`)
	var reported []string
	for _, line := range lines {
		match := format.FindSubmatch(line)
		if match == nil {
			t.Fatalf("unexpected progress output: %q", line)
		}
		reported = append(reported, string(match[1]))
	}
	if !reflect.DeepEqual(reported, []string{"2", "200"}) {
		t.Fatalf("progress should report the threshold and the exact byte cap once: %v", reported)
	}
}
