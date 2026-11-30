package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"time"
)

type praxisProgress struct {
	destination                        io.Writer
	direction                          string
	total, transferred, interval, next int64
	started                            time.Time
}

func newPraxisProgress(destination io.Writer, direction string, total int64) *praxisProgress {
	interval := (total-1)/100 + 1
	return &praxisProgress{destination: destination, direction: direction, total: total,
		interval: interval, next: interval, started: time.Now()}
}

func (p *praxisProgress) Write(data []byte) (int, error) {
	p.transferred += min(int64(len(data)), p.total-p.transferred)
	if p.next > 0 && p.transferred >= p.next {
		fmt.Fprintf(p.destination, "PRAXIS_STREAM_PROGRESS direction=%s transferred_bytes=%d total_bytes=%d elapsed_seconds=%d\n",
			p.direction, p.transferred, p.total, time.Since(p.started)/time.Second)
		p.next = 0
		if p.transferred < p.total {
			p.next = p.transferred + min(p.interval, p.total-p.transferred)
		}
	}
	return len(data), nil
}

func openPraxisProgress() (io.Writer, func()) {
	fd, err := strconv.Atoi(os.Getenv("PRAXIS_PROGRESS_FD"))
	if err != nil || fd < 3 {
		return io.Discard, func() {}
	}
	file := os.NewFile(uintptr(fd), "Praxis progress")
	if file == nil {
		return io.Discard, func() {}
	}
	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		_ = file.Close()
		return io.Discard, func() {}
	}
	return file, func() { _ = file.Close() }
}
