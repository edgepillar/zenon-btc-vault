package main

import (
	"fmt"
	"os"
)

func main() {
	args := os.Args[1:]
	if len(args) != 3 || args[0] != "benchmark" || (args[1] != "direct" && args[1] != "segments") {
		fmt.Fprintln(os.Stderr, "Use benchmark direct|segments <pinned-acceptance.json>")
		os.Exit(2)
	}
	if err := benchmark(args[1], args[2]); err != nil {
		fmt.Fprintf(os.Stderr, "Settlement benchmark failed: %v\n", err)
		os.Exit(1)
	}
}
