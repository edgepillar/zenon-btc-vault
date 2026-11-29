package main

import (
	"errors"
	"fmt"
	"os"
)

func run(args []string) error {
	switch {
	case len(args) == 3 && args[0] == "benchmark" && (args[1] == "direct" || args[1] == "segments"):
		return benchmark(args[1], args[2])
	case len(args) == 3 && args[0] == "prove":
		return writeReleaseProof(args[1], args[2], "", "")
	case len(args) == 4 && args[0] == "prove":
		return writeReleaseProof(args[1], args[2], args[3], "")
	case len(args) == 5 && args[0] == "prove":
		return writeReleaseProof(args[1], args[2], args[3], args[4])
	case len(args) == 4 && args[0] == "select-taproot":
		return printTaprootInstance(args[1], args[2], args[3])
	case len(args) == 5 && args[0] == "verify":
		return readReleaseProof(args[1], args[2], args[3], args[4])
	default:
		return errors.New("use benchmark direct|segments <capture>, prove <fixture> <output> [<taproot-registration> [<key-output>]], select-taproot <fixture> <target-hex> <signed-sha256>, or verify <bundle> <bundle-sha256> <key-sha256> <instance>")
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "Release proof command failed: %v\n", err)
		os.Exit(1)
	}
}
