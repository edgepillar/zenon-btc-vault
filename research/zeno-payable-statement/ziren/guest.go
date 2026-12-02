//go:build ziren

package main

import (
	"fmt"

	"github.com/ProjectZKM/Ziren/crates/go-runtime/zkvm_runtime"
)

func main() {
	journal, err := verifyPayableWitness(zkvm_runtime.Read[[]byte]())
	if err != nil {
		fmt.Println(err)
		zkvm_runtime.RuntimeExit(1)
		return
	}
	zkvm_runtime.Commit(journal)
}
