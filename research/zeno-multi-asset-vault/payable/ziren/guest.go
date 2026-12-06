//go:build ziren

package main

import (
	"fmt"

	"github.com/ProjectZKM/Ziren/crates/go-runtime/zkvm_runtime"
	"github.com/zenon-network/go-zenon/common/types"
)

const currentVaultModule = "f35f74c0b87095acddebcd8fd66fc173106ea3a850c62cc44b6a80646dc9179d"

func main() {
	journal, err := verifyPayableWitness(zkvm_runtime.Read[[]byte](), types.HexToHashPanic(currentVaultModule))
	if err != nil {
		fmt.Println(err)
		zkvm_runtime.RuntimeExit(1)
		return
	}
	zkvm_runtime.Commit(journal)
}
