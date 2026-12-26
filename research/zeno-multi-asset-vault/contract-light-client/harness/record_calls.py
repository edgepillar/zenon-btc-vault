"""Lets a copy of the pinned executor write down each call that it runs, so that `call-host` can prove one.

    record_calls.py <zeno-executor>

With ZENO_RECORD set to a directory, each call that succeeds leaves a file there: the module that ran, the frame that it
got, every value of the state that it needed, what it wrote and what it returned. What a call does stays the same.
"""
from pathlib import Path
import sys

RECORD = """package wasm

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/zenon-network/go-zenon/common/types"

	"github.com/Zeno-L2/zeno-executor/domain"
	"github.com/Zeno-L2/zeno-executor/internal/codec"
	"github.com/Zeno-L2/zeno-executor/plugins/wasm/internal/engine"
	"github.com/Zeno-L2/zeno-executor/plugins/wasm/internal/keys"
	"github.com/Zeno-L2/zeno-executor/plugins/wasm/internal/module"
)

// record writes a call down as lines of a name and a value. budget is the gas that the engine got.
func (p *Plugin) record(s settlement, preCodeHash types.Hash, frame []byte, budget uint64, out engine.Outcome, effects domain.Effects) error {
	directory := os.Getenv("ZENO_RECORD")
	if directory == "" || effects.Status != codec.StatusSuccess {
		return nil
	}
	instrumented, err := p.loadInstrumented(s.CodeHash, preCodeHash, true)
	if err != nil {
		return err
	}
	name := filepath.Join(directory, fmt.Sprintf("%x.wasm", s.CodeHash[:8]))
	if err := os.WriteFile(name, instrumented, 0o600); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, "*.call")
	if err != nil {
		return err
	}
	defer file.Close()
	price := module.HostCost(module.HostStorageRead, 0)
	fmt.Fprintf(file, "code_hash %x\\ncontract %x\\nframe %x\\nbudget %d\\n", s.CodeHash[:], s.ContractID[:], frame, budget)
	fmt.Fprintf(file, "page %d\\nread %d\\nread_word %d\\nwitness %d\\n", module.InitialMemoryCost(1), price,
		module.HostCost(module.HostStorageRead, 32)-price, module.WitnessKeyCost())
	fmt.Fprintf(file, "engine_gas %d\\ngas %d\\nresult %x\\n", out.GasUsed, effects.GasUsed, out.ResultBlob)
	touched := map[domain.Path]struct{}{}
	for path := range out.Witnessed {
		touched[path] = struct{}{}
	}
	// What the runtime itself reads for a call.
	for _, key := range [][]byte{keys.CodeHash, keys.PreCodeHash, keys.Quota} {
		touched[keys.Derive(s.ContractID, key)] = struct{}{}
	}
	for _, write := range effects.StateDiff {
		touched[write.Path] = struct{}{}
	}
	paths := make([]domain.Path, 0, len(touched))
	for path := range touched {
		paths = append(paths, path)
	}
	sort.Slice(paths, func(i, j int) bool { return string(paths[i][:]) < string(paths[j][:]) })
	for _, path := range paths {
		value, present, err := s.State.Read(path)
		if err != nil {
			return err
		}
		if present {
			fmt.Fprintf(file, "leaf %x %x\\n", path[:], value)
		} else {
			fmt.Fprintf(file, "leaf %x -\\n", path[:])
		}
	}
	quota := keys.Derive(s.ContractID, keys.Quota)
	for _, write := range effects.StateDiff {
		if write.Path == quota {
			fmt.Fprintf(file, "quota %x\\n", write.Value)
		}
	}
	return nil
}
"""
CALL = """	out.GasUsed += loadCost

	return s.settle(out)
}
"""
RECORDED = """	before := out
	out.GasUsed += loadCost

	effects, err := s.settle(out)
	if err != nil {
		return effects, err
	}
	return effects, p.record(s, preCodeHash, encodedFrame, gasBudget-loadCost, before, effects)
}
"""


def main(executor):
    wasm = Path(executor) / "plugins/wasm"
    path = wasm / "call.go"
    text = path.read_text(encoding="utf-8")
    if text.count(CALL) != 1:
        raise SystemExit("The executor ends a call in another way")
    path.write_text(text.replace(CALL, RECORDED), encoding="utf-8")
    (wasm / "record.go").write_text(RECORD, encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1])
