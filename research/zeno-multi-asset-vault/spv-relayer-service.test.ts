import assert from "node:assert/strict"
import { mkdtemp, readFile, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { KeyStore } from "znn-typescript-sdk"
import { MNEMONIC } from "../src/devnet.js"
import { loadKey, loadSpent, parseConfig, saveSpent, sendAlert, type ServiceConfig } from "./spv-relayer-service.js"

const CONFIG: ServiceConfig = {
  zenon: { node: "http://127.0.0.1:35997", gateway: "http://127.0.0.1:35999", chainId: 69, domainId: 1 },
  vault: { contract: "ab".repeat(32), interface: "vault.interface.json" },
  key: "relayer-key.json",
  repository: ".",
  bitcoin: [{ rpcPort: 18443, cookie: ".cookie" }],
  refresh: 48,
  intervalMs: 60_000,
  lagAlert: 3,
  plasmaLimit: "10000000",
  budget: { gasPerDay: 25_000_000, state: "budget.json" },
  alert: ["notify"],
}

const directory = () => mkdtemp(join(tmpdir(), "spv-relayer-service-"))

test("accepts a complete configuration and refuses a broken one", () => {
  assert.deepEqual(parseConfig(JSON.stringify(CONFIG)), CONFIG)
  const broken: [Partial<ServiceConfig> | Record<string, unknown>, RegExp][] = [
    [{ zenon: { ...CONFIG.zenon, gateway: "" } }, /Zenon node and gateway/],
    [{ vault: { ...CONFIG.vault, contract: "AB".repeat(32) } }, /contract ID/],
    [{ bitcoin: [] }, /at least one Bitcoin node/],
    [{ bitcoin: [{ rpcPort: 70_000, cookie: ".cookie" }] }, /RPC port and cookie/],
    [{ refresh: 49 }, /1 to 48 blocks/],
    [{ lagAlert: 0 }, /interval and a lag alert/],
    [{ plasmaLimit: "0" }, /positive plasma limit/],
    [{ budget: { gasPerDay: 0, state: "budget.json" } }, /daily gas budget/],
    [{ alert: [] }, /alert command/],
  ]
  for (const [change, message] of broken) {
    assert.throws(() => parseConfig(JSON.stringify({ ...CONFIG, ...change })), message)
  }
})

test("loads the key only from a file its owner alone can read", async () => {
  const path = join(await directory(), "relayer-key.json")
  await writeFile(path, JSON.stringify({ mnemonic: MNEMONIC, index: 11 }), { mode: 0o644 })
  await assert.rejects(loadKey(path), /readable by others/)
  await writeFile(join(path, "..", "other.json"), "{}", { mode: 0o600 })
  await assert.rejects(loadKey(join(path, "..", "other.json")), /needs a mnemonic and an index/)
  const own = join(path, "..", "own.json")
  await writeFile(own, JSON.stringify({ mnemonic: MNEMONIC, index: 11 }), { mode: 0o600 })
  const key = await loadKey(own)
  assert.equal(key.address.toString(), KeyStore.fromMnemonic(MNEMONIC).getKeyPair(11).address.toString())
})

test("keeps the budget's spent gas across restarts", async () => {
  const path = join(await directory(), "budget.json")
  assert.deepEqual(await loadSpent(path), [])
  saveSpent(path, [{ at: 1, gas: 4_413_017 }, { at: 2, gas: 2_173_410 }])
  assert.deepEqual(await loadSpent(path), [{ at: 1, gas: 4_413_017 }, { at: 2, gas: 2_173_410 }])
  await writeFile(path, JSON.stringify({ spent: [{ at: 1 }] }))
  await assert.rejects(loadSpent(path), /malformed/)
})

test("hands each alert to the operator's command", async () => {
  const path = join(await directory(), "alerts.jsonl")
  const command = ["sh", "-c", 'cat >> "$0"', path]
  await sendAlert(command, { key: "behind", state: "raised", message: "lighter" })
  await sendAlert(command, { key: "behind", state: "cleared", message: "lighter" })
  assert.deepEqual((await readFile(path, "utf8")).trim().split("\n").map((line) => JSON.parse(line)), [
    { key: "behind", state: "raised", message: "lighter" },
    { key: "behind", state: "cleared", message: "lighter" },
  ])
  await assert.rejects(sendAlert(["sh", "-c", "exit 3"], { key: "x", state: "raised", message: "x" }), /exited with 3/)
  await assert.rejects(sendAlert(["/nonexistent/notify"], { key: "x", state: "raised", message: "x" }))
})
