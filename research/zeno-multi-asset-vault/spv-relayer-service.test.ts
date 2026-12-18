import assert from "node:assert/strict"
import { chmod, mkdtemp, readFile, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { KeyFile, KeyStore } from "znn-typescript-sdk"
import { MNEMONIC } from "../src/devnet.js"
import { loadKey, loadSpent, parseConfig, saveSpent, sendAlert, type ServiceConfig } from "./spv-relayer-service.js"

const CONFIG: ServiceConfig = {
  zenon: { node: "http://127.0.0.1:35997", gateway: "http://127.0.0.1:35999", chainId: 69, domainId: 1 },
  vault: { contract: "ab".repeat(32), interface: "vault.interface.json" },
  key: { file: "relayer.key.json", passwordFile: "relayer.password", index: 11, address: `z1${"q".repeat(38)}` },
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
    [{ key: { ...CONFIG.key, passwordFile: "" } }, /password file/],
    [{ key: { ...CONFIG.key, address: "z1short" } }, /its address/],
    [{ key: "relayer-key.json" }, /key file/],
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

test("opens the key file only with a password file its owner alone can read", async () => {
  const dir = await directory()
  const store = KeyStore.fromMnemonic(MNEMONIC)
  const address = store.getKeyPair(11).address.toString()
  const key = { file: join(dir, "relayer.key.json"), passwordFile: join(dir, "relayer.password"), index: 11, address }
  await writeFile(key.file, JSON.stringify(await new KeyFile("correct horse").encrypt(store)))
  await writeFile(key.passwordFile, "correct horse\n", { mode: 0o644 })
  await assert.rejects(loadKey(key), /readable by others/)
  await chmod(key.passwordFile, 0o600)
  assert.equal((await loadKey(key)).address.toString(), address)
  await assert.rejects(loadKey({ ...key, index: 12 }), /Account 12 of the key file is z1/)
  await writeFile(key.passwordFile, "wrong horse\n")
  await assert.rejects(loadKey(key), /does not open with the password/)
  await writeFile(key.passwordFile, "\n")
  await assert.rejects(loadKey(key), /is empty/)
  // A key file with less memory for its key derivation than the SDK's default.
  await writeFile(key.passwordFile, "correct horse")
  await writeFile(key.file, JSON.stringify(await new KeyFile("correct horse").encrypt(store, { memoryCost: 8 * 1024 })))
  await assert.rejects(loadKey(key), /weaker key derivation/)
  await writeFile(key.file, JSON.stringify({ mnemonic: MNEMONIC, index: 11 }))
  await assert.rejects(loadKey(key), /not an encrypted key file/)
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
