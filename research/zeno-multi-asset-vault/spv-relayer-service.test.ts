import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { fileURLToPath } from "node:url"
import { KeyFile, KeyStore } from "znn-typescript-sdk"
import { MNEMONIC } from "../src/devnet.js"
import { ConfigError, EXIT_CONFIG, checkpointHeight, domainView, loadKey, proven } from "./spv-client.js"
import {
  AlertOutbox, Heartbeat, Standstill, callBytes, loadKept, newestView, parseConfig, prepare, saveKept, sendAlert, type ServiceConfig,
  type StateRead,
} from "./spv-relayer-service.js"
import type { Alert } from "./spv-relayer.js"

const CONFIG: ServiceConfig = {
  zenon: { node: "http://127.0.0.1:35997", gateway: "http://127.0.0.1:35999", chainId: 69, domainId: 1 },
  vault: { contract: "ab".repeat(32), interface: "vault.interface.json" },
  key: { file: "relayer.key.json", passwordFile: "relayer.password", index: 11, address: `z1${"q".repeat(38)}` },
  repository: ".",
  bitcoin: [{ rpcPort: 18443, cookie: ".cookie" }],
  refresh: 48,
  intervalMs: 60_000,
  lagAlert: 3,
  plasmaLimit: "22000000",
  budget: { gasPerDay: 25_000_000, state: "budget.json" },
  alert: ["notify"],
}

const directory = () => mkdtemp(join(tmpdir(), "spv-relayer-service-"))
// A ConfigError whose message matches.
const configError = (message: RegExp) => (error: unknown) => error instanceof ConfigError && message.test(error.message)

test("accepts a complete configuration and refuses a broken one", () => {
  assert.deepEqual(parseConfig(JSON.stringify(CONFIG)), CONFIG)
  const { passwordFile: _, ...withoutPassword } = CONFIG.key
  const credential = { ...CONFIG, key: { ...withoutPassword, passwordCredential: "relayer-password" } }
  assert.deepEqual(parseConfig(JSON.stringify(credential)), credential)
  const beside = { ...CONFIG, zenon: { ...CONFIG.zenon, executor: "http://127.0.0.1:36002" } }
  assert.deepEqual(parseConfig(JSON.stringify(beside)), beside)
  const watched = { ...CONFIG, storageAlert: 8_640, heartbeat: { command: ["ping-monitor"], everyMs: 300_000 } }
  assert.deepEqual(parseConfig(JSON.stringify(watched)), watched)
  // A mainnet deployment's vault, as `registrar-spv.md` prices it.
  const parameters = { maxHeaders: 1_700, depth: 576, delay: 360, life: 720 }
  const deep = { ...CONFIG, vault: { ...CONFIG.vault, parameters }, plasmaLimit: "100000000", standby: 180 }
  assert.deepEqual(parseConfig(JSON.stringify(deep)), deep)
  for (const firstCheckpoint of [0, 870_048, 0xffff_ffff]) {
    const later = { ...CONFIG, vault: { ...CONFIG.vault, firstCheckpoint } }
    assert.deepEqual(parseConfig(JSON.stringify(later)), later)
  }
  const broken: [Partial<ServiceConfig> | Record<string, unknown>, RegExp][] = [
    [{ zenon: { ...CONFIG.zenon, gateway: "" } }, /Zenon node and gateway/],
    [{ zenon: { ...CONFIG.zenon, executor: "" } }, /own executor/],
    [{ zenon: { ...CONFIG.zenon, gateway: "wss://gateway.example" } }, /never opens again/],
    [{ zenon: { ...CONFIG.zenon, executor: "ws://127.0.0.1:36004" } }, /never opens again/],
    [{ vault: { ...CONFIG.vault, contract: "AB".repeat(32) } }, /contract ID/],
    [{ vault: { ...CONFIG.vault, firstCheckpoint: -1 } }, /first checkpoint/],
    [{ vault: { ...CONFIG.vault, firstCheckpoint: 1.5 } }, /first checkpoint/],
    [{ vault: { ...CONFIG.vault, firstCheckpoint: "870048" } }, /first checkpoint/],
    [{ vault: { ...CONFIG.vault, firstCheckpoint: 2 ** 32 } }, /first checkpoint/],
    [{ key: { ...CONFIG.key, passwordFile: "" } }, /password file/],
    [{ key: { ...CONFIG.key, passwordCredential: "relayer-password" } }, /either a password file or a password credential/],
    [{ key: withoutPassword }, /either a password file or a password credential/],
    [{ key: { ...withoutPassword, passwordCredential: "../password" } }, /credential's name/],
    [{ key: { ...withoutPassword, passwordCredential: ".." } }, /credential's name/],
    [{ key: { ...CONFIG.key, address: "z1short" } }, /its address/],
    [{ key: "relayer-key.json" }, /key file/],
    [{ bitcoin: [] }, /at least one Bitcoin node/],
    [{ bitcoin: [{ rpcPort: 70_000, cookie: ".cookie" }] }, /RPC port and cookie/],
    [{ refresh: 49 }, /1 to 48 blocks/],
    [{ lagAlert: 0 }, /interval and a lag alert/],
    [{ intervalMs: 120_001 }, /interval of at most 120000 ms/],
    [{ plasmaLimit: "0" }, /plasma limit of at least 21610000/],
    [{ plasmaLimit: "21609999" }, /plasma limit of at least 21610000/],
    [{ plasmaLimit: "2.2e7" }, /plasma limit of at least 21610000/],
    [{ vault: { ...CONFIG.vault, parameters } }, /plasma limit of at least 92100000, which a call over 1700 headers/],
    ...[{ maxHeaders: 623 }, { maxHeaders: 2_016 }, { maxHeaders: 1_700.5 }, { depth: 0 }, { depth: 1_653 }, { delay: 0 }, { life: 360 },
      { life: "720" }, { maxHeaders: undefined }].map((change): [Record<string, unknown>, RegExp] => [
      { vault: { ...CONFIG.vault, parameters: { ...parameters, ...change } } }, /the vault's parameters/,
    ]),
    [{ vault: { ...CONFIG.vault, parameters: null } }, /the vault's parameters/],
    [{ budget: { gasPerDay: 0, state: "budget.json" } }, /daily gas budget/],
    [{ alert: [] }, /alert command/],
    [{ storageAlert: 0 }, /storage alert/],
    [{ storageAlert: 1.5 }, /storage alert/],
    [{ storageAlert: "8640" }, /storage alert/],
    [{ standby: 0 }, /stand by/],
    [{ standby: 16 }, /stand by for more than 15 Momentums/],
    [{ heartbeat: { command: [], everyMs: 300_000 } }, /heartbeat/],
    [{ heartbeat: { command: ["ping-monitor"], everyMs: 0 } }, /heartbeat/],
  ]
  for (const [change, message] of broken) {
    assert.throws(() => parseConfig(JSON.stringify({ ...CONFIG, ...change })), configError(message))
  }
})

test("reads the checkpoint from its fields, or the first checkpoint before a finalization stores them", () => {
  assert.equal(checkpointHeight(null), 0)
  assert.equal(checkpointHeight(null, 870_048), 870_048)
  const fields = `${(870_096).toString(16).padStart(8, "0")}${"ab".repeat(28)}`
  assert.equal(checkpointHeight(fields), 870_096)
  assert.equal(checkpointHeight(fields, 870_048), 870_096)
})

test("takes a state that Settlement does not hold only from the own executor", () => {
  const answer = {
    domainId: 1, batchId: 7n, postStateRoot: "33".repeat(32), view: "storage", result: { present: true, value: "aa" }, unproven: null,
  }
  const check = { proofs: 1, pathsChecked: true }
  const held = { ...answer, check: { ...check, rootChecked: true as const } }
  const newer = { unverified: answer, check: { ...check, rootChecked: false as const } }
  const expected = { result: answer.result, batch: 7n, root: answer.postStateRoot }
  assert.deepEqual(proven(held, 1, "a leaf"), expected)
  assert.deepEqual(proven(held, 1, "a leaf", true), expected)
  assert.deepEqual(proven(newer, 1, "a leaf", true), expected)
  assert.throws(() => proven(newer, 1, "a leaf"), /a leaf is not verified/)
  // Its proofs still have to show the leaves that the view needs.
  assert.throws(() => proven(newer, 2, "a leaf", true), /a leaf is not verified/)
  assert.throws(() => proven({ ...newer, check: { ...newer.check, pathsChecked: false } }, 1, "a leaf", true), /not verified/)
})

test("decides from the newer of the own executor's state and Settlement's, or from the one that is there", () => {
  const at = (checkpoint: number, inputs: bigint): PromiseSettledResult<StateRead> => ({
    status: "fulfilled",
    value: { view: { checkpoint, checkpointHash: null, bestHash: null, bestWork: null, proposals: [], momentum: 300n }, inputs },
  })
  const down = (reason: string): PromiseSettledResult<StateRead> => ({ status: "rejected", reason: new Error(reason) })
  const seen = (own: PromiseSettledResult<StateRead>, settled: PromiseSettledResult<StateRead>) => {
    const { checkpoint, executor, gateway } = newestView(own, settled)
    return [checkpoint, executor, gateway]
  }
  assert.deepEqual(seen(at(2, 8n), at(1, 7n)), [2, undefined, undefined])
  assert.deepEqual(seen(at(2, 7n), at(1, 7n)), [2, undefined, undefined])
  const older = "The own executor shows no newer state: it has run 6 inputs, and Settlement's batches hold 7"
  assert.deepEqual(seen(at(2, 6n), at(1, 7n)), [1, older, undefined])
  assert.deepEqual(seen(down("gone"), at(1, 7n)), [1, "The own executor shows no newer state: gone", undefined])
  assert.deepEqual(seen(at(2, 8n), down("gone")), [2, undefined, "The domain's gateway shows no state: gone"])
  assert.throws(() => newestView(down("gone"), down("both gone")), /both gone/)
})

test("knows how long its calls are", () => {
  // The devnet run's call over 367 headers, and the longest that fits one send.
  assert.equal(callBytes(367), 16_158)
  assert.ok(callBytes(185) <= 8_192 && callBytes(186) > 8_192)
})

test("knows since when the own executor stands still", () => {
  const standstill = new Standstill()
  assert.equal(standstill.at(8n, 8n, 100n), undefined)
  // Settlement takes two inputs, and the executor runs the first of them.
  assert.equal(standstill.at(8n, 10n, 101n), 101n)
  assert.equal(standstill.at(8n, 10n, 104n), 101n)
  assert.equal(standstill.at(9n, 10n, 106n), 106n)
  assert.equal(standstill.at(9n, 12n, 130n), 106n)
  // Once it has run them all, a later standstill counts from its own start.
  assert.equal(standstill.at(12n, 12n, 140n), undefined)
  assert.equal(standstill.at(12n, 13n, 150n), 150n)
})

test("tells why Settlement takes no calls and since when inputs wait", () => {
  const pause = (submitPaused: boolean, submitEndHeight: number) =>
    ({ submitPaused, relayPaused: false, submitEndHeight, relayEndHeight: 0 }) as Parameters<typeof domainView>[1]
  const open = pause(false, 0)
  const info = { status: 0, backlogSinceHeight: 0, pauseState: open }
  assert.deepEqual(domainView(info, open), {})
  assert.deepEqual(domainView(info, null), {})
  assert.deepEqual(domainView({ ...info, backlogSinceHeight: 290 }, open), { waitingSince: 290n })
  // The pause that ends last counts. An earlier one has ended by then.
  const until = (end: bigint) => ({ closed: { reason: `submissions are paused until Momentum ${end} at the latest`, until: end } })
  assert.deepEqual(domainView({ ...info, pauseState: pause(true, 400) }, open), until(400n))
  assert.deepEqual(domainView(info, pause(true, 500)), until(500n))
  assert.deepEqual(domainView({ ...info, pauseState: pause(true, 400) }, pause(true, 500)), until(500n))
  assert.deepEqual(domainView({ ...info, pauseState: pause(false, 300) }, open), {})
  // A paused status still takes short calls, a pause of submissions none.
  assert.deepEqual(domainView({ ...info, status: 1, backlogSinceHeight: 290 }, open), {
    waitingSince: 290n, closed: { reason: "the domain's status is paused", short: true },
  })
  assert.deepEqual(domainView({ ...info, status: 1, pauseState: pause(true, 400) }, open), until(400n))
  // A pause of what Settlement pays out is another one, for the domain or for all of them.
  const relays = (relayEndHeight: number) => ({ ...open, relayPaused: true, relayEndHeight }) as typeof open
  assert.deepEqual(domainView({ ...info, pauseState: relays(400) }, relays(300)), { unpaid: 400n })
  assert.deepEqual(domainView({ ...info, pauseState: pause(true, 400) }, relays(300)), { ...until(400n), unpaid: 300n })
})

test("opens the key file only with a password file its owner alone can read", async () => {
  const dir = await directory()
  const store = KeyStore.fromMnemonic(MNEMONIC)
  const address = store.getKeyPair(11).address.toString()
  const key = { file: join(dir, "relayer.key.json"), passwordFile: join(dir, "relayer.password"), index: 11, address }
  await writeFile(key.file, JSON.stringify(await new KeyFile("correct horse").encrypt(store)))
  await writeFile(key.passwordFile, "correct horse\n")
  // Whatever mode a new file has on this machine.
  await chmod(key.passwordFile, 0o644)
  await assert.rejects(loadKey(key), configError(/readable by others/))
  await chmod(key.passwordFile, 0o600)
  assert.equal((await loadKey(key)).address.toString(), address)
  await assert.rejects(loadKey({ ...key, index: 12 }), configError(/Account 12 of the key file is z1/))
  await writeFile(key.passwordFile, "wrong horse\n")
  await assert.rejects(loadKey(key), configError(/does not open with the password/))
  await writeFile(key.passwordFile, "\n")
  await assert.rejects(loadKey(key), configError(/is empty/))
  // A key file with less memory for its key derivation than the SDK's default.
  await writeFile(key.passwordFile, "correct horse")
  await writeFile(key.file, JSON.stringify(await new KeyFile("correct horse").encrypt(store, { memoryCost: 8 * 1024 })))
  await assert.rejects(loadKey(key), configError(/weaker key derivation/))
  await writeFile(key.file, JSON.stringify({ mnemonic: MNEMONIC, index: 11 }))
  await assert.rejects(loadKey(key), configError(/not an encrypted key file/))
})

test("reads the password from the credential that systemd places for the service", async () => {
  const dir = await directory()
  const store = KeyStore.fromMnemonic(MNEMONIC)
  const address = store.getKeyPair(11).address.toString()
  const credentials = join(dir, "credentials")
  // systemd gives the directory mode 0500 and each credential mode 0400,
  // and lets the service's user read it through an ACL, whose mask shows as
  // the group's bits: 0440.
  const credential = join(credentials, "relayer-password")
  await mkdir(credentials, { mode: 0o700 })
  await writeFile(credential, "correct horse", { mode: 0o400 })
  await chmod(credential, 0o440)
  await chmod(credentials, 0o500)
  const key = { file: join(dir, "relayer.key.json"), passwordCredential: "relayer-password", index: 11, address }
  await writeFile(key.file, JSON.stringify(await new KeyFile("correct horse").encrypt(store)))
  const env = { CREDENTIALS_DIRECTORY: credentials }
  assert.equal((await loadKey(key, env)).address.toString(), address)
  await chmod(credential, 0o444)
  await assert.rejects(loadKey(key, env), configError(/readable by others/))
  await chmod(credential, 0o440)
  await assert.rejects(loadKey(key, {}), configError(/needs CREDENTIALS_DIRECTORY, which systemd sets/))
  await assert.rejects(loadKey({ ...key, passwordCredential: "other" }, env), /ENOENT/)
})

test("checks what it starts with, and ends with exit status 78 when it cannot start", async () => {
  const dir = await directory()
  const store = KeyStore.fromMnemonic(MNEMONIC)
  const config: ServiceConfig = {
    ...CONFIG,
    vault: { ...CONFIG.vault, interface: join(dir, "vault.interface.json") },
    key: {
      file: join(dir, "relayer.key.json"), passwordFile: join(dir, "relayer.password"), index: 11,
      address: store.getKeyPair(11).address.toString(),
    },
    budget: { ...CONFIG.budget, state: join(dir, "budget.json") },
  }
  await writeFile(config.key.file, JSON.stringify(await new KeyFile("correct horse").encrypt(store)))
  await writeFile(config.key.passwordFile ?? "", "correct horse\n", { mode: 0o600 })
  await writeFile(config.vault.interface, JSON.stringify({
    interface_version: 1, encoding: "zeno-v1", code_hash: "00".repeat(32), methods: [], events: [], errors: [],
    storage: [], on_deposit: null,
  }))
  saveKept(config.budget.state, { spent: [{ at: 1, gas: 4_413_017 }] })
  const path = join(dir, "relayer.json")
  await writeFile(path, JSON.stringify(config), { mode: 0o600 })
  const prepared = await prepare(path)
  assert.equal(prepared.key.address.toString(), config.key.address)
  assert.deepEqual(prepared.spent, [{ at: 1, gas: 4_413_017 }])

  const service = fileURLToPath(new URL("./spv-relayer-service.ts", import.meta.url))
  const start = (...args: string[]) => new Promise<{ code: number | null; stdout: string }>((resolve) => {
    execFile(process.execPath, ["--import", "tsx", service, ...args], (error, stdout) => {
      resolve({ code: error === null ? 0 : typeof error.code === "number" ? error.code : null, stdout })
    })
  })
  assert.deepEqual(await start("--check", path), {
    code: 0,
    stdout: `SPV_RELAYER_CHECKED ${JSON.stringify({ caller: config.key.address, contract: config.vault.contract, nodes: 1, spent: 1 })}\n`,
  })
  // An address that the key's account does not derive, a missing interface
  // and a missing configuration each end it with 78, with or without --check.
  const other = join(dir, "other.json")
  await writeFile(other, JSON.stringify({ ...config, key: { ...config.key, address: store.getKeyPair(12).address.toString() } }))
  for (const args of [["--check", other], [other], ["--check", join(dir, "missing.json")]]) {
    const { code, stdout } = await start(...args)
    assert.equal(code, EXIT_CONFIG)
    assert.match(stdout, /^SPV_RELAYER_FAILED /)
  }
  await writeFile(path, JSON.stringify({ ...config, vault: { ...config.vault, interface: join(dir, "missing.json") } }))
  await assert.rejects(prepare(path), configError(/ENOENT/))
})

test("keeps the budget's spent gas and the open alerts across restarts", async () => {
  const path = join(await directory(), "budget.json")
  assert.deepEqual(await loadKept(path), { spent: [], raised: [] })
  const spent = [{ at: 1, gas: 4_413_017 }, { at: 2, gas: 2_173_410 }]
  saveKept(path, { spent })
  assert.deepEqual(await loadKept(path), { spent, raised: [] })
  saveKept(path, { spent, raised: ["failed"] })
  assert.deepEqual(await loadKept(path), { spent, raised: ["failed"] })
  for (const broken of [{ spent: [{ at: 1 }] }, { spent, raised: "failed" }, { spent, raised: [1] }]) {
    await writeFile(path, JSON.stringify(broken))
    await assert.rejects(loadKept(path), /malformed/)
  }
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
  const started = Date.now()
  await assert.rejects(sendAlert(["sleep", "30"], { key: "x", state: "raised", message: "x" }, 300),
    /did not finish in 300 ms/)
  assert.ok(Date.now() - started < 10_000)
})

test("gives a sign of life at most once in its interval, and again at once after one that failed", async () => {
  const dir = await directory()
  const [signs, broken] = [join(dir, "signs"), join(dir, "broken")]
  const command = ["sh", "-c", 'test ! -e "$1" && echo alive >> "$0"', signs, broken]
  let now = 1_000
  const heart = new Heartbeat(command, 300, () => now)
  const count = async () => (await readFile(signs, "utf8")).split("\n").length - 1
  // Two at once are one.
  assert.deepEqual(await Promise.all([heart.beat(), heart.beat()]), [undefined, undefined])
  assert.equal(await count(), 1)
  now = 1_299
  await heart.beat()
  assert.equal(await count(), 1)
  await writeFile(broken, "")
  now = 1_300
  assert.match(await heart.beat() ?? "", /heartbeat command exited with 1/)
  await rm(broken)
  now = 1_301
  assert.equal(await heart.beat(), undefined)
  assert.equal(await count(), 2)
  assert.match(await new Heartbeat(["sleep", "30"], 1, () => now, 300).beat() ?? "", /did not finish in 300 ms/)
})

test("keeps the alerts that the command does not take, in order, and tries them again", async () => {
  const alerts = ["a", "b", "c"].map((key): Alert => ({ key, state: "raised", message: key }))
  const delivered: string[] = []
  let refusals = 2
  const outbox = new AlertOutbox(async (alert) => {
    if (refusals > 0) {
      refusals -= 1
      throw new Error(`refused ${alert.key}`)
    }
    delivered.push(alert.key)
  })
  outbox.add(alerts[0])
  assert.equal(await outbox.flush(), "refused a")
  outbox.add(alerts[1])
  assert.equal(await outbox.flush(), "refused a")
  assert.deepEqual(outbox.pending.map((alert) => alert.key), ["a", "b"])
  outbox.add(alerts[2])
  assert.equal(await outbox.flush(), undefined)
  assert.deepEqual(delivered, ["a", "b", "c"])
  assert.deepEqual(outbox.pending, [])
  // Past its backlog the oldest alerts go.
  const small = new AlertOutbox(async () => { throw new Error("down") }, 2)
  for (const alert of alerts) small.add(alert)
  assert.deepEqual(small.pending.map((alert) => alert.key), ["b", "c"])
  assert.equal(small.dropped, 1)
})
