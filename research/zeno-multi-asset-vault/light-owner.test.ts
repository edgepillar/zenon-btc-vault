import assert from "node:assert/strict"
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { chainId } from "zeno-client"
import { guarded, parseDepositConfig, short, stuck, unknown, type Asked, type LightDepositConfig } from "./light-deposit.js"
import { checkModule, decided, lightIO, newestBatch, OwnCalls, recordKey } from "./light-owner.js"
import { parseRefundConfig, type LightRefundConfig } from "./light-refund.js"
import { parseReleaseConfig, type LightReleaseConfig } from "./light-release.js"
import type { ModuleRules } from "./light-rules.js"
import { around, parseStatusConfig, type LightStatusConfig } from "./light-status.js"
import { ConfigError, runtimeChange, type Snapshot, type VaultClient } from "./spv-client.js"

const COMMON = {
  zenon: { node: "ws://127.0.0.1:35998", gateway: "https://gateway.example", chainId: 1, domainId: 1 },
  vault: {
    contract: "ab".repeat(32), interface: "btc_vault_light_mainnet.interface.json", rules: "btc_vault_light_mainnet.rules.json",
  },
  key: { file: "owner.key.json", passwordFile: "owner.password", index: 0, address: `z1q${"q".repeat(37)}` },
  repository: "/opt/zenon-btc-vault",
  bitcoin: { rpcPort: 8332, cookie: "/var/lib/bitcoind/.cookie" },
  intervalMs: 60_000, plasmaLimit: "2000000", from: 979_000, quiet: 360,
}
const DEPOSIT: LightDepositConfig = {
  ...COMMON,
  vault: { ...COMMON.vault, codeHash: "01".repeat(32) },
  network: "example",
  deposit: {
    asset: "ZNN", amount: 700_000_000, sats: 1_250_000, recipient: "42".repeat(32), refundKey: "11".repeat(32),
    cooperativeKey: "22".repeat(32),
  },
}
const REFUND: LightRefundConfig = { ...COMMON, deposit: { txid: "aa".repeat(32), refunds: ["bb".repeat(32)] } }

// Each of these replaces a part that both configurations have.
const WRONG: object[] = [
  { plasmaLimit: "1999999" }, { plasmaLimit: "2e6" }, { intervalMs: 0 }, { from: -1 }, { from: 0.5 }, { repository: "" },
  { quiet: 0 },
  { bitcoin: { rpcPort: 0, cookie: ".cookie" } }, { bitcoin: undefined },
  { vault: { ...DEPOSIT.vault, rules: undefined } },
]

test("nothing goes to another network, to another module, or to one that somebody could change", async () => {
  const agreed = "01".repeat(32)
  const check = async (chain: string, codeHash: string, immutable: boolean) => await checkModule({
    chain: async () => chain, module: async () => ({ codeHash, immutable }),
  } as unknown as VaultClient, "example", "ab".repeat(32), agreed)
  const chain = chainId("example").toString()
  assert.equal(await check(chain, agreed, true), chain)
  const module = /^Error: The contract (ab){32} has another module, or one that its owner can change$/
  for (const [on, codeHash, immutable, said] of [
    ["another chain", agreed, true, /^Error: The gateway's domain is not on the network example$/],
    [chain, "02".repeat(32), true, module], [chain, agreed, false, module], [chain, "02".repeat(32), false, module],
  ] as const) {
    await assert.rejects(check(on, codeHash, immutable), (error) => error instanceof ConfigError && said.test(`Error: ${error.message}`))
  }
})

test("beside an executor of the owner's own they go by the batch with more inputs, or by the one that is there", async () => {
  const seen = async (latest: bigint | undefined, pending?: bigint) => {
    const asked: string[] = []
    const batch = await newestBatch({
      beside: pending !== undefined,
      snapshot: async (tag) => {
        asked.push(tag)
        const inputs = tag === "latest" ? latest : pending
        if (inputs === undefined || inputs < 0n) throw new Error(`${tag} is down`)
        return { inputs: async () => inputs, leaf: async () => tag, quota: async () => undefined } satisfies Snapshot
      },
    })
    return [await batch.leaf("head"), asked.sort()]
  }
  assert.deepEqual(await seen(7n), ["latest", ["latest"]])
  const both = ["latest", "pending"]
  assert.deepEqual(await seen(7n, 8n), ["pending", both])
  assert.deepEqual(await seen(7n, 7n), ["pending", both])
  // One that stands still, one that is down, and a gateway that is down.
  assert.deepEqual(await seen(7n, 6n), ["latest", both])
  assert.deepEqual(await seen(7n, -1n), ["latest", both])
  assert.deepEqual(await seen(undefined, 6n), ["pending", both])
  await assert.rejects(seen(undefined, -1n), /^Error: latest is down$/)
})

test("nothing goes out that could not come back, and no bitcoin before its deposit could follow", async () => {
  const step = (name: "pay" | "register" | "authorize") => ({
    step: name, reason: "the vault's word", method: name === "pay" ? null : name, evidence: null, wakeAt: null, outputKey: "",
    payment: name === "pay" ? { outputs: [], options: {} } : null,
  }) as Parameters<typeof guarded>[0]
  const change = { hash: "ab".repeat(32), at: 900 }
  const fine: Asked = {
    most: async () => 700n, domain: async () => ({}), change: async () => undefined, lacking: async () => undefined,
  }
  const left = async (name: "pay" | "register" | "authorize", but: Partial<Asked>, known?: string) => {
    const found = await guarded(step(name), { ...fine, ...but }, 700n, "ZNN", known)
    // A step that is held back takes neither a call nor a payment with it.
    if (found.step !== name) assert.deepEqual([found.method, found.payment], [null, null])
    else assert.deepEqual(found, step(name))
    return [found.step, found.reason]
  }
  const goes = async (name: "pay" | "register" | "authorize", but: Partial<Asked> = {}, known?: string) =>
    assert.deepEqual(await left(name, but, known), [name, "the vault's word"])
  const unpaid = { domain: async () => ({ unpaid: 99n }) }
  const closed = { domain: async () => ({ closed: { reason: "a pause" } }) }
  for (const name of ["pay", "register"] as const) {
    await goes(name)
    assert.equal((await left(name, { most: async () => 699n }))[0], "refused")
    const [waits, why] = await left(name, unpaid)
    assert.equal(waits, "wait")
    assert.match(why ?? "", /^Settlement pays nothing out until Momentum 99 .*, so no deposit could come back$/)
    assert.equal((await left(name, { change: async () => change }))[0], "wait")
    await goes(name, { change: async () => change }, change.hash)
  }
  // The bitcoin waits for more: the deposit has to be there, and Settlement has to take it now.
  assert.deepEqual(await left("pay", { lacking: async () => "too little ZNN" }), ["wait", "too little ZNN"])
  assert.deepEqual(await left("pay", closed), ["wait", "Settlement takes no deposit: a pause"])
  await goes("register", { ...closed, lacking: async () => "too little ZNN" })
  // An authorization hands nothing over.
  await goes("authorize", { ...unpaid, most: async () => 0n, change: async () => change })
})

test("both programs take a whole configuration and refuse a wrong one", () => {
  const programs: [(text: string) => object, object][] = [[parseDepositConfig, DEPOSIT], [parseRefundConfig, REFUND]]
  for (const [parse, config] of programs) {
    assert.deepEqual(parse(JSON.stringify(config)), config)
    for (const change of WRONG) {
      assert.throws(() => parse(JSON.stringify({ ...config, ...change })), ConfigError, JSON.stringify(change))
    }
    assert.throws(() => parse("null"), ConfigError)
  }
})

test("no bitcoin goes out before the account holds the deposit and its fee", () => {
  assert.deepEqual([800n, 801n].map((held) => short(held, 800n, "ZNN")), [undefined, undefined])
  assert.match(short(799n, 800n, "ZNN") ?? "", /^The account holds 799 of the 800 units of ZNN/)
  // And none for a deposit that the domain could not pay back in one batch, whatever the fee.
  assert.equal(stuck(700n, 700n, "ZNN"), undefined)
  assert.match(stuck(701n, 700n, "ZNN") ?? "", /at most 700 units of ZNN in a batch, so a deposit of 701 would stay/)
  assert.match(stuck(1n, 0n, "QSR") ?? "", /^Settlement takes no QSR on this domain, /)
})

test("an announced change of the runtime keeps the bitcoin and the deposit back until the owner knows it", () => {
  type Announced = Parameters<typeof runtimeChange>[0][0]
  const announced = (methodName: string, isExpired = false) =>
    ({ methodName, isExpired, dueHeight: 9_000, paramsHash: { toString: () => "cd".repeat(32) } }) as Announced
  // Other domains, other settings and what has lapsed are none.
  const others = [
    announced("RegisterDomain/12"), announced("SetDomainConfig/1"), announced("RegisterDomain/1", true), announced("RegisterVerifyingKey"),
  ]
  assert.equal(runtimeChange(others, 1), undefined)
  const change = runtimeChange([...others, announced("RegisterDomain/1")], 1)
  assert.deepEqual(change, { at: 9_000, hash: "cd".repeat(32) })
  assert.equal(unknown(undefined), undefined)
  assert.equal(unknown(change, "cd".repeat(32)), undefined)
  for (const known of [undefined, "ab".repeat(32)]) {
    assert.match(unknown(change, known) ?? "",
      /^The domain's runtime changes at Momentum 9000 at the earliest, as announced under the hash (cd){32}\. /)
  }
})

test("the contract's page shows a configuration of each program", async () => {
  // check-relayer.sh copies the page here.
  const page = await readFile(new URL("light-relayer.md", import.meta.url), "utf8")
  const [, , , deposit, refund, release, status] = [...page.matchAll(/```json\n(.*?)```/gs)].map(([, shown]) => shown ?? "")
  assert.equal(parseDepositConfig(deposit ?? "").deposit.sats, 1_250_000)
  assert.equal(parseRefundConfig(refund ?? "").deposit.refunds.length, 1)
  assert.equal(parseReleaseConfig(release ?? "").blocks, 144)
  assert.equal(parseStatusConfig(status ?? "").limits.silent, 360)
})

test("a deposit names its module, network and terms", () => {
  const { deposit, vault } = DEPOSIT
  const paid = { ...DEPOSIT, knownChange: "cd".repeat(32), deposit: { ...deposit, txid: "cc".repeat(32), authorize: true } }
  assert.deepEqual(parseDepositConfig(JSON.stringify(paid)), paid)
  for (const change of [
    { vault: { ...vault, codeHash: "01" } }, { network: "" }, { knownChange: "cd" },
    ...[
      { asset: "BTC" }, { amount: 0 }, { sats: 329 }, { sats: undefined }, { recipient: "42" }, { refundKey: deposit.cooperativeKey },
      { txid: "cc" }, { authorize: "yes" },
    ].map((part) => ({ deposit: { ...deposit, ...part } })),
  ]) {
    assert.throws(() => parseDepositConfig(JSON.stringify({ ...DEPOSIT, ...change })), ConfigError, JSON.stringify(change))
  }
})

test("a release names what the parties have agreed on, and needs no key", () => {
  const { key: _, vault, ...rest } = DEPOSIT
  const config: LightReleaseConfig = {
    zenon: rest.zenon, network: rest.network, repository: rest.repository, bitcoin: rest.bitcoin, from: 979_000, intervalMs: 60_000,
    vault,
    deposit: { ...DEPOSIT.deposit, owner: COMMON.key.address, txid: "cc".repeat(32) }, blocks: 144,
  }
  assert.deepEqual(parseReleaseConfig(JSON.stringify(config)), config)
  for (const change of [
    { zenon: undefined }, { bitcoin: undefined }, { network: "" }, { repository: "" }, { blocks: 0 }, { age: 0 },
    { from: -1 }, { intervalMs: 0 },
    ...[{ codeHash: "01" }, { rules: { depth: 144, csvDelay: 1_008 } }]
      .map((part) => ({ vault: { ...config.vault, ...part } })),
    ...[{ owner: "z1" }, { asset: "BTC" }, { amount: 0 }, { sats: 329 }, { recipient: "42" }, { txid: undefined }]
      .map((part) => ({ deposit: { ...config.deposit, ...part } })),
  ]) {
    assert.throws(() => parseReleaseConfig(JSON.stringify({ ...config, ...change })), ConfigError, JSON.stringify(change))
  }
})

const LIMITS = { behind: 8, silent: 360, waiting: 180, storage: 262_144, room: 2_500 }

test("a status needs limits, and no key", () => {
  const { contract, codeHash } = DEPOSIT.vault
  const config: LightStatusConfig = {
    zenon: COMMON.zenon, vault: { contract, codeHash, interface: COMMON.vault.interface }, repository: COMMON.repository,
    bitcoin: COMMON.bitcoin, limits: LIMITS, txid: "cc".repeat(32), knownChange: "cd".repeat(32),
  }
  assert.deepEqual(parseStatusConfig(JSON.stringify(config)), config)
  for (const change of [
    { zenon: undefined }, { bitcoin: undefined }, { repository: "" }, { limits: undefined }, { limits: { ...LIMITS, behind: -1 } },
    { limits: { ...LIMITS, storage: undefined } }, { limits: { ...LIMITS, room: -1 } }, { txid: "cc" },
    { knownChange: "cd" },
    { vault: { ...config.vault, codeHash: "01" } },
  ]) {
    assert.throws(() => parseStatusConfig(JSON.stringify({ ...config, ...change })), ConfigError, JSON.stringify(change))
  }
})

test("a status finds what is wrong around the client", () => {
  const well = {
    momentum: 1_000, codeHash: "01", immutable: true, quotaLeft: 262_144, closed: null, unpaid: null, change: null, waitingSince: 820,
    mostPaid: { ZNN: "100000000000", QSR: "0" },
  }
  assert.deepEqual(around(well, LIMITS, "01"), {})
  assert.deepEqual(around({ ...well, quotaLeft: null, waitingSince: null }, LIMITS), {})
  const change = { at: 9_000, hash: "cd".repeat(32) }
  assert.deepEqual(around({ ...well, change }, LIMITS, "01", change.hash), {})
  for (const [wrong, key] of [
    [{ codeHash: "02" }, "module"], [{ immutable: false }, "module"], [{ closed: "a pause" }, "closed"], [{ waitingSince: 819 }, "waiting"],
    [{ quotaLeft: 262_143 }, "storage"], [{ change }, "change"], [{ unpaid: "9000" }, "unpaid"],
  ] as const) {
    assert.deepEqual(Object.keys(around({ ...well, ...wrong }, LIMITS, "01", "ab".repeat(32))), [key])
  }
})

test("a refund names the output and every signed refund", () => {
  for (const deposit of [undefined, { txid: "aa", refunds: ["bb".repeat(32)] }, { txid: "aa".repeat(32), refunds: [] },
    { txid: "aa".repeat(32), refunds: ["bb"] }, { txid: "aa".repeat(32) }]) {
    assert.throws(() => parseRefundConfig(JSON.stringify({ ...REFUND, deposit })), ConfigError, JSON.stringify(deposit))
  }
})

test("the record's key is the one that the decision asks for", () => {
  // `vault_evidence.light_owner.vault_key` gives the same.
  assert.equal(recordKey(`${"01".repeat(31)}02`), "e790b3d878d469adb91f41fbf0b11469aab74fc89de4e282456737cff7a6d162")
})

test("a decision gets each value that it asks for once", async () => {
  const read: string[] = []
  const ask = async (values: Record<string, string | null>) =>
    "b" in values ? { step: `${values.a} ${values.b}` } : { missing: "b" }
  const fetch = async (key: string) => {
    read.push(key)
    return null
  }
  assert.deepEqual(await decided<{ step: string }>({ a: "00" }, ask, fetch), { step: "00 null" })
  assert.deepEqual(read, ["b"])
  await assert.rejects(decided<{ step: string }>({ a: "00" }, async () => ({ missing: "a" }), fetch), /asks for a again/)
})

test("the decision hears of the state, of the module's rules and of what the owner has configured", async () => {
  // A decision that asks for one more value and then answers what it was asked.
  const repository = await mkdtemp(join(tmpdir(), "light-owner-"))
  await mkdir(join(repository, "vault_evidence"))
  await writeFile(join(repository, "vault_evidence", "light_owner.py"), [
    "import json, sys", "asked = json.load(sys.stdin)",
    "print(json.dumps({'args': sys.argv[1:], 'asked': asked} if 'ff' in asked['values'] else {'missing': 'ff'}))",
  ].join("\n"))
  const head = Buffer.from("head").toString("hex")
  const key = recordKey("aa".repeat(32))
  const stored: Record<string, string> = { [`0x${head}`]: "01", [`0x${key}`]: "02", "0xff": "03" }
  const client = {
    beside: false, momentum: async () => 5_000n, domain: async () => ({ domain: "open", received: 9n }), newest: async () => undefined,
    snapshot: async () => ({
      inputs: async () => 9n, leaf: async (name: string) => stored[name] ?? null, quota: async () => ({ purchased: 1_000, used: 300 }),
    }),
  } as unknown as VaultClient
  const settled = { funding: { depth: 144, delay: 2_160 }, refund: { depth: 288, delay: 4_320 } }
  const rules = { ...settled, client: { kept: 8 }, csvDelay: 1_008, room: 2_500 } as ModuleRules
  const { from, quiet, ...least } = { ...DEPOSIT, repository }
  const ask = async (config: Parameters<typeof lightIO>[1], way: "deposit" | "refund", of: string | null) => {
    const io = lightIO(client, config, rules, way, { deposit: "named" }, of)
    const { state, domain } = await io.read()
    return { state, domain, told: await io.decide(state) as unknown }
  }
  const told = (way: "deposit" | "refund", values: object, more: object) => ({
    args: ["--rpc-port", "8332", "--cookie", COMMON.bitcoin.cookie, way],
    asked: {
      deposit: "named", momentum: 5_000, values: { [head]: "01", ...values, ff: "03" }, from: 0,
      rules: { kept: 8, settled: way === "deposit" ? settled.funding : settled.refund, csvDelay: 1_008, room: 2_500 }, ...more,
    },
  })
  try {
    // Before the payment there is no record to read. Only a deposit needs storage.
    assert.deepEqual(await ask(least, "deposit", null), {
      state: { vault: { momentum: "5000", head: "01", spare: 700 }, deposit: { record: null } }, domain: "open",
      told: told("deposit", {}, { spare: 700 }),
    })
    assert.deepEqual(await ask({ ...least, from, quiet }, "refund", key), {
      state: { vault: { momentum: "5000", head: "01" }, deposit: { record: "02" } }, domain: "open",
      told: told("refund", { [key]: "02" }, { from, quiet }),
    })
  } finally {
    await rm(repository, { recursive: true })
  }
})

test("a state may lack the account's newest call until it holds what Settlement had received", async () => {
  let newest: { hash: string; received: boolean } | undefined
  let received = 40n
  const own = new OwnCalls({ newest: async () => newest, received: async () => received })
  const lacks = async (inputs: bigint) => await own.lacking(async () => inputs) !== undefined
  // An account that has made no call yet.
  assert.equal(await lacks(3n), false)
  // A call of an earlier run, or one whose receipt never came. Later inputs of others make no difference.
  newest = { hash: "aa", received: false }
  assert.equal(await lacks(40n), true)
  newest = { hash: "aa", received: true }
  received = 42n
  assert.equal(await lacks(41n), true)
  received = 90n
  assert.deepEqual([await lacks(41n), await lacks(42n)], [true, false])
  // A call with a record is input 90, and others follow it.
  newest = { hash: "bb", received: true }
  own.made({ sendHash: "bb", globalInputIndex: 90 })
  received = 95n
  assert.deepEqual([await lacks(90n), await lacks(91n)], [true, false])
  // One that came after it has none again.
  newest = { hash: "cc", received: true }
  assert.deepEqual([await lacks(94n), await lacks(95n)], [true, false])
})
