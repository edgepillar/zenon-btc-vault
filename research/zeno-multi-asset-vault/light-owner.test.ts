import assert from "node:assert/strict"
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test, type TestContext } from "node:test"
import { chainId, NotFoundError, StaleAnswerError } from "zeno-client"
import { settlement } from "znn-typescript-sdk"
import { guarded, parseDepositConfig, short, stuck, unknown, type Asked, type LightDepositConfig } from "./light-deposit.js"
import {
  checkModule, decided, HEAD_KEY, lasting, lightIO, newestBatch, OwnCalls, recordKey, TOKENS, writer, type LightStep,
} from "./light-owner.js"
import { parseRefundConfig, type LightRefundConfig } from "./light-refund.js"
import { parseReleaseConfig, recorded, settled, type LightReleaseConfig } from "./light-release.js"
import type { ModuleRules } from "./light-rules.js"
import { around, compared, parseStatusConfig, surroundings, type LightStatusConfig } from "./light-status.js"
import { draws, seeds } from "./random-draws.js"
import { ConfigError, runtimeChange, STAYS, VaultClient, type Snapshot } from "./spv-client.js"
import { follow } from "./spv-owner.js"
import { RevertedCall } from "./spv-relayer.js"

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
        return {
          inputs: async () => inputs, leaf: async () => tag, quota: async () => undefined, lies: async () => false,
        } satisfies Snapshot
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
    { from: -1 }, { intervalMs: 0 }, { deep: 0 },
    ...[{ codeHash: "01" }, { rules: { depth: 144, csvDelay: 1_008 } }]
      .map((part) => ({ vault: { ...config.vault, ...part } })),
    ...[{ owner: "z1" }, { asset: "BTC" }, { amount: 0 }, { sats: 329 }, { recipient: "42" }, { txid: undefined }]
      .map((part) => ({ deposit: { ...config.deposit, ...part } })),
  ]) {
    assert.throws(() => parseReleaseConfig(JSON.stringify({ ...config, ...change })), ConfigError, JSON.stringify(change))
  }
})

test("lets no payout out while a longer chain could still take the authorization away", () => {
  const step = (name: "release" | "wait" | "late") => ({
    step: name, reason: "it", method: null, evidence: null, wakeAt: null, before: 1_108,
    payout: name === "release" ? { txid: "cc", vout: 0, height: 100, sats: 330, script: "51", address: "bc1p" } : null,
  })
  for (const name of ["release", "wait", "late"] as const) assert.deepEqual(settled(step(name), true, 360), step(name))
  for (const name of ["wait", "late"] as const) assert.deepEqual(settled(step(name), false, 360), step(name))
  const { step: held, payout, reason } = settled(step("release"), false, 360)
  assert.deepEqual([held, payout], ["wait", null])
  assert.match(reason, /^The authorization lies less than 360 Momentums deep/)
  // `test_the_signers_program_finds_the_last_writer` in test_light_release.py checks the place.
  const record = Buffer.alloc(119 + 77, 0xff)
  record.writeBigUInt64BE(70_000_000_001n, 111)
  assert.equal(writer(record.toString("hex")), 70_000_000_001n)
  assert.throws(() => writer("00".repeat(118)), /^Error: Expected a vault's record$/)
})

test("asks how deep the last writer of a deposit's record lies in the newest finalized batch", async () => {
  const record = Buffer.alloc(119 + 77)
  record.writeBigUInt64BE(259n, 111)
  for (const [held, lies] of [[null, true], [record.toString("hex"), true], [record.toString("hex"), false]] as const) {
    const asked: unknown[] = []
    const client = { snapshot: async (...what: unknown[]) => {
      asked.push(what)
      return {
        leaf: async (key: string) => (asked.push(key), held), lies: async (...of: unknown[]) => (asked.push(of), lies),
        inputs: async () => 0n, quota: async () => undefined,
      }
    } }
    assert.deepEqual(await recorded(client, "0x0e", 360), { record: held, stays: held !== null && lies })
    assert.deepEqual(asked, [["finalized", "0x0e"], "0x0e", ...(held === null ? [] : [[259n, 360]])])
  }
})

const ended = (step: LightStep["step"]): LightStep =>
  ({ step, reason: "So it is", method: null, evidence: null, wakeAt: null, at: null })

test("the owner's programs end only on a record that no longer chain takes away", async () => {
  const record = Buffer.alloc(119)
  record.writeBigUInt64BE(259n, 111)
  const asked: unknown[] = []
  const after = async (step: LightStep["step"], lies: boolean, held: string | null = record.toString("hex")) =>
    await lasting(ended(step), { lies: async (...of) => (asked.push(of), lies) }, held)
  for (const step of ["registered", "authorized", "refunded"] as const) {
    assert.deepEqual(await after(step, true), ended(step))
    assert.deepEqual(await after(step, false), {
      ...ended("wait"), reason: "So it is. A longer chain could still take that away",
    })
  }
  assert.deepEqual(asked, Array(6).fill([259n, STAYS]))
  // Nothing else has to do with the record.
  for (const step of ["pay", "register", "wait", "authorize", "refused", "coinbase", "refund", "unknown"] as const) {
    assert.deepEqual(await after(step, false), ended(step))
  }
  assert.equal(asked.length, 6)
})

// A domain that finalizes each batch at once, on a chain whose newest Momentums a longer one can replace between any two answers. The
// depositor authorizes the payout, and after a longer chain that call can be gone, or come again behind other inputs. The gateway may
// still show a batch that is gone, as a client that keeps its root would let it. Either the signers wait for the call, or the
// depositor's own program for its end.
async function chains(seed: number, signs: boolean) {
  const { chance, below } = draws(seed)
  const deep = signs ? 2 + below(12) : STAYS
  const key = `0x${"0e".repeat(32)}`
  interface Batch { root: string; first: number; last: number; at: number; writer: number | undefined }
  interface Made { batches: Batch[]; inputs: ("authorize" | "other")[] }
  let [named, asked, forks] = [0, 0, 0]
  const chain: Made[] = [{ batches: [], inputs: [] }]
  const all = () => chain.flatMap(({ batches }) => batches)
  const inputs = () => chain.flatMap((made) => made.inputs)
  const every: Batch[] = []
  const pass = () => {
    if (chance(0.25) && chain.length > deep) {
      forks += 1
      // It is never as long as the depth that the signers ask for.
      const gone = chain.splice(chain.length - 1 - below(Math.min(deep - 1, chain.length - 1)))
      for (const _ of gone) chain.push({ batches: [], inputs: [] })
    }
    const made: Made = { batches: [], inputs: [] }
    const taken = inputs()
    const newest = all().at(-1)
    const from = newest === undefined ? 0 : newest.last + 1
    if (taken.length > from && chance(0.6)) {
      const written = taken.indexOf("authorize")
      const batch = { root: (named += 1).toString(16).padStart(64, "0"), first: from, last: taken.length - 1, at: chain.length,
        writer: written < 0 ? undefined : written }
      made.batches.push(batch)
      every.push(batch)
    }
    if (chance(0.5)) made.inputs.push("other")
    // The depositor makes the call again if it is gone, sooner or later.
    if (!taken.includes("authorize") && chance(0.15)) made.inputs.push("authorize")
    chain.push(made)
  }
  const answer = async <T>(value: () => T): Promise<T> => {
    asked += 1
    if (chance(0.3)) pass()
    return value()
  }
  const listed = (batch: Batch | undefined) => batch === undefined ? null : {
    firstInputSeq: batch.first, lastInputSeq: batch.last, submittedAtHeight: batch.at, postStateRoot: batch.root,
  }
  let shown: Batch | undefined
  const client = Object.assign(Object.create(VaultClient.prototype) as object, {
    options: { contract: "ab", iface: {}, zenon: { domainId: 1 } }, beside: false,
    momentum: async () => await answer(() => BigInt(chain.length - 1)),
    source: async () => ({ contracts: { storage: async () => await answer(() => {
      const newest = all().at(-1)
      shown = chance(0.5) ? every[Math.max(0, every.length - 1 - below(6))] : newest
      if (shown === undefined) throw new Error("Settlement holds no batch")
      const record = Buffer.alloc(119)
      record.writeBigUInt64BE(BigInt(shown.writer ?? 0), 111)
      return {
        result: { value: shown.writer === undefined ? null : record.toString("hex") }, batchId: BigInt(Math.max(0, all().indexOf(shown))),
        postStateRoot: shown.root, check: { proofs: 1, pathsChecked: true },
      }
    }) } }),
    zenon: { embedded: { settlement: {
      getBatch: async (_domain: number, batch: number) => await answer(() => listed(all()[batch])),
      getBatches: async (_domain: number, page: number) =>
        await answer(() => ({ list: all().reverse().slice(3 * page, 3 * page + 3).map(listed) })),
    } } },
  }) as unknown as VaultClient
  for (let round = 0; ; round += 1) {
    assert.ok(round < 5_000, `world ${seed}: the payout never goes out`)
    for (let some = below(4); some >= 0; some -= 1) pass()
    try {
      if (signs) {
        if (!(await recorded(client, key, deep)).stays) continue
      } else {
        const batch = await client.snapshot("latest", key)
        const record = await batch.leaf(key)
        if (record === null || (await lasting(ended("authorized"), batch, record)).step === "wait") continue
      }
    } catch (error) {
      // The batch is gone, or there is none yet.
      if (/^Error: (Batch \d+ changed while the vault was read|Settlement holds no batch)$/.test(String(error))) continue
      throw error
    }
    // The signers sign now, or the program ends. The longest chain that can still come leaves the authorization in the vault.
    chain.splice(chain.length - deep + 1)
    assert.ok(inputs().includes("authorize"), `world ${seed}: the authorization is gone`)
    return { asked, forks }
  }
}

for (const [what, signs] of [["payout goes out", true], ["program of the depositor's ends", false]] as const) {
  test(`in random chains no ${what} on an authorization that can still go`, async () => {
    const all = { asked: 0, forks: 0 }
    for (const seed of seeds(1_000)) {
      const { asked, forks } = await chains(seed, signs)
      all.asked += asked
      all.forks += forks
    }
    assert.ok(all.forks > 1_000, JSON.stringify(all))
  })
}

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

test("a status compares with the limits that the configuration names", () => {
  const txid = "cc".repeat(32)
  assert.deepEqual(compared({ ...LIMITS, age: 90 }, 1_000, txid), { momentum: 1_000, behind: 8, silent: 360, room: 2_500, age: 90, txid })
  assert.deepEqual(compared({ behind: 8, silent: 360, waiting: 180, storage: 262_144 }, 1_000),
    { momentum: 1_000, behind: 8, silent: 360, room: 0, age: null, txid: null })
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

test("a status takes what Settlement and the contract say", async () => {
  const change = { at: 9_000, hash: "cd".repeat(32) }
  const said = async (domain: object, quota?: { purchased: number; used: number }, waits?: typeof change) => {
    const znn = settlement.assetIdFromZts(TOKENS.ZNN).toString()
    return await surroundings({
      module: async () => ({ codeHash: "01", immutable: true }), domain: async () => ({ domain, received: 5n }),
      momentum: async () => 1_000n, change: async () => waits,
      mostPaid: async (asset: { toString(): string }) => asset.toString() === znn ? 7n : 0n,
    } as unknown as VaultClient, { quota: async () => quota })
  }
  const well = { momentum: 1_000, codeHash: "01", immutable: true, mostPaid: { ZNN: "7", QSR: "0" } }
  assert.deepEqual(await said({}), { ...well, quotaLeft: null, closed: null, unpaid: null, change: null, waitingSince: null })
  assert.deepEqual(await said({ closed: { reason: "a pause" }, unpaid: 9_000n, waitingSince: 820n }, { purchased: 900, used: 200 }, change),
    { ...well, quotaLeft: 700, closed: "a pause", unpaid: "9000", change, waitingSince: 820 })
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

test("a decision that all is done waits until the record stays", async () => {
  const repository = await mkdtemp(join(tmpdir(), "light-owner-"))
  await mkdir(join(repository, "vault_evidence"))
  await writeFile(join(repository, "vault_evidence", "light_owner.py"), `print('${JSON.stringify(ended("refunded"))}')`)
  const record = "00".repeat(119)
  let deep = 0
  const client = {
    beside: false, momentum: async () => 5_000n, domain: async () => ({ domain: "open", received: 9n }), newest: async () => undefined,
    snapshot: async () => ({ leaf: async () => record, lies: async (_input: bigint, least: number) => deep >= least }),
  } as unknown as VaultClient
  const rules = { client: { kept: 8 } } as ModuleRules
  try {
    const io = lightIO(client, { ...REFUND, repository }, rules, "refund", {}, recordKey("aa".repeat(32)))
    const { state } = await io.read()
    for (const [lies, step] of [[0, "wait"], [STAYS - 1, "wait"], [STAYS, "refunded"]] as const) {
      deep = lies
      assert.equal((await io.decide(state)).step, step)
    }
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
  // This state may be older than the look for the call.
  assert.equal(await lacks(1_000n), true)
  assert.equal(await lacks(41n), true)
  received = 90n
  assert.deepEqual([await lacks(41n), await lacks(42n)], [true, false])
  // One that came after it counts anew.
  received = 95n
  newest = { hash: "bb", received: true }
  assert.deepEqual([await lacks(95n), await lacks(94n), await lacks(95n)], [true, true, false])
})

class Killed extends Error {}

// A deposit's program in a domain that a seed draws. Its blocks land some Momentums later, Settlement receives them later still and
// may refuse one, executors run its inputs with those of others, may be down and may revert the call, and the gateway shows an older
// state now and then. The program loses answers, gives up waiting, and is killed and started again. It returns how often that happened.
async function world(seed: number) {
  const { chance, below } = draws(seed)
  const [lost, kills, faults, behind] = [chance(0.5) ? 0.1 : 0, chance(0.5) ? 0.03 : 0, chance(0.5) ? 0.3 : 0, chance(0.5) ? 0.5 : 0]
  interface Call { hash: string; lands: number; arrives: number; input?: number; refused?: boolean; reverts: boolean }
  const calls: Call[] = []
  const batches = [0]
  let [now, inputs, executed, down, dead] = [0, 5, 0, 0, false]
  // The loop goes on after any error, so what must not happen is kept here.
  let twice: string | undefined
  const pass = () => {
    now += 1
    if (chance(0.3)) inputs += 1
    // Settlement receives an account's blocks in their order.
    const next = calls.find(({ input, refused }) => input === undefined && refused === undefined)
    if (next !== undefined && now >= next.arrives) {
      if (chance(faults / 3)) next.refused = true
      else next.input = inputs++
    }
    if (chance(0.02)) down = now + 40
    if (now >= down) executed = Math.min(inputs, executed + 3)
    if (chance(0.4)) batches.push(executed)
  }
  // Whatever comes from outside takes time, may be lost, and may be the last thing that the program sees.
  const answer = async <T>(value: () => T): Promise<T> => {
    if (chance(0.3)) pass()
    dead ||= chance(kills)
    if (dead) throw new Killed()
    const found = value()
    if (chance(lost)) throw new Error("Connection closed before the node replied")
    return found
  }
  const until = async <T>(value: () => T | undefined): Promise<T> => {
    for (;;) {
      const found = await answer(value)
      if (found !== undefined) return found
      if (chance(lost / 3)) throw new Error("Timed out")
      pass()
    }
  }
  const done = (call: Call, held: number) => call.input !== undefined && call.input < held && !call.reverts
  const start = async () => {
    dead = false
    let held = 0
    const own = new OwnCalls({
      newest: async () => {
        const call = calls.at(-1)
        // A block that no Momentum holds yet lands first.
        await until(() => call === undefined || now >= call.lands || undefined)
        return await answer(() => call && { hash: call.hash, received: call.input !== undefined || call.refused === true })
      },
      received: async () => await answer(() => BigInt(inputs)),
    })
    return await follow({
      read: async () => {
        held = await answer(() => batches.at(chance(behind) ? -1 - below(8) : -1) ?? batches[0] ?? 0)
        // The vault's head follows the chain.
        const deposit = { made: calls.some((call) => done(call, held)) }
        return { state: { vault: { momentum: String(now), head: String(held >> 3) }, deposit } }
      },
      decide: async ({ deposit: { made } }) => ({
        step: made ? "done" : "register", reason: "", method: made ? null : "register", evidence: null, wakeAt: null,
      }),
      pays: () => true,
      lacks: async () => await own.lacking(async () => await answer(() => BigInt(held))),
      submit: async () => {
        // None that is still out, and none that has worked.
        const open = calls.find((call) => call.refused !== true && (call.input === undefined || call.input >= executed || !call.reverts))
        if (open !== undefined) twice ??= `at ${now} it pays again, after ${JSON.stringify(calls)}`
        const [lands, reverts] = [now + 1 + below(5), chance(faults)]
        const call: Call = { hash: String(calls.length), lands, arrives: lands + 1 + below(5), reverts }
        await answer(() => calls.push(call))
        await until(() => now >= call.lands || undefined)
        await until(() => call.input ?? call.refused)
        if (call.refused) throw new Error("Settlement rejected the call")
        const input = call.input ?? 0
        await until(() => (batches.at(-1) ?? 0) > input || undefined)
        if (reverts) throw new RevertedCall("register", "REVERTED", 1, 1)
      },
      wait: async () => {
        if (dead) throw new Killed()
        assert.ok(now < 20_000, `world ${seed}: it never ends`)
        for (let some = below(6); some >= 0; some -= 1) pass()
      },
      log: () => {},
    }, 1)
  }
  let killed = 0
  for (;;) {
    try {
      await start()
      return { killed, twice, calls: calls.length }
    } catch (error) {
      if (!(error instanceof Killed)) throw error
      killed += 1
    }
  }
}

test("in random domains a program that is killed and loses answers never pays a deposit twice", async () => {
  let [killed, again] = [0, 0]
  for (const seed of seeds(1_000)) {
    const seen = await world(seed)
    assert.equal(seen.twice, undefined, `world ${seed}: ${seen.twice}`)
    killed += seen.killed
    again += seen.calls - 1
  }
  assert.ok(killed > 300 && again > 100, `${killed} ${again}`)
})

// A domain whose batches a seed draws, and a client beside an executor of its operator's own. That one is ahead of Settlement and can
// cut its last batch again, or it stands still, or another executor's batches come first. The domain's gateway lags behind Settlement, or
// shows a batch that nobody else has, or a value that its proofs do not lead to. Either of them loses answers. Everything can go on
// between any two answers.
function batches(t: TestContext, seed: number) {
  const { chance, below } = draws(seed)
  interface Batch { root: string; head: string; record: string | null; used: number; last: bigint }
  // Every batch that there ever was, by its state root.
  const all = new Map<string, Batch>()
  const cut = (last: bigint): Batch => {
    const name = String(all.size).padStart(64, "0")
    const batch = { root: name, head: `head ${name}`, record: chance(0.5) ? null : `record ${name}`, used: all.size, last }
    all.set(name, batch)
    return batch
  }
  const more = (chain: Batch[]) => (chain.at(-1)?.last ?? 0n) + BigInt(1 + below(3))
  const settled = [cut(0n)]
  // One that only the domain's gateway has.
  const alone: Batch = { root: "ff".repeat(32), head: "alone", record: "alone", used: -1, last: 999n }
  const [lost, lies] = [chance(0.5) ? 0.05 : 0, chance(0.5) ? 0.05 : 0]
  let [own, stands, shown] = [settled.slice(), false, 1]
  const move = () => {
    if (chance(0.02)) stands = !stands
    if (!stands) {
      if (chance(0.3)) own.push(cut(more(own)))
      if (chance(0.15) && own.length > settled.length) own = [...own.slice(0, -1), cut(more(own.slice(0, -1)))]
    }
    if (chance(0.2)) {
      // The own executor's next batch, if it stands on the last one, or another executor's.
      const next = own[settled.length - 1] === settled.at(-1) ? own[settled.length] : undefined
      settled.push(next !== undefined && chance(0.8) ? next : cut(more(settled)))
    }
    // Where Settlement has taken another batch than the own executor's, that one starts again from there.
    if (!stands && settled.some((batch, id) => own[id] !== batch)) own = settled.slice()
    if (chance(0.3)) shown = Math.min(settled.length, shown + 1 + below(2))
  }
  const answer = async <T>(value: () => T): Promise<T> => {
    if (chance(0.4)) move()
    if (chance(lost)) throw new Error("Connection closed before the gateway replied")
    const found = value()
    if (chance(0.4)) move()
    return found
  }
  // Where the gateway holds the answer, and whether Settlement holds the batch.
  const at = (tag: string, asked: string | bigint) => {
    const chain = tag === "pending" ? own : chance(lies) ? [...settled.slice(0, shown), alone] : settled.slice(0, shown)
    const id = typeof asked === "bigint" ? Number(asked) : chain.length - 1
    const batch = chain[id]
    if (batch === undefined) throw new NotFoundError(`batch ${id} not found`, -32004)
    if (tag === "latest" && chance(0.1)) throw new StaleAnswerError("zeno_read", `batch ${id} is old`)
    return { id: BigInt(id), batch, held: settled[id] === batch }
  }
  const proof = (tag: string, asked: string | bigint, proofs: number, result: (batch: Batch) => object) => answer(() => {
    const { id, batch, held } = at(tag, asked)
    const found = { batchId: id, postStateRoot: batch.root, result: result(batch) }
    if (tag === "latest" && chance(lies)) return { ...found, result: result(alone), check: { proofs, pathsChecked: false } }
    return { ...held ? found : { unverified: found }, check: { proofs, pathsChecked: true } }
  })
  t.mock.method(globalThis, "setTimeout", (done: () => void) => {
    move()
    setImmediate(done)
  })
  const client = Object.assign(Object.create(VaultClient.prototype) as object, {
    beside: true, options: { contract: "ab", zenon: { domainId: 1 } }, momentum: async () => await answer(() => 1n),
    source: async (tag: string) => ({ tag, contracts: {
      features: { storageQuota: true },
      storage: async (_contract: string, key: string, asked: string | bigint) =>
        await proof(tag, asked, 1, ({ head, record }) => ({ value: key === HEAD_KEY ? head : record })),
      contract: async (_contract: string, asked: string | bigint) =>
        await proof(tag, asked, 5, ({ used }) => ({ quota: { purchased: 9_999n, used: BigInt(used) } })),
    }, gateway: { getBatch: async (_domain: number, asked: bigint) => await answer(() => {
      const { batch, held } = at(tag, asked)
      const { root: postStateRoot, last: lastInputSeq } = batch
      return held ? { unproven: { lastInputSeq }, postStateRoot } : { unverified: { lastInputSeq, postStateRoot } }
    }) } }),
  }) as unknown as VaultClient
  const newest = () => ({ shown: (settled[shown - 1] as Batch).last, settled: (settled.at(-1) as Batch).last })
  return { client, all, below, newest, answers: lost + lies === 0 }
}

test("in random domains all that a round reads is of one batch", async (t) => {
  const seen = { read: 0, again: 0, ahead: 0 }
  for (const seed of seeds(1_000)) {
    const { client, all, below, newest, answers } = batches(t, seed)
    const reads: [string, (state: Snapshot) => Promise<unknown>][] = [
      ["record", (state) => state.leaf("0xcd")], ["used", async (state) => (await state.quota())?.used],
      ["last", async (state) => await state.inputs() - 1n],
    ]
    for (let round = 0; round < 5; round += 1) {
      const before = newest().shown
      try {
        const state = await newestBatch(client)
        const head = await state.leaf(`0x${HEAD_KEY}`)
        const batch = [...all.values()].find((each) => each.head === head)
        for (let some = below(6); some > 0; some -= 1) {
          const [name, read] = reads[below(reads.length)] as (typeof reads)[number]
          assert.equal(await read(state), batch?.[name as "last"], `world ${seed}: ${name} is of another batch`)
        }
        // Where the domain's gateway does not answer as it should, a batch of the own executor's has to do, however old it is.
        assert.ok(batch !== undefined && (!answers || batch.last >= before), `world ${seed}: the domain's gateway had a newer batch`)
        seen.read += 1
        seen.ahead += Number(batch.last > newest().settled)
      } catch (error) {
        if (error instanceof assert.AssertionError) throw error
        seen.again += 1
      }
    }
    t.mock.reset()
  }
  // A round that names another batch in between would find it changed far more often.
  assert.ok(seen.read > 4 * seen.again && seen.ahead > seen.read / 5, JSON.stringify(seen))
})
