import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { test, type TestContext } from "node:test"
import { chainId, contractId } from "zeno-client"
import { AccountBlockTemplate, EMPTY_HASH, Hash, HashHeight, KeyStore, SETTLEMENT_ADDRESS, ZNN_ZTS } from "znn-typescript-sdk"
import { MNEMONIC } from "../src/devnet.js"
import { deploy, deploying, parseDeployConfig, poor, type DeployIO, type LightDeployConfig } from "./light-deploy.js"
import { draws, seeds } from "./random-draws.js"
import { AccountPublisher, type AccountNode } from "./spv-account.js"
import { ConfigError, settle, VaultClient } from "./spv-client.js"

test("takes the configuration that the contract's page shows, before and after there is a contract", async () => {
  // check-relayer.sh copies the page here.
  const page = await readFile(new URL("light-relayer.md", import.meta.url), "utf8")
  const [, shown] = /```json\n(.*?)```/s.exec(page) ?? []
  const config = parseDeployConfig(shown ?? "")
  assert.equal(config.vault.contract, undefined)
  const { vault } = config
  const deployed: LightDeployConfig = { ...config, vault: { ...vault, contract: "ab".repeat(32) } }
  assert.deepEqual(parseDeployConfig(JSON.stringify(deployed)), deployed)
  for (const change of [
    { vault: undefined }, { zenon: undefined }, { key: undefined }, { network: "" }, { plasmaLimit: "0" }, { storage: 0 }, { storage: 1.5 },
    ...[{ module: "" }, { interface: undefined }, { codeHash: "01" }, { contract: "ab" }].map((part) => ({ vault: { ...vault, ...part } })),
  ]) {
    assert.throws(() => parseDeployConfig(JSON.stringify({ ...config, ...change })), ConfigError, JSON.stringify(change))
  }
})

test("says what is missing before it pays anything", () => {
  assert.equal(poor({ deploy: 5n, storage: 7n, held: 12n }), undefined)
  assert.match(poor({ deploy: 5n, storage: 7n, held: 11n }) ?? "", /holds 11 of the 12 units of ZNN/)
})

// A domain where one account deploys and buys, and a program that is stopped after so many of its sends.
function domain(held = 1_000n) {
  const sent: string[] = []
  const world = { sent, held, failing: 0, purchased: 0, stopAfter: Infinity }
  const send = (what: string) => {
    sent.push(what)
    if (sent.length >= world.stopAfter) throw new Error("stopped")
  }
  const io: DeployIO = {
    earlier: async () => sent.includes("deploy") ? Hash.parse("01".repeat(32)) : undefined,
    deliver: async () => {
      send("deploy")
      return Hash.parse("01".repeat(32))
    },
    deployed: async () => sent.filter((what) => what === "deploy").length > world.failing ? "contract" : undefined,
    quota: async () => world.purchased,
    costs: async (deploys, bytes) => ({ deploy: deploys ? 100n : 0n, storage: BigInt(bytes), held: world.held }),
    buy: async (contract, bytes, price) => {
      assert.deepEqual([contract, price], ["contract", BigInt(bytes)])
      world.purchased += bytes
      send(`buy ${bytes}`)
    },
  }
  return { world, run: async (storage: number, contract?: string, only?: boolean) => await deploy(io, storage, contract, only) }
}

test("deploys once and buys what is missing, wherever an earlier run was stopped", async () => {
  for (const stopAfter of [1, 2, Infinity]) {
    const { world, run } = domain()
    world.stopAfter = stopAfter
    if (stopAfter === Infinity) assert.equal(await run(50), "contract")
    else await assert.rejects(run(50), /stopped/)
    world.stopAfter = Infinity
    assert.equal(await run(50), "contract")
    assert.deepEqual(world.sent, ["deploy", "buy 50"])
    // Somebody who knows the contract adds to it.
    assert.equal(await run(80, "contract"), "contract")
    assert.deepEqual(world.sent, ["deploy", "buy 50", "buy 30"])
  }
})

test("deploys again after a deployment that failed, and only then", async () => {
  const { world, run } = domain()
  world.failing = 1
  await assert.rejects(run(50), /not deployed/)
  assert.equal(await run(50), "contract")
  assert.deepEqual(world.sent, ["deploy", "deploy", "buy 50"])
})

test("sends nothing if it is only asked for the costs or the account holds too little", async () => {
  const { world, run } = domain(149n)
  assert.equal(await run(50, undefined, true), undefined)
  await assert.rejects(run(50), /holds 149 of the 150 units of ZNN/)
  assert.deepEqual(world.sent, [])
})

const key = KeyStore.fromMnemonic(MNEMONIC).getKeyPair(12)
const ADDRESS = key.address
const BASE = 100_000
const STORAGE = 1_000
// Pauses come only in the first Momentums, and so many after them the deployment has to be done.
const SOON = 600

// A deployment on a node, a Settlement and a gateway that a seed draws, with the client's own code between them. Settlement takes the
// chunks in any order and only counts them. It pauses, blocks land late, answers get lost, the module or the purchase may fail, the
// gateway may show a wrong receipt before Settlement holds the batch, the executor stands still for a while, and the program is killed
// and started again. The price of plasma moves, and a longer chain can take away the Momentum that a block names, so that the node lets
// go of the block. Time passes only while the program waits.
async function world(t: TestContext, seed: number) {
  const { chance, below } = draws(seed)
  const [lost, kills, pauses, fails] = [chance(0.5) ? 0.05 : 0, chance(0.5) ? 0.02 : 0, chance(0.5) ? 0.05 : 0, chance(0.3) ? 0.3 : 0]
  // Settlement forgets a payload in chunks after 2,880 Momentums.
  const forgets = chance(0.3) ? 80 : 2_880
  interface Call { method: string; hash?: string; index?: number; count?: number; bytes?: number }
  interface Block { hash: string; made: AccountBlockTemplate; call: Call; lands: number; received?: boolean }
  interface Input { sent: string; kind: "deploy" | "buy"; bytes: number; failed: boolean }
  const blocks: Block[] = []
  const inputs: Input[] = []
  let [now, spent, until, down, executed, shown, run, wrong] = [100, 0, 0, 0, 0, 0, 0, ""]
  let record: { start: number; count: number; held: Set<number> } | undefined
  // The one block that no Momentum holds yet, and the Momentums' hashes by their heights.
  let out: { made: AccountBlockTemplate; lands: number } | undefined
  let [price, named, dropped] = [BASE, 0, 0]
  const forks = chance(0.5) ? 0.05 : 0
  const momentums = new Map<number, string>()
  const momentum = (height: number) => momentums.set(height, (named += 1).toString(16).padStart(64, "0"))
  momentum(now)
  const live = () => record !== undefined && now < record.start + forgets
  const id = (index: number) => contractId(ADDRESS, BigInt(index), chainId("example")).toString()
  const failed = (input: Input) => inputs.indexOf(input) < executed && input.failed
  // Whether Settlement takes the call.
  const take = ({ hash, call: { method, index = 0, count = 0, bytes = 0 } }: Block): boolean => {
    if (now < until) return false
    if (method === "start") {
      if (live()) return false
      record = { start: now, count, held: new Set() }
    } else if (method === "buy") {
      if (inputs.some((input) => input.kind === "buy" && !failed(input))) wrong = `it buys twice at ${now}`
      inputs.push({ sent: hash, kind: "buy", bytes, failed: chance(fails) })
    } else {
      if (record === undefined || !live()) return false
      if (method === "chunk") {
        if (record.held.has(index)) return false
        record.held.add(index)
      } else {
        if (record.held.size < record.count) return false
        record = undefined
        if (inputs.some((input) => input.kind === "deploy" && !failed(input))) wrong = `it deploys twice at ${now}`
        inputs.push({ sent: hash, kind: "deploy", bytes: 0, failed: chance(fails) })
      }
    }
    return true
  }
  const pass = () => {
    // A longer chain replaces up to three Momentums, but none that has a block of the account.
    const kept = Math.max(blocks.at(-1)?.lands ?? 0, now - 1 - below(3))
    if (chance(forks)) for (let height = now; height > kept && momentums.has(height); height -= 1) momentum(height)
    now += 1
    momentum(now)
    price = Math.min(4 * BASE, Math.max(BASE, Math.round(price * (chance(0.5) ? 1.1 : 0.9))))
    const { hash, height } = out?.made.momentumAcknowledged ?? {}
    if (out !== undefined && momentums.get(Number(height)) !== hash?.toString()) {
      out = undefined
      dropped += 1
    } else if (out !== undefined && now >= out.lands && out.made.fusedPlasma >= price) {
      const { made } = out
      blocks.push({ hash: made.hash.toString(), made, call: JSON.parse(made.data.toString()) as Call, lands: now })
      out = undefined
    }
    if (now > until && now < SOON && chance(pauses)) until = now + 1 + below(chance(0.5) ? 3 : 40)
    const next = blocks.find(({ received }) => received === undefined)
    if (next !== undefined && now > next.lands) next.received = take(next)
    // The domain's executor may be down for longer than the client waits for a receipt.
    if (now >= down && now < SOON && chance(0.02)) down = now + 100
    if (now >= down && chance(0.5)) executed = inputs.length
    if (chance(0.3)) shown = executed
  }
  let die = (_: string) => {}
  // What the program asks takes no time, but the answer may be lost, and nothing comes back once the program is killed.
  const answers = (mine: number) => async <T>(value: () => T): Promise<T> => {
    if (chance(kills)) die("killed")
    if (mine !== run) return await new Promise(() => {})
    const found = value()
    if (chance(lost)) throw new Error("Connection closed before the node replied")
    return found
  }
  t.mock.method(Date, "now", () => 10_000 * now + spent)
  t.mock.method(globalThis, "setTimeout", (done: () => void, ms = 0) => {
    const mine = run
    for (spent += ms; spent >= 10_000; spent -= 10_000) pass()
    if (now > 2 * SOON) die("waiting")
    setImmediate(() => { if (mine === run) done() })
  })
  const start = async () => {
    const answer = answers(run)
    const block = (call: Call) => new AccountBlockTemplate({
      blockType: 2, toAddress: SETTLEMENT_ADDRESS, tokenStandard: ZNN_ZTS, amount: 0n, data: Buffer.from(JSON.stringify(call)),
    })
    const receives = ({ hash, received, lands }: Block) => received === undefined ? undefined : {
      hash: `receive ${hash}`, confirmationDetail: now > lands + 1 ? { numConfirmations: now - lands - 1 } : undefined,
      data: Buffer.from(received ? "0000000000000001" : "00", "hex"),
    }
    // Only the receive's own answer says whether a Momentum holds it.
    const paired = (each: Block) => {
      const [receive, { hash, height, toAddress, data }] = [receives(each), each.made]
      return { hash, height, toAddress, data, pairedAccountBlock: receive && { hash: receive.hash } }
    }
    const ledger = {
      getAccountBlocksByPage: async (_address: object, page = 0, size = 1_000) => await answer(() => ({
        list: [...blocks].reverse().slice(page * size, page * size + size).map(paired),
      })),
      getAccountBlockByHash: async (hash: { toString(): string }) => await answer(() => {
        const each = blocks.find((other) => hash.toString().endsWith(other.hash))
        if (each === undefined) return null
        return hash.toString().startsWith("receive") ? receives(each) : paired(each)
      }),
    }
    const api = {
      getPeripheryConfig: async () => await answer(() => ({ znnPerByteOfPayload: 1n, znnPerByteOfState: 1n })),
      getChunkedInputRecord: async () => await answer(() =>
        record === undefined ? null : { receivedCount: record.held.size, isExpired: !live() }),
      chunkedInputStart: (_d: number, _c: object, _l: bigint, hash: Hash, _s: bigint, count: number) =>
        block({ method: "start", hash: hash.toString(), count }),
      chunkedInputChunk: (_d: number, hash: Hash, index: number) => block({ method: "chunk", hash: hash.toString(), index }),
      chunkedInputFinalize: (_d: number, hash: Hash) => block({ method: "finalize", hash: hash.toString() }),
      buyStorage: (_d: number, _c: Hash, bytes: bigint) => block({ method: "buy", bytes: Number(bytes) }),
    }
    const last = () => out?.made ?? blocks.at(-1)?.made
    const node: AccountNode = {
      quote: async () => await answer(() =>
        ({ available: 5 * BASE - (out?.made.fusedPlasma ?? 0), base: BASE, asked: price })),
      most: async () => await answer(() => 5 * BASE),
      next: async () => await answer(() => ({
        height: Number(last()?.height ?? 0) + 1, previousHash: last()?.hash ?? EMPTY_HASH,
        momentumAcknowledged: new HashHeight(Hash.parse(momentums.get(now) ?? ""), now),
      })),
      momentum: async () => await answer(() => BigInt(now)),
      pending: async () => await answer(() => out?.made),
      confirmed: async (hash) => await answer(() => blocks.some((each) => each.hash === hash.toString())),
      made: async (height) => await answer(() => [...blocks.map(({ made }) => made), ...(out === undefined ? [] : [out.made])]
        .find((made) => Number(made.height) === height)?.hash),
      prove: async () => { throw new Error("The account has the plasma") },
      publish: async (made) => await answer(() => {
        const before = blocks.at(-1)?.made
        if (Number(made.height) !== blocks.length + 1 || made.previousHash.toString() !== (before?.hash ?? EMPTY_HASH).toString() ||
          momentums.get(Number(made.momentumAcknowledged.height)) !== made.momentumAcknowledged.hash.toString() ||
          made.fusedPlasma > 5 * BASE || out !== undefined && made.fusedPlasma <= out.made.fusedPlasma) {
          throw new Error("The node refuses the block")
        }
        // By now Settlement has every block before, so the program can know which chunks it holds.
        const { method, index = 0 } = JSON.parse(made.data.toString()) as Call
        if (method === "chunk" && live() && record?.held.has(index)) wrong = `it sends chunk ${index} again at ${now}`
        out = { made, lands: now + 1 + below(3) }
      }),
    }
    const held = (contract: string, batch: number) => inputs.slice(0, batch).reduce((sum, { kind, bytes, failed: fell }) =>
      sum + (kind === "buy" && !fell && contract !== "" ? bytes : 0), 0)
    const client = (contract: string) => Object.assign(Object.create(VaultClient.prototype) as object, {
      options: { contract, zenon: { domainId: 1 } }, beside: false, zenon: { ledger, embedded: { settlement: api } },
      signer: { key, plasmaLimit: 1n, account: node, publisher: new AccountPublisher(node, key, settle) },
      contractId: Hash.parse("00".repeat(32)),
      momentum: async () => await answer(() => BigInt(now)),
      domain: async () => await answer(() => ({ received: BigInt(inputs.length) })),
      balance: async () => await answer(() => 10n ** 9n), close: () => {},
      chain: async () => await answer(() => chainId("example").toString()),
      module: async () => await answer(() => ({ codeHash: "code", immutable: true })),
      snapshot: async () => await answer(() => {
        const batch = shown
        return { inputs: async () => BigInt(batch), quota: async () => ({ purchased: held(contract, batch), used: 0 }) }
      }),
      source: async () => ({ gateway: {
        getReceipt: async (hash: string) => await answer(() => {
          const index = inputs.findIndex(({ sent }) => sent === hash)
          if (index < 0 || index >= shown && chance(0.8)) return { unverified: { tag: "pending" } }
          const [held, { failed: fell }] = [index < shown, inputs[index] as Input]
          return { unverified: {
            tag: "settled", globalInputIndex: BigInt(index), held,
            receipt: { status: fell === held ? "OUT_OF_GAS" : "SUCCESS", contractId: id(held ? index : index + 1), gasUsed: 1n },
          } }
        }),
        verifyReceipt: async (_hash: string, { held }: { held: boolean }) => held,
      } }),
    }) as unknown as VaultClient
    const order = {
      domainId: 1, network: "example", address: ADDRESS, payload: new Uint8Array(50_000).fill(7), codeHash: "code",
      prices: { znnPerByteOfPayload: 1n, znnPerByteOfState: 1n },
    }
    return await deploy(deploying(client("dd".repeat(32)), async (contract) => client(contract), order, () => {}), STORAGE)
  }
  for (;;) {
    run += 1
    const killed = new Promise<string>((resolve) => { die = (why) => { run += 1; resolve(why) } })
    const last = await Promise.race([start().catch((error: unknown) => String(error)), killed])
    assert.equal(wrong, "", `world ${seed}: ${wrong}`)
    assert.doesNotMatch(last ?? "", /receipt/, `world ${seed}: it gives up on a receipt`)
    const deployed = inputs.findIndex((input) => input.kind === "deploy" && !input.failed)
    if (deployed >= 0 && last === id(deployed)) break
    assert.ok(now < 2 * SOON, `world ${seed}: at ${now} still ${last}, and the last pause ended at ${until}`)
    pass()
  }
  const bought = inputs.filter(({ kind, failed: fell }) => kind === "buy" && !fell).reduce((sum, { bytes }) => sum + bytes, 0)
  assert.equal(bought, STORAGE, `world ${seed}`)
  return { runs: run, dropped }
}

test("in random domains it deploys once and buys once, and no pause keeps it up for long", async (t) => {
  const all = { runs: 0, dropped: 0 }
  for (const seed of seeds(30)) {
    const { runs, dropped } = await world(t, seed)
    all.runs += runs
    all.dropped += dropped
    t.mock.reset()
  }
  assert.ok(all.runs > 60 && all.dropped > 10, JSON.stringify(all))
})
