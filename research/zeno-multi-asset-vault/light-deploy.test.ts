import assert from "node:assert/strict"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test, type TestContext } from "node:test"
import { chainId, contractId, sha3 } from "zeno-client"
import { AccountBlockTemplate, EMPTY_HASH, Hash, HashHeight, KeyStore, SETTLEMENT_ADDRESS, ZNN_ZTS } from "znn-typescript-sdk"
import { MNEMONIC } from "../src/devnet.js"
import { deploy, deploying, parseDeployConfig, poor, readModule, type DeployIO, type LightDeployConfig } from "./light-deploy.js"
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
  const world = { sent, held, failing: 0, purchased: 0, stopAfter: Infinity, others: 0 }
  const send = (what: string) => {
    sent.push(what)
    if (sent.length >= world.stopAfter) throw new Error("stopped")
  }
  const io: DeployIO = {
    earlier: async () => sent.includes("deploy") ? Hash.parse("01".repeat(32)) : undefined,
    deliver: async () => {
      send("deploy")
      // What somebody else buys for the contract as soon as it is there.
      world.purchased += world.others
      return Hash.parse("01".repeat(32))
    },
    deployed: async () => sent.filter((what) => what === "deploy").length > world.failing ? "contract" : undefined,
    quota: async () => world.purchased,
    costs: async (deploys, bytes) => ({ deploy: deploys ? 100n : 0n, storage: BigInt(bytes), held: world.held }),
    buy: async (contract, bytes) => {
      assert.equal(contract, "contract")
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

test("leaves out what somebody else has bought for the contract meanwhile", async () => {
  for (const [others, sent] of [[20, ["deploy", "buy 30"]], [50, ["deploy"]], [60, ["deploy"]]] as const) {
    const { world, run } = domain()
    world.others = others
    assert.equal(await run(50), "contract")
    assert.deepEqual(world.sent, sent)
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

test("deploys no other module than the agreed one", async () => {
  const files = await mkdtemp(join(tmpdir(), "light-deploy-"))
  try {
    const [path, wasm] = [join(files, "vault.wasm"), Buffer.from("a module")]
    await writeFile(path, wasm)
    const codeHash = Buffer.from(sha3(wasm)).toString("hex")
    assert.deepEqual(Buffer.from(await readModule(path, codeHash)), wasm)
    await assert.rejects(readModule(path, "01".repeat(32)), (error) =>
      error instanceof ConfigError && error.message.endsWith(`vault.wasm has the hash ${codeHash}, not the agreed one`))
  } finally {
    await rm(files, { recursive: true })
  }
})

test("says so if Settlement has taken the purchase and the storage is not bought", async () => {
  const [sent, lines]: [unknown[], [string, object][]] = [[], []]
  const buy = async (status: string) => {
    const client = {
      zenon: { embedded: { settlement: { buyStorage: (...call: unknown[]) => call } } },
      publish: async (call: unknown[]) => (sent.push(call), Hash.parse("0a".repeat(32))), accepted: async (hash: Hash) => hash,
      receipt: async () => ({ receipt: { status, gasUsed: 9n } }),
    } as unknown as VaultClient
    const order = {
      domainId: 1, network: "example", address: ADDRESS, payload: PAYLOAD, codeHash: "code",
      prices: { znnPerByteOfPayload: 1n, znnPerByteOfState: 3n },
    }
    await deploying(client, async () => client, order, (what, value) => lines.push([what, value])).buy("ab".repeat(32), 50)
  }
  await buy("SUCCESS")
  assert.deepEqual(lines.splice(0).map(([what]) => what), ["SENT"])
  await assert.rejects(buy("OUT_OF_GAS"), /^Error: The storage is not bought$/)
  assert.deepEqual(lines[1], ["FAILED", { what: "purchase", status: "OUT_OF_GAS", gasUsed: 9 }])
  assert.deepEqual(sent, Array(2).fill([1, Hash.parse("ab".repeat(32)), 50n, 150n]))
})

const key = KeyStore.fromMnemonic(MNEMONIC).getKeyPair(12)
const ADDRESS = key.address
const BASE = 100_000
const STORAGE = 1_000
// Three chunks. Each start of the program hashes all of it a few times, which takes most of the test.
const PAYLOAD = new Uint8Array(31_000).fill(7)
// Pauses come only in the first Momentums, and so many after them the deployment has to be done.
const SOON = 600

// A deployment on a node, a Settlement and a gateway that a seed draws, with the client's own code between them. Settlement takes the
// chunks in any order and only counts them. It pauses, blocks land late, answers get lost, the module or the purchase may fail, the
// gateway may show a wrong receipt before Settlement holds the batch, the executor stands still for a while, and the program is killed
// and started again. The price of plasma moves. A longer chain can replace the last Momentums, and with them what Settlement and the
// executor have made of the account's blocks. The node lets go of a block that names one of those, and keeps the others for a later one.
// Time passes while the program waits, and in half of the worlds also between two of its questions.
async function world(t: TestContext, seed: number) {
  const { chance, below } = draws(seed)
  const [lost, kills, pauses, fails] = [chance(0.5) ? 0.05 : 0, chance(0.5) ? 0.02 : 0, chance(0.5) ? 0.05 : 0, chance(0.3) ? 0.3 : 0]
  const between = chance(0.5) ? 0.1 : 0
  // Settlement forgets a payload in chunks after 2,880 Momentums.
  const forgets = chance(0.3) ? 80 : 2_880
  interface Call { method: string; hash?: string; index?: number; count?: number; contract?: string; bytes?: number }
  // A block of the account in a Momentum, the Momentum in which Settlement receives it, and whether it takes it.
  interface Block { made: AccountBlockTemplate; call: Call; received?: { at: number; taken: boolean } }
  interface Input { sent: string; kind: "deploy" | "buy" | "other"; contract: string; bytes: number; failed: boolean }
  // What there is after a Momentum. No part of it changes later.
  interface State {
    blocks: Block[]
    inputs: Input[]
    record?: { start: number; count: number; held: number[] }
    // How many of the inputs the executor has run, and how many of them Settlement holds in batches.
    executed: number
    shown: number
  }
  let named = 0
  const name = () => (named += 1).toString(16).padStart(64, "0")
  const chain: { id: string; state: State }[] = Array.from({ length: 101 }, () =>
    ({ id: name(), state: { blocks: [], inputs: [], executed: 0, shown: 0 } }))
  const now = () => chain.length - 1
  const state = () => (chain[now()] as { state: State }).state
  // The blocks that no Momentum holds yet, and the first one in which the lowest of them can land.
  let out: AccountBlockTemplate[] = []
  let [spent, until, down, run, wrong, lands, price, dropped, forked] = [0, 0, 0, 0, "", 0, BASE, 0, 0]
  const forks = chance(0.5) ? 0.2 : 0
  const hashOf = ({ hash }: AccountBlockTemplate) => hash.toString()
  // The state that Settlement's newest batch leads to.
  const settled = () => ({ ...state(), inputs: state().inputs.slice(0, state().shown) })
  const live = ({ record }: State) => record !== undefined && now() < record.start + forgets
  const id = (index: number) => index < 0 ? "none" : contractId(ADDRESS, BigInt(index), chainId("example")).toString()
  // The inputs that the executor has run on any chain. In the same place each comes to the same end again.
  const ran = new Set<Input>()
  const failed = (input: Input) => ran.has(input) && input.failed
  const deployed = ({ inputs }: State) => inputs.findIndex(({ kind, failed: fell }) => kind === "deploy" && !fell)
  const bought = ({ inputs }: State, contract: string) => inputs.reduce((sum, input) =>
    sum + (input.kind === "buy" && !input.failed && input.contract === contract ? input.bytes : 0), 0)
  // Whether Settlement takes the call. It changes the state of the Momentum to come.
  const take = (next: State, { made, call: { method, index = 0, count = 0, contract = "", bytes = 0 } }: Block): boolean => {
    if (now() < until) return false
    const { inputs, record } = next
    const sent = hashOf(made)
    if (method === "start") {
      if (live(next)) return false
      next.record = { start: now(), count, held: [] }
    } else if (method === "buy") {
      if (inputs.some((input) => input.kind === "buy" && !failed(input))) wrong = `it buys twice at ${now()}`
      if (contract !== id(deployed(next))) wrong = `it buys storage for a contract that is not there at ${now()}`
      next.inputs = [...inputs, { sent, kind: "buy", contract, bytes, failed: chance(fails) }]
    } else {
      if (record === undefined || !live(next)) return false
      if (method === "chunk") {
        if (record.held.includes(index)) return false
        next.record = { ...record, held: [...record.held, index] }
      } else {
        if (record.held.length < record.count) return false
        next.record = undefined
        if (inputs.some((input) => input.kind === "deploy" && !failed(input))) wrong = `it deploys twice at ${now()}`
        next.inputs = [...inputs, { sent, kind: "deploy", contract: "", bytes: 0, failed: chance(fails) }]
      }
    }
    return true
  }
  // The node lets go of a block that names a Momentum of another chain, and of all that come after it.
  const tidy = () => {
    const kept = out.findIndex(({ momentumAcknowledged: { hash, height } }) => chain[Number(height)]?.id !== hash.toString())
    if (kept < 0) return
    dropped += out.length - kept
    out = out.slice(0, kept)
  }
  const fork = () => {
    const before = state().blocks
    const gone = chain.splice(chain.length - 1 - below(3))
    const undone = before.slice(state().blocks.length)
    out = [...undone.map(({ made }) => made), ...out]
    if (undone.length > 0) forked += 1
    for (const _ of gone) chain.push({ id: name(), state: state() })
    lands = now() + 1 + below(3)
    tidy()
  }
  const pass = () => {
    if (chance(forks)) fork()
    price = Math.min(4 * BASE, Math.max(BASE, Math.round(price * (chance(0.5) ? 1.1 : 0.9))))
    const next = { ...state() }
    chain.push({ id: name(), state: next })
    const waiting = next.blocks.findIndex(({ received }) => received === undefined)
    if (waiting >= 0) {
      const block = next.blocks[waiting] as Block
      const taken = take(next, block)
      next.blocks = next.blocks.map((each) => each === block ? { ...each, received: { at: now(), taken } } : each)
    }
    // Others have inputs too.
    if (chance(0.1)) next.inputs = [...next.inputs, { sent: "", kind: "other", contract: "", bytes: 0, failed: false }]
    const [first] = out
    if (first !== undefined && now() >= lands && first.fusedPlasma >= price) {
      next.blocks = [...next.blocks, { made: first, call: JSON.parse(first.data.toString()) as Call }]
      out = out.slice(1)
      lands = now() + 1 + below(3)
    }
    if (now() > until && now() < SOON && chance(pauses)) until = now() + 1 + below(chance(0.5) ? 3 : 40)
    // The domain's executor may be down for longer than the client waits for a receipt.
    if (now() >= down && now() < SOON && chance(0.02)) down = now() + 100
    if (now() >= down && chance(0.5)) {
      next.executed = next.inputs.length
      for (const input of next.inputs) ran.add(input)
    }
    if (chance(0.3)) next.shown = next.executed
  }
  let die = (_: string) => {}
  // An answer may be lost, and nothing comes back once the program is killed.
  const answers = (mine: number) => async <T>(value: () => T): Promise<T> => {
    if (chance(kills)) die("killed")
    if (mine !== run) return await new Promise(() => {})
    if (chance(between)) pass()
    const found = value()
    if (chance(lost)) throw new Error("Connection closed before the node replied")
    return found
  }
  t.mock.method(Date, "now", () => 10_000 * now() + spent)
  t.mock.method(globalThis, "setTimeout", (done: () => void, ms = 0) => {
    const mine = run
    for (spent += ms; spent >= 10_000; spent -= 10_000) pass()
    if (now() > 2 * SOON) die("waiting")
    setImmediate(() => { if (mine === run) done() })
  })
  const start = async () => {
    const answer = answers(run)
    const block = (call: Call) => new AccountBlockTemplate({
      blockType: 2, toAddress: SETTLEMENT_ADDRESS, tokenStandard: ZNN_ZTS, amount: 0n, data: Buffer.from(JSON.stringify(call)),
    })
    const receives = ({ made, received }: Block) => received === undefined ? undefined : {
      hash: `receive ${hashOf(made)}`, confirmationDetail: now() > received.at ? { numConfirmations: now() - received.at } : undefined,
      data: Buffer.from(received.taken ? "0000000000000001" : "00", "hex"),
    }
    // Only the receive's own answer says whether a Momentum holds it.
    const paired = (each: Block) => {
      const [receive, { hash, height, toAddress, data }] = [receives(each), each.made]
      return { hash, height, toAddress, data, pairedAccountBlock: receive && { hash: receive.hash } }
    }
    const all = (): Block[] => [...state().blocks, ...out.map((made) => ({ made, call: { method: "" } }))]
    const ledger = {
      getAccountBlocksByPage: async (_address: object, page = 0, size = 1_000) => await answer(() => ({
        list: all().reverse().slice(page * size, page * size + size).map(paired),
      })),
      getAccountBlockByHash: async (hash: { toString(): string }) => await answer(() => {
        const each = all().find(({ made }) => hash.toString().endsWith(hashOf(made)))
        if (each === undefined) return null
        return hash.toString().startsWith("receive") ? receives(each) : paired(each)
      }),
    }
    const api = {
      getPeripheryConfig: async () => await answer(() => ({ znnPerByteOfPayload: 1n, znnPerByteOfState: 1n })),
      getChunkedInputRecord: async () => await answer(() => {
        const { record } = state()
        return record === undefined ? null : { receivedCount: record.held.length, isExpired: !live(state()) }
      }),
      chunkedInputStart: (_d: number, _c: object, _l: bigint, hash: Hash, _s: bigint, count: number) =>
        block({ method: "start", hash: hash.toString(), count }),
      chunkedInputChunk: (_d: number, hash: Hash, index: number) => block({ method: "chunk", hash: hash.toString(), index }),
      chunkedInputFinalize: (_d: number, hash: Hash) => block({ method: "finalize", hash: hash.toString() }),
      buyStorage: (_d: number, contract: Hash, bytes: bigint) =>
        block({ method: "buy", contract: contract.toString(), bytes: Number(bytes) }),
    }
    const last = () => all().at(-1)?.made
    const left = (but?: AccountBlockTemplate) => out.reduce((sum, each) => sum - (each === but ? 0 : each.fusedPlasma), 5 * BASE)
    const node: AccountNode = {
      quote: async () => await answer(() => ({ available: left(), base: BASE, asked: price })),
      most: async () => await answer(() => 5 * BASE),
      next: async () => await answer(() => ({
        height: Number(last()?.height ?? 0) + 1, previousHash: last()?.hash ?? EMPTY_HASH,
        momentumAcknowledged: new HashHeight(Hash.parse(chain[now()]?.id ?? ""), now()),
      })),
      momentum: async () => await answer(() => BigInt(now())),
      pending: async () => await answer(() => out[0]),
      confirmed: async (hash) => await answer(() => state().blocks.some(({ made }) => hashOf(made) === hash.toString())),
      made: async (height) => await answer(() => all().find(({ made }) => Number(made.height) === height)?.made.hash),
      prove: async () => { throw new Error("The account has the plasma") },
      publish: async (made) => await answer(() => {
        const at = all().findIndex((each) => Number(each.made.height) === Number(made.height))
        const [other, before] = [at < 0 ? undefined : all()[at]?.made, all().at(at < 0 ? -1 : at - 1)?.made]
        if (Number(made.height) !== Number(before?.height ?? 0) + 1 || at >= 0 && !out.includes(other as AccountBlockTemplate) ||
          made.previousHash.toString() !== (before?.hash ?? EMPTY_HASH).toString() ||
          chain[Number(made.momentumAcknowledged.height)]?.id !== made.momentumAcknowledged.hash.toString() ||
          made.fusedPlasma > left(other) || other !== undefined && made.fusedPlasma <= other.fusedPlasma) {
          throw new Error("The node refuses the block")
        }
        // By now Settlement has every block before, so the program can know which chunks it holds. A longer chain changes that.
        const { method, index = 0 } = JSON.parse(made.data.toString()) as Call
        if (forks === 0 && method === "chunk" && live(state()) && state().record?.held.includes(index)) {
          wrong = `it sends chunk ${index} again at ${now()}`
        }
        out = [...out.slice(0, other === undefined ? out.length : out.indexOf(other)), made]
        if (out.length === 1) lands = now() + 1 + below(3)
      }),
    }
    const client = (contract: string) => Object.assign(Object.create(VaultClient.prototype) as object, {
      options: { contract, zenon: { domainId: 1 } }, beside: false, zenon: { ledger, embedded: { settlement: api } },
      signer: { key, plasmaLimit: 1n, account: node, publisher: new AccountPublisher(node, key, settle) },
      contractId: Hash.parse("00".repeat(32)),
      momentum: async () => await answer(() => BigInt(now())),
      domain: async () => await answer(() => ({ received: BigInt(state().inputs.length) })),
      balance: async () => await answer(() => 10n ** 9n), close: () => {},
      chain: async () => await answer(() => chainId("example").toString()),
      module: async () => await answer(() => ({ codeHash: contract === id(deployed(settled())) ? "code" : null, immutable: true })),
      snapshot: async () => await answer(() => {
        const [held, { shown }] = [settled(), state()]
        return {
          inputs: async () => BigInt(shown),
          quota: async () => {
            if (contract !== id(deployed(held))) throw new Error(`No contract holds code at ${contract}`)
            return { purchased: bought(held, contract), used: 0 }
          },
        }
      }),
      source: async () => ({ gateway: {
        getReceipt: async (hash: string) => await answer(() => {
          const { inputs, shown } = state()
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
      domainId: 1, network: "example", address: ADDRESS, payload: PAYLOAD, codeHash: "code",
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
    if (deployed(state()) >= 0 && last === id(deployed(state()))) break
    assert.doesNotMatch(last ?? "", /^[0-9a-f]{64}$/, `world ${seed}: it names a contract that is not there`)
    assert.ok(now() < 2 * SOON, `world ${seed}: at ${now()} still ${last}, and the last pause ended at ${until}`)
    pass()
  }
  assert.equal(bought(state(), id(deployed(state()))), STORAGE, `world ${seed}`)
  return { runs: run, dropped, forked }
}

test("in random domains it deploys once and buys once, and no pause keeps it up for long", async (t) => {
  const all = { runs: 0, dropped: 0, forked: 0 }
  for (const seed of seeds(15)) {
    const { runs, dropped, forked } = await world(t, seed)
    all.runs += runs
    all.dropped += dropped
    all.forked += forked
    t.mock.reset()
  }
  assert.ok(all.runs > 60 && all.dropped > 10 && all.forked > 10, JSON.stringify(all))
})
