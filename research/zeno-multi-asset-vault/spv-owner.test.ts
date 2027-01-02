// The loop of the owner's programs with the vault and the node scripted,
// without a devnet or Bitcoin Core.
import assert from "node:assert/strict"
import { test } from "node:test"
import { DomainInconsistentError, GatewayClient, GatewayVerificationError, NotFoundError, StaleAnswerError } from "zeno-client"
import { EMPTY_HASH, Hash, settlement, SETTLEMENT_ADDRESS, Zenon, ZNN_ZTS, type AccountBlockTemplate } from "znn-typescript-sdk"
import {
  awaited, ConfigError, current, frontier, POLL_MS, READ_ATTEMPTS, renewed, retried, VaultClient, type CallRecord, type Chain,
  type ClientOptions,
} from "./spv-client.js"
import { follow, number, waiter, type OwnerState, type OwnerStep } from "./spv-owner.js"
import { ONE_SEND_EVIDENCE, reasonOf, RevertedCall, type DomainView } from "./spv-relayer.js"

const state = (momentum: number, revision = "1"): OwnerState => ({
  vault: { checkpoint: 48, checkpointHash: null, bestHash: null, bestWork: null, momentum: String(momentum), firstCheckpoint: 0 },
  deposit: { revision },
})
const step = (name: string, more: Partial<OwnerStep> = {}): OwnerStep => ({
  step: name, reason: `${name} it`, method: name === "wait" || name === "delivered" ? null : name, evidence: null, wakeAt: null, ...more,
})

// Plays the rounds of one run. A round gives what the program reads, what it
// decides, and the error of its call, if it fails.
async function play(rounds: { state?: OwnerState; domain?: DomainView; step?: OwnerStep; lacks?: string; fails?: Error }[]) {
  const events: string[] = []
  let round = -1
  const last = await follow({
    read: async () => {
      round += 1
      const { state: seen, domain } = rounds[round]
      if (seen === undefined) throw new Error("the gateway is down")
      return { state: seen, domain }
    },
    decide: async () => rounds[round].step ?? step("delivered"),
    pays: ({ step: name }) => name === "register",
    lacks: async () => rounds[round].lacks,
    submit: async ({ method }) => {
      events.push(`call ${method}`)
      const { fails } = rounds[round]
      if (fails !== undefined) throw fails
    },
    wait: async (ms, at) => { events.push(at === undefined ? `sleep ${ms}` : `until ${at}`) },
    log: ({ step: name, reason }) => { events.push(`${name}: ${reason}`) },
  }, 5)
  assert.deepEqual([round, last], [rounds.length - 1, step("delivered")])
  return events
}

test("takes each step and ends once the vault has paid", async () => {
  const delay = step("wait", { reason: "the delay runs", wakeAt: "360" })
  assert.deepEqual(await play([
    { state: state(300), step: step("wait") }, { state: state(301), step: step("wait") }, { state: state(302), step: step("record") },
    { state: state(303), step: step("claim") }, { state: state(304), step: delay }, { state: state(330), step: delay },
    { state: state(360), step: step("approve") }, { state: state(362) },
  ]), [
    "wait: wait it", "sleep 5", "sleep 5", "record: record it", "call record", "claim: claim it", "call claim",
    "wait: the delay runs", "until 360", "until 360", "approve: approve it", "call approve", "delivered: delivered it",
  ])
})

test("waits while Settlement does not take its call", async () => {
  const [fits, long] = [ONE_SEND_EVIDENCE, ONE_SEND_EVIDENCE + 1].map((bytes) => step("record", { evidence: "00".repeat(bytes) }))
  const paused = { closed: { reason: "a pause", until: 340n } }
  const status = { closed: { reason: "its status", short: true } }
  assert.deepEqual(await play([
    { state: state(300), domain: paused, step: fits }, { state: state(301), domain: paused, step: fits },
    { state: state(340), domain: status, step: long }, { state: state(341), domain: status, step: step("register") },
    { state: state(342), domain: status, step: fits }, { state: state(343), step: step("register") }, { state: state(344) },
  ]), [
    "wait: Settlement does not take the call: a pause", "until 340", "until 340",
    "wait: Settlement does not take the call: its status", "sleep 5", "sleep 5", "record: record it", "call record",
    "register: register it", "call register", "delivered: delivered it",
  ])
})

test("makes no call from a state that may lack its last one", async () => {
  const lacks = "the last call is not there"
  assert.deepEqual(await play([
    { state: state(300), step: step("register"), fails: new Error("the gateway is down") }, {},
    { state: state(300), step: step("register"), lacks }, { state: state(300), step: step("register"), lacks },
    { state: state(310, "2"), step: step("authorize") }, { state: state(312) },
  ]), [
    "register: register it", "call register", "failed: the gateway is down", "sleep 5", "sleep 5",
    "wait: the last call is not there", "sleep 5", "sleep 5", "authorize: authorize it", "call authorize", "delivered: delivered it",
  ])
})

test("goes on after a failed round, and sends a refused call again only once something has changed", async () => {
  const reverted = new RevertedCall("approve", "REVERT", 31, 500_000)
  assert.deepEqual(await play([
    {}, {}, { state: state(300), step: step("approve"), fails: reverted }, { state: state(305), step: step("approve") },
    { state: state(310, "2"), step: step("approve"), fails: new Error("the node is down") },
    { state: state(311, "2"), step: step("approve") }, { state: state(313) },
  ]), [
    "failed: the gateway is down", "sleep 5", "sleep 5",
    "approve: approve it", "call approve", "failed: approve ended with REVERT, abort code 31", "sleep 5", "sleep 5",
    "approve: approve it", "call approve", "failed: the node is down", "sleep 5",
    "approve: approve it", "call approve", "delivered: delivered it",
  ])
})

test("waits for a call that is out while nobody answers, but not after a check that failed", async () => {
  const down = new TypeError("fetch failed", { cause: new Error("connect ECONNREFUSED 127.0.0.1:35999") })
  // Polls that end one after the other, and then with the last one again.
  const polled = (...ends: (Error | string | undefined)[]) => async () => {
    const end = ends.length > 1 ? ends.shift() : ends[0]
    if (end instanceof Error) throw end
    return end
  }
  const quick = { timeoutMs: 300, pollMs: 1 }
  const early = [new NotFoundError("no receipt", -32004), new StaleAnswerError("receipt", "a batch behind")]
  assert.equal(await awaited("it", polled(down, undefined, ...early, down, "there"), { ...quick, timeoutMs: 60_000 }), "there")
  await assert.rejects(awaited("it", polled(undefined), quick), /^Error: Timed out waiting for it$/)
  await assert.rejects(awaited("it", polled(undefined, down), quick),
    /for it: The gateway does not answer: fetch failed: connect ECONNREFUSED 127\.0\.0\.1:35999$/)
  // A host that stays silent ends it before the time is over, but not one that answers in between.
  const patient = { timeoutMs: Number.POSITIVE_INFINITY, silentMs: 40, pollMs: 1 }
  await assert.rejects(awaited("it", polled(down), patient), /for it: The gateway does not answer: fetch failed/)
  const often = polled(...Array(300).fill([down, undefined]).flat(), "there")
  assert.equal(await awaited("it", often, { ...patient, silentMs: 400 }), "there")
  await assert.rejects(awaited("it", polled(new GatewayVerificationError("read", "receipt root"), "there"), quick), /receipt root failed/)
})

test("a node whose Momentum is old has lost its network or lags, unless the clock is wrong", () => {
  const at = 1_800_000_000
  for (const late of [-599_999, 0, 599_999]) assert.equal(current({ height: 7, timestamp: at }, 1_000 * at + late), 7n)
  assert.throws(() => current({ height: 7, timestamp: at }, 1_000 * at + 750_000), /has seen no Momentum for 12 minutes/)
  assert.throws(() => current({ height: 7, timestamp: at }, 1_000 * at - 750_000), /the newest Momentum lies 12 minutes ahead/)
})

test("a node that does not know a spork of its network stands right below it", async () => {
  const at = 1_800_000_000
  let asked = 0
  const node = (sporks: [string, boolean, number][] | undefined): Chain => ({
    ledger: { getFrontierMomentum: async () => ({ height: 99, timestamp: at }) },
    embedded: { spork: { getAll: async () => {
      asked += 1
      if (sporks === undefined) throw new Error("no sporks")
      return { list: sporks.map(([name, activated, enforcementHeight]) => ({ name, activated, enforcementHeight })) }
    } } },
  })
  // As long as Momentums come, nobody asks for them.
  assert.equal(await frontier(node(undefined), 1_000 * at), 99n)
  assert.equal(asked, 0)
  const late = 1_000 * at + 750_000
  await assert.rejects(frontier(node([["old", true, 7], ["new", true, 100]]), late), /stands at Momentum 99, .* spork "new", .* newer one/)
  // One that is planned, one in force and one further on do not stop a node there.
  for (const others of [[], [["planned", false, 100], ["old", true, 99], ["next", true, 101]] as [string, boolean, number][], undefined]) {
    await assert.rejects(frontier(node(others), late), /has seen no Momentum for 12 minutes/)
  }
})

test("tells an error with its cause", () => {
  const both = Object.assign(new AggregateError([]), { code: "ECONNREFUSED" })
  assert.deepEqual([
    new Error("no quota"), new TypeError("fetch failed", { cause: new Error("other side closed") }),
    new TypeError("fetch failed", { cause: both }), new TypeError("fetch failed"),
    new Error("it is down: no", { cause: new Error("down") }), new Error("it is up", { cause: new Error("no") }), "a word",
  ].map(reasonOf), [
    "no quota", "The gateway does not answer: fetch failed: other side closed",
    "The gateway does not answer: fetch failed: ECONNREFUSED", "The gateway does not answer: fetch failed",
    "it is down: no", "it is up: no", "a word",
  ])
  // The Zenon node's client, without an answer over a WebSocket and over HTTP, and with the node's own error.
  const told = (words: string, code: number) => reasonOf(Object.assign(new Error(words), { name: "ZnnClientException", code }))
  assert.equal(told("socket not ready", -1), "The Zenon node does not answer: socket not ready")
  assert.equal(told("fetch failed", 7979), "The Zenon node does not answer: fetch failed")
  assert.equal(told("not enough plasma", -32000), "not enough plasma")
  // A gateway without the batch that Settlement took last, or with another one. A send that no batch holds yet is no lag.
  assert.equal(reasonOf(new NotFoundError("batch 57 not found", -32004)), "The gateway lags behind Settlement: batch 57 not found")
  assert.match(reasonOf(new StaleAnswerError("zeno_read", "batch 40 is old")), /^The gateway lags behind Settlement: .*batch 40 is old$/)
  assert.equal(reasonOf(new NotFoundError("send ab not found", -32004)), "send ab not found")
  assert.equal(reasonOf(new DomainInconsistentError("the domain is INCONSISTENT from batch 40", -32003)),
    "The gateway disagrees with Settlement: the domain is INCONSISTENT from batch 40")
})

test("makes a client anew after its time, and goes on with the last one while it cannot", async () => {
  let [at, made, down] = [0, 0, true]
  const get = renewed(async () => {
    if (down) throw new Error("the gateway is down")
    return await Promise.resolve(made += 1)
  }, 100, () => at)
  await assert.rejects(get, /the gateway is down/)
  down = false
  const seen = []
  for (const [time, fails] of [[10, false], [109, false], [110, true], [150, true], [160, false], [259, false], [260, false]] as const) {
    [at, down] = [time, fails]
    seen.push(await get())
  }
  assert.deepEqual(seen, [1, 1, 1, 1, 2, 2, 3])
})

test("a read that is a part of another one does not multiply the tries", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] })
  // How often the inner read was tried, and how many seconds both together waited.
  const tries = async (errors: (tried: number) => Error | undefined, attempts?: number) => {
    let [tried, polls, done] = [0, 0, false]
    const inner = async () => {
      tried += 1
      const error = errors(tried)
      if (error !== undefined) throw error
      return tried
    }
    const both = retried(async () => await retried(inner, attempts)).catch((error: Error) => error.name).finally(() => { done = true })
    for (;;) {
      await new Promise((resolve) => setImmediate(resolve))
      if (done) break
      polls += 1
      t.mock.timers.tick(POLL_MS)
    }
    return [await both, tried, polls * POLL_MS / 1_000]
  }
  const stale = new StaleAnswerError("zeno_read", "a batch behind")
  assert.deepEqual(await tries((tried) => tried < 4 ? stale : undefined), [4, 4, 6])
  assert.deepEqual(await tries((tried) => tried < 3 ? new NotFoundError("batch 7 not found", -32004) : undefined), [3, 3, 4])
  assert.deepEqual(await tries(() => stale), ["StaleAnswerError", READ_ATTEMPTS, 18])
  // Where the inner one is worth more tries, the outer one leaves it at that.
  assert.deepEqual(await tries(() => new StaleAnswerError("zeno_read", "not finalized there yet"), 25), ["StaleAnswerError", 25, 48])
  // Another reason than that is none to try again.
  assert.deepEqual(await tries(() => new Error("gone")), ["Error", 1, 0])
})

test("asks the gateway beside an own executor only while the domain's shows nothing", async () => {
  const chain = async (beside: boolean, down: string[]) => {
    const asked: string[] = []
    const client = Object.assign(Object.create(VaultClient.prototype) as VaultClient, {
      beside, options: { zenon: { domainId: 3 } },
      source: async (tag: string) => {
        asked.push(tag)
        if (down.includes(tag)) throw new Error(`${tag} is down`)
        return { gateway: { chainInfo: async (domainId: number) => ({ unverified: { chain_id: `${tag} ${domainId}` } }) } }
      },
    })
    return [await client.chain().catch((error: Error) => error.message), asked]
  }
  assert.deepEqual(await chain(true, []), ["latest 3", ["latest"]])
  assert.deepEqual(await chain(true, ["latest"]), ["pending 3", ["latest", "pending"]])
  assert.deepEqual(await chain(true, ["latest", "pending"]), ["pending is down", ["latest", "pending"]])
  assert.deepEqual(await chain(false, ["latest"]), ["latest is down", ["latest"]])
})

test("starts with the node and one gateway, and with none that cannot serve it", async (t) => {
  const started = async (down: string[], executor?: string, quotas: string[] = [], needsQuota = false) => {
    const asked: string[] = []
    t.mock.method(Zenon.getInstance(), "initialize", async (url: string) => {
      if (down.includes(url)) throw new Error("connection refused")
    })
    t.mock.method(GatewayClient, "connect", async (url: string) => {
      asked.push(url)
      if (down.includes(url)) throw new Error(`${url} is down`)
      return { contracts: async (domainId: number) => ({ domainId, features: { storageQuota: quotas.includes(url) } }) }
    })
    const zenon = { node: "node", gateway: "latest", executor, chainId: 69, domainId: 3 }
    const said = await VaultClient.connect({ zenon, contract: "ab".repeat(32), needsQuota } as unknown as ClientOptions)
      .then(({ beside }) => `beside ${beside}`, (error: Error) => `${error instanceof ConfigError ? "for good: " : ""}${error.message}`)
    t.mock.reset()
    return [said, asked]
  }
  assert.deepEqual(await started([]), ["beside false", ["latest"]])
  assert.deepEqual(await started(["node"], "own"), ["The Zenon node does not answer: connection refused", []])
  assert.deepEqual(await started(["latest"]), ["latest is down", ["latest"]])
  // Beside an executor of the operator's own either of the two will do.
  assert.deepEqual(await started([], "own"), ["beside true", ["latest", "own"]])
  assert.deepEqual(await started(["latest"], "own"), ["beside true", ["latest", "own"]])
  assert.deepEqual(await started(["own"], "own"), ["beside true", ["latest", "own"]])
  assert.deepEqual(await started(["latest", "own"], "own"), ["latest is down", ["latest", "own"]])
  // But not where the domain lacks what the configuration needs.
  const lacking = "for good: Domain 3 keeps no storage quotas, so the storage alert cannot apply"
  assert.deepEqual(await started([], undefined, ["latest"], true), ["beside false", ["latest"]])
  assert.deepEqual(await started([], undefined, [], true), [lacking, ["latest"]])
  assert.deepEqual(await started([], "own", ["latest"], true), [lacking, ["latest", "own"]])
  assert.deepEqual(await started(["latest"], "own", [], true), [lacking, ["latest", "own"]])
})

// A client whose parts a test gives.
const clientOf = (parts: object) => Object.assign(Object.create(VaultClient.prototype) as object, parts) as unknown as VaultClient

test("takes a module's hash and its owner's rights only with all five proofs", async () => {
  const module = async (tag: string, answer: object, upgradePolicy = "IMMUTABLE") => await clientOf({
    beside: false, options: { contract: "ab" }, momentum: async () => 1n, source: async () => ({ tag, contracts: { contract: async () => {
      const found = { batchId: 7n, postStateRoot: "33", result: { sourceCodeHash: "cd", upgradePolicy } }
      return "held" in answer ? { ...found, check: { proofs: 5, pathsChecked: true }, ...answer }
        : { unverified: found, check: { proofs: 5, pathsChecked: true } }
    } } }),
  }).module()
  assert.deepEqual(await module("latest", { held: true }), { codeHash: "cd", immutable: true })
  assert.deepEqual(await module("latest", { held: true }, "OWNER"), { codeHash: "cd", immutable: false })
  assert.deepEqual(await module("pending", {}), { codeHash: "cd", immutable: true })
  const [few, wrong] = [{ proofs: 4, pathsChecked: true }, { proofs: 5, pathsChecked: false }]
  for (const answer of [{}, { held: true, check: few }, { held: true, check: wrong }]) {
    await assert.rejects(module("latest", answer), /^Error: The read of the module is not verified$/)
  }
})

test("tells a call that worked from one that the vault reverted, and from another contract's", async () => {
  const hash = Hash.parse("0a".repeat(32))
  const record = async (status: string, contractId = "ab") => {
    const logged: string[] = []
    const client = clientOf({
      options: { contract: "ab" }, signer: { key: { address: "z1me" } }, receipt: async () => ({
        receipt: { contractId, status, abortCode: 7, gasUsed: 90n }, returnData: "", globalInputIndex: 5n, batchId: 6n,
      }),
    }) as unknown as { record(...of: [string, number, number, Hash, (record: CallRecord) => void]): Promise<CallRecord> }
    const ended = await client.record("refund", 10, 20, hash, ({ status: found }) => logged.push(found))
      .then((found) => found, (error: Error) => `${error.name}: ${error.message}`)
    return [ended, logged]
  }
  assert.deepEqual(await record("SUCCESS"), [{
    method: "refund", caller: "z1me", evidenceBytes: 10, payloadBytes: 20, status: "SUCCESS", abortCode: 7, returnData: "", gasUsed: 90,
    globalInputIndex: 5, batchId: 6, sendHash: "0a".repeat(32),
  }, ["SUCCESS"]])
  // The record comes first, since the call has spent its gas.
  assert.deepEqual(await record("REVERTED"), ["RevertedCall: refund ended with REVERTED, abort code 7", ["REVERTED"]])
  assert.deepEqual(await record("SUCCESS", "cd"), [`Error: The receipt of ${"0a".repeat(32)} is another contract's`, []])
})

test("tells how deep an input of the domain lies on the chain that the node follows", async () => {
  const [root, other] = ["33".repeat(32), "44".repeat(32)]
  // The batches 0 to 129, each with two inputs, one every ten Momentums from 1,000 on.
  const batches = Array.from({ length: 130 }, (_, batchId) => ({
    batchId, firstInputSeq: 2 * batchId, lastInputSeq: 2 * batchId + 1, submittedAtHeight: 1_000 + 10 * batchId,
    postStateRoot: { toString: () => batchId === 129 ? root : other },
  }))
  let [momentum, pages, tip] = [2_300n, 0, 129]
  const client = clientOf({
    options: { contract: "ab", iface: {}, zenon: { domainId: 1 } }, momentum: async () => momentum,
    source: async () => ({ contracts: { storage: async () => (
      { result: { value: "01" }, batchId: 129n, postStateRoot: root, check: { proofs: 1, pathsChecked: true } }
    ) } }),
    zenon: { embedded: { settlement: {
      getBatch: async (_domain: number, batch: number) => batches[batch - 129 + tip] ?? null,
      getBatches: async (_domain: number, page: number, size: number) => {
        pages += 1
        return { list: [...batches].reverse().slice(page * size, page * size + size) }
      },
    } } },
  })
  const { lies } = await client.snapshot("finalized", "0x00")
  // The newest batch is ten Momentums old.
  assert.deepEqual([await lies(259n, 10), await lies(259n, 11), await lies(258n, 11), await lies(257n, 11)], [true, false, false, true])
  assert.deepEqual([await lies(260n, 1), await lies(0n, 1_300), await lies(0n, 1_301)], [false, true, false])
  // Each page has 50 batches. This one is on the second page, and has the inputs 120 and 121.
  assert.deepEqual([await lies(121n, 700), await lies(122n, 700), await lies(120n, 701)], [true, false, false])
  momentum = 2_299n
  assert.equal(await lies(259n, 10), false)
  pages = 0
  assert.deepEqual([await lies(5n, 360), pages], [true, 1])
  // The operator's own executor can be ahead of Settlement, which then holds no such batch yet.
  const ahead = await client.snapshot("pending", "0x00")
  // Another chain has another batch in its place, or none yet.
  for (const each of [128, -1]) {
    tip = each
    await assert.rejects(lies(5n, 360), /^Error: Batch 129 changed while the vault was read$/)
    assert.deepEqual([await ahead.lies(5n, 360), await ahead.lies(260n, 1)], [true, false])
  }
})

test("a call counts as received once its receive lies six Momentums deep", async () => {
  const [call, receive] = ["0a", "0b"].map((byte) => Hash.parse(byte.repeat(32)))
  const newest = async (numConfirmations?: number, toAddress: object = SETTLEMENT_ADDRESS) => await clientOf({
    signer: { key: { address: "z1me" }, publisher: { finish: async () => {} } }, zenon: { ledger: {
      getAccountBlocksByPage: async () => ({
        list: [{ toAddress: "z1other" }, { toAddress, hash: call, pairedAccountBlock: { hash: receive } }],
      }),
      getAccountBlockByHash: async (hash: Hash) => {
        assert.equal(hash.toString(), receive.toString())
        return numConfirmations === undefined ? null : { confirmationDetail: { numConfirmations } }
      },
    } },
  }).newest()
  assert.equal(await newest(9, { toString: () => "z1other" }), undefined)
  for (const [confirmations, received] of [[undefined, false], [1, false], [5, false], [6, true], [600, true]] as const) {
    assert.deepEqual(await newest(confirmations), { hash: call.toString(), received })
  }
})

test("finds a call behind any number of payments that the account has taken since", async () => {
  const hash = (of: number) => Hash.parse(of.toString(16).padStart(64, "0"))
  for (const since of [0, 99, 100, 101, 1_250]) {
    // The newest first, and one more payment comes in with every page.
    const list = Array.from({ length: since + 3 }, (_, at) => ({
      hash: hash(since + 3 - at), toAddress: at === since ? SETTLEMENT_ADDRESS.toString() : "z1other", data: Buffer.from(String(at)),
      pairedAccountBlock: { hash: hash(9_999) },
    }))
    let [more, pages] = [0, 0]
    // The call and its receive.
    const block = { confirmationDetail: { numConfirmations: 600 }, pairedAccountBlock: { hash: hash(9_999) },
      data: Buffer.from("0000000000000001", "hex") }
    const client = clientOf({
      options: { zenon: { domainId: 1 } }, signer: { key: { address: "z1me" }, publisher: { finish: async () => {} } },
      zenon: { ledger: {
        getAccountBlocksByPage: async (_address: string, page = 0, size = 1_000) => {
          pages += 1
          if (page > 0) list.unshift({ ...list[0] as typeof list[0], hash: hash(20_000 + (more += 1)), toAddress: "z1other" })
          return { list: list.slice(page * size, page * size + size) }
        },
        getAccountBlockByHash: async () => block,
      }, embedded: { settlement: { chunkedInputFinalize: () => ({ data: Buffer.from(String(since)) }) } } },
    })
    assert.deepEqual(await client.newest(), { hash: hash(3).toString(), received: true })
    assert.ok(pages <= Math.floor(since / 100) + 2, `${since} ${pages}`)
    assert.equal((await client.handedOver(new Uint8Array(20_000)))?.toString(), hash(3).toString())
  }
})

test("publishes right after the block that the look for the account's last call has seen", async () => {
  const given: [string, string | undefined][] = []
  let list: { hash: Hash; toAddress: string; data: Buffer }[] = []
  const client = clientOf({
    options: { zenon: { domainId: 1 } }, zenon: { ledger: { getAccountBlocksByPage: async () => ({ list }) }, embedded: { settlement: {
      chunkedInputFinalize: () => ({ data: Buffer.from("finalize") }),
    } } },
    signer: { key: { address: "z1me" }, publisher: {
      finish: async () => {}, publish: async (block: string, after?: Hash) => { given.push([block, after?.toString()]) },
    } },
  })
  const publish = async (block: string) => await client.publish(block as unknown as AccountBlockTemplate)
  await publish("without a look")
  await client.newest()
  await publish("the first of an account")
  list = [{ hash: Hash.parse("0a".repeat(32)), toAddress: "z1other", data: Buffer.alloc(0) }]
  await client.newest()
  await publish("after a payment")
  // One look is good for one block.
  await publish("the next one")
  assert.equal(await client.handedOver(new Uint8Array(20_000)), undefined)
  await publish("the start of a payload")
  assert.deepEqual(given, [
    ["without a look", undefined], ["the first of an account", EMPTY_HASH.toString()], ["after a payment", "0a".repeat(32)],
    ["the next one", undefined], ["the start of a payload", "0a".repeat(32)],
  ])
})

test("takes a module as not handed over only once Settlement's refusal is there to stay", async (t) => {
  const [finalize, receive] = ["0a", "0b"].map((byte) => Hash.parse(byte.repeat(32)))
  let now = 0
  t.mock.method(Date, "now", () => now)
  t.mock.method(globalThis, "setTimeout", (go: () => void, ms: number) => { now += ms; queueMicrotask(go) })
  // Settlement refuses the finalize. `until` then, a longer chain receives it once more, and there Settlement accepts it.
  const found = async (until: number) => {
    now = 0
    const client = clientOf({
      options: { zenon: { domainId: 1 } }, signer: { key: { address: "z1me" }, publisher: { finish: async () => {} } },
      zenon: { ledger: {
        getAccountBlocksByPage: async () => ({ list: [{ hash: finalize, toAddress: SETTLEMENT_ADDRESS, data: Buffer.from("finalize") }] }),
        getAccountBlockByHash: async (hash: Hash) => {
          if (hash.toString() === finalize.toString()) return { pairedAccountBlock: { hash: receive } }
          const numConfirmations = 1 + Math.floor((now < until ? now : now - until) / 10_000)
          return { confirmationDetail: { numConfirmations }, data: Buffer.from(now < until ? "00" : "0000000000000001", "hex") }
        },
      }, embedded: { settlement: { chunkedInputFinalize: () => ({ data: Buffer.from("finalize") }) } } },
    })
    return (await client.handedOver(new Uint8Array(20_000)))?.toString()
  }
  assert.equal(await found(20_000), finalize.toString())
  assert.equal(await found(600_000), undefined)
  assert.ok(now >= 50_000 && now < 60_000, `${now}`)
})

test("waits for Settlement's receive on whichever chain leads, and not for a send that this one has lost", async (t) => {
  const [send, first, second] = ["0a", "0b", "0c"].map((byte) => Hash.parse(byte.repeat(32)))
  let now = 0
  t.mock.method(Date, "now", () => now)
  t.mock.method(globalThis, "setTimeout", (go: () => void, ms: number) => { now += ms; queueMicrotask(go) })
  // What the node knows at each second: the block that received the send, and how deep that lies once a Momentum has it.
  type Seen = { receive?: Hash; lies?: number } | undefined
  const took = async (seen: (seconds: number) => Seen, data = "0000000000000001", deep?: number) => {
    now = 0
    const client = clientOf({ zenon: { ledger: { getAccountBlockByHash: async (hash: Hash) => {
      const found = seen(now / 1_000)
      if (found === undefined) return null
      if (hash.toString() === send.toString()) return { pairedAccountBlock: found.receive ? { hash: found.receive } : null }
      const { receive, lies: numConfirmations } = found
      if (hash.toString() !== receive?.toString()) return null
      return { confirmationDetail: numConfirmations === undefined ? undefined : { numConfirmations }, data: Buffer.from(data, "hex") }
    } } } }) as unknown as { accepted(hash: Hash, deep?: number): Promise<Hash> }
    return await client.accepted(send, deep).then(String, String)
  }
  assert.equal(await took((at) => at < 6 ? {} : { receive: first, lies: at > 9 ? 1 : undefined }), send.toString())
  assert.ok(now > 9_000 && now < 20_000, `${now}`)
  assert.equal(await took(() => ({ receive: first, lies: 1 }), "00"), `Error: Settlement rejected ${send}`)
  // The first receive never gets a Momentum, and the send is away for a while.
  const again = (at: number) => at < 9 ? { receive: first } : at < 60 ? undefined : { receive: second, lies: 1 }
  assert.equal(await took(again), send.toString())
  // A caller who asks for six Momentums waits for the sixth, and hears of a refusal only then.
  const deeper = (at: number) => ({ receive: first, lies: 1 + Math.floor(at / 10) })
  for (const [data, answer] of [["0000000000000001", send.toString()], ["00", `Error: Settlement rejected ${send}`]]) {
    assert.equal(await took(deeper, data, 6), answer)
    assert.ok(now >= 50_000 && now < 60_000, `${now}`)
  }
  assert.equal(await took((at) => at < 9 ? {} : undefined),
    `Error: Timed out waiting for Settlement to receive ${send}: The chain no longer holds it`)
  assert.ok(now >= 60_000 && now < 90_000, `${now}`)
})

test("an account or an asset that the node does not know has nothing, and a domain has to be there", async () => {
  const asset = Hash.parse("0b".repeat(32))
  const client = (found: boolean) => clientOf({
    options: { zenon: { domainId: 3 } }, signer: { key: { address: "z1me" } }, zenon: {
      ledger: { getAccountInfoByAddress: async () => found ? { balanceInfoMap: { [ZNN_ZTS.toString()]: { balance: 12n } } } : null },
      embedded: { settlement: {
        getAssetInfo: async () => found ? { maxBatchWithdrawal: 34n } : null, getPauseState: async () => ({ global: null }),
        getDomainInfo: async () => found ? {
          receivedInputCount: 56, status: settlement.DomainStatus.ACTIVE, backlogSinceHeight: 0,
          pauseState: { relayPaused: false, submitPaused: false },
        } : null,
      } },
    },
  })
  assert.deepEqual([await client(true).balance(ZNN_ZTS), await client(true).mostPaid(asset)], [12n, 34n])
  assert.deepEqual([await client(false).balance(ZNN_ZTS), await client(false).mostPaid(asset)], [0n, 0n])
  assert.deepEqual(await client(true).domain(), { domain: {}, received: 56n })
  await assert.rejects(client(false).domain(), /^Error: Settlement has no domain 3$/)
})

test("a wait ends with its time, or with the Momentum that it is for", async () => {
  const past: bigint[] = []
  let momentum = 9n
  const wait = waiter({ momentum: async () => { past.push(momentum); return momentum++ } } as unknown as VaultClient)
  const start = Date.now()
  await wait(60_000, 9n)
  assert.deepEqual(past, [9n])
  await wait(0, 1_000n)
  await wait(30)
  assert.deepEqual(past, [9n])
  assert.ok(Date.now() - start >= 29)
  await wait(30, 1_000n)
  assert.ok(Date.now() - start >= 58 && Date.now() - start < 30_000)
})

test("a number from the vault's storage reads as one, and an absent one as none", () => {
  assert.deepEqual([number(null), number("0a"), number("ff".repeat(32))], [null, "10", ((1n << 256n) - 1n).toString()])
})
