import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { test } from "node:test"
import { QSR_ZTS, settlement, ZNN_ZTS, type TokenStandard } from "znn-typescript-sdk"
import { ConfigError, type VaultClient } from "./spv-client.js"
import {
  lagging, next, parseWithdrawConfig, pending, readsOf, relaying, type WithdrawReads, type WithdrawState,
} from "./vault-withdraw.js"

const asset = (token: TokenStandard) => settlement.assetIdFromZts(token).toString()
const ME = "z1me"
const COIN = "100000000"

test("takes the configuration of the owner's other programs", async () => {
  // check-relayer.sh copies the page here.
  const page = await readFile(new URL("light-relayer.md", import.meta.url), "utf8")
  const [deposit, refund] = [...page.matchAll(/```json\n(.*?)```/gs)].map(([, json]) => json ?? "")
    .filter((json) => json.includes('"refundKey"') && json.includes('"key"') || json.includes('"refunds"'))
  for (const json of [deposit, refund]) assert.equal(parseWithdrawConfig(json ?? "").zenon.domainId, 1)
  const config = parseWithdrawConfig(refund ?? "")
  for (const change of [{ zenon: undefined }, { key: undefined }, { intervalMs: 0 }, { plasmaLimit: "0" }]) {
    assert.throws(() => parseWithdrawConfig(JSON.stringify({ ...config, ...change })), ConfigError, JSON.stringify(change))
  }
})

test("relays what is final, releases the queue, and ends once nothing waits", () => {
  const payment = (id: string) => ({ id, token: "ZNN", amount: COIN })
  const state = (momentum: number, waiting: [string, number][], queued: string[], until: string | null = null): WithdrawState => ({
    vault: { momentum: String(momentum) },
    deposit: { until, waiting: waiting.map(([id, from]) => ({ ...payment(id), from })), queued: queued.map(payment) },
  })
  for (const [given, step, id, wakeAt] of [
    [state(10, [], []), "done", null, null],
    // Settlement has paused what it pays out, and says for how long. That matters only to somebody who waits.
    [state(10, [], [], "99"), "done", null, null],
    [state(10, [["a", 5]], ["b"], "99"), "wait", null, "99"],
    [state(10, [["a", 11]], []), "wait", null, "11"],
    [state(11, [["a", 11]], []), "relay", "a", null],
    // The oldest goes first, and everything goes into the queue before that is released.
    [state(20, [["a", 11], ["b", 9]], ["c"]), "relay", "b", null],
    [state(10, [["a", 11]], ["c"]), "release", null, null],
    [state(10, [], ["c"]), "release", null, null],
  ] as const) {
    const found = next(given)
    assert.deepEqual([found.step, found.id, found.wakeAt], [step, id, wakeAt], JSON.stringify(given))
    assert.equal(found.method !== null, step === "relay" || step === "release")
  }
})

test("does not take a gateway's word for all payments once it lags", () => {
  const next = { submittedAtHeight: 100 }
  assert.deepEqual([lagging(7n, null, 9_000n), lagging(7n, next, 160n)], [undefined, undefined])
  assert.match(lagging(7n, next, 161n) ?? "", /lags behind Settlement: it has nothing after batch 7, .* since Momentum 100$/)
})

test("finds the account's payments in the domain's messages and in Settlement's queue", async () => {
  const message = (outboxId: string, batchId: bigint, change: object = {}) =>
    ({ outboxId, batchId, recipient: ME, assetId: asset(ZNN_ZTS), amount: COIN, ...change })
  const pages = [
    // Dust, other tokens, other accounts and messages between contracts stay where they are.
    [message("new", 9n), message("dust", 9n, { amount: "999999" }), message("token", 9n, { assetId: "ff".repeat(32) })],
    [message("qsr", 8n, { assetId: asset(QSR_ZTS) }), message("other", 8n, { recipient: "z1other" }),
      message("inner", 8n, { recipient: null, assetId: null, amount: null }), message("old", 1n)],
  ]
  const entry = (outboxId: string, recipient = ME) => ({ outboxId, recipient, assetId: asset(ZNN_ZTS), amount: BigInt(COIN) })
  const line = [entry("x", "z1other"), entry("y"), entry("z")]
  const asked: string[] = []
  const reads: WithdrawReads = {
    messages: async (cursor) => ({ items: pages[Number(cursor)] ?? [], nextCursor: cursor === null ? "1" : null }),
    relayed: async (id) => {
      asked.push(id)
      return id === "old"
    },
    final: async (batch) => 100 + Number(batch),
    queue: async (index) => ({ list: line.slice(2 * index, 2 * index + 2), count: line.length }),
  }
  const done = new Set<string>()
  const found = await pending(reads, ME, done)
  assert.deepEqual(found.waiting.map(({ id, token, from }) => [id, token, from]), [["new", "ZNN", 109], ["qsr", "QSR", 108]])
  assert.deepEqual(found.queued.map(({ id }) => id), ["y", "z"])
  // What was relayed once stays so.
  await pending(reads, ME, done)
  assert.deepEqual(asked, ["new", "qsr", "old", "new", "qsr"])
  assert.deepEqual(await pending({ ...reads, queue: async () => ({ list: [], count: 0 }) }, "z1nobody", done), { waiting: [], queued: [] })
})

test("reads every page of the queue once, and no more pages of messages than it may", async () => {
  const entry = (outboxId: string) => ({ outboxId, recipient: ME, assetId: asset(ZNN_ZTS), amount: BigInt(COIN) })
  const found = async (line: string[], count: number, size: number) => {
    const [pages, cursors]: [number[], (string | null)[]] = [[], []]
    const { queued } = await pending({
      // A gateway that always names another page.
      messages: async (cursor) => {
        cursors.push(cursor)
        return { items: [], nextCursor: String(cursors.length) }
      },
      relayed: async () => false, final: async () => 0,
      queue: async (index) => {
        pages.push(index)
        return { list: line.slice(size * index, size * index + size).map(entry), count }
      },
    }, ME, new Set())
    assert.deepEqual([cursors.length, cursors.slice(0, 3)], [200, [null, "1", "2"]])
    return [queued.map(({ id }) => id).join(""), pages]
  }
  assert.deepEqual(await found(["a", "b", "c"], 3, 2), ["abc", [0, 1]])
  assert.deepEqual(await found(["a", "b"], 2, 1), ["ab", [0, 1]])
  // The queue got shorter while it was read.
  assert.deepEqual(await found(["a"], 3, 2), ["a", [0, 1]])
})

test("goes by what Settlement holds of a batch and of a message", async () => {
  const asked: unknown[] = []
  const batches = new Map([[7, { finalizeAtHeight: 120, submittedAtHeight: 90 }], [8, { finalizeAtHeight: 130, submittedAtHeight: 100 }]])
  let [batchId, proof]: [bigint | null, object] = [7n, {}]
  const client = {
    source: async (tag: string) => {
      asked.push(tag)
      return { gateway: {
        getOutbox: async (query: object) => ({ unverified: { ...query, items: [], nextCursor: null, batchId } }),
        getOutboxProof: async () => proof,
      } }
    },
    zenon: { embedded: { settlement: {
      getBatch: async (_domain: number, batch: number) => batches.get(batch) ?? null, getReleaseQueue: async (...of: number[]) => of,
      relayMessage: (...what: unknown[]) => what,
    } } },
  } as unknown as VaultClient
  const reads = readsOf(client, 3, ME)
  // Nobody has shown anything yet.
  assert.equal(await reads.late(9_000n), undefined)
  assert.deepEqual(await reads.messages("5"), { domainId: 3, recipient: ME, cursor: "5", items: [], nextCursor: null, batchId: 7n })
  assert.deepEqual([await reads.late(160n), /nothing after batch 7/.test(await reads.late(161n) ?? "")], [undefined, true])
  batchId = 8n
  await reads.messages(null)
  assert.equal(await reads.late(9_000n), undefined)
  // A domain without a batch has sent nothing.
  batchId = null
  await reads.messages(null)
  assert.equal(await reads.late(9_000n), undefined)
  assert.equal(await reads.final(7n), 120)
  await assert.rejects(reads.final(9n), /^Error: Settlement does not hold batch 9$/)
  assert.deepEqual(await reads.queue(4), [3, 4])

  proof = { unverified: {} }
  await assert.rejects(relaying(client, 3, ME, "ab"), /^Error: Settlement does not hold the batch of the message ab yet$/)
  proof = { decoded: { recipient: "z1other" }, batchId: 7n, message: "0102", inclusionProof: "03" }
  await assert.rejects(relaying(client, 3, ME, "ab"), /^Error: The message ab is not for this account$/)
  proof = { ...proof, decoded: { recipient: ME } }
  assert.deepEqual(await relaying(client, 3, ME, "ab"), [3, 7n, Buffer.from([1, 2]), Buffer.from([3])])
  assert.ok(asked.every((tag) => tag === "latest"))
})
