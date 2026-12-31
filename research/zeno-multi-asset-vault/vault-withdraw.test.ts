import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { test } from "node:test"
import { QSR_ZTS, settlement, ZNN_ZTS, type TokenStandard } from "znn-typescript-sdk"
import { draws, seeds } from "./random-draws.js"
import { ConfigError, type VaultClient } from "./spv-client.js"
import { follow } from "./spv-owner.js"
import {
  lagging, next, parseWithdrawConfig, pending, readsOf, relaying, withdrawing, type WithdrawReads, type WithdrawState,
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
  const state = (
    momentum: number, waiting: [string, number][], queued: string[], until: string | null = null, idle: string | null = null,
  ): WithdrawState => ({
    vault: { momentum: String(momentum) },
    deposit: { until, waiting: waiting.map(([id, from]) => ({ ...payment(id), from })), queued: queued.map(payment), idle },
  })
  for (const [given, step, id, wakeAt] of [
    [state(10, [], [], null, "4"), "done", null, null],
    // What has just been sent can still come back, so it looks again in the next Momentums.
    [state(10, [], [], null, "5"), "wait", null, "11"],
    // Settlement has paused what it pays out, and says for how long. That matters only to somebody who waits.
    [state(10, [], [], "99", "4"), "done", null, null],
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
  assert.match(lagging(null, next, 161n) ?? "", /lags behind Settlement: it has no batch, and the next one .* since Momentum 100$/)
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
  const found = await pending(reads, ME)
  assert.deepEqual(found.waiting.map(({ id, token, from }) => [id, token, from]), [["new", "ZNN", 109], ["qsr", "QSR", 108]])
  assert.deepEqual(found.queued.map(({ id }) => id), ["y", "z"])
  assert.deepEqual(asked, ["new", "qsr", "old"])
  assert.deepEqual(await pending({ ...reads, queue: async () => ({ list: [], count: 0 }) }, "z1nobody"), { waiting: [], queued: [] })
})

test("reads the queue from its back, and no more pages of messages than it may", async () => {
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
    }, ME)
    assert.deepEqual([cursors.length, cursors.slice(0, 3)], [200, [null, "1", "2"]])
    return [queued.map(({ id }) => id).join(""), pages]
  }
  assert.deepEqual(await found([], 0, 2), ["", [0]])
  assert.deepEqual(await found(["a", "b"], 2, 2), ["ab", [0]])
  assert.deepEqual(await found(["a", "b", "c"], 3, 2), ["abc", [0, 1, 0]])
  assert.deepEqual(await found(["a", "b", "c"], 3, 1), ["abc", [0, 2, 1, 0]])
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
  await reads.messages(null)
  // With the first page's messages the gateway has said how far it is.
  batchId = 8n
  assert.deepEqual(await reads.messages("5"), { domainId: 3, recipient: ME, cursor: "5", items: [], nextCursor: null, batchId: 8n })
  assert.deepEqual([await reads.late(160n), /nothing after batch 7/.test(await reads.late(161n) ?? "")], [undefined, true])
  await reads.messages(null)
  assert.equal(await reads.late(9_000n), undefined)
  // A domain without a batch has sent nothing. But the gateway may only not have it yet.
  batchId = null
  await reads.messages(null)
  assert.equal(await reads.late(9_000n), undefined)
  batches.set(0, { finalizeAtHeight: 70, submittedAtHeight: 40 })
  assert.match(await reads.late(9_000n) ?? "", /it has no batch, .* since Momentum 40$/)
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

test("counts the Momentums without a payment on its way from the first look that finds none", async () => {
  let [now, waits, queued] = [100, true, false]
  const message = { outboxId: "0a".repeat(32), batchId: 0n, recipient: ME, assetId: asset(ZNN_ZTS), amount: COIN }
  const { read } = withdrawing({
    momentum: async () => BigInt(now), domain: async () => ({ domain: { unpaid: undefined } }),
    source: async () => ({ gateway: {
      getOutbox: async () => ({ unverified: { items: [message], batchId: 0n, nextCursor: null } }),
    } }),
    zenon: { embedded: { settlement: {
      isOutboxProcessed: async () => !waits, getReleaseQueue: async () => ({ list: queued ? [message] : [], count: queued ? 1 : 0 }),
      getBatch: async (_domain: number, batch: number) => batch === 0 ? { submittedAtHeight: 90, finalizeAtHeight: 110 } : null,
    } } },
  } as unknown as VaultClient, 1, ME, () => {})
  for (const [at, one, other, idle] of [
    [100, true, false, null], [101, false, true, null], [102, false, false, "102"], [105, false, false, "102"],
    // A longer chain has undone the last step.
    [106, false, true, null], [107, false, false, "107"], [108, true, false, null], [109, false, false, "109"],
  ] as const) {
    [now, waits, queued] = [at, one, other]
    const { state: { deposit } } = await read()
    assert.deepEqual([deposit.idle, deposit.waiting.length, deposit.queued.length], [idle, Number(one), Number(other)], `${at}`)
  }
})

// A domain whose batches, payments, gateway and other users a seed draws. Everything can go on between any two answers. A longer chain
// can replace the last Momentums, and what others or the program have relayed or released in them is undone. A seed always leads to the
// same course.
async function world(seed: number) {
  const { chance, below } = draws(seed)
  interface Message { outboxId: string; batchId: bigint; recipient: string | null; assetId: string | null; amount: string | null }
  const [size, phase] = [1 + below(3), below(300)]
  const [others, pauses, lost, lags] = [chance(0.5) ? 0.2 : 0, chance(0.3) ? 0.02 : 0, chance(0.5) ? 0.1 : 0, chance(0.5)]
  const forks = chance(0.3) ? 0.05 : 0
  const batches: { messages: Message[]; submittedAtHeight: number; finalizeAtHeight: number }[] = []
  const [processed, sent, queue]: [Set<string>, Set<string>, Message[]] = [new Set(), new Set(), []]
  let [now, shown, until, count, released, calls, refused] = [100, 0, 0, 0, 0, 0, 0]
  const submit = () => {
    const messages = Array.from({ length: below(5) }, (): Message => {
      const outboxId = String(count += 1).padStart(64, "0")
      const payment = { outboxId, batchId: BigInt(batches.length), recipient: chance(0.4) ? ME : "z1other" }
      // Now and then dust, another token or a message between contracts.
      return chance(0.1) ? { ...payment, recipient: null, assetId: null, amount: null } : {
        ...payment, assetId: chance(0.1) ? "ff".repeat(32) : asset(chance(0.5) ? ZNN_ZTS : QSR_ZTS), amount: chance(0.1) ? "999999" : COIN,
      }
    })
    batches.push({ messages, submittedAtHeight: now, finalizeAtHeight: now + 20 })
  }
  // Settlement's two methods. They return whether it accepts the call.
  const relay = (id: string) => {
    const batch = batches.find(({ messages }) => messages.some(({ outboxId }) => outboxId === id))
    const message = batch?.messages.find(({ outboxId }) => outboxId === id)
    if (now < until || batch === undefined || message === undefined || batch.finalizeAtHeight > now || processed.has(id)) return false
    processed.add(id)
    if (message.recipient !== null) queue.push(message)
    return true
  }
  const release = () => {
    if (now < until || now <= released || queue.length === 0) return false
    released = now
    for (const { outboxId } of queue.splice(0, 2)) sent.add(outboxId)
    return true
  }
  // What Settlement had at the end of each of the last Momentums.
  const kept: { processed: string[]; sent: string[]; queue: Message[]; released: number }[] = []
  let forked = 0
  const fork = (deep: number) => {
    forked = now
    kept.splice(-deep)
    const before = kept.at(-1)
    if (before === undefined) return
    for (const [held, then] of [[processed, before.processed], [sent, before.sent]] as const) {
      held.clear()
      for (const id of then) held.add(id)
    }
    queue.splice(0, Infinity, ...before.queue)
    released = before.released
    for (let left = deep; left > 0; left -= 1) kept.push(before)
  }
  const pass = () => {
    kept.push({ processed: [...processed], sent: [...sent], queue: [...queue], released })
    if (kept.length > 8) kept.shift()
    if (chance(forks)) fork(1 + below(3))
    now += 1
    if (batches.length < 12 && chance(0.15)) submit()
    if (chance(pauses)) until = now + 30
    // The gateway may be down for a while.
    if (!lags || (now + phase) % 300 > 120) shown = batches.length
    for (const { messages } of batches) {
      for (const { outboxId } of messages) if (chance(others / 4)) relay(outboxId)
    }
    if (chance(others)) release()
  }
  const answer = async <T>(value: () => T): Promise<T> => {
    if (chance(0.05)) pass()
    if (chance(lost)) throw new Error("Connection closed before the node replied")
    const found = value()
    if (chance(0.05)) pass()
    return found
  }
  const taken = new Map<object, boolean>()
  const client = {
    momentum: () => answer(() => BigInt(now)),
    domain: () => answer(() => ({ domain: { unpaid: now < until ? BigInt(until) : undefined } })),
    source: async () => ({ gateway: {
      getOutbox: ({ cursor }: { cursor: string | null }) => answer(() => {
        // By the message after which a page begins, so new ones move nothing.
        const all = batches.slice(0, shown).flatMap(({ messages }) => messages).filter(({ recipient }) => recipient === ME).reverse()
        const from = cursor === null ? 0 : all.findIndex(({ outboxId }) => outboxId === cursor) + 1
        const items = all.slice(from, from + size)
        return { unverified: {
          items, batchId: shown === 0 ? null : BigInt(shown - 1),
          nextCursor: from + size < all.length ? items.at(-1)?.outboxId ?? null : null,
        } }
      }),
      getOutboxProof: (id: string) => answer(() => {
        const all = batches.flatMap(({ messages }) => messages)
        const { batchId, recipient } = all.find(({ outboxId }) => outboxId === id) as Message
        return { decoded: { recipient }, batchId, message: id, inclusionProof: "" }
      }),
    } }),
    zenon: { embedded: { settlement: {
      isOutboxProcessed: (id: { toString(): string }) => answer(() => processed.has(id.toString())),
      getBatch: (_domain: number, batch: number) => answer(() => batches[batch] ?? null),
      getReleaseQueue: (_domain: number, index: number) =>
        answer(() => ({ list: queue.slice(size * index, size * index + size), count: queue.length })),
      relayMessage: (_domain: number, _batch: bigint, message: Buffer) => () => relay(message.toString("hex")),
      releaseWithdrawals: () => release,
    } } },
    publish: async (call: () => boolean) => {
      calls += 1
      pass()
      const block = {}
      taken.set(block, call())
      if (chance(lost)) throw new Error("Connection closed before the node replied")
      return block
    },
    accepted: async (block: object) => {
      pass()
      if (taken.get(block) === true) return block
      refused += 1
      throw new Error("Settlement rejected the call")
    },
  } as unknown as VaultClient
  // Somebody starts the program at any time.
  for (let some = below(120); some > 0; some -= 1) pass()
  const lines: string[] = []
  const step = await follow({
    ...withdrawing(client, 1, ME, (line, what) => lines.push(`${now} ${line} ${JSON.stringify(what)}`)),
    wait: async (_ms, at) => {
      do pass(); while (at !== undefined && now < at)
      // Many rounds fail where answers get lost and each page holds one entry.
      assert.ok(now < 500_000, `world ${seed}: it never ends\n${lines.slice(-5).join("\n")}`)
    },
  }, 1)
  assert.equal(step.step, "done")
  const end = now
  kept.push({ processed: [...processed], sent: [...sent], queue: [...queue], released })
  // By now a longer chain undoes nothing any more. Only where rounds fail, or another chain came just before, the program can have missed
  // that a payment had to go out once more.
  if (forks > 0 && lost === 0 && forked < now - 10) fork(3)
  return { batches, sent, now: end, lines, calls, refused, alone: others === 0 && pauses === 0 && forks === 0 }
}

test("in random domains it ends only once every payment has been sent", async () => {
  let [made, late] = [0, 0]
  for (const seed of seeds(1_000)) {
    const { batches, sent, now, lines, calls, refused, alone } = await world(seed)
    made += calls
    // Only what somebody else does meanwhile, or a pause, can make a call too late.
    if (alone) assert.equal(refused, 0, `world ${seed}\n${lines.slice(-8).join("\n")}`)
    late += lines.filter((line) => line.includes("lags behind")).length
    for (const { messages, submittedAtHeight } of batches) {
      for (const { outboxId, recipient, assetId, amount } of messages) {
        const counts = recipient === ME && amount === COIN && assetId !== "ff".repeat(32)
        // What the gateway may keep back, and what came in while the program was looking.
        if (!counts || submittedAtHeight >= now - 80) continue
        assert.ok(sent.has(outboxId), `world ${seed}: ${Number(outboxId)}\n${lines.slice(-8).join("\n")}`)
      }
    }
  }
  assert.ok(made > 100 && late > 5, `${made} ${late}`)
})
