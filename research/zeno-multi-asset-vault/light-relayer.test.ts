import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { test } from "node:test"
import { HEAD, relayLight, type LightDecision, type LightIO, type Sent } from "./light-relayer.js"
import { parseLightConfig, type LightServiceConfig } from "./light-relayer-service.js"
import { ConfigError } from "./spv-client.js"
import { RevertedCall, type GasBudget } from "./spv-relayer.js"

const hash = (height: number) => height.toString(16).padStart(64, "0")

function decision(kind: LightDecision["kind"], overrides: Partial<LightDecision> = {}): LightDecision {
  return {
    kind, method: kind === "tick" ? "tick" : null, reason: kind, height: null, parent: null, records: "", last: null, wakeAt: null,
    ...overrides,
  }
}

function piece(kind: "answer" | "follow", from: number, to: number): LightDecision {
  return decision(kind, {
    method: "relay", height: from, parent: hash(from), records: "00".repeat(44 * (to - from)), last: hash(to),
  })
}

// Runs as many rounds as there are decisions. Each round's Momentum lies ten after the last one's. A call ends with what
// `outcomes` holds for it.
async function rounds(
  decisions: (LightDecision | Error)[],
  options: { limit?: number; lost?: number; outcomes?: (number | Error)[]; storage?: number[] } = {},
) {
  const events: string[] = []
  const known: { last: bigint; sent: Sent | undefined; cap: number | undefined }[] = []
  const budget: GasBudget = { limit: options.limit ?? 1_000, windowMs: 1_000_000, spent: [] }
  let momentum = 100n
  const io: LightIO = {
    open: async () => {
      momentum += 10n
      const storageLeft = options.storage?.shift()
      return { momentum, read: async () => "", ...(storageLeft === undefined ? {} : { storageLeft }) }
    },
    decide: async (_values, _momentum, last, sent, cap) => {
      known.push({ last, sent, cap })
      const next = decisions.shift()
      assert.ok(next !== undefined)
      if (next instanceof Error) throw next
      return next
    },
    submit: async (sending) => {
      events.push(sending.method === "tick" ? "tick" : `${sending.kind} from ${sending.height}`)
      const outcome = options.outcomes?.shift() ?? 100
      return { gas: outcome instanceof Error ? Promise.reject(outcome) : Promise.resolve(outcome) }
    },
    sleep: async (ms) => { events.push(`sleep ${ms}`) },
    log: () => undefined,
    alert: async (alert) => { events.push(`${alert.state} ${alert.key}`) },
  }
  await relayLight(io, {
    intervalMs: 30_000, lost: options.lost ?? 60, storageAlert: 1_000, budget, stopped: () => decisions.length === 0, now: () => 5_000_000,
  })
  return { events, known, budget }
}

test("it goes on as soon as Settlement has taken a call", async () => {
  const { events, known, budget } = await rounds([
    piece("answer", 25, 29), piece("answer", 29, 33), decision("tick"), decision("wait", { wakeAt: 143 }), decision("wait"),
  ])
  assert.deepEqual(events, ["answer from 25", "sleep 1000", "answer from 29", "sleep 1000", "tick", "sleep 1000", "sleep 30000"])
  // It tells the decision what it has sent, and when.
  assert.deepEqual(known.map(({ last, sent }) => ({ last, sent })), [
    { last: 0n, sent: undefined }, { last: 110n, sent: { height: 29, hash: hash(29), at: 110n } },
    { last: 120n, sent: { height: 33, hash: hash(33), at: 120n } }, { last: 130n, sent: { height: 33, hash: hash(33), at: 120n } },
    { last: 130n, sent: { height: 33, hash: hash(33), at: 120n } },
  ])
  assert.deepEqual(budget.spent.map(({ gas }) => gas), [100, 100, 100])
})

test("it wakes when the client's clock needs an input", async () => {
  const { events } = await rounds([decision("wait", { wakeAt: 112 }), decision("wait", { wakeAt: 119 }), decision("tick")])
  assert.deepEqual(events, ["sleep 20000", "sleep 1000", "tick"])
})

test("it forgets a block that the client never shows", async () => {
  const { known } = await rounds([piece("follow", 30, 34), decision("wait"), decision("wait"), decision("wait")], { lost: 20 })
  assert.deepEqual(known.map(({ sent }) => sent?.height), [undefined, 34, 34, undefined])
})

test("a refused call raises an alert", async () => {
  const reverted = (code: number) => new RevertedCall("relay", "REVERT", code, 70)
  const { events, known, budget } = await rounds(
    [piece("follow", 30, 34), decision("wait"), piece("follow", 30, 34), decision("wait"), decision("wait")],
    { outcomes: [reverted(4)] },
  )
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")),
    ["follow from 30", "raised refused", "cleared refused", "follow from 30"])
  // The loop forgets what a refused call has sent.
  assert.deepEqual(known.map(({ sent }) => sent?.height), [undefined, undefined, undefined, 34, 34])
  assert.deepEqual(budget.spent.map(({ gas }) => gas), [70, 100])
})

test("a call that no batch holds raises an alert until one is settled", async () => {
  const { events, known } = await rounds(
    [piece("follow", 30, 34), decision("wait"), decision("tick"), decision("wait")], { outcomes: [new Error("Timed out"), 5] },
  )
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")),
    ["follow from 30", "raised unsettled", "tick", "cleared unsettled"])
  assert.deepEqual(known.map(({ sent }) => sent?.height), [undefined, 34, 34, 34])
})

test("after a piece that needed too much gas it sends less, and a tick before one block", async () => {
  const { events, known } = await rounds([
    piece("answer", 20, 24), piece("answer", 20, 22), piece("answer", 20, 21), decision("answer", { method: "tick" }),
    piece("answer", 20, 21),
    piece("answer", 21, 23), piece("answer", 23, 27), piece("answer", 27, 31),
  ], {
    outcomes: [
      new RevertedCall("relay", "OUT_OF_GAS", 0, 2_000_000), new RevertedCall("relay", "OUT_OF_GAS", 0, 2_000_000),
      new RevertedCall("relay", "OUT_OF_GAS", 0, 2_000_000), 100, 100, 100, 100, 100,
    ],
  })
  assert.deepEqual(known.map(({ cap }) => cap), [undefined, 2, 1, 0, 1, 2, 4, undefined])
  // None of that is a reason for an alert, and a spent budget does not hold back the tick of an answer.
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep") && !event.startsWith("answer")), ["tick"])
})

test("a block that needs too much gas after a tick raises an alert", async () => {
  const ticked = decision("answer", { method: "tick" })
  const { events } = await rounds([piece("answer", 20, 21), ticked, piece("answer", 20, 21), decision("wait")], {
    outcomes: [new RevertedCall("relay", "OUT_OF_GAS", 0, 2_000_000), 100, new RevertedCall("relay", "OUT_OF_GAS", 0, 2_000_000)],
  })
  assert.ok(events.includes("raised refused"))
})

test("a spent budget withholds all but an answer", async () => {
  const { events } = await rounds(
    [decision("tick"), piece("follow", 30, 34), decision("tick"), piece("answer", 30, 34), decision("wait")], { limit: 100 },
  )
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")),
    ["tick", "raised budget", "cleared budget", "answer from 30"])
})

test("it tells the operator when the node is no help, and goes on after a failed round", async () => {
  const { events } = await rounds([
    decision("behind"), decision("behind"), decision("disconnected"), new Error("no answer"), decision("wait"),
  ])
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")), [
    "raised behind", "cleared behind", "raised disconnected", "raised failed", "cleared disconnected", "cleared failed",
  ])
})

test("it tells the operator before the vault runs out of storage", async () => {
  const { events } = await rounds([decision("wait"), decision("wait"), decision("wait"), decision("wait")],
    { storage: [1_000, 999, 500, 70_000] })
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")), ["raised storage", "cleared storage"])
})

test("it names a node that needs a look until that is over", async () => {
  const lags = { alerts: [{ key: "node-2-lagging", message: "Node 2 is 4 blocks behind node 1" }] }
  const { events } = await rounds([
    piece("follow", 30, 34), decision("wait", lags), decision("wait", lags),
    decision("wait", { alerts: [{ key: "node-2-failed", message: "Node 2's RPC failed" }] }), decision("wait"),
  ])
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")),
    ["follow from 30", "raised node-2-lagging", "cleared node-2-lagging", "raised node-2-failed", "cleared node-2-failed"])
})

test("it reads the values that the decision asks for", async () => {
  const read: string[] = []
  let decided = false
  await relayLight({
    open: async () => ({ momentum: 1n, read: async (key) => { read.push(key); return key === "aa" ? null : "00" } }),
    decide: async (values) => {
      if (!("aa" in values)) return { missing: "aa" }
      assert.deepEqual(values, { [HEAD]: "00", aa: null })
      decided = true
      return decision("wait")
    },
    submit: async () => assert.fail(),
    sleep: async () => undefined, log: () => undefined, alert: async () => undefined,
  }, { intervalMs: 1, lost: 1, budget: { limit: 1, windowMs: 1, spent: [] }, stopped: () => decided })
  assert.deepEqual(read, [HEAD, "aa"])
})

test("the service takes the configuration that its page shows, and refuses a wrong one", async () => {
  const page = await readFile(new URL("light-relayer.md", import.meta.url), "utf8")
  const [, shown] = /```json\n(.*?)```/s.exec(page) ?? []
  assert.ok(shown !== undefined)
  const config = parseLightConfig(shown)
  assert.deepEqual([config.vault.rules?.steps, config.margin], [4, 30])
  const wrong: Partial<Record<keyof LightServiceConfig, unknown>>[] = [
    { margin: 360 }, { lost: 0 }, { intervalMs: 0.5 }, { plasmaLimit: "0" }, { budget: { gasPerDay: 0, state: "budget.json" } },
    { alert: [] }, { heartbeat: { command: ["true"], everyMs: 0 } }, { bitcoin: [{ rpcPort: 0, cookie: ".cookie" }] }, { bitcoin: [] },
    { bitcoin: config.bitcoin[0] }, { lagAlert: 0 }, { storageAlert: 0 },
    { vault: { ...config.vault, rules: { depth: 576, patience: 360, steps: 9 } } },
  ]
  for (const change of wrong) {
    assert.throws(() => parseLightConfig(JSON.stringify({ ...config, ...change })), ConfigError, JSON.stringify(change))
  }
})
