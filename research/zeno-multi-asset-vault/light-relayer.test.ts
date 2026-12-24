import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { test } from "node:test"
import { HEAD, NOTHING_NEW, relayLight, type LightDecision, type LightIO, type Sent } from "./light-relayer.js"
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
  decisions: (LightDecision | Error)[], options: { limit?: number; lost?: number; outcomes?: (number | Error)[] } = {},
) {
  const events: string[] = []
  const known: { last: bigint; sent: Sent | undefined }[] = []
  const budget: GasBudget = { limit: options.limit ?? 1_000, windowMs: 1_000_000, spent: [] }
  let momentum = 100n
  const io: LightIO = {
    open: async () => {
      momentum += 10n
      return { momentum, read: async () => "" }
    },
    decide: async (_values, _momentum, last, sent) => {
      known.push({ last, sent })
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
    intervalMs: 30_000, lost: options.lost ?? 60, budget, stopped: () => decisions.length === 0, now: () => 5_000_000,
  })
  return { events, known, budget }
}

test("it goes on as soon as Settlement has taken a call", async () => {
  const { events, known, budget } = await rounds([
    piece("answer", 25, 29), piece("answer", 29, 33), decision("tick"), decision("wait", { wakeAt: 143 }), decision("wait"),
  ])
  assert.deepEqual(events, ["answer from 25", "sleep 1000", "answer from 29", "sleep 1000", "tick", "sleep 1000", "sleep 30000"])
  // It tells the decision what it has sent, and when.
  assert.deepEqual(known, [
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

test("a refused call raises an alert, and one that came second does not", async () => {
  const reverted = (code: number) => new RevertedCall("relay", "REVERT", code, 70)
  const { events, known, budget } = await rounds(
    [piece("follow", 30, 34), decision("wait"), piece("follow", 30, 34), decision("wait"), decision("wait")],
    { outcomes: [reverted(4), reverted(NOTHING_NEW)] },
  )
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")),
    ["follow from 30", "raised refused", "cleared refused", "follow from 30"])
  assert.deepEqual(known.map(({ sent }) => sent), Array(5).fill(undefined))
  assert.deepEqual(budget.spent.map(({ gas }) => gas), [70, 70])
})

test("a call that no batch holds raises an alert until one is settled", async () => {
  const { events, known } = await rounds(
    [piece("follow", 30, 34), decision("wait"), decision("tick"), decision("wait")], { outcomes: [new Error("Timed out"), 5] },
  )
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")),
    ["follow from 30", "raised unsettled", "tick", "cleared unsettled"])
  assert.deepEqual(known.map(({ sent }) => sent?.height), [undefined, 34, 34, 34])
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
    { alert: [] }, { heartbeat: { command: ["true"], everyMs: 0 } }, { bitcoin: { rpcPort: 0, cookie: ".cookie" } },
    { vault: { ...config.vault, rules: { depth: 576, patience: 360, steps: 9 } } },
  ]
  for (const change of wrong) {
    assert.throws(() => parseLightConfig(JSON.stringify({ ...config, ...change })), ConfigError, JSON.stringify(change))
  }
})
