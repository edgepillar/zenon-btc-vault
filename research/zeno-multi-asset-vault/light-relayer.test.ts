import assert from "node:assert/strict"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { CAP_EXCEEDED, HEAD, relayLight, type LightDecision, type LightIO, type LightMemory, type LightView } from "./light-relayer.js"
import { decisionArgs, parseLightConfig, python, Sight, type LightServiceConfig } from "./light-relayer-service.js"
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
// `outcomes` holds for it. The state holds none of the calls, or all but the last ones if `behind` says how many for each
// round.
async function rounds(
  decisions: (LightDecision | Error)[],
  options: {
    limit?: number; raised?: string[]; behind?: number[]; outcomes?: (number | Error | Promise<number>)[]; storage?: number[]
    plasma?: number[]; lacks?: Pick<LightView, "executor" | "gateway" | "unsettled">[]; closed?: LightView["closed"][]
    change?: (string | undefined)[]; times?: number[]; during?(round: number): void
    submitting?(call: number): Promise<void>; log?(round: { blocks: number[] | null }): void
  } = {},
) {
  const events: string[] = []
  const known: LightMemory[] = []
  const budget: GasBudget = { limit: options.limit ?? 1_000, windowMs: 1_000_000, spent: [] }
  let momentum = 100n
  let calls = 0
  const io: LightIO = {
    open: async () => {
      momentum += 10n
      const storageLeft = options.storage?.shift()
      const gives = options.plasma?.shift()
      const closed = options.closed?.shift()
      const change = options.change?.shift()
      return {
        momentum, inputs: BigInt(options.behind === undefined ? 0 : calls - (options.behind.shift() ?? 0)), read: async () => "",
        ...options.lacks?.shift(),
        ...(storageLeft === undefined ? {} : { storageLeft }), ...(closed === undefined ? {} : { closed }),
        ...(change === undefined ? {} : { change }),
        ...(gives === undefined ? {} : { plasma: { address: "z1relayer", gives, takes: 60_000 } }),
      }
    },
    decide: async (_values, _momentum, memory) => {
      known.push(memory)
      options.during?.(known.length)
      const next = decisions.shift()
      assert.ok(next !== undefined)
      if (next instanceof Error) throw next
      return next
    },
    submit: async (sending) => {
      events.push(sending.method === "relay" ? `${sending.kind} from ${sending.height}` : String(sending.method))
      const outcome = options.outcomes?.shift() ?? 100
      calls += 1
      await options.submitting?.(calls)
      return { inputs: BigInt(calls), gas: outcome instanceof Error ? Promise.reject(outcome) : Promise.resolve(outcome) }
    },
    sleep: async (ms) => { events.push(`sleep ${ms}`) },
    log: options.log ?? (() => undefined),
    alert: async (alert) => { events.push(`${alert.state} ${alert.key}`) },
  }
  await relayLight(io, {
    intervalMs: 30_000, storageAlert: 1_000, budget, raised: options.raised, stopped: () => decisions.length === 0,
    now: () => options.times?.[known.length] ?? 5_000_000,
  })
  return { events, known, budget }
}

test("it goes on as soon as Settlement has taken a call", async () => {
  const { events, known, budget } = await rounds([
    piece("answer", 25, 29), piece("answer", 29, 33), decision("tick"), decision("wait", { wakeAt: 143 }), decision("wait"),
  ], { behind: [0, 1, 2, 2, 1] })
  assert.deepEqual(events, ["answer from 25", "sleep 1000", "answer from 29", "sleep 1000", "tick", "sleep 1000", "sleep 30000"])
  // It tells the decision what its last pieces have sent, and when. A state that holds the call needs no word of it.
  const [first, second] = [[29, hash(29), 1n], [33, hash(33), 2n]]
  assert.deepEqual(known.map(({ last, sent }) => [last, sent.map(({ height, hash, inputs }) => [height, hash, inputs])]), [
    [0n, []], [110n, [first]], [120n, [first, second]], [130n, [second]], [130n, []],
  ])
  assert.deepEqual(budget.spent.map(({ gas }) => gas), [100, 100, 100])
  // Nothing has needed too much gas, so no piece has to be smaller.
  assert.deepEqual(known.map(({ cap }) => cap), Array(5).fill(undefined))
})

test("while no state shows its calls it remembers the last twelve pieces", async () => {
  const heights = [...Array(14).keys()].map((at) => 30 + at)
  const { known } = await rounds([...heights.map((height) => piece("follow", height, height + 1)), decision("wait")],
    { limit: 1_000_000, behind: [...Array(15).keys()] })
  assert.deepEqual(known[12].sent.map(({ height }) => height), heights.slice(1, 13))
  assert.deepEqual(known[14].sent.map(({ height }) => height), heights.slice(3).concat(44))
})

test("its log names the blocks of each call", async () => {
  const blocks: (number[] | null)[] = []
  await rounds([piece("follow", 30, 34), piece("follow", 34, 35), decision("tick"), decision("follow", { height: 35, last: hash(35) }),
    decision("wait")], { log: (round) => { blocks.push(round.blocks) } })
  assert.deepEqual(blocks, [[31, 34], [35, 35], null, null, null])
})

test("it says so once the price of plasma could double and keep its longest call out", async () => {
  const { events } = await rounds([...Array<LightDecision>(4).fill(decision("tick")), decision("wait")], {
    plasma: [120_000, 119_999, 30_000, 120_000, 120_000],
  })
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")),
    ["tick", "raised plasma", "tick", "tick", "cleared plasma", "tick"])
})

test("beside an executor of the operator's own it tells of that one, of the gateway and of a domain that nobody settles", async () => {
  const { events } = await rounds([decision("tick"), decision("tick"), decision("tick"), decision("wait")], {
    lacks: [{ gateway: "down" }, { gateway: "down", unsettled: "since then" }, { executor: "behind" }, {}],
  })
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")), [
    "raised gateway", "tick", "raised unsettled", "tick", "raised executor", "cleared gateway", "cleared unsettled", "tick",
    "cleared executor",
  ])
})

test("it decides from the newer of its own executor's state and Settlement's, or from the one that is there", () => {
  const at = (inputs: bigint, name: string) => ({ status: "fulfilled" as const, value: { inputs, name } })
  const down = (reason: string) => ({ status: "rejected" as const, reason: new Error(reason) })
  const seen = (...asked: Parameters<typeof Sight.prototype.of<{ inputs: bigint; name: string }>>) => {
    const { state, lacks } = sight.of(...asked)
    return [state.name, lacks]
  }
  let sight = new Sight(20)
  const waits = { received: 9n, waitingSince: 90n }
  // Without an executor of its own it has one state only, and tells nothing of that.
  assert.deepEqual(seen(at(7n, "settled"), undefined, waits, 500n), ["settled", {}])
  assert.throws(() => seen(down("gone"), undefined, waits, 100n), /gone/)
  assert.deepEqual(seen(at(7n, "settled"), at(9n, "own"), waits, 100n), ["own", {}])
  assert.deepEqual(seen(down("gone"), at(9n, "own"), waits, 100n), ["own", { gateway: "The domain's gateway shows no state: gone" }])
  assert.deepEqual(seen(at(7n, "settled"), down("gone"), waits, 100n),
    ["settled", { executor: "The own executor shows no newer state: gone" }])
  assert.deepEqual(seen(at(7n, "settled"), at(6n, "own"), waits, 100n),
    ["settled", { executor: "The own executor shows no newer state: it has run 6 inputs, and Settlement's batches hold 7" }])
  assert.throws(() => seen(down("both gone"), down("gone"), waits, 100n), /both gone/)
  // Its own executor would show a call that no batch holds, so the relayer looks at Settlement's oldest input itself.
  const unsettled = "The domain's inputs have waited for a batch since Momentum 90"
  assert.deepEqual(seen(at(7n, "settled"), at(9n, "own"), waits, 109n), ["own", {}])
  assert.deepEqual(seen(at(7n, "settled"), at(9n, "own"), waits, 110n), ["own", { unsettled }])
  // Its own executor stands still while no batch comes either.
  sight = new Sight(20)
  const stands = (momentum: bigint, own = 8n) => seen(at(7n, "settled"), at(own, "own"), { received: 9n }, momentum)
  assert.deepEqual(stands(100n), ["own", {}])
  assert.deepEqual(stands(119n), ["own", {}])
  assert.deepEqual(stands(120n), ["own", { executor: "The own executor has run 8 of 9 inputs since Momentum 100" }])
  assert.deepEqual(stands(121n, 9n), ["own", {}])
})

test("it wakes when the client's clock needs an input", async () => {
  const { events } = await rounds([decision("wait", { wakeAt: 112 }), decision("wait", { wakeAt: 119 }), decision("tick")])
  assert.deepEqual(events, ["sleep 20000", "sleep 1000", "tick"])
})

test("while the executor is down it sends each block once", async () => {
  // No receipt comes, and the state stays as it was before the first call until the executor is back.
  const late = new Error("Timed out waiting for the receipt")
  const { events, known } = await rounds(
    [piece("follow", 30, 34), decision("fill", { method: "fill" }), ...Array<LightDecision>(20).fill(decision("wait")), decision("wait")],
    { outcomes: [late, late], behind: [0, 1, ...Array<number>(20).fill(2), 0] },
  )
  assert.deepEqual(known.slice(1).map(({ sent }) => sent.at(-1)?.height), [...Array<number>(21).fill(34), undefined])
  assert.deepEqual(known.map(({ filling }) => filling), [0, 0, ...Array<number>(20).fill(1), 0])
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")), ["follow from 30", "raised unsettled", "fill"])
})

test("it hears whether a call has failed before it takes the state's word", async () => {
  // The state holds the call already, and its receipt comes a round later.
  let hear = (_: Error) => {}
  const outcome = new Promise<number>((_, reject) => { hear = reject })
  const { known } = await rounds([piece("follow", 30, 34), decision("wait"), decision("wait"), decision("wait")], {
    outcomes: [outcome], behind: [], during: (round) => { if (round === 3) hear(new RevertedCall("relay", "OUT_OF_GAS", 0, 2_000)) },
  })
  assert.deepEqual(known.map(({ sent, cap }) => [sent.at(-1)?.height, cap]), [
    [undefined, undefined], [34, undefined], [34, undefined], [undefined, 2],
  ])
})

test("a refused call raises an alert", async () => {
  const reverted = (code: number) => new RevertedCall("relay", "REVERT", code, 70)
  const { events, known, budget } = await rounds(
    [piece("follow", 30, 34), decision("wait"), piece("follow", 30, 34), decision("wait"), decision("wait")],
    { outcomes: [reverted(4)] },
  )
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")),
    ["follow from 30", "raised refused", "cleared refused", "follow from 30"])
  // Such a call has not kept the client's clock running.
  assert.deepEqual(known.map(({ last }) => last), [0n, 0n, 0n, 130n, 130n])
  // The loop forgets what a refused call has sent.
  assert.deepEqual(known.map(({ sent }) => sent.at(-1)?.height), [undefined, undefined, undefined, 34, 34])
  assert.deepEqual(budget.spent.map(({ gas }) => gas), [70, 100])
})

test("it sends nothing while Settlement takes no calls, and goes on once the pause ends", async () => {
  const reason = "a pause"
  const { events, known } = await rounds(
    [piece("follow", 30, 34), piece("answer", 30, 34), decision("wait", { wakeAt: 131 }), decision("tick"), decision("wait")],
    { closed: [{ reason }, { reason, until: 122n }, { reason, until: 200n }] },
  )
  assert.deepEqual(events, ["raised paused", "sleep 30000", "sleep 20000", "sleep 10000", "cleared paused", "tick", "sleep 1000"])
  assert.deepEqual(known.map(({ sent }) => sent), [[], [], [], [], []])
})

test("a call that no batch holds raises an alert until one is settled", async () => {
  const { events, known } = await rounds(
    [piece("follow", 30, 34), decision("wait"), decision("tick"), decision("wait")], { outcomes: [new Error("Timed out"), 5] },
  )
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")),
    ["follow from 30", "raised unsettled", "tick", "cleared unsettled"])
  assert.deepEqual(known.map(({ sent }) => sent.at(-1)?.height), [undefined, 34, 34, 34])
})

test("after a piece that needed too much gas it sends less, and a tick before one block", async () => {
  const { events, known } = await rounds([
    piece("answer", 20, 24), piece("answer", 20, 22), piece("answer", 20, 21), decision("answer", { method: "tick" }),
    piece("answer", 20, 21), ...Array.from({ length: 8 }, (_, at) => piece("answer", 21 + at, 22 + at)), piece("answer", 29, 31),
  ], {
    outcomes: [
      new RevertedCall("relay", "OUT_OF_GAS", 0, 2_000_000), new RevertedCall("relay", "OUT_OF_GAS", 0, 2_000_000),
      new RevertedCall("relay", "OUT_OF_GAS", 0, 2_000_000),
    ],
  })
  // It sends twice as many again once eight pieces have fitted.
  assert.deepEqual(known.map(({ cap }) => cap), [undefined, 2, 1, 0, ...Array(8).fill(1), 2, 2])
  // The operator hears of the spent budget alone, which does not hold back the tick of an answer.
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep") && !event.startsWith("answer")), ["raised budget", "tick"])
})

test("what went out before it heard of a failure goes again without an alert", async () => {
  // Both calls are settled in the third round: the first needed too much gas, and the second rests on it.
  let settle: (() => void)[] = []
  const later = (error: Error) => new Promise<number>((_, reject) => settle.push(() => reject(error)))
  const outcomes = [later(new RevertedCall("relay", "OUT_OF_GAS", 0, 9)), later(new RevertedCall("relay", "REVERT", 2, 5)), 7]
  const { events, known, budget } = await rounds([
    piece("answer", 20, 24), piece("answer", 24, 28), decision("wait"), piece("answer", 20, 22), decision("wait"), decision("wait"),
  ], { outcomes, during: (round) => { if (round === 3) for (const reject of settle.splice(0)) reject() } })
  assert.deepEqual(known.map(({ sent }) => sent.at(-1)?.height), [undefined, 24, 28, undefined, 22, 22])
  assert.deepEqual(known.map(({ cap }) => cap), [undefined, undefined, undefined, 2, 2, 2])
  assert.ok(!events.includes("raised refused"))
  assert.deepEqual(budget.spent.map(({ gas }) => gas), [9, 5, 7])
})

test("a piece that writes too much makes the next ones smaller as well", async () => {
  const { events, known } = await rounds(
    [piece("follow", 20, 28), decision("wait"), piece("follow", 20, 24), decision("wait")],
    { outcomes: [new RevertedCall("relay", "REVERT", CAP_EXCEEDED, 9)] },
  )
  assert.deepEqual(known.map(({ cap }) => cap), [undefined, 4, 4, 4])
  assert.ok(!events.includes("raised refused"))
})

test("after a piece that did not fit it doubles the next ones step by step, up to as many as an input takes", async () => {
  const { known } = await rounds([piece("follow", 20, 24), ...Array<LightDecision>(17).fill(piece("follow", 20, 22)), decision("wait")], {
    limit: 1_000_000, outcomes: [new RevertedCall("relay", "OUT_OF_GAS", 0, 9)],
  })
  assert.deepEqual(known.map(({ cap }) => cap), [undefined, ...Array(8).fill(2), ...Array(8).fill(4), undefined, undefined])
})

test("a tick that needs too much gas is no matter of the pieces", async () => {
  const { events, known } = await rounds([decision("tick"), decision("wait"), decision("wait")], {
    outcomes: [new RevertedCall("tick", "OUT_OF_GAS", 0, 9)],
  })
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")), ["tick", "raised refused", "cleared refused"])
  assert.deepEqual(known.map(({ cap }) => cap), [undefined, undefined, undefined])
})

test("the decision hears of the storage quota and of the calls for more room", async () => {
  const fill = decision("fill", { method: "fill" })
  const settle: ((gas: number) => void)[] = []
  const later = () => new Promise<number>((resolve) => settle.push(resolve))
  const { events, known } = await rounds([fill, fill, decision("wait"), decision("wait")], {
    storage: [9_000, 9_000, 9_000], outcomes: [later(), later()], behind: [0, 1, 2, 0],
    during: (round) => { if (round === 3) for (const each of settle.splice(0)) each(7) },
  })
  assert.deepEqual(known.map(({ filling, spare }) => [filling, spare]), [[0, 9_000], [1, 9_000], [2, 9_000], [0, undefined]])
  // Such a call does not keep the client's clock running.
  assert.deepEqual(known.map(({ last }) => last), [0n, 0n, 0n, 0n])
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")), ["fill", "fill"])
})

test("a call for more room that finds no quota left alerts nobody", async () => {
  const fill = decision("fill", { method: "fill" })
  for (const [status, expected] of [["STORAGE_QUOTA_EXCEEDED", false], ["REVERT", true]] as const) {
    const { events, known } = await rounds([piece("follow", 20, 24), fill, decision("wait"), decision("wait")],
      { outcomes: [7, new RevertedCall("fill", status, 0, 9)] })
    assert.equal(events.includes("raised refused"), expected)
    assert.deepEqual(known.map(({ sent }) => sent.at(-1)?.height).at(-1), expected ? undefined : 24)
  }
})

test("a failure that it hears of on the way to the next call is no second one", async () => {
  // The first call fails while the second one, which rests on it, is decided or goes out.
  for (const when of ["during", "submitting"] as const) {
    let fail: (error: Error) => void = () => undefined
    const first = new Promise<number>((_, reject) => { fail = reject })
    const strike = async (number: number) => {
      if (number !== 2) return
      fail(new RevertedCall("relay", "OUT_OF_GAS", 0, 9))
      await new Promise((resolve) => setImmediate(resolve))
    }
    const { events, known } = await rounds(
      [piece("follow", 30, 34), piece("follow", 34, 38), decision("wait"), piece("follow", 30, 32), decision("wait")],
      { outcomes: [first, ...(when === "submitting" ? [new RevertedCall("relay", "REVERT", 2, 5)] : [])], [when]: strike },
    )
    assert.deepEqual(events.filter((event) => !event.startsWith("sleep")),
      ["follow from 30", ...(when === "submitting" ? ["follow from 34"] : []), "follow from 30"], when)
    // It does not take the second call's blocks for sent, and sends less.
    assert.deepEqual(known.map(({ sent, cap }) => [sent.at(-1)?.height, cap]),
      [[undefined, undefined], [34, undefined], [undefined, 2], [undefined, 2], [32, 2]], when)
  }
})

test("a block that does not fit gets more ticks before it, and in the end an alert", async () => {
  const [one, ticked] = [piece("answer", 20, 21), decision("answer", { method: "tick" })]
  const dear = () => new RevertedCall("relay", "OUT_OF_GAS", 0, 2_000_000)
  const tries = [1, 2, 4, 8].flatMap((ticks) => [...Array<LightDecision>(ticks).fill(ticked), one])
  const { events, known } = await rounds([one, ...tries, decision("wait")], {
    outcomes: [dear(), ...[1, 2, 4, 8].flatMap((ticks) => [...Array<number>(ticks).fill(100), dear()])],
  })
  // The cap is at 0 for each tick.
  assert.deepEqual(known.map(({ cap }) => cap ?? "none"), ["none", ...[1, 2, 4, 8].flatMap((ticks) => [...Array(ticks).fill(0), 1]), 0])
  assert.deepEqual(events.filter((event) => event.includes("refused")), ["raised refused"])
})

test("being behind is one alert, whatever keeps the clock running", async () => {
  const behind = [decision("behind"), decision("behind", { method: "tick" }), decision("behind"), decision("wait")]
  const { events } = await rounds(behind)
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")), ["raised behind", "tick", "cleared behind"])
})

test("a spent budget withholds all but an answer", async () => {
  const { events } = await rounds(
    [decision("tick"), piece("follow", 30, 34), decision("tick"), piece("answer", 30, 34), decision("wait")], { limit: 100 },
  )
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")), ["tick", "raised budget", "answer from 30"])
})

test("the last tenth of the budget is for the client's clock", async () => {
  const waits = decision("follow", { wakeAt: 160 })
  // The budget goes by the calls of a day. The first one has passed out of it in the sixth round, and all in the last one.
  const { events, known } = await rounds(
    [piece("follow", 30, 34), piece("follow", 34, 38), waits, decision("tick"), waits, piece("follow", 38, 42), waits, waits],
    { limit: 1_000, outcomes: [450, 450, 50, 300], times: [0, 10, 20, 30, 40, 1_000_015, 1_000_016, 3_000_000] },
  )
  assert.deepEqual(known.map(({ hold }) => hold),
    [undefined, undefined, "blocks", "blocks", "blocks", "room", "room", undefined])
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")),
    ["follow from 30", "follow from 34", "raised budget", "tick", "follow from 38", "cleared budget"])
})

test("it tells the operator when the node is no help, and goes on after a failed round", async () => {
  const { events } = await rounds([
    decision("behind"), decision("behind"), decision("disconnected"), new Error("no answer"), decision("wait"),
  ])
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")), [
    "raised behind", "cleared behind", "raised disconnected", "raised failed", "cleared disconnected", "cleared failed",
  ])
})

test("a disk that takes no more keeps no call back", async () => {
  let full = true
  const { events, budget } = await rounds(
    [piece("answer", 25, 29), decision("tick"), decision("wait"), decision("wait")], {
      log: () => { if (full) throw new Error("ENOSPC: no space left on device, write") },
      during: (round) => { full = round < 4 },
    },
  )
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")), ["answer from 25", "raised failed", "tick", "cleared failed"])
  assert.equal(budget.spent.length, 2)
})

test("it tells the operator before the vault runs out of storage", async () => {
  const { events } = await rounds(Array<LightDecision>(5).fill(decision("wait")), { storage: [1_000, 70_000, 999, 500, 1_000] })
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")), ["raised storage", "cleared storage"])
})

test("it tells the operator of an announced change of the runtime, and goes on", async () => {
  const { events } = await rounds([decision("wait"), decision("wait"), piece("follow", 30, 34), decision("wait")],
    { change: [undefined, "it changes", "it changes", undefined] })
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")), ["raised change", "follow from 30", "cleared change"])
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

test("started again, it says what still holds of its alerts, and what has ended", async () => {
  const alerts = [{ key: "node-1-failed", message: "Node 1's RPC failed" }]
  const { events } = await rounds([decision("behind", { alerts }), decision("behind", { alerts }), decision("wait")], {
    raised: ["failed", "node-1-failed", "node-2-lagging", "behind", "storage"], storage: [500, 500, 5_000],
  })
  assert.deepEqual(events.filter((event) => !event.startsWith("sleep")), [
    "raised storage", "raised behind", "cleared node-2-lagging", "raised node-1-failed", "cleared failed",
    "cleared storage", "cleared behind", "cleared node-1-failed",
  ])
  // Whether a batch holds the calls again shows only once one holds a new call.
  const late = await rounds([decision("wait"), decision("tick"), decision("wait")], { raised: ["unsettled"] })
  assert.deepEqual(late.events.filter((event) => !event.startsWith("sleep")), ["raised unsettled", "tick", "cleared unsettled"])
})

test("it reads the values that the decision asks for", async () => {
  const read: string[] = []
  let decided = false
  await relayLight({
    open: async () => ({ momentum: 1n, inputs: 0n, read: async (key) => { read.push(key); return key === "aa" ? null : "00" } }),
    decide: async (values) => {
      if (!("aa" in values)) return { missing: "aa" }
      assert.deepEqual(values, { [HEAD]: "00", aa: null })
      decided = true
      return decision("wait")
    },
    submit: async () => assert.fail(),
    sleep: async () => undefined, log: () => undefined, alert: async () => undefined,
  }, { intervalMs: 1, budget: { limit: 1, windowMs: 1, spent: [] }, stopped: () => decided })
  assert.deepEqual(read, [HEAD, "aa"])
})

test("the service takes the configuration that its page shows, and refuses a wrong one", async () => {
  const page = await readFile(new URL("light-relayer.md", import.meta.url), "utf8")
  const [, , shown] = page.split("```json\n").map((block) => block.split("```")[0])
  assert.ok(shown !== undefined)
  const config = parseLightConfig(shown)
  assert.deepEqual([config.vault.rules, config.margin], ["/opt/spv-relayer/btc_vault_light_mainnet.rules.json", 30])
  const wrong: Partial<Record<keyof LightServiceConfig, unknown>>[] = [
    { margin: -1 }, { intervalMs: 0.5 }, { plasmaLimit: "0" }, { plasmaLimit: "1999999" },
    { budget: { gasPerDay: 0, state: "budget.json" } },
    { alert: [] }, { heartbeat: { command: ["true"], everyMs: 0 } }, { bitcoin: [{ rpcPort: 0, cookie: ".cookie" }] }, { bitcoin: [] },
    { bitcoin: config.bitcoin[0] }, { lagAlert: 0 }, { ageAlert: 0 }, { storageAlert: 0 },
    { vault: { ...config.vault, rules: undefined } },
    { vault: { ...config.vault, rules: { depth: 576, delay: 2_160, patience: 360, steps: 4, room: 2_500 } } },
  ]
  for (const change of wrong) {
    assert.throws(() => parseLightConfig(JSON.stringify({ ...config, ...change })), ConfigError, JSON.stringify(change))
  }
})

test("the decision's command line holds what the loop knows, and leaves out what it does not", () => {
  const rules = { client: { depth: 432, delay: 6_480, patience: 360, steps: 2, kept: 8 }, room: 2_500 }
  const [first, second] = [{ rpcPort: 8332, cookie: "a" }, { rpcPort: 8342, cookie: "b" }]
  const least = decisionArgs({ margin: 30, lagAlert: 3 }, rules, [first],
    { last: 0n, sent: [], cap: undefined, filling: 0, spare: undefined, hold: undefined })
  const common = "decide --depth 432 --delay 6480 --patience 360 --steps 2 --room 2500 --margin 30 --lag-alert 3"
  assert.equal(least.join(" "), `vault_evidence.light_relayer --rpc-port 8332 --cookie a ${common} --last 0 --filling 0`)
  // `test_the_command_line_hands_each_option_on` in test_light_relayer.py gives these to the decision. A cap or a quota of 0
  // is not the same as none.
  const sent = [{ height: 30, hash: "cd", inputs: 8n }, { height: 34, hash: "ab", inputs: 9n }]
  const whole = decisionArgs({ margin: 30, lagAlert: 3, ageAlert: 180 }, rules, [first, second],
    { last: 7n, sent, cap: 0, filling: 2, spare: 0, hold: "room" })
  assert.equal(whole.join(" "), "vault_evidence.light_relayer --rpc-port 8332 --cookie a --rpc-port 8342 --cookie b " +
    `${common} --age-alert 180 --last 7 --sent 30 cd --sent 34 ab --cap 0 --spare 0 --filling 2 --hold room`)
})

test("a decision that fails says why", async () => {
  const directory = await mkdtemp(join(tmpdir(), "light-decision-"))
  try {
    await writeFile(join(directory, "regtest.py"), "class RegtestError(RuntimeError): pass\n")
    await writeFile(join(directory, "decision.py"), [
      "import json, sys, time", "from regtest import RegtestError", "asked = json.load(sys.stdin)", "print('first')",
      "if asked == 'node': raise RegtestError('The node is down')", "if asked == 'key': {}['tx']",
      "if asked == 'long': time.sleep(60)", "print(json.dumps([asked]))",
    ].join("\n"))
    const ask = async (input: string, timeout?: number) => await python(directory, ["decision"], JSON.stringify(input), timeout)
    assert.deepEqual(await ask("all"), ["all"])
    await assert.rejects(ask("node"), { message: "The decision ended with 1: The node is down" })
    await assert.rejects(ask("key"), { message: "The decision ended with 1: KeyError: 'tx'" })
    await assert.rejects(ask("long", 2_000), { message: "The decision took too long" })
  } finally {
    await rm(directory, { recursive: true })
  }
})
