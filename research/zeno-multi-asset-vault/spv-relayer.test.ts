import assert from "node:assert/strict"
import { test } from "node:test"
import {
  CHECKPOINT_HASH_QUOTA, decisionArgs, FIRST_CHECKPOINT_QUOTA, ONE_SEND_EVIDENCE, PRESENT_CHAIN, PROPOSAL_QUOTA, QUOTA_EXCEEDED,
  REGTEST,
  forgetSpent, relay, RETRY_MOMENTUMS, RETRY_QUOTA, RevertedCall, spentGas, type Decision,
  type GasBudget, type RelayerIO, type VaultView,
} from "./spv-relayer.js"

const HASH = "11".repeat(32)
const WORK = "00".repeat(31) + "f2"
// The vault's EDGE: a full move below the most headers that a call carries.
const EDGE = REGTEST.maxHeaders - 48

function view(overrides: Partial<VaultView> = {}): VaultView {
  return {
    checkpoint: 96, checkpointHash: HASH, bestHash: HASH, bestWork: WORK, proposals: [], momentum: 300n, ...overrides,
  }
}

function decision(action: Decision["action"], overrides: Partial<Decision> = {}): Decision {
  const finalizes = action === "finalize" || action === "renew"
  const call = action === "advance" || action === "replace" || action === "queue" || action === "overtake" || finalizes
  return {
    action, method: call ? (finalizes ? "finalize_checkpoint" : "advance_checkpoint") : null,
    evidence: call ? "00" : null, checkpoint: call ? 113 : null, wakeAt: null, reason: action, ...overrides,
  }
}

// Serves the scripted views and decisions in order and records what the
// loop does with them. A view of null makes the read fail.
function scripted(views: (VaultView | null)[], decisions: Decision[], gas?: number) {
  const events: string[] = []
  const argsSeen: string[][] = []
  const io: RelayerIO = {
    view: async () => {
      const next = views.shift()
      assert.ok(next !== undefined, "the loop read more views than scripted")
      if (next === null) throw new Error("The read failed")
      return next
    },
    decide: async (args) => {
      argsSeen.push(args)
      const next = decisions.shift()
      assert.ok(next, "the loop asked for more decisions than scripted")
      return next
    },
    submit: async (d) => {
      events.push(`submit ${d.method} ${d.checkpoint}`)
      return gas
    },
    waitForMomentum: async (at) => {
      events.push(`wait ${at}`)
      return true
    },
    sleep: async (ms) => { events.push(`sleep ${ms}`) },
    alert: async (a) => { events.push(`${a.state} ${a.key}: ${a.message}`) },
  }
  return { io, events, argsSeen }
}

test("passes the view to the decision as flags", () => {
  assert.deepEqual(decisionArgs(view(), 48), [
    "--checkpoint", "96", "--momentum", "300", "--checkpoint-hash", HASH, "--best-hash", HASH, "--best-work", WORK,
    "--refresh", "48", "--max-headers", "370", "--depth", "7", "--delay", "30", "--life", "60",
  ])
  const proposals = [{ height: 97, hash: HASH, momentum: 272n }, { height: 113, hash: "22".repeat(32), momentum: 280n }]
  assert.deepEqual(decisionArgs(view({ checkpointHash: null, bestHash: null, bestWork: null, proposals }), 1), [
    "--checkpoint", "96", "--momentum", "300", "--proposal", "97", HASH, "272", "--proposal", "113",
    "22".repeat(32), "280", "--refresh", "1", "--max-headers", "370", "--depth", "7", "--delay", "30",
    "--life", "60",
  ])
  const deep = { maxHeaders: 1_700, depth: 576, delay: 360, life: 720 }
  assert.deepEqual(decisionArgs(view(), 48, deep).slice(-8), ["--max-headers", "1700", "--depth", "576", "--delay", "360", "--life", "720"])
  assert.throws(() => decisionArgs(view({ bestWork: null }), 48), /both its hash and its work/)
  // The vault's second delay counts only once a late finalization started it.
  assert.deepEqual(decisionArgs(view({ late: 0n }), 48), decisionArgs(view(), 48))
  assert.deepEqual(decisionArgs(view({ late: 290n }), 48).slice(-12, -8), ["--late", "290", "--refresh", "48"])
})

test("starts a second delay for a late proposal, waits it out and finalizes", async () => {
  // The vault read after the first call shows only that the second delay has
  // begun.
  const proposals = [{ height: 113, hash: HASH, momentum: 200n }]
  const quota = { purchased: 1_000, used: 700 }
  const { io, events } = scripted(
    [view({ proposals, quota }), view({ proposals, late: 300n, momentum: 301n, quota }),
      view({ proposals, late: 300n, momentum: 330n, quota })],
    [decision("renew"), decision("wait", { checkpoint: 113, wakeAt: "330" }), decision("finalize")], 7,
  )
  const rounds = await relay(io, {
    refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, until: (d) => d.action === "finalize",
  })
  assert.deepEqual(events, [
    "submit finalize_checkpoint 113", "wait 330", "submit finalize_checkpoint 113",
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.gasUsed, r.alerts]), [
    ["renew", 7, []], ["wait", null, []], ["finalize", 7, []],
  ])
})

test("starts no second delay while the vault lacks the quota to finalize after it", async () => {
  const proposals = [{ height: 113, hash: HASH, momentum: 200n }]
  const { io, events } = scripted(
    [view({ proposals, quota: { purchased: 1_000, used: 905 } }), view({ proposals, quota: { purchased: 1_000, used: 905 } }),
      view({ proposals, quota: { purchased: 1_000, used: 904 } })],
    [decision("renew"), decision("renew"), decision("renew")], 7,
  )
  await relay(io, { refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, until: () => true })
  const alert = "quota: The vault has 95 bytes of storage quota left, and its finalize_checkpoint needs 96"
  assert.deepEqual(events, [`raised ${alert}`, "sleep 5000", "sleep 5000", "submit finalize_checkpoint 113", `cleared ${alert}`])
})

test("counts a second delay that another call started as a change", async () => {
  // The relayer's own call then fails, since that delay runs, and the round
  // records a lost race.
  const proposals = [{ height: 113, hash: HASH, momentum: 200n }]
  const { io } = scripted(
    [view({ proposals }), view({ proposals, late: 300n }), view({ proposals, late: 300n, momentum: 301n })],
    [decision("renew"), decision("idle")])
  io.submit = async () => { throw new RevertedCall("finalize_checkpoint", "REVERT", 28, 7) }
  const rounds = await relay(io, {
    refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, until: (d) => d.action === "idle",
  })
  assert.deepEqual(rounds.map((r) => [r.action, r.alerts, r.lostRace]), [
    ["renew", [], "finalize_checkpoint ended with REVERT, abort code 28"], ["idle", [], undefined],
  ])
})

test("proposes, waits out the delay and finalizes", async () => {
  const proposal = { height: 113, hash: HASH, momentum: 310n }
  const { io, events } = scripted(
    [view(), view({ proposals: [proposal], momentum: 311n }), view({ proposals: [proposal], momentum: 340n })],
    [decision("advance"), decision("wait", { checkpoint: 113, wakeAt: "340" }), decision("finalize")],
  )
  const rounds = await relay(io, {
    refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, until: (d) => d.action === "finalize",
  })
  assert.deepEqual(events, ["submit advance_checkpoint 113", "wait 340", "submit finalize_checkpoint 113"])
  assert.deepEqual(rounds.map((r) => [r.action, r.proposals, r.target, r.gasUsed, r.alerts]), [
    ["advance", [], 113, null, []], ["wait", [113], 113, null, []], ["finalize", [113], 113, null, []],
  ])
})

test("reads the vault after each interval of a delay and answers a replaced proposal", async () => {
  // A heavier private branch replaces the relayer's proposal soon after it.
  // The new proposal's delay ends soon after the old one's, so the relayer
  // cannot sleep until the old delay ends before it answers.
  const proposed = { height: 113, hash: HASH, momentum: 310n }
  const replaced = { height: 115, hash: "22".repeat(32), momentum: 312n }
  const { io, events } = scripted(
    [view({ proposals: [proposed], momentum: 311n }), view({ proposals: [proposed] }),
      view({ proposals: [replaced] }), view({ proposals: [replaced], momentum: 320n })],
    [decision("wait", { checkpoint: 113, wakeAt: "340" }), decision("replace", { checkpoint: 116 })],
  )
  io.waitForMomentum = async (at, ms) => {
    events.push(`wait ${at} for ${ms} ms`)
    return false
  }
  const rounds = await relay(io, {
    refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, until: (d) => d.action === "replace",
  })
  assert.deepEqual(events, ["wait 340 for 5000 ms", "wait 340 for 5000 ms", "submit advance_checkpoint 116"])
  assert.deepEqual(rounds.map((r) => [r.action, r.proposals]), [["wait", [113]], ["replace", [115]]])
})

test("reads the node again while a short proposal waits and proposes beside it", async () => {
  // A wait that polls makes the relayer decide again after each interval,
  // or sooner once the delay ends, and it proposes a higher block once its
  // chain allows. Every proposal's flags reach the decision, and the round
  // reports their heights.
  const short = { height: 97, hash: HASH, momentum: 299n }
  const beside = { height: 144, hash: "22".repeat(32), momentum: 301n }
  const { io, events, argsSeen } = scripted(
    [view({ proposals: [short] }), view({ proposals: [short] }), view({ proposals: [short, beside] }),
      view({ proposals: [short, beside], momentum: 329n })],
    [decision("wait", { checkpoint: 97, wakeAt: "329", poll: true }), decision("queue", { checkpoint: 144 }),
      decision("wait", { checkpoint: 97, wakeAt: "329", poll: true }), decision("finalize", { checkpoint: 97 })],
  )
  let reached = false
  io.waitForMomentum = async (at, ms) => {
    events.push(`wait ${at} for ${ms} ms`)
    return reached
  }
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 5_000, timeoutMs: 60_000, until: (d) => {
      reached = d.action === "queue"
      return d.action === "finalize"
    },
  })
  assert.deepEqual(events, ["wait 329 for 5000 ms", "submit advance_checkpoint 144", "wait 329 for 5000 ms",
    "submit finalize_checkpoint 97"])
  assert.deepEqual(rounds.map((r) => [r.action, r.target, r.proposals]), [["wait", 97, [97]], ["queue", 144, [97]],
    ["wait", 97, [97, 144]], ["finalize", 97, [97, 144]]])
  assert.deepEqual(argsSeen[2].slice(argsSeen[2].indexOf("--proposal"), argsSeen[2].indexOf("--refresh")), [
    "--proposal", "97", HASH, "299", "--proposal", "144", "22".repeat(32), "301",
  ])
})

test("answers a proposal that a heavier branch dropped during the wait", async () => {
  // While it waits for the lowest proposal's delay, a higher one changes
  // under it, and the next round starts at once.
  const lowest = { height: 113, hash: HASH, momentum: 300n }
  const higher = { height: 125, hash: "33".repeat(32), momentum: 305n }
  const { io, events } = scripted(
    [view({ proposals: [lowest] }), view({ proposals: [lowest, higher] }), view({ proposals: [lowest, higher] })],
    [decision("wait", { checkpoint: 113, wakeAt: "330" }), decision("replace", { checkpoint: 126 })],
  )
  io.waitForMomentum = async (at, ms) => {
    events.push(`wait ${at} for ${ms} ms`)
    return false
  }
  const rounds = await relay(io, {
    refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, until: (d) => d.action === "replace",
  })
  assert.deepEqual(events, ["wait 330 for 5000 ms", "submit advance_checkpoint 126"])
  assert.deepEqual(rounds.map((r) => [r.action, r.proposals]), [["wait", [113]], ["replace", [113, 125]]])
})

test("answers a best tip that a call on a private branch sets during a wait that does not poll", async () => {
  // Beside the full move nothing else can be proposed, so the wait does not
  // poll. A refund's record on a private branch above the full move keeps the
  // proposal but makes a block the node does not hold the best tip, and the
  // next round starts at once, long before the delay ends.
  const full = { height: 96, hash: HASH, momentum: 300n }
  const forged = { bestHash: "44".repeat(32), bestWork: "00".repeat(31) + "f8" }
  const { io, events, argsSeen } = scripted(
    [view({ checkpoint: 48, proposals: [full] }), view({ checkpoint: 48, proposals: [full] }),
      view({ checkpoint: 48, proposals: [full], ...forged }), view({ checkpoint: 48, proposals: [full], ...forged })],
    [decision("wait", { checkpoint: 96, wakeAt: "330", poll: false }), decision("overtake", { checkpoint: 96 })],
  )
  io.waitForMomentum = async (at, ms) => {
    events.push(`wait ${at} for ${ms} ms`)
    return false
  }
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 5_000, timeoutMs: 60_000, until: (d) => d.action === "overtake",
  })
  assert.deepEqual(events, ["wait 330 for 5000 ms", "wait 330 for 5000 ms", "submit advance_checkpoint 96"])
  assert.deepEqual(rounds.map((r) => [r.action, r.target]), [["wait", 96], ["overtake", 96]])
  assert.equal(argsSeen[1][argsSeen[1].indexOf("--best-hash") + 1], "44".repeat(32))
})

test("sleeps while idle or behind and stops when the node loses the checkpoint", async () => {
  const quiet = scripted([view(), view(), view()], [decision("idle"), decision("behind"), decision("replace")])
  await relay(quiet.io, { refresh: 48, intervalMs: 5_000, timeoutMs: 60_000, until: (d) => d.action === "replace" })
  assert.deepEqual(quiet.events, [
    "sleep 5000", "raised behind: behind", "sleep 5000", "submit advance_checkpoint 113", "cleared behind: behind",
  ])

  const lost = scripted([view()], [decision("disconnected", { reason: "gone" })])
  await assert.rejects(
    relay(lost.io, { refresh: 48, intervalMs: 5_000, timeoutMs: 60_000, until: () => false }), /stopped: gone/)
  assert.deepEqual(lost.events, ["raised disconnected: gone"])
})

test("raises each alert once and clears it when it ends", async () => {
  const lagging = { key: "node-2-lagging", message: "Node 2 is 4 blocks behind node 1" }
  const { io, events } = scripted([view(), view(), view(), view(), view()], [
    decision("behind", { reason: "lighter" }), decision("behind", { reason: "lighter" }),
    decision("idle", { alerts: [lagging] }),
    decision("idle", { alerts: [{ ...lagging, message: "Node 2 is 5 blocks behind node 1" }] }),
    decision("idle", { alerts: [] }),
  ])
  let seen = 0
  const rounds = await relay(io, { refresh: 48, intervalMs: 5, timeoutMs: 60_000, until: () => ++seen === 5 })
  assert.deepEqual(events, [
    "raised behind: lighter", "sleep 5", "sleep 5",
    "raised node-2-lagging: Node 2 is 4 blocks behind node 1", "cleared behind: lighter", "sleep 5", "sleep 5",
    "cleared node-2-lagging: Node 2 is 5 blocks behind node 1",
  ])
  assert.deepEqual(rounds.map((r) => r.alerts), [["behind"], ["behind"], ["node-2-lagging"], ["node-2-lagging"], []])
})

test("raises storage while the vault's quota left is below the alert", async () => {
  const quota = (purchased: number, used: number) => view({ quota: { purchased, used } })
  const { io, events } = scripted([quota(4_096, 0), quota(4_096, 560), quota(20_480, 656), quota(20_480, 656)], [
    decision("advance"), decision("idle"), decision("idle"), decision("idle"),
  ], 1_000)
  let seen = 0
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 5, timeoutMs: 60_000, storageAlert: 8_640, until: () => ++seen === 4,
  })
  assert.deepEqual(events, [
    "submit advance_checkpoint 113", "raised storage: The vault has fewer than 8640 bytes of storage quota left",
    "sleep 5", "cleared storage: The vault has fewer than 8640 bytes of storage quota left", "sleep 5",
  ])
  assert.deepEqual(rounds.map((r) => [r.alerts, r.storageLeft]), [
    [["storage"], 4_096], [["storage"], 3_536], [[], 19_824], [[], 19_824],
  ])
  // Without an alert the rounds still report the quota left; a view without
  // a quota reports none.
  const plain = scripted([quota(4_096, 0), view()], [decision("idle"), decision("idle")])
  let plainSeen = 0
  const plainRounds = await relay(plain.io, { refresh: 48, intervalMs: 5, timeoutMs: 60_000, until: () => ++plainSeen === 2 })
  assert.deepEqual(plainRounds.map((r) => [r.alerts, r.storageLeft]), [[[], 4_096], [[], undefined]])
  assert.ok(!("storageLeft" in plainRounds[1]))
  for (const storageAlert of [0, -1, 1.5]) {
    await assert.rejects(
      relay(scripted([], []).io, { refresh: 48, intervalMs: 5, timeoutMs: 60_000, storageAlert, until: () => true }),
      /storage alert needs a positive number of bytes/,
    )
  }
})

test("sends nothing while Settlement takes no calls and goes on when it does", async () => {
  // A pause that ends by itself at Momentum 340, and then a paused status,
  // which has no end of its own.
  const closed = (reason: string, until?: bigint) => view({ domain: { closed: { reason, ...(until === undefined ? {} : { until }) } } })
  const { io, events } = scripted(
    [closed("a pause", 340n), view({ momentum: 340n }), closed("its status is paused"), view()],
    [decision("replace"), decision("replace"), decision("advance"), decision("advance")], 7,
  )
  let seen = 0
  const rounds = await relay(io, { refresh: 48, intervalMs: 5, timeoutMs: 60_000, until: () => ++seen === 2 })
  assert.deepEqual(events, [
    "raised paused: Settlement takes no calls: a pause", "wait 340",
    "submit advance_checkpoint 113", "cleared paused: Settlement takes no calls: a pause",
    "raised paused: Settlement takes no calls: its status is paused", "sleep 5",
    "submit advance_checkpoint 113", "cleared paused: Settlement takes no calls: its status is paused",
  ])
  assert.deepEqual(rounds.map((r) => [r.gasUsed, r.alerts]), [[null, ["paused"]], [7, []], [null, ["paused"]], [7, []]])
})

test("sends what fits one send while Settlement takes no payload in chunks", async () => {
  const status = view({ domain: { closed: { reason: "its status is paused", short: true } } })
  const [fits, long] = [ONE_SEND_EVIDENCE, ONE_SEND_EVIDENCE + 1].map((bytes) => decision("replace", { evidence: "00".repeat(bytes) }))
  const { io, events } = scripted([status, status, view()], [fits, long, long], 7)
  let sent = 0
  const rounds = await relay(io, { refresh: 48, intervalMs: 5, timeoutMs: 60_000, until: () => ++sent === 2 })
  assert.deepEqual(events, [
    "submit advance_checkpoint 113", "raised paused: Settlement takes only calls that fit one send: its status is paused",
    "sleep 5",
    "submit advance_checkpoint 113", "cleared paused: Settlement takes only calls that fit one send: its status is paused",
  ])
  assert.deepEqual(rounds.map((r) => r.gasUsed), [7, null, 7])
})

test("raises unsettled once an input has waited for a whole delay, and a source's fault", async () => {
  const unsettled = "The domain's inputs have waited for a batch since Momentum 290"
  const waiting = (momentum: bigint) => view({ momentum, domain: { waitingSince: 290n } })
  const { io, events } = scripted(
    [waiting(319n), waiting(320n), view({ executor: "it lags" }), view({ gateway: "it is down" }), view({ domain: {} })],
    [decision("idle"), decision("idle"), decision("idle"), decision("idle"), decision("idle")],
  )
  let seen = 0
  await relay(io, { refresh: 48, intervalMs: 5, timeoutMs: 60_000, until: () => ++seen === 5 })
  assert.deepEqual(events, [
    "sleep 5", `raised unsettled: ${unsettled}`, "sleep 5",
    "raised executor: it lags", `cleared unsettled: ${unsettled}`, "sleep 5",
    "raised gateway: it is down", "cleared executor: it lags", "sleep 5", "cleared gateway: it is down",
  ])
})

test("raises funds and plasma while its account cannot pay for its longest calls", async () => {
  // Twenty calls at 0.1629 ZNN, and twice the plasma of a block of 15 KiB.
  const holds = (znn: bigint, plasma: number) =>
    view({ account: { address: "z1relayer", znn, price: 16_290_000n, plasma, block: 1_078_808 } })
  const { io, events } = scripted(
    [holds(325_799_999n, 2_157_615), holds(325_800_000n, 2_157_615), holds(0n, 2_157_616), holds(325_800_000n, 2_157_616), view()],
    [decision("idle"), decision("idle"), decision("idle"), decision("idle"), decision("idle")],
  )
  let seen = 0
  await relay(io, { refresh: 48, intervalMs: 5, timeoutMs: 60_000, until: () => ++seen === 5 })
  const funds = (znn: string) => `The relayer's account z1relayer holds ${znn} ZNN, and a call over 370 headers costs 0.1629`
  const plasma = "The QSR fused for the relayer's account z1relayer gives 2157615 plasma, and one block of a call over 370 headers " +
    "takes 1078808 at the present price"
  assert.deepEqual(events, [
    `raised funds: ${funds("3.25799999")}`, `raised plasma: ${plasma}`, "sleep 5",
    `cleared funds: ${funds("3.25799999")}`, "sleep 5",
    `raised funds: ${funds("0")}`, `cleared plasma: ${plasma}`, "sleep 5",
    `cleared funds: ${funds("0")}`, "sleep 5",
  ])
})

test("keeps running through failed rounds and a lost checkpoint when asked", async () => {
  const { io, events } = scripted([null, view(), view(), view()], [
    decision("disconnected", { reason: "gone" }), decision("idle"), decision("advance"),
  ], 1_000)
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 5, timeoutMs: 60_000, keepRunning: true, until: (d) => d.action === "advance",
  })
  assert.deepEqual(events, [
    "raised round-failed: The read failed", "sleep 5",
    "raised disconnected: gone", "cleared round-failed: The read failed", "sleep 5",
    "cleared disconnected: gone", "sleep 5", "submit advance_checkpoint 113",
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.gasUsed]), [["disconnected", null], ["idle", null], ["advance", 1_000]])
  // A failure while an alert is active keeps it active.
  const again = scripted([view(), null, view()], [decision("behind", { reason: "lighter" }), decision("finalize")], 7)
  await relay(again.io, {
    refresh: 48, intervalMs: 5, timeoutMs: 60_000, keepRunning: true, until: (d) => d.action === "finalize",
  })
  assert.deepEqual(again.events, [
    "raised behind: lighter", "sleep 5", "raised round-failed: The read failed", "sleep 5",
    "submit finalize_checkpoint 113", "cleared behind: lighter", "cleared round-failed: The read failed",
  ])
})

test("stops between rounds once told to", async () => {
  let stop = false
  const { io, events } = scripted([view(), view()], [decision("idle"), decision("idle")])
  io.sleep = async (ms) => {
    events.push(`sleep ${ms}`)
    stop = true
  }
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 5, timeoutMs: 60_000, keepRunning: true, until: () => false, stopped: () => stop,
  })
  assert.deepEqual(events, ["sleep 5"])
  assert.equal(rounds.length, 1)
})

test("withholds calls while the budget's window has used its limit", async () => {
  let clock = 0
  const budget: GasBudget = { limit: 10, windowMs: 500, spent: [{ at: -2_000, gas: 50 }] }
  const { io, events } = scripted(
    [view(), view(), view(), view(), view()],
    [decision("advance"), decision("finalize"), decision("advance"), decision("advance"), decision("finalize")], 6)
  io.sleep = async (ms) => {
    clock += ms
    events.push(`sleep ${ms}`)
  }
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 600, timeoutMs: 60_000, budget, now: () => clock,
    until: (d) => d.action === "finalize" && clock > 0,
  })
  assert.deepEqual(events, [
    "submit advance_checkpoint 113", "submit finalize_checkpoint 113",
    "raised budget: The relayer's calls used 12 gas in the budget's window; its limit is 10", "sleep 600",
    "submit advance_checkpoint 113",
    "cleared budget: The relayer's calls used 12 gas in the budget's window; its limit is 10",
    "submit finalize_checkpoint 113",
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.gasUsed, r.alerts]), [
    ["advance", 6, []], ["finalize", 6, []], ["advance", null, ["budget"]], ["advance", 6, []], ["finalize", 6, []],
  ])
  assert.deepEqual(budget.spent, [{ at: 600, gas: 6 }, { at: 600, gas: 6 }])
  assert.equal(spentGas(budget, 600), 12)
  assert.equal(spentGas(budget, 1_600), 0)
  // A clock that somebody has set back does not keep a call for longer than the window.
  const later: GasBudget = { limit: 10, windowMs: 500, spent: [{ at: 100, gas: 1 }, { at: 700, gas: 2 }, { at: 9_000, gas: 4 }] }
  forgetSpent(later, 800)
  assert.deepEqual(later.spent, [{ at: 700, gas: 2 }, { at: 800, gas: 4 }])
  forgetSpent(later, 1_300)
  assert.deepEqual(later.spent, [])
})

test("answers a proposal that the node's chain does not hold while the budget is spent", async () => {
  // Withholding the answer would let the proposal be finalized once its delay
  // passes, so a spent budget withholds every other call but not this one.
  const budget: GasBudget = { limit: 10, windowMs: 500, spent: [{ at: 0, gas: 12 }] }
  const proposal = { height: 113, hash: "22".repeat(32), momentum: 290n }
  const { io, events } = scripted(
    [view(), view({ proposals: [proposal] }), view({ proposals: [proposal] })],
    [decision("advance"), decision("finalize"), decision("replace", { checkpoint: 116 })], 6)
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, budget, now: () => 0, until: (d) => d.action === "replace",
  })
  assert.deepEqual(events, [
    "raised budget: The relayer's calls used 12 gas in the budget's window; its limit is 10", "sleep 100",
    "sleep 100", "submit advance_checkpoint 116",
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.gasUsed, r.alerts]), [
    ["advance", null, ["budget"]], ["finalize", null, ["budget"]], ["replace", 6, ["budget"]],
  ])
  assert.deepEqual(budget.spent, [{ at: 0, gas: 12 }, { at: 0, gas: 6 }])
})

test("withholds a proposal beside others while the budget is spent", async () => {
  // The short proposal still moves the checkpoint, so a block beside it is
  // not an answer that a spent budget lets through.
  const budget: GasBudget = { limit: 10, windowMs: 500, spent: [{ at: 0, gas: 12 }] }
  const proposal = { height: 97, hash: HASH, momentum: 299n }
  const { io, events } = scripted(
    [view({ proposals: [proposal] }), view({ proposals: [{ height: 113, hash: "22".repeat(32), momentum: 299n }] })],
    [decision("queue", { checkpoint: 144 }), decision("replace", { checkpoint: 116 })], 6)
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, budget, now: () => 0, until: (d) => d.action === "replace",
  })
  assert.deepEqual(events, [
    "raised budget: The relayer's calls used 12 gas in the budget's window; its limit is 10", "sleep 100",
    "submit advance_checkpoint 116",
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.gasUsed]), [["queue", null], ["replace", 6]])
})

test("moves the checkpoint while the budget is spent once the node's tip lies far above it", async () => {
  // A private branch that forks below a full move and reaches the payload's
  // edge first would take the checkpoint, so from EDGE blocks above it a spent
  // budget withholds nothing, the proposal beside another one included.
  const budget: GasBudget = { limit: 10, windowMs: 500, spent: [{ at: 0, gas: 12 }] }
  const chosen = (tip: number) => ({ nodes: [
    { node: 1, status: "failed" as const, tip: 96 + EDGE + 9, chosen: false },
    { node: 2, status: "connected" as const, tip, chosen: true },
  ] })
  const proposal = { height: 97, hash: HASH, momentum: 299n }
  const { io, events } = scripted(
    [view(), view(), view({ proposals: [proposal] }), view({ proposals: [proposal] })],
    [decision("advance", { checkpoint: 144, ...chosen(96 + EDGE - 1) }), decision("advance", { checkpoint: 144 }),
      decision("queue", { checkpoint: 144, ...chosen(96 + EDGE) }),
      decision("finalize", { checkpoint: 97, ...chosen(96 + EDGE + 1) })], 6)
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, budget, now: () => 0, until: (d) => d.action === "finalize",
  })
  assert.deepEqual(events, [
    "raised budget: The relayer's calls used 12 gas in the budget's window; its limit is 10", "sleep 100",
    "sleep 100", "submit advance_checkpoint 144", "submit finalize_checkpoint 97",
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.gasUsed, r.alerts]), [
    ["advance", null, ["budget"]], ["advance", null, ["budget"]], ["queue", 6, ["budget"]],
    ["finalize", 6, ["budget"]],
  ])
  assert.deepEqual(budget.spent, [{ at: 0, gas: 12 }, { at: 0, gas: 6 }, { at: 0, gas: 6 }])
})

test("overtakes a best tip that the node's chain does not hold while the budget is spent", async () => {
  // A chain that someone else presented, such as a refund's record on a
  // private branch, could deliver that refund once the delivery delay passes,
  // so a spent budget does not withhold the heavier chain either.
  const budget: GasBudget = { limit: 10, windowMs: 500, spent: [{ at: 0, gas: 12 }] }
  const { io, events } = scripted(
    [view(), view({ bestHash: "22".repeat(32) })],
    [decision("advance"), decision("overtake", { checkpoint: 107 })], 6)
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, budget, now: () => 0, until: (d) => d.action === "overtake",
  })
  assert.deepEqual(events, [
    "raised budget: The relayer's calls used 12 gas in the budget's window; its limit is 10", "sleep 100",
    "submit advance_checkpoint 107",
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.target, r.gasUsed, r.alerts]), [
    ["advance", 113, null, ["budget"]], ["overtake", 107, 6, ["budget"]],
  ])
  assert.deepEqual(budget.spent, [{ at: 0, gas: 12 }, { at: 0, gas: 6 }])
})

test("overtakes with the finalization of its own proposal while the budget is spent", async () => {
  // While the relayer's own proposal waited, no advance could present a
  // chain that holds it without a block the vault takes, so its finalization
  // is the only call that presents the heavier chain against a best tip that
  // the node's chain does not hold.
  const budget: GasBudget = { limit: 10, windowMs: 500, spent: [{ at: 0, gas: 12 }] }
  const proposal = { height: 113, hash: "22".repeat(32), momentum: 310n }
  const { io, events } = scripted(
    [view({ proposals: [proposal] }), view({ proposals: [proposal], bestHash: "33".repeat(32), momentum: 340n })],
    [decision("finalize"), decision("overtake", { method: "finalize_checkpoint" })], 6)
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, budget, now: () => 0, until: (d) => d.action === "overtake",
  })
  assert.deepEqual(events, [
    "raised budget: The relayer's calls used 12 gas in the budget's window; its limit is 10", "sleep 100",
    "submit finalize_checkpoint 113",
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.target, r.gasUsed, r.alerts]), [
    ["finalize", 113, null, ["budget"]], ["overtake", 113, 6, ["budget"]],
  ])
  assert.deepEqual(budget.spent, [{ at: 0, gas: 12 }, { at: 0, gas: 6 }])
})

test("reads the vault again after a reverted call and goes on when another call changed it", async () => {
  // Another relayer finalized the same proposal first, so this one's
  // finalization reverted. The next round starts at once, with no alert.
  const proposal = { height: 113, hash: "22".repeat(32), momentum: 310n }
  const budget: GasBudget = { limit: 100, windowMs: 500, spent: [] }
  const { io, events } = scripted(
    [view({ proposals: [proposal] }), view({ checkpoint: 113, momentum: 341n }), view({ checkpoint: 113, momentum: 342n })],
    [decision("finalize"), decision("idle")])
  io.submit = async (d) => {
    events.push(`submit ${d.method} ${d.checkpoint}`)
    throw new RevertedCall("finalize_checkpoint", "REVERT", 29, 7)
  }
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, budget, now: () => 0, until: (d) => d.action === "idle",
  })
  assert.deepEqual(events, ["submit finalize_checkpoint 113"])
  assert.deepEqual(rounds.map((r) => [r.action, r.gasUsed, r.alerts, r.lostRace]), [
    ["finalize", 7, [], "finalize_checkpoint ended with REVERT, abort code 29"], ["idle", null, [], undefined],
  ])
  assert.deepEqual(budget.spent, [{ at: 0, gas: 7 }])
})

test("fails the round on a reverted call that the vault's state does not explain", async () => {
  const budget: GasBudget = { limit: 100, windowMs: 500, spent: [] }
  const revert = () => scripted([view(), view(), view(), view()], [decision("advance"), decision("idle")])
  const throwing = (io: RelayerIO) => {
    io.submit = async () => { throw new RevertedCall("advance_checkpoint", "REVERT", 2, 5) }
  }
  const stopping = revert()
  throwing(stopping.io)
  await assert.rejects(relay(stopping.io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, budget, now: () => 0, until: () => true,
  }), /advance_checkpoint ended with REVERT, abort code 2/)
  assert.deepEqual(budget.spent, [{ at: 0, gas: 5 }])
  const running = revert()
  throwing(running.io)
  const rounds = await relay(running.io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, now: () => 0, keepRunning: true, until: (d) => d.action === "idle",
  })
  assert.deepEqual(running.events, [
    "raised round-failed: advance_checkpoint ended with REVERT, abort code 2", "sleep 100",
    "cleared round-failed: advance_checkpoint ended with REVERT, abort code 2",
  ])
  assert.deepEqual(rounds.map((r) => r.action), ["idle"])
})

test("presents the chain alone when the vault's storage quota is used up", async () => {
  // The overtake would propose a block, which writes new leaves, so a vault
  // with no quota left refuses it. Presenting the same chain writes none, so
  // the relayer sends that at once, and the round does not count as the
  // decided call.
  const budget: GasBudget = { limit: 100, windowMs: 500, spent: [] }
  const { io, events } = scripted([view({ bestHash: "33".repeat(32) }), view()],
    [decision("overtake", { presents: true }), decision("idle")])
  io.submit = async (d) => {
    events.push(`submit ${d.method} ${d.checkpoint} ${d.evidence}`)
    if (d.method === "advance_checkpoint") throw new RevertedCall(d.method, QUOTA_EXCEEDED, 0, 6)
    return 4
  }
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, budget, now: () => 0, until: () => true,
  })
  const quota = "The vault refused advance_checkpoint for want of storage quota"
  assert.deepEqual(events, [
    "submit advance_checkpoint 113 00", `submit ${PRESENT_CHAIN} 113 00`, `raised quota: ${quota}`, `cleared quota: ${quota}`,
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.gasUsed, r.presentedOnly]), [
    ["overtake", 4, true], ["idle", null, undefined],
  ])
  assert.deepEqual(budget.spent, [{ at: 0, gas: 6 }, { at: 0, gas: 4 }])
})

test("fails the round when presenting the chain alone reverts too", async () => {
  // The vault already holds the chain and nothing else changed it, so
  // there is nothing to present.
  const budget: GasBudget = { limit: 100, windowMs: 500, spent: [] }
  const { io } = scripted([view(), view()], [decision("advance", { presents: true })])
  io.submit = async (d) => {
    throw new RevertedCall(d.method ?? "", d.method === PRESENT_CHAIN ? "REVERT" : QUOTA_EXCEEDED, 33, 3)
  }
  await assert.rejects(relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, budget, now: () => 0, until: () => true,
  }), /present_chain ended with REVERT, abort code 33/)
  assert.deepEqual(budget.spent, [{ at: 0, gas: 3 }, { at: 0, gas: 3 }])
})

test("goes on at once when another call presented the chain first", async () => {
  // Another relayer's call made the chain the best tip between the reads,
  // so this one's presentation reverts as a lost race, with no alert.
  const other = "44".repeat(32)
  const { io, events } = scripted(
    [view(), view({ bestHash: other }), view({ bestHash: other })],
    [decision("overtake", { presents: true }), decision("idle")])
  io.submit = async (d) => {
    events.push(`submit ${d.method}`)
    throw new RevertedCall(d.method ?? "", d.method === PRESENT_CHAIN ? "REVERT" : QUOTA_EXCEEDED, 33, 2)
  }
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, now: () => 0, until: (d) => d.action === "idle",
  })
  const quota = "The vault refused advance_checkpoint for want of storage quota"
  assert.deepEqual(events, [
    "submit advance_checkpoint", `submit ${PRESENT_CHAIN}`, `raised quota: ${quota}`, `cleared quota: ${quota}`,
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.gasUsed, r.alerts, r.presentedOnly, r.lostRace]), [
    ["overtake", 2, ["quota"], true, "present_chain ended with REVERT, abort code 33"],
    ["idle", null, [], undefined, undefined],
  ])
})

test("presents an answer alone and holds back calls that need more quota than is left", async () => {
  // With a proposal waiting, an advance proposes beside it, which needs
  // PROPOSAL_QUOTA bytes. An answer that presents a heavier chain then goes
  // alone at once, and another advance waits, with an alert. With no
  // proposal waiting the vault's reserve holds the first proposal's leaves,
  // so an advance needs none. A finalization from checkpoint 96 to 113 that
  // passes the last proposal writes block 113's hash, the first time with
  // the checkpoint's other leaves, and the reserve replaces the proposal's.
  const proposal = { height: 100, hash: "22".repeat(32), momentum: 290n }
  const left = (bytes: number) => ({ purchased: 1_000, used: 1_000 - bytes })
  const short = left(PROPOSAL_QUOTA - 1)
  const first = CHECKPOINT_HASH_QUOTA + FIRST_CHECKPOINT_QUOTA
  const { io, events } = scripted([
    view({ bestHash: "33".repeat(32), proposals: [proposal], quota: short }),
    view({ proposals: [proposal], quota: short }),
    view({ quota: left(0) }),
    view({ checkpointHash: null, proposals: [proposal], quota: left(first - 1) }),
    view({ proposals: [proposal], quota: left(CHECKPOINT_HASH_QUOTA - 1) }),
    view({ proposals: [proposal], quota: left(CHECKPOINT_HASH_QUOTA) }),
    view(),
  ], [
    decision("overtake", { presents: true }), decision("queue"), decision("advance"), decision("finalize"),
    decision("finalize"), decision("finalize"), decision("idle"),
  ], 4)
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, now: () => 0, until: (d) => d.action === "idle",
  })
  const advance = `The vault has ${PROPOSAL_QUOTA - 1} bytes of storage quota left, and its advance_checkpoint needs ${PROPOSAL_QUOTA}`
  const firstNeed = `The vault has ${first - 1} bytes of storage quota left, and its finalize_checkpoint needs ${first}`
  const later = `The vault has ${CHECKPOINT_HASH_QUOTA - 1} bytes of storage quota left, and its finalize_checkpoint needs ` +
    String(CHECKPOINT_HASH_QUOTA)
  assert.deepEqual(events, [
    `submit ${PRESENT_CHAIN} 113`, `raised quota: ${advance}`, "sleep 100",
    "submit advance_checkpoint 113", `cleared quota: ${advance}`,
    `raised quota: ${firstNeed}`, "sleep 100", "sleep 100",
    "submit finalize_checkpoint 113", `cleared quota: ${later}`,
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.gasUsed, r.presentedOnly ?? false, r.alerts]), [
    ["overtake", 4, true, ["quota"]], ["queue", null, false, ["quota"]], ["advance", 4, false, []],
    ["finalize", null, false, ["quota"]], ["finalize", null, false, ["quota"]], ["finalize", 4, false, []],
    ["idle", null, false, []],
  ])
})

test("presents a finalization's heavier chain alone while too little quota is left", async () => {
  // An answer by finalization, and a finalization over a tip newer than the
  // vault's, present a heavier chain, so with no quota left they go alone
  // and the best tip follows the node. Evidence that stops at the proposal,
  // as beyond the edge, presents none, so that call waits.
  const proposal = { height: 100, hash: "22".repeat(32), momentum: 200n }
  const none = { purchased: 1_000, used: 1_000 }
  const { io, events } = scripted(
    [view({ proposals: [proposal], quota: none }), view({ proposals: [proposal], quota: none }),
      view({ proposals: [proposal], quota: none }), view({ proposals: [proposal], quota: none }), view()],
    [decision("overtake", { method: "finalize_checkpoint", presents: true }),
      decision("replace", { method: "finalize_checkpoint", presents: true }),
      decision("finalize", { presents: true }), decision("overtake", { method: "finalize_checkpoint" }),
      decision("idle")], 4)
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, now: () => 0, until: (d) => d.action === "idle",
  })
  assert.deepEqual(events.filter((event) => event.startsWith("submit") || event === "sleep 100"), [
    `submit ${PRESENT_CHAIN} 113`, `submit ${PRESENT_CHAIN} 113`, `submit ${PRESENT_CHAIN} 113`, "sleep 100",
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.presentedOnly ?? false]), [
    ["overtake", true], ["replace", true], ["finalize", true], ["overtake", false], ["idle", false],
  ])
})

test("counts the quota that a finalization frees", async () => {
  // Passing two proposals frees one proposal's leaves more than the new
  // checkpoint's hash and the reserve take, so the call needs no quota.
  const proposals = [{ height: 100, hash: "22".repeat(32), momentum: 200n },
    { height: 113, hash: "33".repeat(32), momentum: 210n }]
  const { io, events } = scripted([view({ proposals, quota: { purchased: 1_000, used: 1_000 } }), view()],
    [decision("finalize"), decision("idle")], 4)
  await relay(io, { refresh: 48, intervalMs: 100, timeoutMs: 60_000, now: () => 0, until: (d) => d.action === "idle" })
  assert.deepEqual(events, ["submit finalize_checkpoint 113"])
})

test("does not send a refused call again until the vault or its evidence changes", async () => {
  // The advance reverts with the vault unchanged, which fails the round. The
  // same call over the same vault would fail again, so the loop holds it,
  // with the failure's alert still raised, until the node's chain gives new
  // evidence or the operator buys quota.
  const quota = { purchased: 1_000, used: 0 }
  const { io, events } = scripted(
    [view({ quota }), view({ quota }), view({ quota }), view({ quota: { purchased: 2_000, used: 0 } }), view({ quota }),
      view({ quota }), view()],
    [decision("advance"), decision("advance"), decision("advance"), decision("advance", { evidence: "01" }),
      decision("idle")])
  let calls = 0
  io.submit = async (d) => {
    events.push(`submit ${d.method} ${d.evidence}`)
    calls += 1
    if (calls === 1) throw new RevertedCall("advance_checkpoint", "REVERT", 2, 5)
    return 6
  }
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, now: () => 0, keepRunning: true, until: (d) => d.action === "idle",
  })
  const failed = "advance_checkpoint ended with REVERT, abort code 2"
  assert.deepEqual(events, [
    "submit advance_checkpoint 00", `raised round-failed: ${failed}`, "sleep 100",
    "sleep 100",
    "submit advance_checkpoint 00", `cleared round-failed: ${failed}`,
    "submit advance_checkpoint 01",
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.gasUsed, r.alerts]), [
    ["advance", null, ["round-failed"]], ["advance", 6, []], ["advance", 6, []], ["idle", null, []],
  ])
})

test("tries a refused call again only after real quota or an hour of Momentums", async () => {
  // The refused finalization keeps its quota alert while it waits. Quota
  // left that grows by less than RETRY_QUOTA does not try it again; growth
  // by RETRY_QUOTA does, and so do RETRY_MOMENTUMS.
  const proposal = { height: 113, hash: HASH, momentum: 200n }
  const at = (left: number, momentum = 300n) =>
    view({ proposals: [proposal], quota: { purchased: left, used: 0 }, momentum })
  const later = 300n + RETRY_MOMENTUMS
  const { io, events } = scripted(
    [at(1_000), at(1_000), at(1_000 + RETRY_QUOTA - 1), at(1_000 + RETRY_QUOTA), at(1_000 + RETRY_QUOTA),
      at(1_000 + RETRY_QUOTA, later), at(1_000 + RETRY_QUOTA, later), view()],
    [decision("finalize"), decision("finalize"), decision("finalize"), decision("finalize"), decision("idle")])
  io.submit = async (d) => {
    events.push(`submit ${d.method}`)
    throw new RevertedCall(d.method ?? "", QUOTA_EXCEEDED, 0, 3)
  }
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, now: () => 0, keepRunning: true, until: (d) => d.action === "idle",
  })
  const submits = events.flatMap((event, index) => event.startsWith("submit") ? [index] : [])
  assert.equal(submits.length, 3)
  const cleared = events.findIndex((event) => event.startsWith("cleared"))
  assert.ok(cleared > submits[2], "an alert cleared while the call waited")
  assert.deepEqual(rounds.map((r) => [r.action, r.gasUsed, r.alerts]), [
    ["finalize", null, ["round-failed", "quota"]], ["idle", null, []],
  ])
})

test("holds an advance whose presentation failed for want of quota", async () => {
  // The advance and its presentation both fail with the vault unchanged, so
  // the next round sends neither again over the same evidence.
  const quota = { purchased: 1_000, used: 0 }
  const { io, events } = scripted([view({ quota }), view({ quota }), view({ quota }), view()],
    [decision("advance", { presents: true }), decision("advance", { presents: true }), decision("idle")])
  io.submit = async (d) => {
    events.push(`submit ${d.method}`)
    throw new RevertedCall(d.method ?? "", d.method === PRESENT_CHAIN ? "REVERT" : QUOTA_EXCEEDED, 33, 3)
  }
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, now: () => 0, keepRunning: true, until: (d) => d.action === "idle",
  })
  assert.deepEqual(events.filter((event) => event.startsWith("submit")), ["submit advance_checkpoint", `submit ${PRESENT_CHAIN}`])
  assert.deepEqual(rounds.map((r) => [r.action, r.gasUsed]), [["advance", null], ["idle", null]])
})

test("raises the alerts that a failed round found", async () => {
  // The finalization fails for want of quota with the vault unchanged.
  // Presenting its chain would not help, so the round fails, and its quota
  // alert goes out with the failure.
  const { io, events } = scripted([view({ proposals: [{ height: 113, hash: HASH, momentum: 260n }] }), view({
    proposals: [{ height: 113, hash: HASH, momentum: 260n }],
  })], [decision("finalize")])
  io.submit = async (d) => {
    events.push(`submit ${d.method}`)
    throw new RevertedCall(d.method ?? "", QUOTA_EXCEEDED, 0, 3)
  }
  io.sleep = async () => { throw new Error("stop") }
  await assert.rejects(relay(io, {
    refresh: 48, intervalMs: 100, timeoutMs: 60_000, now: () => 0, keepRunning: true, until: () => true,
  }), /stop/)
  assert.deepEqual(events, [
    "submit finalize_checkpoint", "raised quota: The vault refused finalize_checkpoint for want of storage quota",
    `raised round-failed: finalize_checkpoint ended with ${QUOTA_EXCEEDED}, abort code 0`,
  ])
})

test("leaves a call that can wait to the others while it stands by", async () => {
  // A new block moves the call's target but not the time at which it is due.
  // The others miss that call and make the next one.
  const proposals = [{ height: 114, hash: HASH, momentum: 314n }]
  const next = view({ checkpoint: 114, momentum: 350n })
  const { io, events } = scripted(
    [view(), view({ momentum: 311n }), view({ momentum: 312n }), view({ proposals, momentum: 317n }),
      view({ proposals, momentum: 344n }), next],
    [decision("advance"), decision("advance", { checkpoint: 114 }), decision("advance", { checkpoint: 114 }),
      decision("wait", { checkpoint: 114, wakeAt: "344" }), decision("finalize", { checkpoint: 114 }), decision("idle")],
  )
  const rounds = await relay(io, {
    refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, standby: 12, until: (d) => d.action === "idle",
  })
  const alert = "stepped-in: No other relayer has made a call that was due for 12 Momentums"
  assert.deepEqual(events, [
    "wait 312", "wait 312", "submit advance_checkpoint 114", `raised ${alert}`, "wait 344", "wait 356", `cleared ${alert}`,
  ])
  assert.deepEqual(rounds.map((r) => [r.action, r.alerts.length]), [
    ["advance", 0], ["advance", 0], ["advance", 1], ["wait", 1], ["finalize", 1], ["idle", 0],
  ])
})

test("leaves the others as long for another call that the same state asks for", async () => {
  const proposals = [{ height: 113, hash: HASH, momentum: 300n }]
  const { io, events } = scripted(
    [view({ proposals, momentum: 325n }), view({ proposals, momentum: 330n }), view({ proposals, momentum: 342n })],
    [decision("queue", { checkpoint: 130 }), decision("finalize"), decision("finalize")])
  await relay(io, { refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, standby: 12, until: (d) => d.action === "finalize" })
  assert.deepEqual(events.slice(0, 3), ["wait 337", "wait 342", "submit finalize_checkpoint 113"])
})

test("takes a race that it lost while it steps in for another's call", async () => {
  const { io, events } = scripted(
    [view(), view({ momentum: 312n }), view({ checkpoint: 97 }), view({ checkpoint: 97 })],
    [decision("advance"), decision("advance"), decision("idle")])
  io.submit = async () => { throw new RevertedCall("advance_checkpoint", "REVERT", 28, 7) }
  await relay(io, { refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, standby: 12, until: (d) => d.action === "idle" })
  assert.deepEqual(events.map((event) => event.split(":")[0]), ["wait 312", "raised stepped-in", "cleared stepped-in"])
})

test("tries a call that the vault refused as before while it stands by", async () => {
  // The state stays the same, so the call stays due and the failure raised.
  const { io, events } = scripted(
    [view(), view({ momentum: 312n }), view({ momentum: 313n }), view({ momentum: 314n }), view({ momentum: 315n })],
    [decision("advance"), decision("advance"), decision("advance"), decision("advance")])
  io.submit = async () => { throw new RevertedCall("advance_checkpoint", "REVERT", 28, 7) }
  let rounds = 0
  await relay(io, {
    refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, standby: 12, keepRunning: true, until: () => false, stopped: () => ++rounds > 4,
  })
  assert.deepEqual(events.map((event) => event.split(":")[0]), [
    "wait 312", "raised stepped-in", "raised round-failed", "sleep 5000", "sleep 5000", "sleep 5000",
  ])
})

test("answers at once while it stands by, and moves a checkpoint that lies far behind", async () => {
  const nodes = [{ node: 1, status: "connected" as const, tip: 96 + EDGE, chosen: true }]
  for (const call of [decision("overtake"), decision("replace"), decision("advance", { nodes })]) {
    const { io, events } = scripted([view()], [call])
    await relay(io, { refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, standby: 15, until: () => true })
    assert.deepEqual(events, ["submit advance_checkpoint 113"])
  }
  for (const standby of [0, 1.5, 16]) {
    const options = { refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, standby, until: () => true }
    await assert.rejects(relay(scripted([], []).io, options), /A standby waits/)
  }
})

test("refuses malformed decisions, a bad refresh or budget and an overrun", async () => {
  const malformed = scripted([view()], [decision("advance", { evidence: null })])
  await assert.rejects(
    relay(malformed.io, { refresh: 48, intervalMs: 1, timeoutMs: 1_000, until: () => true }), /Malformed advance/)
  await assert.rejects(
    relay(scripted([], []).io, { refresh: 49, intervalMs: 1, timeoutMs: 1_000, until: () => true }), /1 to 48/)
  await assert.rejects(relay(scripted([], []).io, {
    refresh: 48, intervalMs: 1, timeoutMs: 1_000, until: () => true, budget: { limit: 0, windowMs: 1, spent: [] },
  }), /positive limit/)
  const silent = scripted([view()], [decision("advance")])
  await assert.rejects(relay(silent.io, {
    refresh: 48, intervalMs: 1, timeoutMs: 1_000, until: () => true, budget: { limit: 10, windowMs: 1, spent: [] },
  }), /did not report its gas/)
  let clock = 0
  const slow = scripted([view(), view()], [decision("idle"), decision("idle")])
  slow.io.sleep = async (ms) => { clock += ms }
  await assert.rejects(relay(slow.io, {
    refresh: 48, intervalMs: 600, timeoutMs: 1_000, until: () => false, now: () => clock,
  }), /timed out after 2 rounds/)
})
