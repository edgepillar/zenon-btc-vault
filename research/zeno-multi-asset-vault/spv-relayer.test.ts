import assert from "node:assert/strict"
import { test } from "node:test"
import {
  decisionArgs, relay, RevertedCall, spentGas, type Decision, type GasBudget, type RelayerIO, type VaultView,
} from "./spv-relayer.js"

const HASH = "11".repeat(32)
const WORK = "00".repeat(31) + "f2"

function view(overrides: Partial<VaultView> = {}): VaultView {
  return {
    checkpoint: 96, checkpointHash: HASH, bestHash: HASH, bestWork: WORK, pending: null, momentum: 300n, ...overrides,
  }
}

function decision(action: Decision["action"], overrides: Partial<Decision> = {}): Decision {
  const call = action === "advance" || action === "replace" || action === "queue" || action === "overtake" ||
    action === "finalize"
  return {
    action, method: call ? (action === "finalize" ? "finalize_checkpoint" : "advance_checkpoint") : null,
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
    "--refresh", "48",
  ])
  const pending = { height: 113, hash: HASH, momentum: 272n }
  assert.deepEqual(decisionArgs(view({ checkpointHash: null, bestHash: null, bestWork: null, pending }), 1), [
    "--checkpoint", "96", "--momentum", "300", "--pending-height", "113", "--pending-hash", HASH,
    "--pending-momentum", "272", "--refresh", "1",
  ])
  assert.throws(() => decisionArgs(view({ bestWork: null }), 48), /both its hash and its work/)
})

test("proposes, waits out the delay and finalizes", async () => {
  const pending = { height: 113, hash: HASH, momentum: 310n }
  const { io, events } = scripted(
    [view(), view({ pending, momentum: 311n }), view({ pending, momentum: 340n })],
    [decision("advance"), decision("wait", { checkpoint: 113, wakeAt: "340" }), decision("finalize")],
  )
  const rounds = await relay(io, {
    refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, until: (d) => d.action === "finalize",
  })
  assert.deepEqual(events, ["submit advance_checkpoint 113", "wait 340", "submit finalize_checkpoint 113"])
  assert.deepEqual(rounds.map((r) => [r.action, r.pending, r.target, r.gasUsed, r.alerts]), [
    ["advance", null, 113, null, []], ["wait", 113, 113, null, []], ["finalize", 113, 113, null, []],
  ])
})

test("reads the vault after each interval of a delay and answers a replaced proposal", async () => {
  // A heavier private branch replaces the relayer's proposal soon after it.
  // The new proposal's delay ends soon after the old one's, so the relayer
  // cannot sleep until the old delay ends before it answers.
  const proposed = { height: 113, hash: HASH, momentum: 310n }
  const replaced = { height: 115, hash: "22".repeat(32), momentum: 312n }
  const { io, events } = scripted(
    [view({ pending: proposed, momentum: 311n }), view({ pending: proposed }), view({ pending: replaced }),
      view({ pending: replaced, momentum: 320n })],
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
  assert.deepEqual(rounds.map((r) => [r.action, r.pending]), [["wait", 113], ["replace", 115]])
})

test("reads the node again while a short proposal waits and queues behind it", async () => {
  // A wait with no wake-up makes the relayer decide again after each
  // interval instead of sleeping until the delay ends, and it queues a
  // higher block once its chain allows. The queued proposal's flags reach
  // the decision, and the round reports its height.
  const pending = { height: 97, hash: HASH, momentum: 299n }
  const queued = { height: 144, hash: "22".repeat(32), momentum: 301n }
  const { io, events, argsSeen } = scripted(
    [view({ pending }), view({ pending }), view({ pending, queued })],
    [decision("wait", { checkpoint: 97 }), decision("queue", { checkpoint: 144 }), decision("wait", { checkpoint: 97 })],
  )
  const rounds = await relay(io, {
    refresh: 48, intervalMs: 5_000, timeoutMs: 60_000, until: (d, v) => d.action === "wait" && v.queued != null,
  })
  assert.deepEqual(events, ["sleep 5000", "submit advance_checkpoint 144"])
  assert.deepEqual(rounds.map((r) => [r.action, r.target, r.queued]), [["wait", 97, undefined], ["queue", 144, undefined],
    ["wait", 97, 144]])
  assert.deepEqual(argsSeen[2].slice(argsSeen[2].indexOf("--queued-height"), argsSeen[2].indexOf("--refresh")), [
    "--queued-height", "144", "--queued-hash", "22".repeat(32), "--queued-momentum", "301",
  ])
})

test("answers a queued proposal that a heavier branch replaced during the wait", async () => {
  // While it waits for the pending proposal's delay, the queued one changes
  // under it, and the next round starts at once.
  const pending = { height: 113, hash: HASH, momentum: 300n }
  const queued = { height: 115, hash: "33".repeat(32), momentum: 305n }
  const { io, events } = scripted(
    [view({ pending }), view({ pending, queued }), view({ pending, queued })],
    [decision("wait", { checkpoint: 113, wakeAt: "330" }), decision("replace", { checkpoint: 116 })],
  )
  io.waitForMomentum = async (at, ms) => {
    events.push(`wait ${at} for ${ms} ms`)
    return false
  }
  const rounds = await relay(io, {
    refresh: 1, intervalMs: 5_000, timeoutMs: 60_000, until: (d) => d.action === "replace",
  })
  assert.deepEqual(events, ["wait 330 for 5000 ms", "submit advance_checkpoint 116"])
  assert.deepEqual(rounds.map((r) => [r.action, r.queued]), [["wait", undefined], ["replace", 115]])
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
})

test("answers a proposal that the node's chain does not hold while the budget is spent", async () => {
  // Withholding the answer would let the proposal be finalized once its delay
  // passes, so a spent budget withholds every other call but not this one.
  const budget: GasBudget = { limit: 10, windowMs: 500, spent: [{ at: 0, gas: 12 }] }
  const pending = { height: 113, hash: "22".repeat(32), momentum: 290n }
  const { io, events } = scripted(
    [view(), view({ pending }), view({ pending })],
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

test("withholds a queue while the budget is spent", async () => {
  // The short proposal still moves the checkpoint, so a queued block is
  // not an answer that a spent budget lets through.
  const budget: GasBudget = { limit: 10, windowMs: 500, spent: [{ at: 0, gas: 12 }] }
  const pending = { height: 97, hash: HASH, momentum: 299n }
  const { io, events } = scripted(
    [view({ pending }), view({ pending: { height: 113, hash: "22".repeat(32), momentum: 299n } })],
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
  // chain that holds it, so its finalization is the only call that presents
  // the heavier chain against a best tip that the node's chain does not hold.
  const budget: GasBudget = { limit: 10, windowMs: 500, spent: [{ at: 0, gas: 12 }] }
  const pending = { height: 113, hash: "22".repeat(32), momentum: 310n }
  const { io, events } = scripted(
    [view({ pending }), view({ pending, bestHash: "33".repeat(32), momentum: 340n })],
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
  const pending = { height: 113, hash: "22".repeat(32), momentum: 310n }
  const budget: GasBudget = { limit: 100, windowMs: 500, spent: [] }
  const { io, events } = scripted(
    [view({ pending }), view({ checkpoint: 113, momentum: 341n }), view({ checkpoint: 113, momentum: 342n })],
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
