import assert from "node:assert/strict"
import { test } from "node:test"
import { decisionArgs, relay, type Decision, type RelayerIO, type VaultView } from "./spv-relayer.js"

const HASH = "11".repeat(32)
const WORK = "00".repeat(31) + "f2"

function view(overrides: Partial<VaultView> = {}): VaultView {
  return {
    checkpoint: 96, checkpointHash: HASH, bestHash: HASH, bestWork: WORK, pending: null, momentum: 300n, ...overrides,
  }
}

function decision(action: Decision["action"], overrides: Partial<Decision> = {}): Decision {
  const call = action === "advance" || action === "replace" || action === "finalize"
  return {
    action, method: call ? (action === "finalize" ? "finalize_checkpoint" : "advance_checkpoint") : null,
    evidence: call ? "00" : null, checkpoint: call ? 113 : null, wakeAt: null, reason: action, ...overrides,
  }
}

// Serves the scripted views and decisions in order and records what the
// loop does with them.
function scripted(views: VaultView[], decisions: Decision[]) {
  const events: string[] = []
  const argsSeen: string[][] = []
  const io: RelayerIO = {
    view: async () => {
      const next = views.shift()
      assert.ok(next, "the loop read more views than scripted")
      return next
    },
    decide: async (args) => {
      argsSeen.push(args)
      const next = decisions.shift()
      assert.ok(next, "the loop asked for more decisions than scripted")
      return next
    },
    submit: async (d) => { events.push(`submit ${d.method} ${d.checkpoint}`) },
    waitForMomentum: async (at) => { events.push(`wait ${at}`) },
    sleep: async (ms) => { events.push(`sleep ${ms}`) },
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
  assert.deepEqual(rounds.map((r) => [r.action, r.pending, r.target]), [
    ["advance", null, 113], ["wait", 113, 113], ["finalize", 113, 113],
  ])
})

test("sleeps while idle or behind and stops when the node loses the checkpoint", async () => {
  const quiet = scripted([view(), view(), view()], [decision("idle"), decision("behind"), decision("replace")])
  await relay(quiet.io, { refresh: 48, intervalMs: 5_000, timeoutMs: 60_000, until: (d) => d.action === "replace" })
  assert.deepEqual(quiet.events, ["sleep 5000", "sleep 5000", "submit advance_checkpoint 113"])

  const lost = scripted([view()], [decision("disconnected", { reason: "gone" })])
  await assert.rejects(
    relay(lost.io, { refresh: 48, intervalMs: 5_000, timeoutMs: 60_000, until: () => false }), /stopped: gone/)
  assert.deepEqual(lost.events, [])
})

test("refuses malformed decisions, a bad refresh and an overrun", async () => {
  const malformed = scripted([view()], [decision("advance", { evidence: null })])
  await assert.rejects(
    relay(malformed.io, { refresh: 48, intervalMs: 1, timeoutMs: 1_000, until: () => true }), /Malformed advance/)
  await assert.rejects(
    relay(scripted([], []).io, { refresh: 49, intervalMs: 1, timeoutMs: 1_000, until: () => true }), /1 to 48/)
  let clock = 0
  const slow = scripted([view(), view()], [decision("idle"), decision("idle")])
  slow.io.sleep = async (ms) => { clock += ms }
  await assert.rejects(relay(slow.io, {
    refresh: 48, intervalMs: 600, timeoutMs: 1_000, until: () => false, now: () => clock,
  }), /timed out after 2 rounds/)
})
