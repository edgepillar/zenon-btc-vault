// The loop of the owner's programs with the vault and the node scripted,
// without a devnet or Bitcoin Core.
import assert from "node:assert/strict"
import { test } from "node:test"
import { follow, type OwnerState, type OwnerStep } from "./spv-owner.js"
import { ONE_SEND_EVIDENCE, RevertedCall, type DomainView } from "./spv-relayer.js"

const state = (momentum: number, revision = "1"): OwnerState => ({
  vault: { checkpoint: 48, checkpointHash: null, bestHash: null, bestWork: null, momentum: String(momentum), firstCheckpoint: 0 },
  deposit: { revision },
})
const step = (name: string, more: Partial<OwnerStep> = {}): OwnerStep => ({
  step: name, reason: `${name} it`, method: name === "wait" || name === "delivered" ? null : name, evidence: null, wakeAt: null, ...more,
})

// Plays the rounds of one run. A round gives what the program reads, what it
// decides, and the error of its call, if it fails.
async function play(rounds: { state?: OwnerState; domain?: DomainView; step?: OwnerStep; fails?: Error }[]) {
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
