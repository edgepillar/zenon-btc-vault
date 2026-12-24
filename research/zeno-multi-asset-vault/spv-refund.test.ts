// The owner's loop with the vault and the node scripted, and its
// configuration, without a devnet or Bitcoin Core.
import assert from "node:assert/strict"
import { test } from "node:test"
import { ConfigError } from "./spv-client.js"
import { parseConfig, refund, type RefundConfig, type RefundState, type Step } from "./spv-refund.js"
import { ONE_SEND_EVIDENCE, RevertedCall, type DomainView } from "./spv-relayer.js"

const TXID = "ab".repeat(32)
const CONFIG: RefundConfig = {
  zenon: { node: "http://127.0.0.1:35997", gateway: "http://127.0.0.1:35999", chainId: 69, domainId: 1 },
  vault: { contract: "cd".repeat(32), interface: "vault.interface.json" },
  key: { file: "owner.key.json", passwordFile: "owner.password", index: 0, address: `z1${"q".repeat(38)}` },
  repository: ".",
  bitcoin: { rpcPort: 18443, cookie: ".cookie" },
  deposit: { txid: TXID, vout: 0 },
  refunds: [TXID],
  intervalMs: 60_000,
  plasmaLimit: "24610000",
}

const state = (momentum: number, revision = "1"): RefundState => ({
  vault: {
    checkpoint: 48, checkpointHash: null, bestHash: null, bestWork: null, moved: null, reorganized: null, momentum: String(momentum),
    firstCheckpoint: 0,
  },
  deposit: {
    registered: true, funded: 102, recorded: null, anchor: null, anchorHeight: null, anchorWork: null, revision, claim: null,
    claimed: null, delivered: false,
  },
})
const step = (name: Step["step"], more: Partial<Step> = {}): Step => ({
  step: name, reason: `${name} it`, method: name === "wait" || name === "delivered" ? null : name, number: null, block: null,
  evidence: null, wakeAt: null, ...more,
})

// Plays the rounds of one run. A round gives what the program reads, what it
// decides, and the error of its call, if it fails.
async function play(rounds: { state?: RefundState; domain?: DomainView; step?: Step; fails?: Error }[]) {
  const events: string[] = []
  let round = -1
  await refund({
    read: async () => {
      round += 1
      const { state: seen, domain } = rounds[round]
      if (seen === undefined) throw new Error("the gateway is down")
      return { state: seen, domain }
    },
    decide: async () => rounds[round].step ?? step("delivered"),
    submit: async ({ method }) => {
      events.push(`call ${method}`)
      const { fails } = rounds[round]
      if (fails !== undefined) throw fails
    },
    wait: async (ms, at) => { events.push(at === undefined ? `sleep ${ms}` : `until ${at}`) },
    log: ({ step: name, reason }) => { events.push(`${name}: ${reason}`) },
  }, 5)
  assert.equal(round, rounds.length - 1)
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
    { state: state(340), domain: status, step: long }, { state: state(341), domain: status, step: fits }, { state: state(343) },
  ]), [
    "wait: Settlement does not take the call: a pause", "until 340", "until 340",
    "wait: Settlement does not take the call: its status", "sleep 5", "record: record it", "call record", "delivered: delivered it",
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

test("accepts a complete configuration and refuses a broken one", () => {
  assert.deepEqual(parseConfig(JSON.stringify(CONFIG)), CONFIG)
  const parameters = { maxHeaders: 1_700, depth: 576, confirmations: 7, deliveryDelay: 360, claimLife: 720, moveDelay: 60 }
  const mainnet = { ...CONFIG, vault: { ...CONFIG.vault, parameters }, plasmaLimit: "95100000" }
  assert.deepEqual(parseConfig(JSON.stringify(mainnet)), mainnet)
  const broken: [unknown, RegExp][] = [
    [null, /not an object/],
    [{ ...CONFIG, zenon: { ...CONFIG.zenon, gateway: "" } }, /node and gateway/],
    [{ ...CONFIG, key: { ...CONFIG.key, passwordFile: undefined } }, /password file or a password credential/],
    [{ ...CONFIG, bitcoin: { rpcPort: 0, cookie: "x" } }, /Bitcoin node/],
    [{ ...CONFIG, deposit: { txid: "ab", vout: 0 } }, /Bitcoin output/],
    [{ ...CONFIG, refunds: [] }, /refunds/],
    [{ ...CONFIG, intervalMs: 0 }, /interval/],
    [{ ...CONFIG, plasmaLimit: "24609999" }, /at least 24610000/],
    [{ ...mainnet, plasmaLimit: "95099999" }, /at least 95100000/],
    [{ ...mainnet, vault: { ...mainnet.vault, parameters: { ...parameters, claimLife: 360 } } }, /deliveryDelay below claimLife/],
    [{ ...mainnet, vault: { ...mainnet.vault, parameters: { ...parameters, confirmations: 577 } } }, /confirmations within depth/],
  ]
  for (const [config, expected] of broken) {
    assert.throws(() => parseConfig(JSON.stringify(config)), (error: unknown) =>
      error instanceof ConfigError && expected.test(error.message))
  }
})
