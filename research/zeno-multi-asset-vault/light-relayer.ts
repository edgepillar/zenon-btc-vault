// The loop of a relayer for the vault that holds a Bitcoin light client.
//
// Each round reads the client from the vault's proven state, asks `vault_evidence.light_relayer` what the relayer's Bitcoin
// node implies, and sends the call it names. The state shows a call only once its batch has reached Settlement, which can
// take minutes, while a private branch wants an answer at once and the client's clock an input every few Momentums. So the
// loop goes on as soon as Settlement has taken a call. It remembers the last block that it has sent, and when it sent its
// last input, and tells the decision both. It forgets the block again if its call fails, or if the client does not show it
// for `lost` Momentums.
//
// After a piece that needed more gas than an input has, it sends half as many blocks, and only after eight pieces that fit
// twice as many again. Right before a single block that did not fit it sends a tick, since the root's steps in an input
// come before its blocks. If the root has many steps to make, that is not enough, and it sends two ticks before the next
// try, then four, and then eight. Whatever went out before it heard of a failure rests on the piece that failed, so it goes again,
// and its own failure says nothing new. A piece that writes more than a contract may in one call counts the same.
//
// While no block waits it gives the contract room for blocks to come, as long as storage quota is left for that. It counts the
// calls that no batch holds yet, so that it does not send more than are needed.
//
// The caller supplies the reads, the decision and the submission, so the loop holds no keys and no network clients of its
// own. It raises an alert when a condition that needs the operator begins, and clears it when it ends: the node is `behind`
// or `disconnected`, another node needs a look (such as `node-2-lagging`), the gas `budget` is spent, the vault runs out
// of `storage`, Settlement has `paused` and takes no calls, the contract `refused` a call, no batch held one for long
// (`unsettled`), or a round has `failed`. A spent budget withholds every call but an answer to a branch. While Settlement
// takes no calls the loop sends none, and it goes on once the pause ends.
import { RevertedCall, spentGas, type Alert, type GasBudget } from "./spv-relayer.js"

// The time between two Momentums.
export const MOMENTUM_MS = 10_000
// A receipt's status for a call that needed more gas than it had, and the SDK's abort code for one that writes too much.
export const OUT_OF_GAS = "OUT_OF_GAS"
export const CAP_EXCEEDED = -4
// The status of a call that needs more storage than somebody has bought for the contract.
export const QUOTA_EXCEEDED = "STORAGE_QUOTA_EXCEEDED"
// The most blocks that a cap holds before it goes, and how many pieces have to fit before it grows.
const UNCAPPED = 8
const FITTING = 8
// The most ticks that go before a single block.
const MOST_TICKS = 8

export interface LightDecision {
  // `behind` comes with a tick when the client's clock would stand.
  kind: "answer" | "follow" | "fill" | "tick" | "wait" | "behind" | "disconnected"
  method: "relay" | "fill" | "tick" | null
  reason: string
  // For a `relay`: the block that the headers follow, their compact records, and the hash of the last one.
  height: number | null
  parent: string | null
  records: string
  last: string | null
  // The Momentum at which the decision may change without a new block.
  wakeAt: number | null
  // What the operator has to know of the nodes that the decision does not follow, by keys that start with `node-`.
  alerts?: NodeAlert[]
}

export interface NodeAlert {
  key: string
  message: string
}

// The last block in calls that the client does not show yet.
export interface Sent {
  height: number
  hash: string
  at: bigint
}

// The vault's storage at one batch, by raw key in hex.
export interface LightView {
  momentum: bigint
  read(key: string): Promise<string | null>
  // The storage quota that the vault has left, in bytes, if the caller reads it. A call that needs more fails, and with
  // it the relayer's answer to a branch.
  storageLeft?: number
  // Why Settlement takes no calls now, if the caller asks it, and the Momentum at which that ends at the latest.
  closed?: { reason: string; until?: bigint }
}

// What a decision takes besides the state: when the last input went out and the last block in calls, the most blocks of a
// piece, how many calls for more room no batch holds yet, and the vault's storage quota left.
export interface LightMemory {
  last: bigint
  sent: Sent | undefined
  cap: number | undefined
  filling: number
  spare: number | undefined
}

export interface LightRound {
  momentum: string
  kind: LightDecision["kind"]
  reason: string
  // The first and the last block of a piece.
  blocks: [number, number] | null
}

export interface LightIO {
  open(): Promise<LightView>
  decide(values: Record<string, string | null>, momentum: bigint, memory: LightMemory): Promise<LightDecision | { missing: string }>
  // Resolves once Settlement has taken the call. `gas` resolves once a batch holds it. It rejects with a RevertedCall if
  // the contract refused it, and with another error if no batch held it for long.
  submit(decision: LightDecision): Promise<{ gas: Promise<number> }>
  sleep(ms: number): Promise<void>
  log(round: LightRound): void
  alert(alert: Alert): Promise<void>
}

export interface LightOptions {
  intervalMs: number
  // After how many Momentums a block that the client does not show counts as not sent.
  lost: number
  // Below how many bytes of storage quota left the operator hears of it.
  storageAlert?: number
  budget: GasBudget
  stopped(): boolean
  now?(): number
}

export const HEAD = Buffer.from("head").toString("hex")
export const RECORD_DIGITS = 88

const text = (error: unknown) => error instanceof Error ? error.message : String(error)

// Reads the client value by value, as the decision asks for them.
async function decided(io: LightIO, view: LightView, memory: LightMemory): Promise<LightDecision> {
  const values: Record<string, string | null> = { [HEAD]: await view.read(HEAD) }
  for (;;) {
    const answer = await io.decide(values, view.momentum, memory)
    if (!("missing" in answer)) return answer
    if (answer.missing in values) throw new Error(`The decision asks for ${answer.missing} again`)
    values[answer.missing] = await view.read(answer.missing)
  }
}

export async function relayLight(io: LightIO, options: LightOptions): Promise<void> {
  const { budget, intervalMs, lost, storageAlert = 0, stopped, now = Date.now } = options
  const raised = new Map<string, string>()
  const set = async (key: string, message: string | undefined) => {
    if (message !== undefined && !raised.has(key)) {
      raised.set(key, message)
      await io.alert({ key, state: "raised", message })
    } else if (message === undefined && raised.has(key)) {
      raised.delete(key)
      await io.alert({ key, state: "cleared", message: "" })
    }
  }
  let sent: Sent | undefined
  let last = 0n
  // Calls that no batch holds yet, and why the contract refused one of them.
  const pending = new Set<Promise<void>>()
  let refused: string | undefined
  let unsettled: string | undefined
  // The most blocks of a piece after one needed too much gas, and 0 for a tick first. How many ticks go before a single
  // block and how many of them are left, how many pieces have fitted since, and how many failures the loop has heard of.
  let cap: number | undefined
  let ticks = 0
  let left = 0
  let fitted = 0
  let failures = 0
  // How many calls for more room no batch holds yet.
  let filling = 0
  while (!stopped()) {
    let pause = intervalMs
    try {
      const view = await io.open()
      if (sent !== undefined && view.momentum > sent.at + BigInt(lost)) sent = undefined
      budget.spent = budget.spent.filter((entry) => entry.at > now() - budget.windowMs)
      const { storageLeft, closed } = view
      await set("storage", storageLeft !== undefined && storageLeft < storageAlert
        ? `The vault has ${storageLeft} bytes of storage quota left` : undefined)
      await set("paused", closed === undefined ? undefined : `Settlement takes no calls: ${closed.reason}`)
      await set("unsettled", unsettled)
      await set("refused", refused)
      refused = undefined
      // What fails from here on, the decision does not know yet.
      const heard = failures
      const decision = await decided(io, view, { last, sent, cap, filling, spare: storageLeft })
      const blocks = decision.records.length / RECORD_DIGITS
      const spent = spentGas(budget, now())
      const withheld = decision.method !== null && decision.kind !== "answer" && spent >= budget.limit
      await set("budget", withheld ? `The relayer's calls have used ${spent} of ${budget.limit} gas` : undefined)
      for (const kind of ["behind", "disconnected"] as const) await set(kind, decision.kind === kind ? decision.reason : undefined)
      const nodes = new Map((decision.alerts ?? []).map(({ key, message }) => [key, message]))
      for (const key of [...raised.keys()]) if (key.startsWith("node-") && !nodes.has(key)) await set(key, undefined)
      for (const [key, message] of nodes) await set(key, message)
      if (decision.method !== null && closed !== undefined) {
        if (closed.until !== undefined) pause = Math.min(pause, Math.max(0, Number(closed.until - view.momentum) * MOMENTUM_MS))
      } else if (decision.method !== null && !withheld && heard < failures) {
        // Its blocks may follow some that have failed meanwhile, so the next round decides again.
        pause = 0
      } else if (decision.method !== null && !withheld) {
        const { gas } = await io.submit(decision)
        const fills = decision.method === "fill" ? 1 : 0
        // More room does not keep the client's clock running.
        if (fills === 0) last = view.momentum
        filling += fills
        if (decision.height !== null && decision.last !== null && heard === failures) {
          sent = { height: decision.height + blocks, hash: decision.last, at: view.momentum }
        }
        // The block goes right after its tick, before the root has more steps to make.
        if (cap === 0 && decision.method === "tick") {
          left -= 1
          if (left <= 0) cap = 1
        }
        const settled = gas.then(
          (used) => {
            budget.spent.push({ at: now(), gas: used })
            unsettled = undefined
            if (blocks === 0) return
            ticks = 0
            fitted += 1
            if (cap !== undefined && fitted >= FITTING) {
              cap = 2 * cap >= UNCAPPED ? undefined : 2 * cap
              fitted = 0
            }
          },
          (error: unknown) => {
            if (!(error instanceof RevertedCall)) {
              // The call may still come, and `lost` tells when to send its blocks again.
              unsettled = text(error)
              return
            }
            // A refused call has used its gas as well.
            budget.spent.push({ at: now(), gas: error.gasUsed })
            // Somebody else has taken the storage quota that was left. Nothing rests on such a call.
            if (fills > 0 && error.status === QUOTA_EXCEEDED) return
            if (heard < failures) return
            failures += 1
            fitted = 0
            if ((error.status === OUT_OF_GAS || error.abortCode === CAP_EXCEEDED) && blocks > 0) {
              cap = Math.floor(blocks / 2)
              if (blocks === 1) {
                // One block that does not fit after so many ticks needs the operator.
                if (ticks === MOST_TICKS) refused = text(error)
                ticks = left = ticks === 0 ? 1 : Math.min(2 * ticks, MOST_TICKS)
              }
            } else refused = text(error)
            sent = undefined
            unsettled = undefined
          },
        ).finally(() => {
          filling -= fills
          pending.delete(settled)
        })
        pending.add(settled)
        pause = 0
      } else if (decision.wakeAt !== null) {
        pause = Math.min(pause, Math.max(0, Number(BigInt(decision.wakeAt) - view.momentum) * MOMENTUM_MS))
      }
      io.log({
        momentum: view.momentum.toString(), kind: decision.kind, reason: decision.reason,
        blocks: decision.height === null || blocks === 0 ? null : [decision.height + 1, decision.height + blocks],
      })
      await set("failed", undefined)
    } catch (error) {
      await set("failed", text(error))
    }
    // A decision that names the present as its next moment still leaves the node and the gateway a second.
    if (!stopped()) await io.sleep(Math.max(pause, 1_000))
  }
  await Promise.allSettled([...pending])
}
