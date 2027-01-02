// The loop of a relayer for the vault that holds a Bitcoin light client.
//
// Each round reads the client from the vault's proven state, asks `vault_evidence.light_relayer` what the relayer's Bitcoin
// node implies, and sends the call it names. The state shows a call only once its batch has reached Settlement, which can
// take minutes, while a private branch wants an answer at once and the client's clock an input every few Momentums. So the
// loop goes on as soon as Settlement has taken a call. It remembers the last block of each piece that it has sent, and when
// it sent its last input, and tells the decision both. It forgets the blocks again if a call fails, and each one once the
// state holds its call and so tells itself what the client has. While the domain's executor is down it never does, and each
// block goes once only: whatever Settlement has taken waits there until the executor runs it. If a heavier branch drops the
// newest of these blocks meanwhile, the next piece goes on from the one before.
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
// of `storage` or the relayer's account of `plasma`, Settlement has `paused` and takes no calls, a `change` of the domain's
// runtime is announced, the contract `refused` a call, no batch held one for long (`unsettled`), the operator's own
// `executor` or, beside that one, the domain's `gateway` shows no state, or a round has `failed`. While Settlement takes no
// calls the loop sends none, and it goes on once the pause ends.
//
// Where the client lies far behind, the blocks alone could use up a day's budget within hours. Then its clock would stand for
// the rest of the day, and its root with it. So the last tenth of the budget is for the clock: blocks go only when that needs
// an input. And calls for more room take no more than the first half. A spent budget withholds every call but an answer to a
// branch, which goes on until the client shows the node's chain again.
import { PLASMA_AHEAD, reasonOf, RevertedCall, forgetSpent, spentGas, type Alert, type GasBudget } from "./spv-relayer.js"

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
// Of how many pieces the loop remembers the last block. Each is one block or more, and no branch is likely to drop so many.
const REMEMBERED = 12
// The most ticks that go before a single block.
const MOST_TICKS = 8
// The parts of the budget after which more room and blocks wait. The operator hears of the second, until the first holds again.
const ROOM_WAITS = 0.5
const BLOCKS_WAIT = 0.9

export interface LightDecision {
  // `behind` comes with a tick when the client's clock would stand. An `answer` or a `follow` without a call says that its
  // blocks have to wait.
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

// The last block of a piece that the client does not show yet.
export interface Sent {
  height: number
  hash: string
  // How many inputs a state has to hold for the call to be among them.
  inputs: bigint
}

// The vault's storage at one batch, by raw key in hex.
export interface LightView {
  momentum: bigint
  // How many of the domain's inputs led to this state.
  inputs: bigint
  read(key: string): Promise<string | null>
  // The storage quota that the vault has left, in bytes, if the caller reads it. A call that needs more fails, and with
  // it the relayer's answer to a branch.
  storageLeft?: number
  // The relayer's account, the plasma that its fused QSR gives, and what the relayer's longest call takes at the price of the
  // moment, if the caller reads them.
  plasma?: { address: string; gives: number; takes: number }
  // With an executor of the operator's own: what is wrong with it or with the domain's gateway, of which one is enough, and
  // that the domain's inputs wait for a batch. That one's word on a call would hide it.
  executor?: string
  gateway?: string
  unsettled?: string
  // Why Settlement takes no calls now, if the caller asks it, and the Momentum at which that ends at the latest.
  closed?: { reason: string; until?: bigint }
  // What the administrator has announced for the domain's runtime, if the caller asks and there is something.
  change?: string
}

// What a decision takes besides the state: when the last input went out and what the last pieces have sent, the most blocks
// of a piece, how many calls for more room no batch holds yet, the vault's storage quota left, and what has to wait for another
// day's gas: more room, or blocks as well.
export interface LightMemory {
  last: bigint
  // The oldest one comes first.
  sent: Sent[]
  cap: number | undefined
  filling: number
  spare: number | undefined
  hold: "room" | "blocks" | undefined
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
  // Resolves once Settlement has taken the call, with how many inputs it has taken by then. `gas` resolves once a batch
  // holds the call. It rejects with a RevertedCall if the contract refused it, and with another error if no batch held it
  // for long.
  submit(decision: LightDecision): Promise<{ inputs: bigint; gas: Promise<number> }>
  sleep(ms: number): Promise<void>
  log(round: LightRound): void
  alert(alert: Alert): Promise<void>
}

export interface LightOptions {
  intervalMs: number
  // Below how many bytes of storage quota left the operator hears of it.
  storageAlert?: number
  budget: GasBudget
  // The alerts of an earlier run whose end the operator has not heard of. The loop raises again what still holds, and
  // clears the rest.
  raised?: Iterable<string>
  stopped(): boolean
  now?(): number
}

export const HEAD = Buffer.from("head").toString("hex")
export const RECORD_DIGITS = 88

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
  const { budget, intervalMs, storageAlert = 0, stopped, now = Date.now } = options
  const raised = new Set<string>()
  const earlier = new Set(options.raised)
  const set = async (key: string, message: string | undefined) => {
    if (message !== undefined && !raised.has(key)) {
      raised.add(key)
      earlier.delete(key)
      await io.alert({ key, state: "raised", message })
    } else if (message === undefined && (raised.delete(key) || earlier.delete(key))) {
      await io.alert({ key, state: "cleared", message: "" })
    }
  }
  let sent: (Sent & { heard: boolean })[] = []
  let last = 0n
  // Calls that no batch holds yet, and why the contract refused one of them.
  const pending = new Set<Promise<void>>()
  let refused: string | undefined
  // That no batch held a call for long stays so until one does, also over a restart.
  let unsettled = earlier.has("unsettled") ? "No batch had held a call for long when the relayer started again" : undefined
  // The most blocks of a piece after one needed too much gas, and 0 for a tick first. How many ticks go before a single
  // block and how many of them are left, how many pieces have fitted since, and how many failures the loop has heard of.
  let cap: number | undefined
  let ticks = 0
  let left = 0
  let fitted = 0
  let failures = 0
  // How many inputs a state has to hold for each call for more room to be among them.
  let fills: bigint[] = []
  while (!stopped()) {
    let pause = intervalMs
    try {
      const view = await io.open()
      // The state may show a call before the loop hears of it, and whether it needed too much gas.
      sent = sent.filter(({ heard, inputs }) => !heard || inputs > view.inputs)
      fills = fills.filter((inputs) => inputs > view.inputs)
      forgetSpent(budget, now())
      const { storageLeft, closed, plasma } = view
      await set("storage", storageLeft !== undefined && storageLeft < storageAlert
        ? `The vault has ${storageLeft} bytes of storage quota left` : undefined)
      // The price can rise by a tenth with every Momentum, so this comes before a call has to wait for it.
      await set("plasma", plasma !== undefined && plasma.gives < PLASMA_AHEAD * plasma.takes
        ? `The QSR fused for the relayer's account ${plasma.address} gives ${plasma.gives} plasma, and its longest call takes ` +
          `${plasma.takes} at the present price` : undefined)
      await set("paused", closed === undefined ? undefined : `Settlement takes no calls: ${closed.reason}`)
      await set("change", view.change)
      await set("executor", view.executor)
      await set("gateway", view.gateway)
      await set("unsettled", unsettled ?? view.unsettled)
      await set("refused", refused)
      refused = undefined
      // What fails from here on, the decision does not know yet.
      const heard = failures
      const spent = spentGas(budget, now())
      const hold = spent >= BLOCKS_WAIT * budget.limit ? "blocks" : spent >= ROOM_WAITS * budget.limit ? "room" : undefined
      const decision = await decided(io, view, { last, sent, cap, filling: fills.length, spare: storageLeft, hold })
      const blocks = decision.records.length / RECORD_DIGITS
      const withheld = decision.method !== null && decision.kind !== "answer" && spent >= budget.limit
      // As the first calls of a day pass out of the budget, new ones take their place. That is no news.
      if (hold !== "room") {
        await set("budget", hold === "blocks" ? `The relayer's calls have used ${spent} of ${budget.limit} gas` : undefined)
      }
      for (const kind of ["behind", "disconnected"] as const) await set(kind, decision.kind === kind ? decision.reason : undefined)
      const nodes = new Map((decision.alerts ?? []).map(({ key, message }) => [key, message]))
      for (const key of [...raised, ...earlier]) if (key.startsWith("node-") && !nodes.has(key)) await set(key, undefined)
      for (const [key, message] of nodes) await set(key, message)
      if (decision.method !== null && closed !== undefined) {
        if (closed.until !== undefined) pause = Math.min(pause, Math.max(0, Number(closed.until - view.momentum) * MOMENTUM_MS))
      } else if (decision.method !== null && !withheld && heard < failures) {
        // Its blocks may follow some that have failed meanwhile, so the next round decides again.
        pause = 0
      } else if (decision.method !== null && !withheld) {
        const { inputs, gas } = await io.submit(decision)
        // More room does not keep the client's clock running.
        if (decision.method === "fill") fills.push(inputs)
        else last = view.momentum
        const piece = decision.height === null || decision.last === null || heard < failures ? undefined
          : { height: decision.height + blocks, hash: decision.last, inputs, heard: false }
        if (piece !== undefined) sent = [...sent, piece].slice(-REMEMBERED)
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
              // The call may still come. Until the state holds it, its blocks do not go again.
              unsettled = reasonOf(error)
              return
            }
            // A refused call has used its gas as well.
            budget.spent.push({ at: now(), gas: error.gasUsed })
            // Somebody else has taken the storage quota that was left. Nothing rests on such a call.
            if (decision.method === "fill" && error.status === QUOTA_EXCEEDED) return
            if (heard < failures) return
            failures += 1
            fitted = 0
            if ((error.status === OUT_OF_GAS || error.abortCode === CAP_EXCEEDED) && blocks > 0) {
              cap = Math.floor(blocks / 2)
              if (blocks === 1) {
                // One block that does not fit after so many ticks needs the operator.
                if (ticks === MOST_TICKS) refused = reasonOf(error)
                ticks = left = ticks === 0 ? 1 : Math.min(2 * ticks, MOST_TICKS)
              }
            } else refused = reasonOf(error)
            sent = []
            unsettled = undefined
            // It has not kept the client's clock running either.
            last = 0n
          },
        ).finally(() => {
          if (piece !== undefined) piece.heard = true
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
      await set("failed", reasonOf(error))
    }
    // A decision that names the present as its next moment still leaves the node and the gateway a second.
    if (!stopped()) await io.sleep(Math.max(pause, 1_000))
  }
  await Promise.allSettled([...pending])
}
