// A standing relayer for the SPV-checked vault. Each round reads the vault's
// proven state, asks `vault_evidence.spv_relayer` what the relayer's Bitcoin
// node implies, and submits the call it names: an advance that proposes a
// checkpoint, alone or beside others that wait, an advance that drops
// proposals the node's chain does not hold, a call that overtakes a best tip
// the node's chain does not hold, the finalization of a proposal whose delay
// has passed, or a finalization that starts a second delay for a proposal
// that waited too long. Between rounds it waits for the Momentum at which the
// lowest proposal's delay ends, reading the vault again after each interval
// in case a heavier branch dropped a proposal, or reading its node again when
// it could propose another block first, or it sleeps. The caller supplies the
// reads, the decision and the submission, so the loop holds no keys and no
// network clients of its own.
//
// The loop raises an alert when a condition that needs the operator begins
// and clears it when it ends: `behind`, `disconnected`, an alert about one of
// several nodes, a spent gas budget, a vault that is running out of storage
// quota, a domain whose submissions are paused or whose inputs no executor
// settles, one of two sources that shows no state, an account of its own that
// cannot pay for its calls for long, or, for a relayer that keeps running, a
// failed round. A call that Settlement does not take at the
// time is not sent, and the loop wakes at the Momentum at which it would be.
// A gas budget withholds calls while the calls in its window have used its
// limit, except an answer to a proposal or a best tip that the node's chain
// does not hold: withheld, that proposal could be finalized once its delay
// passes, and that best tip could deliver a refund once the delivery delay
// passes. Nor does it withhold any call once the node's tip lies within a full
// move of the most headers that a call carries, where a private branch that
// forks below that move could reach the edge first and take the checkpoint.
//
// A call that the vault reverts still uses its gas, which the budget counts.
// If the vault's state has changed since the round read it, another call
// came first, such as another relayer's finalization of the same proposal:
// the round records the lost race and the next round starts at once, with
// no alert. A revert that the state does not explain fails the round. A
// relayer that stands by leaves the others each call that can wait for some
// Momentums, so it seldom pays for a call that another one has made.

export interface Proposal {
  height: number
  // The stored hash, in the header's own byte order.
  hash: string
  momentum: bigint
}

// What Settlement says about the vault's domain when the state was read.
export interface DomainView {
  // Why Settlement does not take every call, if it does not, and the
  // Momentum at which that ends by itself, if there is one. With `short` it
  // still takes calls without a deposit that fit one send.
  closed?: { reason: string; short?: boolean; until?: bigint }
  // The Momentum until which Settlement pays nothing out at the latest, if it
  // has paused that.
  unpaid?: bigint
  // The Momentum since which the oldest input without a batch waits.
  waitingSince?: bigint
}

// What the relayer's own account can pay with, and what its longest call
// costs, one over as many headers as the vault takes.
export interface AccountView {
  address: string
  // Its ZNN and the price of that call in ZNN's smallest unit. Settlement asks
  // a price for a payload in chunks only.
  znn: bigint
  price: bigint
  // The plasma that its fused QSR gives, and what that call's largest block
  // needs at the price of the moment.
  plasma: number
  block: number
}

export interface VaultView {
  checkpoint: number
  // Null until the first finalization, while the vault's constant genesis
  // checkpoint applies.
  checkpointHash: string | null
  // Null until a call presents a chain; best_work is 32 bytes in hex.
  bestHash: string | null
  bestWork: string | null
  // The proposed checkpoints, lowest first.
  proposals: Proposal[]
  // The Momentum of the finalization that last started a second delay, or
  // zero.
  late?: bigint
  // The frontier Momentum when the state was read.
  momentum: bigint
  // The vault's storage quota in bytes, where the domain keeps one: what was
  // bought for it and what its storage uses. A call that writes new storage
  // past the quota fails.
  quota?: { purchased: number; used: number }
  domain?: DomainView
  // Where the operator runs an executor beside the relayer: why the state
  // comes from settled batches alone, or why the domain's gateway shows none.
  executor?: string
  gateway?: string
  account?: AccountView
}

export type ActionKind =
  "advance" | "replace" | "queue" | "overtake" | "finalize" | "renew" | "wait" | "behind" | "disconnected" | "idle"

export interface NodeReport {
  node: number
  status: "connected" | "below" | "disconnected" | "failed"
  tip: number | null
  chosen: boolean
}

export interface NodeAlert {
  key: string
  message: string
}

export interface Decision {
  action: ActionKind
  method: string | null
  evidence: string | null
  // The height that the call proposes or finalizes, that it starts a second
  // delay for, or that a wait is for.
  checkpoint: number | null
  wakeAt: string | null
  // For a wait: whether the node may let the relayer propose before
  // `wakeAt`, so it should decide again after each interval.
  poll?: boolean
  // Whether the evidence presents a chain heavier than the vault's best tip,
  // so that `present_chain` with it moves the best tip.
  presents?: boolean
  reason: string
  // Each node's status, and alerts about the nodes that the decision did
  // not use.
  nodes?: NodeReport[]
  alerts?: NodeAlert[]
}

export interface Round {
  momentum: string
  checkpoint: number
  // The heights of the proposed checkpoints, lowest first.
  proposals: number[]
  action: ActionKind
  target: number | null
  reason: string
  // The gas of the call that the round submitted.
  gasUsed: number | null
  // The alerts active after the round.
  alerts: string[]
  // The vault's storage quota left when the round read the vault, where the
  // domain keeps one.
  storageLeft?: number
  // Why the round's call reverted, when another call had changed the vault
  // first.
  lostRace?: string
  // Whether the round only presented its chain, after the vault refused the
  // decided call for want of storage quota.
  presentedOnly?: boolean
}

export interface Alert {
  key: string
  state: "raised" | "cleared"
  message: string
}

export interface RelayerIO {
  view(): Promise<VaultView>
  decide(args: string[]): Promise<Decision>
  // Returns the gas that the call used; a budget needs it. Throws a
  // RevertedCall for a call that the vault reverted.
  submit(decision: Decision): Promise<number | void>
  // Resolves true once the Momentum reaches `at`, or false after `timeoutMs`.
  waitForMomentum(at: bigint, timeoutMs: number): Promise<boolean>
  sleep(ms: number): Promise<void>
  log?(round: Round): void
  alert?(alert: Alert): Promise<void>
}

// A call that the vault reverted, with the gas that it used.
export class RevertedCall extends Error {
  readonly method: string
  readonly status: string
  readonly abortCode: number
  readonly gasUsed: number

  constructor(method: string, status: string, abortCode: number, gasUsed: number) {
    super(`${method} ended with ${status}, abort code ${abortCode}`)
    this.name = "RevertedCall"
    this.method = method
    this.status = status
    this.abortCode = abortCode
    this.gasUsed = gasUsed
  }
}

// An error's words, with what has caused it. Of a gateway that does not answer,
// the only host that is asked with `fetch` itself, Node says only that the fetch
// has failed, and the Zenon node's client only that the socket is not ready.
// That client's error then has a code of its own, above those that JSON-RPC
// keeps for a node's answers. `zeno-client` asks a gateway for the batch that
// Settlement took last, so one that has stopped or lags answers that it does not
// have it, and one that disagrees with Settlement gives no state at all.
export function reasonOf(error: unknown): string {
  if (!(error instanceof Error)) return String(error)
  const { message, cause } = error
  if (error.name === "ZnnClientException" && Number((error as { code?: unknown }).code) > -32_000) {
    return `The Zenon node does not answer: ${message}`
  }
  if (error.name === "StaleAnswerError" || error.name === "NotFoundError" && /^batch \d+ not found$/.test(message)) {
    return `The gateway lags behind Settlement: ${message}`
  }
  if (error.name === "DomainInconsistentError") return `The gateway disagrees with Settlement: ${message}`
  // A failure at each of a host's addresses has a code and no words.
  const why = cause instanceof Error ? cause.message || String((cause as { code?: unknown }).code ?? "") : ""
  const told = message.includes(why) ? message : `${message}: ${why}`
  return message === "fetch failed" ? `The gateway does not answer: ${told}` : told
}

// The gas that the relayer's calls used, with the time of each. A call
// starts only while the calls in the last `windowMs` used less than `limit`,
// so the last call can overrun the limit by its own gas. The loop drops the
// entries that leave the window; the caller may keep `spent` across runs.
export interface GasBudget {
  limit: number
  windowMs: number
  spent: { at: number; gas: number }[]
}

// The constants of the vault's module that shape a relayer's calls.
export interface VaultParameters {
  // MAX_HEADERS: the most headers above the checkpoint that one call carries.
  maxHeaders: number
  // CHECKPOINT_DEPTH: how far below a presented tip the vault proposes a
  // checkpoint.
  depth: number
  // CHECKPOINT_DELAY: the Momentums between a proposal and its finalization.
  delay: number
  // PROPOSAL_LIFE: the age in Momentums at which a proposal waits again.
  life: number
}

// The regtest fixture's; every deployment sets its own.
export const REGTEST: Readonly<VaultParameters> = { maxHeaders: 370, depth: 7, delay: 30, life: 60 }

export interface RelayOptions {
  // The fewest blocks an advance must move the checkpoint, 1 to 48.
  refresh: number
  // The vault's parameters, the regtest fixture's by default.
  vault?: VaultParameters
  intervalMs: number
  timeoutMs: number
  // Ends the run after the round that satisfies it, once its call is in.
  until: (decision: Decision, view: VaultView) => boolean
  now?: () => number
  budget?: GasBudget
  // A relayer that keeps running alerts on `disconnected` and on a failed
  // round, and tries again after `intervalMs`, where one that does not
  // stops.
  keepRunning?: boolean
  // Ends the run before the next round once it holds, for a relayer told to
  // stop. Its sleep and wait should end early then.
  stopped?: () => boolean
  // Raises `storage` while the vault has fewer bytes of storage quota left.
  storageAlert?: number
  // For a relayer that stands by for others: how many Momentums it leaves them
  // each call that can wait. It answers a foreign chain at once. Raises
  // `stepped-in` once it makes such a call itself, until another one does.
  standby?: number
}

const SUBMITS: ReadonlySet<ActionKind> = new Set(["advance", "replace", "queue", "overtake", "finalize", "renew"])
const ADVANCE = "advance_checkpoint"
// The answers to a chain that the node's chain does not hold, which a spent
// budget does not withhold.
const ANSWERS: ReadonlySet<ActionKind> = new Set(["replace", "overtake"])
// The receipt status of a call whose new leaves exceed the vault's storage
// quota, and the vault method that presents a chain without writing one.
export const QUOTA_EXCEEDED = "STORAGE_QUOTA_EXCEEDED"
export const PRESENT_CHAIN = "present_chain"
// The storage quota that a call writes, in bytes at the executor's 64 per
// leaf plus its value, as the vault's tests measure it. While no proposal
// waits, the vault's reserve holds the first proposal's leaves, so that
// proposal, and any presentation once a best tip exists, write no net new
// storage. The first best tip writes its hash, its work, the reorganization
// leaf, the second delay's leaf and the reserve; a proposal beside a waiting
// one writes its hash and Momentum, and a finalization frees them for each
// proposal it passes. A finalization writes the new checkpoint's hash, and
// the hash of a multiple of 48 that it passes, and drops the old
// checkpoint's unless that is a multiple; the first one also writes the
// checkpoint's other leaves. When it passes the last proposal, the
// proposals' bits give way to the reserve. A finalization that starts a
// second delay writes no new storage, but the one after that delay has to
// store the block, so the loop holds the first back without that quota too.
export const FIRST_TIP_QUOTA = 576
export const PROPOSAL_QUOTA = 168
export const CHECKPOINT_HASH_QUOTA = 96
export const FIRST_CHECKPOINT_QUOTA = 380
const FINALIZE = "finalize_checkpoint"
const KEPT = 48
// The longest evidence in one send: Settlement takes a payload of more than
// 8,192 bytes in chunks, and a checkpoint call's holds its selector and the
// evidence's length besides.
export const ONE_SEND_EVIDENCE = 8_192 - 4 - 4

// The calls over as many headers as the vault takes that the relayer's ZNN
// should still pay for. At a deep checkpoint, whose calls are about a third as
// long and come six times a day, that is a week and more.
export const CALLS_AHEAD = 20n
// How many times the plasma of such a call's largest block its fused QSR
// should give. The price of plasma rises by up to a tenth in every busy
// Momentum, so with twice the plasma it can double before no block lands.
export const PLASMA_AHEAD = 2
// An amount in ZNN, which has eight decimals.
const inZnn = (units: bigint) =>
  `${units / 100_000_000n}.${String(units % 100_000_000n).padStart(8, "0")}`.replace(/\.?0+$/, "")

// The most new storage quota that `decision` can write on `view`.
export function quotaNeed(decision: Decision, view: VaultView): number {
  if (view.bestHash === null) return FIRST_TIP_QUOTA
  if (decision.method === FINALIZE) {
    const target = decision.checkpoint ?? view.checkpoint
    const passed = view.proposals.filter((proposal) => proposal.height <= target).length
    let need = CHECKPOINT_HASH_QUOTA
    if (view.checkpointHash === null) need += FIRST_CHECKPOINT_QUOTA
    else if (view.checkpoint % KEPT !== 0) need -= CHECKPOINT_HASH_QUOTA
    if ((Math.floor(view.checkpoint / KEPT) + 1) * KEPT < target) need += CHECKPOINT_HASH_QUOTA
    need -= PROPOSAL_QUOTA * passed
    if (passed === view.proposals.length) need += PROPOSAL_QUOTA
    return Math.max(need, 0)
  }
  if (decision.method !== ADVANCE || decision.action === "replace") return 0
  return view.proposals.length > 0 ? PROPOSAL_QUOTA : 0
}

// After this many Momentums, about an hour, the loop tries a refused call
// again even if nothing else changed, since time alone can cure a revert,
// such as a header too far ahead of the Momentum's time.
export const RETRY_MOMENTUMS = 360n
// The least growth in the quota left that lets the loop try a refused call
// again: one leaf's overhead, so a purchase of a byte or two does not.
export const RETRY_QUOTA = 64

export function submits(decision: Decision): boolean {
  return SUBMITS.has(decision.action)
}

// Whether the chosen node's tip lies as far above the checkpoint as the
// vault's EDGE, a full move below the most headers that a call carries. A
// tip there leaves a heavier chain less than that move. A private branch
// that forks below it and presents the edge first, even in a tie, then takes
// the checkpoint once its own proposal has waited out its delay. So a spent
// budget withholds no call while the checkpoint lags that far, which costs at
// most the calls that move it at the chain's pace.
export function lagging(decision: Decision, view: VaultView, maxHeaders = REGTEST.maxHeaders): boolean {
  const tip = decision.nodes?.find((node) => node.chosen)?.tip
  return typeof tip === "number" && tip >= view.checkpoint + maxHeaders - KEPT
}

// The `vault_evidence.spv_relayer` flags for a view, after the node's flags.
export function decisionArgs(view: VaultView, refresh: number, vault: VaultParameters = REGTEST): string[] {
  if ((view.bestHash === null) !== (view.bestWork === null)) {
    throw new Error("The best tip needs both its hash and its work")
  }
  const args = ["--checkpoint", String(view.checkpoint), "--momentum", view.momentum.toString()]
  if (view.checkpointHash !== null) args.push("--checkpoint-hash", view.checkpointHash)
  if (view.bestHash !== null && view.bestWork !== null) args.push("--best-hash", view.bestHash, "--best-work", view.bestWork)
  for (const proposal of view.proposals) {
    args.push("--proposal", String(proposal.height), proposal.hash, proposal.momentum.toString())
  }
  if (view.late !== undefined && view.late > 0n) args.push("--late", view.late.toString())
  args.push(
    "--refresh", String(refresh), "--max-headers", String(vault.maxHeaders), "--depth", String(vault.depth),
    "--delay", String(vault.delay), "--life", String(vault.life),
  )
  return args
}

function check(decision: Decision): Decision {
  if (submits(decision) !== (decision.method !== null && decision.evidence !== null && decision.checkpoint !== null)) {
    throw new Error(`Malformed ${decision.action} decision`)
  }
  return decision
}

// Whether a relayer can serve a vault with these parameters: a call carries
// the depth and a full move, in fewer headers than a difficulty period has,
// and a proposal outlives its delay.
export function usable({ maxHeaders, depth, delay, life }: VaultParameters): boolean {
  return [maxHeaders, depth, delay, life].every((value) => Number.isSafeInteger(value) && value > 0)
    && depth + KEPT <= maxHeaders && maxHeaders < 2_016 && delay < life
}

// Whether a relayer can leave its calls to others for so many Momentums. A
// proposal gets too old for a finalization `life` Momentums after it came, so
// a standby takes at most half of the time from the delay's end to that.
export function canStandBy(standby: number, { delay, life }: VaultParameters): boolean {
  return Number.isSafeInteger(standby) && standby > 0 && 2 * standby <= life - delay
}

// Whether two reads show the same proposals.
function sameProposals(a: VaultView, b: VaultView): boolean {
  return a.proposals.length === b.proposals.length && a.proposals.every((proposal, index) => {
    const other = b.proposals[index]
    return proposal.height === other.height && proposal.hash === other.hash && proposal.momentum === other.momentum
  })
}

// Whether two reads show the same checkpoint, best tip, proposals and second
// delay.
function sameState(a: VaultView, b: VaultView): boolean {
  return a.checkpoint === b.checkpoint && a.checkpointHash === b.checkpointHash && a.bestHash === b.bestHash
    && a.bestWork === b.bestWork && (a.late ?? 0n) === (b.late ?? 0n) && sameProposals(a, b)
}

// The gas of the budget's calls inside its window at `at`.
export function spentGas(budget: GasBudget, at: number): number {
  return budget.spent.filter((entry) => entry.at > at - budget.windowMs).reduce((sum, entry) => sum + entry.gas, 0)
}

// Forgets the calls that the budget's window has passed at `at`. A clock that
// has been set back puts some of them into the future, and those count from
// now on, or they would never pass.
export function forgetSpent(budget: GasBudget, at: number): void {
  budget.spent = budget.spent.map((entry) => entry.at > at ? { ...entry, at } : entry)
    .filter((entry) => entry.at > at - budget.windowMs)
}

// Runs rounds until `until` holds. Unless it keeps running, a node that no
// longer holds the vault's checkpoint stops the relayer, since no evidence
// from it can pass.
export async function relay(io: RelayerIO, options: RelayOptions): Promise<Round[]> {
  if (!Number.isInteger(options.refresh) || options.refresh < 1 || options.refresh > 48) {
    throw new Error("The refresh interval must be 1 to 48 blocks")
  }
  const vault = options.vault ?? REGTEST
  if (!usable(vault)) throw new Error("The vault cannot have these parameters")
  const budget = options.budget
  if (budget !== undefined && !(budget.limit > 0 && budget.windowMs > 0)) {
    throw new Error("A gas budget needs a positive limit and window")
  }
  const { storageAlert } = options
  if (storageAlert !== undefined && !(Number.isSafeInteger(storageAlert) && storageAlert > 0)) {
    throw new Error("A storage alert needs a positive number of bytes")
  }
  const { standby } = options
  if (standby !== undefined && !canStandBy(standby, vault)) {
    throw new Error("A standby waits from one Momentum to half the time from a proposal's delay to its age limit")
  }
  const now = options.now ?? Date.now
  const deadline = now() + options.timeoutMs
  const rounds: Round[] = []
  let attempts = 0
  let active = new Map<string, string>()
  // The evidence of a call that the vault refused while its state stayed as
  // it was. The loop sends a call with that evidence again, by any method,
  // only once the vault or the evidence has changed, the quota left has
  // grown by RETRY_QUOTA, or RETRY_MOMENTUMS have passed, so a call that
  // keeps failing, an answer past a spent budget included, cannot spend gas
  // every interval.
  let refused: { view: VaultView; evidence: string | null; message: string; quota?: string } | undefined
  // The call that a standby leaves to the others, since which Momentum, and
  // whether it has made that call itself or, before, the last one.
  let due: { action: ActionKind; view: VaultView; since: bigint; own: boolean } | undefined
  let steppedIn = false
  const left = (view: VaultView) => view.quota === undefined ? 0 : view.quota.purchased - view.quota.used
  const repeats = (view: VaultView, call: Decision) => refused !== undefined && sameState(view, refused.view) &&
    call.evidence === refused.evidence && view.momentum < refused.view.momentum + RETRY_MOMENTUMS &&
    left(view) < left(refused.view) + RETRY_QUOTA
  // Raises the alerts that began and clears those that ended.
  const alert = async (current: Map<string, string>) => {
    const previous = active
    active = current
    if (io.alert === undefined) return
    for (const [key, message] of current) {
      if (!previous.has(key)) await io.alert({ key, state: "raised", message })
    }
    for (const [key, message] of previous) {
      if (!current.has(key)) await io.alert({ key, state: "cleared", message })
    }
  }
  for (;;) {
    if (options.stopped?.()) return rounds
    if (attempts > 0 && now() >= deadline) {
      throw new Error(`The relayer timed out after ${rounds.length} rounds`)
    }
    attempts += 1
    // The round's alerts, which a failed round raises too.
    let current = new Map<string, string>()
    try {
      const view = await io.view()
      const decision = check(await io.decide(decisionArgs(view, options.refresh, vault)))
      current = new Map((decision.alerts ?? []).map((entry): [string, string] => [entry.key, entry.message]))
      if (decision.action === "behind" || decision.action === "disconnected") {
        current.set(decision.action, decision.reason)
      }
      const storageLeft = view.quota === undefined ? undefined : view.quota.purchased - view.quota.used
      if (storageLeft !== undefined && storageAlert !== undefined && storageLeft < storageAlert) {
        current.set("storage", `The vault has fewer than ${storageAlert} bytes of storage quota left`)
      }
      const { closed, waitingSince } = view.domain ?? {}
      if (closed !== undefined) {
        current.set("paused", `Settlement takes ${closed.short ? "only calls that fit one send" : "no calls"}: ${closed.reason}`)
      }
      if (waitingSince !== undefined && view.momentum >= waitingSince + BigInt(vault.delay)) {
        current.set("unsettled", `The domain's inputs have waited for a batch since Momentum ${waitingSince}`)
      }
      if (view.executor !== undefined) current.set("executor", view.executor)
      if (view.gateway !== undefined) current.set("gateway", view.gateway)
      const { account } = view
      if (account !== undefined && account.znn < CALLS_AHEAD * account.price) {
        current.set("funds", `The relayer's account ${account.address} holds ${inZnn(account.znn)} ZNN, and a call over ` +
          `${vault.maxHeaders} headers costs ${inZnn(account.price)}`)
      }
      if (account !== undefined && account.plasma < PLASMA_AHEAD * account.block) {
        current.set("plasma", `The QSR fused for the relayer's account ${account.address} gives ${account.plasma} plasma, and one ` +
          `block of a call over ${vault.maxHeaders} headers takes ${account.block} at the present price`)
      }
      const long = (decision.evidence?.length ?? 0) / 2 > ONE_SEND_EVIDENCE
      let submitted = submits(decision) && (closed === undefined || closed.short === true && !long)
      if (submitted && budget !== undefined) {
        forgetSpent(budget, now())
        const spent = spentGas(budget, now())
        if (spent >= budget.limit) {
          current.set("budget", `The relayer's calls used ${spent} gas in the budget's window; its limit is ${budget.limit}`)
          submitted = ANSWERS.has(decision.action) || lagging(decision, view, vault.maxHeaders)
        }
      }
      if (due !== undefined && !sameState(view, due.view)) {
        steppedIn = due.own
        due = undefined
      }
      // The Momentum at which a standby makes the call itself.
      let stepsInAt: bigint | undefined
      if (submitted && standby !== undefined && !ANSWERS.has(decision.action) && !lagging(decision, view, vault.maxHeaders)) {
        if (due?.action !== decision.action) due = { action: decision.action, view, since: view.momentum, own: false }
        if (view.momentum < due.since + BigInt(standby)) {
          stepsInAt = due.since + BigInt(standby)
          submitted = false
        } else {
          due.own = true
          steppedIn = true
        }
      }
      if (steppedIn) current.set("stepped-in", `No other relayer has made a call that was due for ${standby} Momentums`)
      let gasUsed: number | null = null
      let lostRace: string | undefined
      // A vault whose storage quota is used up refuses each call that writes
      // net new storage. Presenting a chain writes none once a best tip
      // exists, even near the edge, where the vault proposes from
      // its reserve, so the vault still takes the chain as the best tip, and
      // a caller who buys quota for its own calls cannot keep a private
      // branch there. With less quota left than the decided call needs, a
      // call whose evidence presents a heavier chain, an answer by either
      // method or a finalization over a newer tip, therefore presents its
      // chain alone, and any other call waits for the operator to buy quota.
      let presentedOnly = false
      let call = decision
      const need = submitted ? quotaNeed(decision, view) : 0
      if (submitted && storageLeft !== undefined && storageLeft < need) {
        current.set("quota", `The vault has ${storageLeft} bytes of storage quota left, and its ${decision.method} needs ${need}`)
        if (decision.presents && view.bestHash !== null) {
          call = { ...decision, method: PRESENT_CHAIN }
          presentedOnly = true
        } else {
          submitted = false
        }
      }
      if (submitted && refused !== undefined && repeats(view, call)) {
        current.set("round-failed", refused.message)
        if (refused.quota !== undefined) current.set("quota", refused.quota)
        submitted = false
      }
      if (submitted) {
        let gas: number | void
        // After a revert the loop reads the vault again: if another call
        // changed it first, the round lost a race; otherwise it fails.
        const raced = async (error: RevertedCall, sent: Decision): Promise<string> => {
          budget?.spent.push({ at: now(), gas: error.gasUsed })
          if (sameState(await io.view(), view)) {
            refused = { view, evidence: sent.evidence, message: error.message, quota: current.get("quota") }
            throw error
          }
          return error.message
        }
        try {
          gas = await io.submit(call)
          refused = undefined
        } catch (error) {
          if (!(error instanceof RevertedCall)) throw error
          if (error.status === QUOTA_EXCEEDED) {
            current.set("quota", `The vault refused ${call.method} for want of storage quota`)
          }
          if (error.status === QUOTA_EXCEEDED && call.method !== PRESENT_CHAIN && decision.presents) {
            budget?.spent.push({ at: now(), gas: error.gasUsed })
            presentedOnly = true
            const presentation = { ...decision, method: PRESENT_CHAIN }
            try {
              gas = await io.submit(presentation)
              refused = undefined
            } catch (retry) {
              if (!(retry instanceof RevertedCall)) throw retry
              lostRace = await raced(retry, presentation)
              gas = retry.gasUsed
            }
          } else {
            lostRace = await raced(error, call)
            gas = error.gasUsed
          }
        }
        if (typeof gas === "number") gasUsed = gas
        if (lostRace !== undefined && due !== undefined) due.own = false
        if (budget !== undefined && lostRace === undefined) {
          if (gasUsed === null) throw new Error("The submission did not report its gas")
          budget.spent.push({ at: now(), gas: gasUsed })
        }
      }
      await alert(current)
      const round: Round = {
        momentum: view.momentum.toString(), checkpoint: view.checkpoint,
        proposals: view.proposals.map((proposal) => proposal.height), action: decision.action,
        target: decision.checkpoint, reason: decision.reason, gasUsed,
        alerts: [...current.keys()], ...(storageLeft === undefined ? {} : { storageLeft }),
        ...(lostRace === undefined ? {} : { lostRace }),
        ...(presentedOnly ? { presentedOnly } : {}),
      }
      rounds.push(round)
      io.log?.(round)
      if (decision.action === "disconnected" && !options.keepRunning) {
        throw new Error(`The relayer stopped: ${decision.reason}`)
      }
      if (lostRace !== undefined) continue
      if (submitted === submits(decision) && !presentedOnly && options.until(decision, view)) return rounds
      const left = Math.max(deadline - now(), 0)
      if (decision.action === "wait" && decision.wakeAt !== null) {
        // A heavier branch can drop a proposal during the delay, and the
        // answer must land before the new proposal's delay ends, which can be
        // soon after this one's. A call on a private branch, such as a
        // forged refund's record, can make a block that the node does not
        // hold the best tip while the proposals stay, and the relayer must
        // outweigh it before the delivery delay ends, which can come before
        // the proposal's. So the vault is read again after each interval,
        // and a changed checkpoint, best tip or proposal starts the next
        // round. Where the node may let the relayer propose first, the next
        // round starts after one interval, or when the delay ends if that
        // comes sooner.
        const wakeAt = BigInt(decision.wakeAt)
        for (;;) {
          const wait = Math.min(options.intervalMs, Math.max(deadline - now(), 0))
          if (await io.waitForMomentum(wakeAt, wait) || now() >= deadline || options.stopped?.()) break
          if (decision.poll || !sameState(await io.view(), view)) break
        }
      } else if (!submitted && closed?.until !== undefined) {
        // Whoever calls first when Settlement takes calls again can decide.
        await io.waitForMomentum(closed.until, Math.min(options.intervalMs, left))
      } else if (stepsInAt !== undefined) {
        await io.waitForMomentum(stepsInAt, Math.min(options.intervalMs, left))
      } else if (!submitted) {
        await io.sleep(Math.min(options.intervalMs, left))
      }
    } catch (error) {
      if (!options.keepRunning) throw error
      // The failed round's alert joins those already active and the ones
      // that the round found. An alert that cannot be sent is not sent again.
      const failed = new Map([...active, ...current])
      failed.set("round-failed", error instanceof Error ? error.message : String(error))
      await alert(failed).catch(() => undefined)
      await io.sleep(Math.min(options.intervalMs, Math.max(deadline - now(), 0)))
    }
  }
}
