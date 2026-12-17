// A standing relayer for the SPV-checked vault. Each round reads the vault's
// proven state, asks `vault_evidence.spv_relayer` what the relayer's Bitcoin
// node implies, and submits the call it names: an advance that proposes a
// checkpoint, an advance that replaces a proposal the node's chain does not
// hold, or the finalization of a proposal whose delay has passed. Between
// rounds it waits for the Momentum at which a pending checkpoint's delay ends,
// or sleeps. The caller supplies the reads, the decision and the submission,
// so the loop holds no keys and no network clients of its own.

export interface Pending {
  height: number
  // The stored hash, in the header's own byte order.
  hash: string
  momentum: bigint
}

export interface VaultView {
  checkpoint: number
  // Null until the first finalization, while the vault's constant genesis
  // checkpoint applies.
  checkpointHash: string | null
  // Null until a call presents a chain; best_work is 32 bytes in hex.
  bestHash: string | null
  bestWork: string | null
  pending: Pending | null
  // The frontier Momentum when the state was read.
  momentum: bigint
}

export type ActionKind = "advance" | "replace" | "finalize" | "wait" | "behind" | "disconnected" | "idle"

export interface Decision {
  action: ActionKind
  method: string | null
  evidence: string | null
  // The height that the call proposes or finalizes, or that a wait is for.
  checkpoint: number | null
  wakeAt: string | null
  reason: string
}

export interface Round {
  momentum: string
  checkpoint: number
  pending: number | null
  action: ActionKind
  target: number | null
  reason: string
}

export interface RelayerIO {
  view(): Promise<VaultView>
  decide(args: string[]): Promise<Decision>
  submit(decision: Decision): Promise<void>
  waitForMomentum(at: bigint, timeoutMs: number): Promise<void>
  sleep(ms: number): Promise<void>
  log?(round: Round): void
}

export interface RelayOptions {
  // The fewest blocks an advance must move the checkpoint, 1 to 48.
  refresh: number
  intervalMs: number
  timeoutMs: number
  // Ends the run after the round that satisfies it, once its call is in.
  until: (decision: Decision, view: VaultView) => boolean
  now?: () => number
}

const SUBMITS: ReadonlySet<ActionKind> = new Set(["advance", "replace", "finalize"])

export function submits(decision: Decision): boolean {
  return SUBMITS.has(decision.action)
}

// The `vault_evidence.spv_relayer` flags for a view, after the node's flags.
export function decisionArgs(view: VaultView, refresh: number): string[] {
  if ((view.bestHash === null) !== (view.bestWork === null)) {
    throw new Error("The best tip needs both its hash and its work")
  }
  const args = ["--checkpoint", String(view.checkpoint), "--momentum", view.momentum.toString()]
  if (view.checkpointHash !== null) args.push("--checkpoint-hash", view.checkpointHash)
  if (view.bestHash !== null && view.bestWork !== null) args.push("--best-hash", view.bestHash, "--best-work", view.bestWork)
  if (view.pending !== null) {
    args.push(
      "--pending-height", String(view.pending.height), "--pending-hash", view.pending.hash,
      "--pending-momentum", view.pending.momentum.toString(),
    )
  }
  args.push("--refresh", String(refresh))
  return args
}

function check(decision: Decision): Decision {
  if (submits(decision) !== (decision.method !== null && decision.evidence !== null && decision.checkpoint !== null)) {
    throw new Error(`Malformed ${decision.action} decision`)
  }
  return decision
}

// Runs rounds until `until` holds. A node that no longer holds the vault's
// checkpoint stops the relayer, since no evidence from it can pass.
export async function relay(io: RelayerIO, options: RelayOptions): Promise<Round[]> {
  if (!Number.isInteger(options.refresh) || options.refresh < 1 || options.refresh > 48) {
    throw new Error("The refresh interval must be 1 to 48 blocks")
  }
  const now = options.now ?? Date.now
  const deadline = now() + options.timeoutMs
  const rounds: Round[] = []
  for (;;) {
    if (rounds.length > 0 && now() >= deadline) {
      throw new Error(`The relayer timed out after ${rounds.length} rounds`)
    }
    const view = await io.view()
    const decision = check(await io.decide(decisionArgs(view, options.refresh)))
    const round: Round = {
      momentum: view.momentum.toString(), checkpoint: view.checkpoint, pending: view.pending?.height ?? null,
      action: decision.action, target: decision.checkpoint, reason: decision.reason,
    }
    rounds.push(round)
    io.log?.(round)
    if (decision.action === "disconnected") throw new Error(`The relayer stopped: ${decision.reason}`)
    if (submits(decision)) await io.submit(decision)
    if (options.until(decision, view)) return rounds
    const left = Math.max(deadline - now(), 0)
    if (decision.action === "wait" && decision.wakeAt !== null) {
      await io.waitForMomentum(BigInt(decision.wakeAt), left)
    } else if (!submits(decision)) {
      await io.sleep(Math.min(options.intervalMs, left))
    }
  }
}
