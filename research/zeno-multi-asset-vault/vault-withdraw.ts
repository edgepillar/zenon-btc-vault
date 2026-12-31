// Brings what the vault has paid back to the account that it is for, if nobody else does, as a process of its own. A
// payment leaves the domain as a message in a batch. Once Settlement has finalized the batch, somebody has to relay the
// message to it, which puts the payment into a queue, and somebody has to release the queue, which sends it. The domain's
// executors do both by themselves. Settlement takes both from anybody, and the payment goes to its recipient all the same.
// Once it is out, vault-receive.ts takes it.
//
// The gateway only names the messages. The program checks each against the batch that Settlement holds before it relays
// it. A gateway can keep one back, and then another gateway shows it. One that lags would show none, so the program
// looks how far it is. The configuration is that of the owner's other programs. Payments of less than a hundredth of a
// coin and of other tokens stay where they are.
//
//   tsx vault-withdraw.ts refund.json
import { Hash, QSR_ZTS, settlement, ZNN_ZTS } from "znn-typescript-sdk"
import { checkCommon, ConfigError, isInteger, STAYS, unpaying, type KeyConfig, type PlaceConfig, type VaultClient } from "./spv-client.js"
import { follow, open, runProgram, waiter, type OwnerIO, type OwnerStep } from "./spv-owner.js"
import { worth } from "./vault-receive.js"

export interface WithdrawConfig extends PlaceConfig {
  key: KeyConfig
  intervalMs: number
  plasmaLimit: string
}

// A payment on its way, under the ID of its message.
export interface Withdrawal {
  id: string
  token: string
  amount: string
}

export interface WithdrawState {
  vault: { momentum: string }
  deposit: {
    // Until when at the latest Settlement pays nothing out, if it has paused that.
    until: string | null
    // Those that nobody has relayed, each with the Momentum from which Settlement takes it, and those in the queue.
    waiting: (Withdrawal & { from: number })[]
    queued: Withdrawal[]
    // While there is none of either: the Momentum at which the program saw that first.
    idle: string | null
  }
}

export interface WithdrawStep extends OwnerStep {
  step: "wait" | "relay" | "release" | "done"
  // The message to relay.
  id: string | null
}

const TOKENS = new Map([ZNN_ZTS, QSR_ZTS].map((token) => [settlement.assetIdFromZts(token).toString(), token]))
// The gateway lists 100 messages on a page.
const PAGES = 200

function fail(message: string): never {
  throw new ConfigError(`The configuration ${message}`)
}

// Checks the configuration's shape and ranges.
export function parseWithdrawConfig(text: string): WithdrawConfig {
  const config = JSON.parse(text) as WithdrawConfig
  if (typeof config !== "object" || config === null) fail("is not an object")
  checkCommon(config, fail)
  if (!isInteger(config.intervalMs, 1)) fail("needs an interval")
  if (!/^[1-9][0-9]*$/.test(config.plasmaLimit)) fail("needs a plasma limit")
  return config
}

// For how many Momentums a gateway may go on without a batch that Settlement has. It takes each some ten Momentums after the
// node.
const LATE = 60n

// Why the messages that a gateway shows up to `batch` are not all that count by now, if they are not. A gateway without any
// batch names none. `next` is what Settlement holds of the batch after it.
export function lagging(batch: bigint | null, next: { submittedAtHeight: number } | null, momentum: bigint): string | undefined {
  return next === null || momentum - BigInt(next.submittedAtHeight) <= LATE ? undefined : `The gateway lags behind Settlement: it has ` +
    `${batch === null ? "no batch" : `nothing after batch ${batch}`}, and the next one has been at Settlement since Momentum ` +
    `${next.submittedAtHeight}`
}

const named = ({ token, amount }: Withdrawal) => `The payment of ${amount} units of ${token}`

// What the account does next about its payments.
export function next({ vault: { momentum }, deposit: { until, waiting, queued, idle } }: WithdrawState): WithdrawStep {
  const wait = (reason: string, wakeAt: string | null): WithdrawStep =>
    ({ step: "wait", reason, method: null, evidence: null, wakeAt, id: null })
  const [first] = [...waiting].sort((a, b) => a.from - b.from)
  if (first === undefined && queued.length === 0) {
    const sent = "Settlement has sent every payment to the account that the gateway shows"
    // A longer chain can still undo what the newest Momentums have, so the program looks at the next ones as well.
    if (BigInt(momentum) < BigInt(idle ?? momentum) + BigInt(STAYS)) {
      return wait(`${sent}, but only just now`, String(BigInt(momentum) + 1n))
    }
    return { ...wait(sent, null), step: "done" }
  }
  if (until !== null) return wait(unpaying(until), until)
  if (first !== undefined && BigInt(first.from) <= BigInt(momentum)) {
    return {
      step: "relay", reason: `${named(first)} waits for somebody to relay it`, method: "RelayMessage", evidence: null, wakeAt: null,
      id: first.id,
    }
  }
  if (queued[0] !== undefined) {
    return {
      step: "release", reason: `${named(queued[0])} is in Settlement's queue`, method: "ReleaseWithdrawals", evidence: null,
      wakeAt: null, id: null,
    }
  }
  return wait(`${named(first as Withdrawal)} is final at Momentum ${first?.from}`, String(first?.from))
}

interface Shown {
  toString(): string
}

// What the program reads of the domain's messages and of Settlement.
export interface WithdrawReads {
  // A page of the messages to the account, the newest first.
  messages(cursor: string | null): Promise<{
    items: { outboxId: string; batchId: bigint; recipient: string | null; assetId: string | null; amount: string | null }[]
    nextCursor: string | null
  }>
  // Whether somebody has relayed a message.
  relayed(id: string): Promise<boolean>
  // The Momentum from which a batch is final.
  final(batch: bigint): Promise<number>
  // A page of Settlement's queue for the domain, the oldest first.
  queue(index: number): Promise<{
    list: { outboxId: Shown; recipient: Shown; assetId: Shown; amount: bigint }[]
    count: number
  }>
}

// The payments to an account that are on their way. Settlement never forgets that a message was relayed, but a longer chain can undo
// that. So each is asked for every time.
export async function pending(
  reads: WithdrawReads, address: string,
): Promise<Pick<WithdrawState["deposit"], "waiting" | "queued">> {
  const paid = (id: string, recipient: string | null, asset: string | null, amount: string | null): Withdrawal | undefined => {
    const tokenStandard = TOKENS.get(asset ?? "")
    const token = recipient === address && tokenStandard && amount !== null ? worth({ amount, tokenStandard }) : undefined
    return token === undefined || amount === null ? undefined : { id, token, amount }
  }
  const waiting: WithdrawState["deposit"]["waiting"] = []
  let cursor: string | null = null
  for (let page = 0; page < PAGES; page += 1) {
    const { items, nextCursor } = await reads.messages(cursor)
    for (const { outboxId, batchId, recipient, assetId, amount } of items) {
      const payment = paid(outboxId, recipient, assetId, amount)
      if (payment === undefined || await reads.relayed(outboxId)) continue
      waiting.push({ ...payment, from: await reads.final(batchId) })
    }
    cursor = nextCursor
    if (cursor === null) break
  }
  // The queue comes second, so a payment that somebody relays meanwhile is in one of the two. What leaves it does so at its
  // front, and the others move up. So the program reads the first page last: from the back none can move past it.
  let queued: Withdrawal[] = []
  const first = await reads.queue(0)
  const pages = first.list.length === 0 ? 0 : Math.ceil(first.count / first.list.length)
  for (let index = pages - 1; index >= 0; index -= 1) {
    const { list } = pages === 1 ? first : await reads.queue(index)
    const page = list.flatMap(({ outboxId, recipient, assetId, amount }) =>
      paid(outboxId.toString(), recipient.toString(), assetId.toString(), amount.toString()) ?? [])
    queued = [...page, ...queued.filter(({ id }) => page.every((each) => each.id !== id))]
  }
  return { waiting, queued }
}

// What the program asks the domain's gateway and Settlement. `late` says why the messages that it has shown last may not be
// all, if so.
export function readsOf(
  client: Pick<VaultClient, "source" | "zenon">, domainId: number, address: string,
): WithdrawReads & { late(momentum: bigint): Promise<string | undefined> } {
  const api = client.zenon.embedded.settlement
  // The batch up to which the gateway knew the messages when it showed the first page. What came later would stand there.
  let shown: bigint | null | undefined
  return {
    messages: async (cursor) => {
      const { gateway } = await client.source("latest")
      const page = (await gateway.getOutbox({ domainId, recipient: address, cursor })).unverified
      if (cursor === null) shown = page.batchId
      return page
    },
    relayed: async (id) => await api.isOutboxProcessed(Hash.parse(id)),
    final: async (batch) => {
      const held = await api.getBatch(domainId, Number(batch))
      if (held === null) throw new Error(`Settlement does not hold batch ${batch}`)
      return held.finalizeAtHeight
    },
    queue: async (index) => await api.getReleaseQueue(domainId, index),
    // Settlement counts the batches from zero.
    late: async (momentum) =>
      shown === undefined ? undefined : lagging(shown, await api.getBatch(domainId, Number(shown ?? -1n) + 1), momentum),
  }
}

// The block that relays a message. The client has checked its proof against the batch that Settlement holds.
export async function relaying(client: Pick<VaultClient, "source" | "zenon">, domainId: number, address: string, id: string) {
  const { gateway } = await client.source("latest")
  const proof = await gateway.getOutboxProof(id)
  if ("unverified" in proof) throw new Error(`Settlement does not hold the batch of the message ${id} yet`)
  if (proof.decoded.recipient !== address) throw new Error(`The message ${id} is not for this account`)
  return client.zenon.embedded.settlement.relayMessage(
    domainId, proof.batchId, Buffer.from(proof.message, "hex"), Buffer.from(proof.inclusionProof, "hex"),
  )
}

// What the program does with its client. `log` takes its lines.
export function withdrawing(
  client: Pick<VaultClient, "source" | "zenon" | "momentum" | "domain" | "publish" | "accepted">, domainId: number, address: string,
  log: (line: string, what: object) => void,
): Omit<OwnerIO<WithdrawState, WithdrawStep>, "wait"> {
  const api = client.zenon.embedded.settlement
  const reads = readsOf(client, domainId, address)
  // By which Momentum the program had first seen that nothing was on its way. A look can take some of them.
  let idle: bigint | undefined
  return {
    read: async () => {
      const momentum = await client.momentum()
      const { unpaid } = (await client.domain()).domain
      const found = await pending(reads, address)
      const late = await reads.late(momentum)
      if (late !== undefined) {
        // What it shows later may have been sent only just now.
        idle = undefined
        throw new Error(late)
      }
      idle = found.waiting.length + found.queued.length > 0 ? undefined : idle ?? await client.momentum()
      const deposit = { until: unpaid?.toString() ?? null, ...found, idle: idle?.toString() ?? null }
      return { state: { vault: { momentum: String(momentum) }, deposit } }
    },
    decide: async (state) => next(state),
    pays: () => false,
    submit: async ({ step, id }) => {
      const block = id === null ? api.releaseWithdrawals(domainId) : await relaying(client, domainId, address, id)
      const sendHash = (await client.accepted(await client.publish(block))).toString()
      log("SENT", { what: step, id, sendHash })
    },
    log: ({ step, reason }) => log("STEP", { step, reason }),
  }
}

async function main(configPath: string): Promise<void> {
  const { config, key, client } = await open(configPath, parseWithdrawConfig)
  const address = key.address.toString()
  const log = (line: string, what: object) => console.log(`VAULT_WITHDRAW_${line}`, JSON.stringify(what))
  log("STARTED", { address })
  await follow({ ...withdrawing(client, config.zenon.domainId, address, log), wait: waiter(client) }, config.intervalMs)
  client.close()
}

runProgram(import.meta.url, "VAULT_WITHDRAW", main)
