// Says how a vault that holds a Bitcoin light client stands, once, for anybody with a Bitcoin node of their own. It needs
// no key. The relayer's alerts all come from the relayer's machine, so a relayer that is down, or that lost its network,
// tells nobody. Run on another machine every few minutes, this notices that as well.
//
// It reads the vault's state as Settlement's newest batch proves it, and Settlement's own word on the domain.
// `vault_evidence.light_status` compares the client with the node's chain. It prints what it sees as one line of JSON,
// with a finding for each thing that needs somebody's attention. It ends with 0 if there is none and with 1 if there is
// one, or if it cannot tell.
//
//   tsx light-status.ts status.json
import { settlement } from "znn-typescript-sdk"
import { decided, HEAD_KEY, recordKey, TOKENS } from "./light-owner.js"
import { python } from "./light-relayer-service.js"
import {
  changing, checkNode, checkPlace, ConfigError, isInteger, retried, unpaying, VaultClient, type NodeConfig, type PlaceConfig,
  type RuntimeChange, type Snapshot,
} from "./spv-client.js"
import { isHash, prepare, runProgram } from "./spv-owner.js"

export interface LightStatusConfig extends PlaceConfig {
  // With codeHash it also checks that the contract has this module, and that nobody can change it.
  vault: { contract: string; interface: string; codeHash?: string }
  bitcoin: NodeConfig
  // Above what a finding is raised: how many of the node's blocks the client lacks, for how many Momentums no input has
  // reached it, and for how many the domain's oldest input waits for a batch. And below how many bytes of storage quota.
  // With `room` it also says when the vault has room for fewer blocks to come than it needs to take a deposit, and with `age`
  // when the node has seen no block for so many minutes.
  limits: { behind: number; silent: number; waiting: number; storage: number; room?: number; age?: number }
  // The txid of a payment, to see what the vault holds for it.
  txid?: string
  // The hash of an announced change of the domain's runtime that is no news any more.
  knownChange?: string
}

interface Survey {
  root: number
  rootHash: string
  tip: number
  tipHash: string
  node: number
  lacks: number | null
  lastInput: number
  room: number
  deposit: "none" | "registered" | "authorized" | "refunded" | null
  findings: Record<string, string>
}

function fail(message: string): never {
  throw new ConfigError(`The configuration ${message}`)
}

// Checks the configuration's shape and ranges.
export function parseStatusConfig(text: string): LightStatusConfig {
  const config = JSON.parse(text) as LightStatusConfig
  if (typeof config !== "object" || config === null) fail("is not an object")
  checkPlace(config, fail)
  checkNode(config.bitcoin, fail)
  const { vault: { codeHash }, limits, txid, knownChange } = config
  if (codeHash !== undefined && !isHash(codeHash)) fail("needs the hash of the vault's module, or none")
  if (!limits || ![limits.behind, limits.silent, limits.waiting, limits.storage, limits.room ?? 0].every((limit) => isInteger(limit, 0))) {
    fail("needs limits for the blocks behind, the Momentums without an input or a batch, and the storage quota")
  }
  if (limits.age !== undefined && !isInteger(limits.age, 1)) fail("needs for how many minutes the node may see no block, or no such limit")
  if (txid !== undefined && !isHash(txid)) fail("needs a payment's txid, or none")
  if (knownChange !== undefined && !isHash(knownChange)) fail("needs the hash of an announced change, or none")
  return config
}

// What Settlement and the contract say beside the client. The oldest input without a batch waits since the Momentum
// `waitingSince`, if there is one, and a domain without storage quotas has no `quotaLeft`. `mostPaid` is how much of each
// coin a batch may pay out, in its smallest unit. The vault could not pay back more in one deposit, and Settlement takes
// none of a coin that has 0 there.
export interface Around {
  momentum: number
  codeHash: string | null
  immutable: boolean
  quotaLeft: number | null
  closed: string | null
  unpaid: string | null
  change: RuntimeChange | null
  waitingSince: number | null
  mostPaid: Record<keyof typeof TOKENS, string>
}

// Asks Settlement and the contract for all of that.
export async function surroundings(
  client: Pick<VaultClient, "module" | "domain" | "momentum" | "change" | "mostPaid">, batch: Pick<Snapshot, "quota">,
): Promise<Around> {
  const most = async (coin: keyof typeof TOKENS) => String(await client.mostPaid(settlement.assetIdFromZts(TOKENS[coin])))
  const [kept, module, { domain: { closed, unpaid, waitingSince } }, momentum, change, ZNN, QSR] = await Promise.all([
    retried(batch.quota), client.module(), client.domain(), client.momentum().then(Number), client.change(), most("ZNN"), most("QSR"),
  ])
  return {
    momentum, ...module, quotaLeft: kept === undefined ? null : kept.purchased - kept.used, closed: closed?.reason ?? null,
    unpaid: unpaid?.toString() ?? null, change: change ?? null,
    waitingSince: waitingSince === undefined ? null : Number(waitingSince), mostPaid: { ZNN, QSR },
  }
}

export function around(
  seen: Around, limits: LightStatusConfig["limits"], codeHash?: string, knownChange?: string,
): Record<string, string> {
  const { momentum, waitingSince, closed, unpaid, change, quotaLeft } = seen
  const findings: Record<string, string> = {}
  if (codeHash !== undefined && (seen.codeHash !== codeHash || !seen.immutable)) {
    findings.module = "The contract has another module, or one that its owner can change"
  }
  if (closed !== null) findings.closed = `Settlement takes no calls: ${closed}`
  if (unpaid !== null) findings.unpaid = unpaying(unpaid)
  if (change !== null && change.hash !== knownChange) findings.change = changing(change)
  if (waitingSince !== null && momentum - waitingSince > limits.waiting) {
    findings.waiting = `The domain's oldest input has waited for a batch for ${momentum - waitingSince} Momentums`
  }
  if (quotaLeft !== null && quotaLeft < limits.storage) findings.storage = `The vault has ${quotaLeft} bytes of storage quota left`
  return findings
}

// What the comparison with the node's chain has to know besides the vault's values. Where the configuration leaves a limit out, the
// comparison says nothing of it.
export const compared = ({ behind, silent, room, age }: LightStatusConfig["limits"], momentum: number, txid?: string) =>
  ({ momentum, behind, silent, room: room ?? 0, age: age ?? null, txid: txid ?? null })

async function main(configPath: string): Promise<void> {
  const { config, iface } = await prepare(configPath, parseStatusConfig)
  const { zenon, vault: { contract, codeHash }, bitcoin: { rpcPort, cookie }, limits, repository, txid, knownChange } = config
  const client = await VaultClient.connect({ zenon, contract, iface })
  const batch = await client.snapshot("latest", `0x${HEAD_KEY}`)
  const values: Record<string, string | null> = { [HEAD_KEY]: await batch.leaf(`0x${HEAD_KEY}`) }
  if (txid !== undefined) values[recordKey(txid)] = await batch.leaf(`0x${recordKey(txid)}`)
  const seen = await surroundings(client, batch)
  const survey = await decided<Survey>(values, async (known) => await python(repository, [
    "vault_evidence.light_status", "--rpc-port", String(rpcPort), "--cookie", cookie,
  ], JSON.stringify({ values: known, ...compared(limits, seen.momentum, txid) })),
  async (missing) => await batch.leaf(`0x${missing}`))
  client.close()
  const findings = { ...around(seen, limits, codeHash, knownChange), ...survey.findings }
  console.log("LIGHT_STATUS", JSON.stringify({ ...survey, ...seen, findings }))
  if (Object.keys(findings).length > 0) throw new Error(Object.values(findings).join(". "))
}

runProgram(import.meta.url, "LIGHT_STATUS", main)
