// Tells whoever holds the key of a deposit's cooperative release when the payout may go out, as a process of its own. It
// watches the vault that holds a Bitcoin light client until the depositor has authorized the payout, and the holder's
// own Bitcoin node for the payment and for how many blocks are left before the depositor could take the bitcoin back.
// `vault_evidence.light_release` decides that.
//
// It believes the vault only in a batch that Settlement has finalized, and only with the module that the configuration
// names, which nobody may be able to change. A domain without a withdrawal delay finalizes each batch at once, and a
// longer chain can still replace Zenon's newest Momentums. The bitcoin would be gone then, and the deposit perhaps not
// in the vault. So the authorization also has to lie some Momentums deep. The program has no key of its own and signs
// nothing. Once the payout may go out it prints the output to spend, the recipient, and the first block that could hold
// a refund instead, and ends with 0. The holder signs and sends the payout then, with light_wallet.py if several share
// the key. After a wait it has to be asked again.
//
// It ends with 1 if no payout may go out any more, with the reason.
//
//   tsx light-release.ts release.json
import { Address, settlement } from "znn-typescript-sdk"
import { checkModule, recordKey, TOKENS } from "./light-owner.js"
import { python, SEARCH_TIMEOUT_MS } from "./light-relayer-service.js"
import { readRules } from "./light-rules.js"
import {
  checkNode, checkPlace, ConfigError, isInteger, isText, retried, VaultClient, type NodeConfig, type PlaceConfig,
} from "./spv-client.js"
import { follow, isHash, prepare, runProgram, waiter, type OwnerStep } from "./spv-owner.js"

export interface LightReleaseConfig extends PlaceConfig {
  // codeHash is the hash of the module that the holder has reviewed, and its rules are the file that the build writes.
  vault: { contract: string; interface: string; codeHash: string; rules: string }
  // The name of the domain's network, from which its chain ID follows.
  network: string
  // The holder's own node.
  bitcoin: NodeConfig
  // What the holder and the depositor have agreed on, as in the depositor's own configuration, with the depositor's
  // address and the payment's txid as Bitcoin Core shows it.
  deposit: {
    owner: string
    asset: "ZNN" | "QSR"
    amount: number
    sats: number
    recipient: string
    refundKey: string
    cooperativeKey: string
    txid: string
  }
  // How many blocks the payout has to have for itself. It should confirm within them even while fees are high.
  blocks: number
  // How many Momentums deep the depositor's authorization has to lie, 360 by default, which is an hour.
  deep?: number
  // For how many minutes the node may have seen no block, 180 by default. One that has lost its network counts too many
  // blocks left.
  age?: number
  // The height from which the node looks for the payment.
  from?: number
  intervalMs: number
}

interface Step extends OwnerStep {
  step: "wait" | "release" | "refused" | "late" | "over"
  // The height of the first block that could hold the depositor's refund.
  before: number | null
  // The output that the payout spends, and the recipient that gets its sats, less the fee.
  payout: { txid: string; vout: number; height: number; sats: number; script: string; address: string } | null
}

interface State {
  vault: { momentum: string }
  // `stays` says whether the input that wrote the record last lies deep enough.
  deposit: { record: string | null; stays: boolean }
}

const DEEP = 360
// The bytes of the vault's record that hold the index of the input that wrote it last, as `Vault.read` in light_owner.py reads
// them.
const WRITER = [111, 119] as const

// The index of the input that has written a record last.
export function writer(record: string): bigint {
  const [from, to] = WRITER
  const bytes = Buffer.from(record, "hex")
  if (bytes.length < to) throw new Error("Expected a vault's record")
  return bytes.subarray(from, to).readBigUInt64BE()
}

// The vault's record in the newest batch that Settlement has finalized, and whether the input that wrote it last lies `deep`
// Momentums deep.
export async function recorded(client: Pick<VaultClient, "snapshot">, key: string, deep: number): Promise<State["deposit"]> {
  const batch = await client.snapshot("finalized", key)
  const record = await batch.leaf(key)
  return { record, stays: record !== null && await batch.lies(writer(record), deep) }
}

// What is left of a decision. No payout goes out while a longer chain could still take the authorization away.
export function settled(step: Step, stays: boolean, deep: number): Step {
  return step.step !== "release" || stays ? step : {
    ...step, step: "wait", payout: null,
    reason: `The authorization lies less than ${deep} Momentums deep, so a longer chain could still take it away`,
  }
}

function fail(message: string): never {
  throw new ConfigError(`The release's configuration ${message}`)
}

// Checks the configuration's shape and ranges.
export function parseReleaseConfig(text: string): LightReleaseConfig {
  const config = JSON.parse(text) as LightReleaseConfig
  if (typeof config !== "object" || config === null) fail("is not an object")
  checkPlace(config, fail)
  checkNode(config.bitcoin, fail)
  const { vault: { codeHash, rules }, deposit, blocks, age, deep } = config
  if (!isHash(codeHash)) fail("needs the hash of the vault's module")
  if (!isText(rules)) fail("needs the file with the module's rules")
  if (!isText(config.network)) fail("needs the name of the domain's network")
  if (!deposit || !/^z1[0-9a-z]{38}$/.test(deposit.owner) || !Object.hasOwn(TOKENS, deposit.asset) ||
    !isInteger(deposit.amount, 1) || !isInteger(deposit.sats, 330)) {
    fail("needs the depositor's address, the deposit's asset, ZNN or QSR, its amount, and the bitcoin in at least 330 satoshis")
  }
  if (![deposit.recipient, deposit.refundKey, deposit.cooperativeKey, deposit.txid].every(isHash)) {
    fail("needs the payout's recipient, both keys and the payment's txid")
  }
  if (!isInteger(blocks, 1)) fail("needs how many blocks the payout has to have for itself")
  if (deep !== undefined && !isInteger(deep, 1)) fail("needs how many Momentums deep the authorization has to lie, or none of its own")
  if (age !== undefined && !isInteger(age, 1)) fail("needs for how many minutes the node may see no block, or no such limit")
  if (config.from !== undefined && !isInteger(config.from, 0)) fail("needs the height from which to look as a whole number")
  if (!isInteger(config.intervalMs, 1)) fail("needs an interval")
  return config
}

async function main(configPath: string): Promise<void> {
  const { config, iface } = await prepare(configPath, parseReleaseConfig)
  const { zenon, vault: { contract, codeHash }, deposit, bitcoin: { rpcPort, cookie } } = config
  const { funding, csvDelay } = await readRules(config.vault.rules, codeHash)
  const client = await VaultClient.connect({ zenon, contract, iface })
  const chain = await checkModule(client, config.network, contract, codeHash)
  const { txid, asset, amount, sats, recipient, refundKey, cooperativeKey } = deposit
  const owner = Buffer.from(Address.parse(deposit.owner).getBytes()).toString("hex")
  const terms = {
    chain, contract, owner, asset: settlement.assetIdFromZts(TOKENS[asset]).toString(), amount, sats, recipient, refundKey,
    cooperativeKey,
  }
  const key = `0x${recordKey(txid)}`
  const { deep = DEEP } = config
  console.log("LIGHT_RELEASE_STARTED", JSON.stringify({ contract, txid }))
  const last = await follow<State, Step>({
    read: async () => ({
      state: await retried(async () => {
        const deposit = await recorded(client, key, deep)
        return { vault: { momentum: String(await client.momentum()) }, deposit }
      }),
    }),
    decide: async ({ deposit: { record, stays } }) => settled(await python<Step>(config.repository, [
      "vault_evidence.light_release", "--rpc-port", String(rpcPort), "--cookie", cookie,
    ], JSON.stringify({
      record, terms, txid, blocks: config.blocks, from: config.from ?? 0, rules: { depth: funding.depth, csvDelay },
      ...(config.age === undefined ? {} : { age: config.age }),
    }), SEARCH_TIMEOUT_MS), stays, deep),
    // It calls nothing.
    pays: () => false,
    submit: async () => undefined,
    wait: waiter(client),
    log: ({ step, reason }) => console.log("LIGHT_RELEASE_STEP", JSON.stringify({ step, reason })),
  }, config.intervalMs)
  client.close()
  if (last.payout === null) throw new Error(last.reason)
  console.log("LIGHT_RELEASE_PAYOUT", JSON.stringify({ ...last.payout, before: last.before }))
}

runProgram(import.meta.url, "LIGHT_RELEASE", main)
