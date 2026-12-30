// Hands a deposit over to the vault that holds a Bitcoin light client, as a process of its own. It says what the owner's
// Bitcoin wallet has to pay, and once the wallet has made that transaction and the configuration names it, it waits
// until the client in the vault has held the transaction's block deep enough for long enough, and then registers the
// deposit with the proof of its funding. `vault_evidence.light_owner` decides each step, and light-owner.ts has the
// rest.
//
// It starts only with the module that the configuration names, which nobody may be able to change. The bitcoin goes out
// only to a vault whose client follows the node's chain and that somebody keeps running, and only once the owner's account
// holds the deposit and the vault's fee, and Settlement takes deposits. The owner alone can take the bitcoin back after the
// CSV delay, with the refund key. A deposit above what the domain pays out in one batch would never come back, so the
// program hands none over. And while a change of the domain's runtime is announced, neither the bitcoin nor the deposit goes
// out unless the configuration names that change: a deposit may not come back before it.
//
// With `authorize` it also takes the deposit's one authorization, which allows the payout of the bitcoin. An owner who wants
// to wait with that starts it again later.
//
// It ends with 0 once the vault has what the owner wants, or before the transaction is there, once it has said what to pay.
//
//   tsx light-deposit.ts deposit.json
import { QSR_ZTS, settlement, ZNN_ZTS } from "znn-typescript-sdk"
import { checkLightOwner, checkModule, lightIO, recordKey, type LightOwnerConfig, type LightState, type LightStep } from "./light-owner.js"
import { readRules } from "./light-rules.js"
import { changing, ConfigError, isInteger, isText, unpaying, type CallRecord, type RuntimeChange } from "./spv-client.js"
import { follow, isHash, open, reversed, runProgram } from "./spv-owner.js"
import type { DomainView } from "./spv-relayer.js"

export interface LightDepositConfig extends LightOwnerConfig {
  // codeHash is the hash of the module that the owner has reviewed.
  vault: LightOwnerConfig["vault"] & { codeHash: string }
  // The name of the domain's network, from which its chain ID follows.
  network: string
  // The hash of an announced change of the domain's runtime that the owner has looked at and takes.
  knownChange?: string
  deposit: {
    asset: "ZNN" | "QSR"
    // The deposit, which comes back with the bitcoin's refund, in the asset's smallest unit. The vault's fee goes along.
    amount: number
    // The bitcoin in the output, in satoshis. Owner and recipient agree on how much deposit stands for it.
    sats: number
    // The payout's Taproot program, the key that takes the bitcoin back, and the key of its cooperative release, all
    // x-only and in hex.
    recipient: string
    refundKey: string
    cooperativeKey: string
    // The transaction that pays for it, as Bitcoin Core shows its txid, once the owner's wallet has made it.
    txid?: string
    // Whether the owner allows the payout, no by default.
    authorize?: boolean
  }
}

interface Step extends LightStep {
  outputKey: string
  // What the owner's wallet has to pay, as Bitcoin Core's `send` takes it.
  payment: { outputs: Record<string, string>[]; options: Record<string, number> } | null
}

const TOKENS = { ZNN: ZNN_ZTS, QSR: QSR_ZTS }

function fail(message: string): never {
  throw new ConfigError(`The deposit's configuration ${message}`)
}

// Checks the configuration's shape and ranges.
export function parseDepositConfig(text: string): LightDepositConfig {
  const config = JSON.parse(text) as LightDepositConfig
  if (typeof config !== "object" || config === null) fail("is not an object")
  checkLightOwner(config, fail)
  const { vault: { codeHash }, deposit } = config
  if (!isHash(codeHash)) fail("needs the hash of the vault's module")
  if (!isText(config.network)) fail("needs the name of the domain's network")
  if (config.knownChange !== undefined && !isHash(config.knownChange)) fail("needs the hash of an announced change, or none")
  if (!deposit || !Object.hasOwn(TOKENS, deposit.asset) || !isInteger(deposit.amount, 1) ||
    !isInteger(deposit.sats, 330)) {
    fail("needs the deposit's asset, ZNN or QSR, its amount, and the bitcoin in at least 330 satoshis")
  }
  if (![deposit.recipient, deposit.refundKey, deposit.cooperativeKey].every(isHash) || deposit.refundKey === deposit.cooperativeKey) {
    fail("needs the payout's recipient, the refund key and another cooperative key")
  }
  if (deposit.txid !== undefined && !isHash(deposit.txid)) fail("needs the transaction's txid, or none before there is one")
  if (deposit.authorize !== undefined && typeof deposit.authorize !== "boolean") fail("needs true or false for the authorization")
  return config
}

// Why an account cannot hand the deposit and its fee over, if it cannot.
export function short(held: bigint, needed: bigint, asset: string): string | undefined {
  return held >= needed ? undefined : `The account holds ${held} of the ${needed} units of ${asset} that the deposit and its fee take. ` +
    "What it has not received yet does not count"
}

// Why nothing goes out while a change of the domain's runtime waits, unless the owner knows it.
export function unknown(change: RuntimeChange | undefined, known?: string): string | undefined {
  return change === undefined || change.hash === known ? undefined : `${changing(change)}. The deposit may not come back before it. ` +
    "Look at what changes. To go on all the same, name that hash as knownChange"
}

// Why the vault could not pay the deposit back, if it could not. A domain bounds what its contracts may pay out in one batch,
// and not what goes in. Settlement takes ZNN and QSR only once there is such a bound.
export function stuck(deposit: bigint, most: bigint, asset: string): string | undefined {
  if (most === 0n) return `Settlement takes no ${asset} on this domain, whose administrator has set nothing for it yet`
  return deposit <= most ? undefined : `The domain pays out at most ${most} units of ${asset} in a batch, so a deposit of ${deposit} ` +
    "would stay in the vault"
}

// What the program asks before anything goes out.
export interface Asked {
  // The most that a batch pays out of the deposit's asset.
  most(): Promise<bigint>
  domain(): Promise<Pick<DomainView, "closed" | "unpaid">>
  change(): Promise<RuntimeChange | undefined>
  // What the account has too little of.
  lacking(): Promise<string | undefined>
}

// The step that is left of a decision. No deposit goes to a vault from which it could not come back, whatever the vault's own
// state says, and no bitcoin for a deposit that could not follow now.
export async function guarded(step: Step, asked: Asked, amount: bigint, asset: string, known?: string): Promise<Step> {
  if (step.step !== "pay" && step.step !== "register") return step
  const none = { ...step, method: null, payment: null }
  const kept = stuck(amount, await asked.most(), asset)
  if (kept !== undefined) return { ...none, step: "refused", reason: kept }
  const early = async () => {
    const { closed, unpaid } = await asked.domain()
    if (unpaid !== undefined) return `${unpaying(unpaid)}, so no deposit could come back`
    const change = unknown(await asked.change(), known)
    if (change !== undefined || step.step === "register") return change
    return closed === undefined ? await asked.lacking() : `Settlement takes no deposit: ${closed.reason}`
  }
  const reason = await early()
  return reason === undefined ? step : { ...none, step: "wait", reason }
}

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")

async function main(configPath: string): Promise<void> {
  const { config, key, client } = await open(configPath, parseDepositConfig)
  const { vault: { contract, codeHash }, deposit } = config
  const rules = await readRules(config.vault.rules, codeHash)
  const chain = await checkModule(client, config.network, contract, codeHash)
  const token = TOKENS[deposit.asset]
  const asset = settlement.assetIdFromZts(token)
  const terms = {
    chain, contract, owner: hex(key.address.getBytes()), asset: asset.toString(),
    amount: deposit.amount, sats: deposit.sats, recipient: deposit.recipient, refundKey: deposit.refundKey,
    cooperativeKey: deposit.cooperativeKey,
  }
  const txid = deposit.txid ?? null
  console.log("LIGHT_DEPOSIT_STARTED", JSON.stringify({ caller: key.address.toString(), contract, txid }))
  const held = { txid, authorize: deposit.authorize ?? false }
  const amount = BigInt(deposit.amount) + BigInt(rules.fees[deposit.asset])
  const lacking = async () => short(await client.balance(token), amount, deposit.asset)
  const asked: Asked = {
    most: async () => await client.mostPaid(asset), domain: async () => (await client.domain()).domain,
    change: async () => await client.change(), lacking,
  }
  const io = lightIO(client, config, rules, "deposit", { terms, deposit: held }, txid === null ? null : recordKey(txid))
  const last = await follow<LightState, Step>({
    ...io,
    decide: async (state) =>
      await guarded(await io.decide(state) as Step, asked, BigInt(deposit.amount), deposit.asset, config.knownChange),
    pays: ({ step }) => step === "register",
    submit: async (step) => {
      const told = (record: CallRecord) => {
        io.own.made(record)
        console.log("LIGHT_DEPOSIT_CALL", JSON.stringify(record))
      }
      const evidence = Buffer.from(step.evidence ?? "", "hex")
      const sats = BigInt(deposit.sats)
      const [recipient, outputKey, refundKey] = [deposit.recipient, step.outputKey, deposit.refundKey]
        .map((value) => Buffer.from(value, "hex"))
      if (step.method === "authorize") {
        await client.call("authorize", [reversed(txid ?? ""), 0n, asset.getBytes(), sats, recipient], 0, told)
        return
      }
      const reason = await lacking()
      if (reason !== undefined) throw new Error(reason)
      const args = [0n, sats, key.address.toString(), recipient, outputKey, refundKey, evidence]
      await client.call(step.method ?? "", args, evidence.length, told, { token, amount })
    },
    log: ({ step, reason }) => console.log("LIGHT_DEPOSIT_STEP", JSON.stringify({ step, reason })),
  }, config.intervalMs)
  client.close()
  if (last.payment !== null) console.log("LIGHT_DEPOSIT_PAYMENT", JSON.stringify(last.payment))
  if (last.step === "refused") throw new Error(last.reason)
}

runProgram(import.meta.url, "LIGHT_DEPOSIT", main)
