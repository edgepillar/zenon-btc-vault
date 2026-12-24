// Hands a deposit over to the SPV-checked vault, as a process of its own. It
// says what the owner's Bitcoin wallet has to pay, and once the wallet has
// made that transaction and the configuration names it, it proves the bitcoin
// to the vault, waits until it is deep enough, and then registers the deposit.
// `vault_evidence.spv_deposit` decides each step from the vault's proven state
// and the owner's Bitcoin node, and spv-owner.ts takes them.
//
// It starts only with the module that the configuration names, which nobody
// may be able to change. The bitcoin goes out only to a vault that follows the
// node's chain and that a relayer keeps moving. The owner alone can take it
// back after the CSV delay, with the refund key.
//
// It ends with 0 once the vault holds the deposit, or before the transaction
// is there, once it has said what to pay.
//
//   tsx spv-deposit.ts deposit.json
import { chainId, l1Caller } from "zeno-client"
import { QSR_ZTS, settlement, ZNN_ZTS } from "znn-typescript-sdk"
import { ConfigError, isInteger, isText, type Attached } from "./spv-client.js"
import {
  ask, checkOwner, follow, isHash, number, open, reads, reversed, runProgram, type OwnerConfig, type OwnerState, type OwnerStep,
} from "./spv-owner.js"

// The constants of the vault's module that shape a deposit.
export interface DepositParameters {
  // MAX_HEADERS and CHECKPOINT_DEPTH.
  maxHeaders: number
  depth: number
  // FUNDING_CONFIRMATIONS and CSV_DELAY.
  confirmations: number
  csvDelay: number
  // ADMISSION_FEE in ZNN's smallest unit.
  admissionFee: string
}

export interface DepositConfig extends OwnerConfig {
  // codeHash is the hash of the module that the owner has reviewed.
  vault: OwnerConfig["vault"] & { codeHash: string; parameters?: DepositParameters }
  // The name of the domain's network, from which its chain ID follows.
  network: string
  deposit: {
    asset: "ZNN" | "QSR"
    // In the asset's smallest unit, and in satoshis: the vault takes one unit
    // for each satoshi.
    amount: number
    // The payout's Taproot program, the key that takes the bitcoin back, and
    // the key of its cooperative release, all x-only and in hex.
    recipient: string
    refundKey: string
    cooperativeKey: string
    // The transaction that pays for it, as Bitcoin Core shows its txid, once
    // the owner's wallet has made it.
    txid?: string
  }
  // The confirmations that the bitcoin needs before the deposit goes out.
  confirmations: number
}

export interface DepositState extends OwnerState {
  deposit: { refundKey: string | null; registered: boolean; prepaid: string; quota: number | null }
}

export interface Step extends OwnerStep {
  step: "pay" | "prepay" | "admit" | "register" | "wait" | "registered" | "refused"
  outputKey: string
  // What the owner's wallet has to pay, as Bitcoin Core's `send` takes it.
  payment: { outputs: Record<string, string>[]; options: Record<string, number> } | null
}

const TOKENS = { ZNN: ZNN_ZTS, QSR: QSR_ZTS }
// The regtest fixture's.
const FIXTURE: Pick<DepositParameters, "confirmations" | "admissionFee"> = { confirmations: 2, admissionFee: "100000000" }

function fail(message: string): never {
  throw new ConfigError(`The deposit's configuration ${message}`)
}

// Checks the configuration's shape and ranges.
export function parseConfig(text: string): DepositConfig {
  const config = JSON.parse(text) as DepositConfig
  if (typeof config !== "object" || config === null) fail("is not an object")
  checkOwner(config, fail)
  const { vault: { codeHash, parameters }, deposit } = config
  if (!isHash(codeHash)) fail("needs the hash of the vault's module")
  if (parameters !== undefined &&
    !(isInteger(parameters.csvDelay, 1) && parameters.csvDelay <= 0xffff && /^[0-9]+$/.test(parameters.admissionFee))) {
    fail("needs the vault's CSV delay, at most 65535 blocks, and its admission fee")
  }
  if (!isText(config.network)) fail("needs the name of the domain's network")
  if (!deposit || !Object.hasOwn(TOKENS, deposit.asset) || !isInteger(deposit.amount, 330)) {
    fail("needs the deposit's asset, ZNN or QSR, and its amount, at least 330 satoshis")
  }
  if (![deposit.recipient, deposit.refundKey, deposit.cooperativeKey].every(isHash) || deposit.refundKey === deposit.cooperativeKey) {
    fail("needs the payout's recipient, the refund key and another cooperative key")
  }
  if (deposit.txid !== undefined && !isHash(deposit.txid)) fail("needs the transaction's txid, or none before there is one")
  const least = (parameters ?? FIXTURE).confirmations
  if (!isInteger(config.confirmations, least)) fail(`needs ${least} confirmations of the bitcoin at least`)
  return config
}

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")

async function main(configPath: string): Promise<void> {
  const { config, key, client } = await open(configPath, parseConfig)
  const { vault: { contract, codeHash, parameters }, deposit, confirmations } = config
  const chain = chainId(config.network).toString()
  if (await client.chain() !== chain) throw new ConfigError(`The gateway's domain is not on the network ${config.network}`)
  const module = await client.module()
  if (module.codeHash !== codeHash || !module.immutable) {
    throw new ConfigError(`The contract ${contract} has another module, or one that its owner can change`)
  }
  const token = TOKENS[deposit.asset]
  const asset = settlement.assetIdFromZts(token)
  const terms = {
    chain, contract, owner: hex(key.address.getBytes()), asset: asset.toString(), amount: deposit.amount, recipient: deposit.recipient,
    refundKey: deposit.refundKey, cooperativeKey: deposit.cooperativeKey,
  }
  const txid = deposit.txid ?? null
  const outpoint = txid === null ? undefined : [reversed(txid), 0n]
  const fee: Attached = { token: ZNN_ZTS, amount: BigInt((parameters ?? FIXTURE).admissionFee) }
  const caller = l1Caller(key.address).getBytes()
  // The fee goes with an admission that is not paid ahead.
  let prepaid = false
  console.log("SPV_DEPOSIT_STARTED", JSON.stringify({ caller: key.address.toString(), contract, txid }))
  const last = await follow<DepositState, Step>({
    ...reads(client, config, async ({ leaf, quota }, vault) => {
      const about = async (name: string) => outpoint === undefined ? null : await leaf(name, outpoint)
      const kept = await quota()
      const ahead = number(await leaf("prepaid", [caller])) ?? "0"
      prepaid = ahead !== "0"
      return {
        vault,
        deposit: {
          refundKey: await about("refund_keys"), registered: await about("registrations") !== null, prepaid: ahead,
          quota: kept === undefined ? null : kept.purchased - kept.used,
        },
      }
    }),
    decide: async (state) => await ask<Step>(config, "spv_deposit", { ...state, terms, txid, confirmations }),
    pays: ({ step }) => step !== "admit" || !prepaid,
    submit: async (step) => {
      const evidence = step.evidence === null ? Buffer.alloc(0) : Buffer.from(step.evidence, "hex")
      const amount = BigInt(deposit.amount)
      const [args, attached]: [Parameters<typeof client.call>[1], Attached | undefined] =
        step.step === "prepay" ? [[], fee]
        : step.step === "register" ? [[...outpoint ?? [], amount, Buffer.from(deposit.recipient, "hex")], { token, amount }]
        : [[0n, key.address.toString(), asset.getBytes(), amount,
          ...[deposit.recipient, step.outputKey, deposit.refundKey].map((value) => Buffer.from(value, "hex")), evidence,
        ], prepaid ? undefined : fee]
      await client.call(step.method ?? "", args, evidence.length, (record) => console.log("SPV_DEPOSIT_CALL", JSON.stringify(record)),
        attached)
    },
    log: ({ step, reason }) => console.log("SPV_DEPOSIT_STEP", JSON.stringify({ step, reason })),
  }, config.intervalMs)
  client.close()
  if (last.payment !== null) console.log("SPV_DEPOSIT_PAYMENT", JSON.stringify(last.payment))
  if (last.step === "refused") throw new Error(last.reason)
}

runProgram(import.meta.url, "SPV_DEPOSIT", main)
