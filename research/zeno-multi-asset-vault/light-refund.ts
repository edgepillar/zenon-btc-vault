// Gets a depositor's refund from the vault that holds a Bitcoin light client, as a process of its own. The depositor has
// taken its bitcoin back with a CSV refund, and one of the refunds that it signed is in a block or will be. Once the
// client in the vault has held that block deep enough for long enough, the program asks the vault for the deposit with
// the proof of the refund. A long coinbase of the block goes first, in pieces. It follows the refund when a heavier
// chain moves or replaces it. `vault_evidence.light_owner` decides each step, and light-owner.ts has the rest.
//
// It ends with 0 once the vault has paid, and the domain's executor sends the deposit on to the owner's account.
//
//   tsx light-refund.ts refund.json
import { checkLightOwner, lightIO, recordKey, type LightOwnerConfig, type LightState, type LightStep } from "./light-owner.js"
import { checkRules, readRules } from "./light-rules.js"
import { ConfigError } from "./spv-client.js"
import { follow, isHash, open, reversed, runProgram } from "./spv-owner.js"

export interface LightRefundConfig extends LightOwnerConfig {
  // The Bitcoin output that backs the deposit, and every refund of it that the depositor has signed, by their txids as
  // Bitcoin Core shows them.
  deposit: { txid: string; refunds: string[] }
}

function fail(message: string): never {
  throw new ConfigError(`The refund's configuration ${message}`)
}

// Checks the configuration's shape and ranges.
export function parseRefundConfig(text: string): LightRefundConfig {
  const config = JSON.parse(text) as LightRefundConfig
  if (typeof config !== "object" || config === null) fail("is not an object")
  checkLightOwner(config, fail)
  const { deposit } = config
  if (!deposit || !isHash(deposit.txid)) fail("needs the txid of the output's transaction")
  if (!Array.isArray(deposit.refunds) || deposit.refunds.length === 0 || !deposit.refunds.every(isHash)) {
    fail("needs the txid of every refund that the depositor has signed")
  }
  return config
}

async function main(configPath: string): Promise<void> {
  const { config, key, client } = await open(configPath, parseRefundConfig)
  const { vault: { contract }, deposit } = config
  const rules = await readRules(config.vault.rules)
  await checkRules(client, contract, rules)
  console.log("LIGHT_REFUND_STARTED", JSON.stringify({ caller: key.address.toString(), contract, txid: deposit.txid }))
  const owner = Buffer.from(key.address.getBytes()).toString("hex")
  const io = lightIO(client, config, rules, "refund", { owner, deposit }, recordKey(deposit.txid))
  const outpoint = [reversed(deposit.txid), 0n]
  const last = await follow<LightState, LightStep>({
    ...io,
    pays: () => false,
    submit: async (step) => {
      const evidence = Buffer.from(step.evidence ?? "", "hex")
      const args = step.step === "coinbase" ? [...outpoint, BigInt(step.at ?? 0), evidence] : [...outpoint, evidence]
      await client.call(step.method ?? "", args, evidence.length, (record) => {
        io.own.made(record)
        console.log("LIGHT_REFUND_CALL", JSON.stringify(record))
      })
    },
    log: ({ step, reason }) => console.log("LIGHT_REFUND_STEP", JSON.stringify({ step, reason })),
  }, config.intervalMs)
  client.close()
  if (last.step !== "refunded") throw new Error(last.reason)
}

runProgram(import.meta.url, "LIGHT_REFUND", main)
