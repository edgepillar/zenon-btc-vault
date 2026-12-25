// Gets a depositor's refund from the SPV-checked vault, as a process of its
// own. The depositor has taken its bitcoin back with a CSV refund, and one of
// the refunds that it signed is in a block or will be. The program then
// records it in the vault, claims it, waits out the delivery delay and has
// the deposit paid out. It follows the refund when a heavier chain moves or
// replaces it. `vault_evidence.spv_refund` decides each step from the vault's
// proven state and the depositor's Bitcoin node, and spv-owner.ts takes them.
//
// It ends with 0 once the vault has paid, and the domain's executor sends the
// deposit on to the owner's account.
//
//   tsx spv-refund.ts refund.json
import { ConfigError, isInteger } from "./spv-client.js"
import {
  ask, checkOwner, follow, isHash, number, open, reads, reversed, runProgram, type OwnerConfig, type OwnerStep, type VaultState,
} from "./spv-owner.js"

// The constants of the vault's module that shape the owner's calls.
export interface RefundParameters {
  // MAX_HEADERS and CHECKPOINT_DEPTH.
  maxHeaders: number
  depth: number
  // REFUND_CONFIRMATIONS, DELIVERY_DELAY, CLAIM_LIFE and MOVE_DELAY.
  confirmations: number
  deliveryDelay: number
  claimLife: number
  moveDelay: number
}

export interface RefundConfig extends OwnerConfig {
  vault: OwnerConfig["vault"] & { parameters?: RefundParameters }
  // The Bitcoin output that backs the deposit, and every refund of it that
  // the depositor has signed, by their txids as Bitcoin Core shows them.
  deposit: { txid: string; vout: number }
  refunds: string[]
}

export interface RefundState {
  vault: VaultState & { moved: string | null; reorganized: string | null }
  deposit: {
    registered: boolean
    funded: number
    recorded: string | null
    anchor: string | null
    anchorHeight: number | null
    anchorWork: string | null
    revision: string | null
    claim: string | null
    claimed: string | null
    delivered: boolean
  }
}

export interface Step extends OwnerStep {
  step: "record" | "hold" | "reanchor" | "replace" | "claim" | "approve" | "wait" | "delivered"
  // The revision that the call expects, or the claim that a delivery names.
  number: string | null
  // The block that a claim names.
  block: string | null
}

function fail(message: string): never {
  throw new ConfigError(`The refund's configuration ${message}`)
}

// Checks the configuration's shape and ranges.
export function parseConfig(text: string): RefundConfig {
  const config = JSON.parse(text) as RefundConfig
  if (typeof config !== "object" || config === null) fail("is not an object")
  checkOwner(config, fail)
  const { parameters } = config.vault
  if (parameters !== undefined) {
    const { deliveryDelay, claimLife, moveDelay } = parameters
    if (![deliveryDelay, claimLife, moveDelay].every((value) => isInteger(value, 1)) || deliveryDelay >= claimLife) {
      fail("needs the vault's delays, with deliveryDelay below claimLife")
    }
  }
  if (!config.deposit || !isHash(config.deposit.txid) || !isInteger(config.deposit.vout, 0)) {
    fail("needs the txid and the vout of the deposit's Bitcoin output")
  }
  if (!Array.isArray(config.refunds) || config.refunds.length === 0 || !config.refunds.every(isHash)) {
    fail("needs the txids of the deposit's refunds")
  }
  return config
}

async function main(configPath: string): Promise<void> {
  const { config, key, client } = await open(configPath, parseConfig)
  const outpoint = [reversed(config.deposit.txid), BigInt(config.deposit.vout)]
  console.log("SPV_REFUND_STARTED", JSON.stringify({
    caller: key.address.toString(), contract: config.vault.contract, deposit: config.deposit,
  }))
  await follow<RefundState, Step>({
    ...reads(client, config, async ({ leaf }, vault) => {
      const about = (name: string) => leaf(name, outpoint)
      const fields = await leaf("checkpoint_fields")
      const height = await about("refund_anchor_heights")
      return {
        vault: {
          ...vault,
          // The Momentum of the finalization is in bytes 20 to 23.
          moved: fields === null ? null : String(Buffer.from(fields, "hex").readUInt32BE(20)),
          reorganized: number(await leaf("reorganized")),
        },
        deposit: {
          registered: await about("registrations") !== null, funded: Number(number(await about("funding_heights")) ?? 0),
          recorded: await about("bitcoin_refunds"), anchor: await about("refund_anchors"),
          anchorHeight: height === null ? null : Number(number(height)), anchorWork: await about("refund_anchor_work"),
          revision: number(await about("refund_anchor_revisions")), claim: number(await about("refund_claims")),
          claimed: number(await about("refund_claim_momentums")), delivered: await about("refund_deliveries") !== null,
        },
      }
    }),
    decide: async (state) => await ask<Step>(config, "spv_refund", {
      ...state, refunds: config.refunds, output: config.deposit,
    }),
    pays: () => false,
    submit: async (step) => {
      const evidence = step.evidence === null ? undefined : Buffer.from(step.evidence, "hex")
      await client.call(step.method ?? "", [
        ...outpoint, ...(step.block === null ? [] : [Buffer.from(step.block, "hex")]),
        ...(step.number === null ? [] : [BigInt(step.number)]), ...(evidence === undefined ? [] : [evidence]),
      ], evidence?.length ?? 0, (record) => console.log("SPV_REFUND_CALL", JSON.stringify(record)))
    },
    log: ({ step, reason }) => console.log("SPV_REFUND_STEP", JSON.stringify({ step, reason })),
  }, config.intervalMs)
  client.close()
}

runProgram(import.meta.url, "SPV_REFUND", main)
