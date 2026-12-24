// Gets a depositor's refund from the SPV-checked vault, as a process of its
// own. The depositor has taken its bitcoin back with a CSV refund, and one of
// the refunds that it signed is in a block or will be. The program then
// records it in the vault, claims it, waits out the delivery delay and has
// the deposit paid out. It follows the refund when a heavier chain moves or
// replaces it. `vault_evidence.spv_refund` decides each step from the vault's
// proven state and the depositor's Bitcoin node.
//
// It keeps no state: the next step follows from the vault, so it can be
// stopped at any time and started again. It ends with 0 once the vault has
// paid, and the domain's executor sends the deposit on to the owner's
// account. A configuration, key or interface that it cannot start with ends
// it with 78. It prints each step and call as one line of JSON after a marker.
//
//   tsx spv-refund.ts refund.json
import { realpathSync } from "node:fs"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { parseInterface } from "zeno-client"
import {
  checkCommon, checkNode, checkpointHeight, ConfigError, EXIT_CONFIG, isInteger, loadKey, message, POLL_MS, retried, run, VaultClient,
  type KeyConfig, type NodeConfig, type ZenonConfig,
} from "./spv-client.js"
import { ONE_SEND_EVIDENCE, REGTEST, RevertedCall, type DomainView } from "./spv-relayer.js"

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

export interface RefundConfig {
  zenon: ZenonConfig
  vault: { contract: string; interface: string; firstCheckpoint?: number; parameters?: RefundParameters }
  // The key of the account that registered the deposit.
  key: KeyConfig
  // The checkout whose `vault_evidence` decides each step.
  repository: string
  bitcoin: NodeConfig
  // The Bitcoin output that backs the deposit, and every refund of it that
  // the depositor has signed, by their txids as Bitcoin Core shows them.
  deposit: { txid: string; vout: number }
  refunds: string[]
  intervalMs: number
  // The input gas budget of each call, as Settlement's CallL2 takes it.
  plasmaLimit: string
}

// The vault and the deposit as `vault_evidence.spv_refund` takes them, with
// numbers of 64 bits as text.
export interface RefundState {
  vault: {
    checkpoint: number
    checkpointHash: string | null
    bestHash: string | null
    bestWork: string | null
    moved: string | null
    reorganized: string | null
    momentum: string
    firstCheckpoint: number
  }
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

export interface Step {
  step: "record" | "hold" | "reanchor" | "replace" | "claim" | "approve" | "wait" | "delivered"
  reason: string
  method: string | null
  // The revision that the call expects, or the claim that a delivery names.
  number: string | null
  // The block that a claim names.
  block: string | null
  evidence: string | null
  wakeAt: string | null
}

export interface RefundIO {
  read(): Promise<{ state: RefundState; domain?: DomainView }>
  decide(state: RefundState): Promise<Step>
  // Throws a RevertedCall for a call that the vault reverted.
  submit(step: Step): Promise<void>
  // Resolves once the Momentum reaches `at`, if there is one, or after `ms`.
  wait(ms: number, at?: bigint): Promise<void>
  log(step: { step: Step["step"] | "failed"; reason: string }): void
}

// The least plasma limit, each call's gas budget, that the program accepts for
// a vault that takes `maxHeaders` headers. A header costs about 52,000 gas, and
// a proof in a block with a long coinbase a few million besides.
export const leastPlasmaLimit = (maxHeaders: number) => 5_000_000n + 53_000n * BigInt(maxHeaders)

// Whether two reads show the same vault and deposit, whatever the Momentum.
const same = (a: RefundState, b: RefundState) =>
  JSON.stringify([{ ...a.vault, momentum: "" }, a.deposit]) === JSON.stringify([{ ...b.vault, momentum: "" }, b.deposit])

// Takes step after step until the vault has paid. A failed round, such as one
// whose node did not answer, is logged and tried again. So is a call that the
// vault refused. Mostly another call came first and the next round finds it,
// or a claim ran out on the way, but it is not sent again as long as nothing
// has changed, since each try costs gas.
export async function refund(io: RefundIO, intervalMs: number): Promise<void> {
  let refused: { state: RefundState; method: string } | undefined
  let last = ""
  for (;;) {
    // Waits for an interval, or until the Momentum `at`. The same reason is
    // told once.
    const wait = async (step: "wait" | "failed", reason: string, at?: bigint) => {
      if (reason !== last) io.log({ step, reason })
      last = reason
      await io.wait(intervalMs, at)
    }
    try {
      const { state, domain } = await io.read()
      const step = await io.decide(state)
      if (step.step === "delivered") {
        io.log(step)
        return
      }
      if (step.method === null) {
        await wait("wait", step.reason, step.wakeAt === null ? undefined : BigInt(step.wakeAt))
        continue
      }
      const { closed } = domain ?? {}
      const long = (step.evidence?.length ?? 0) / 2 > ONE_SEND_EVIDENCE
      if (closed !== undefined && (!closed.short || long)) {
        await wait("wait", `Settlement does not take the call: ${closed.reason}`, closed.until)
        continue
      }
      if (refused !== undefined && refused.method === step.method && same(refused.state, state)) {
        await io.wait(intervalMs)
        continue
      }
      io.log(step)
      last = ""
      try {
        await io.submit(step)
        refused = undefined
      } catch (error) {
        if (error instanceof RevertedCall) refused = { state, method: step.method }
        throw error
      }
    } catch (error) {
      await wait("failed", message(error))
    }
  }
}

function fail(message: string): never {
  throw new ConfigError(`The refund's configuration ${message}`)
}

const isTxid = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{64}$/.test(value)

// Checks the configuration's shape and ranges.
export function parseConfig(text: string): RefundConfig {
  const config = JSON.parse(text) as RefundConfig
  if (typeof config !== "object" || config === null) fail("is not an object")
  checkCommon(config, fail)
  checkNode(config.bitcoin, fail)
  const { parameters } = config.vault
  if (parameters !== undefined) {
    const { depth, confirmations, deliveryDelay, claimLife, moveDelay } = parameters
    if (![parameters.maxHeaders, depth, confirmations, deliveryDelay, claimLife, moveDelay].every((value) => isInteger(value, 1)) ||
      confirmations > depth || depth >= parameters.maxHeaders || deliveryDelay >= claimLife) {
      fail("needs the vault's parameters: confirmations within depth, depth below maxHeaders, and deliveryDelay below claimLife")
    }
  }
  if (!config.deposit || !isTxid(config.deposit.txid) || !isInteger(config.deposit.vout, 0)) {
    fail("needs the txid and the vout of the deposit's Bitcoin output")
  }
  if (!Array.isArray(config.refunds) || config.refunds.length === 0 || !config.refunds.every(isTxid)) {
    fail("needs the txids of the deposit's refunds")
  }
  if (!isInteger(config.intervalMs, 1)) fail("needs an interval")
  const maxHeaders = parameters?.maxHeaders ?? REGTEST.maxHeaders
  if (!/^[1-9][0-9]*$/.test(config.plasmaLimit) || BigInt(config.plasmaLimit) < leastPlasmaLimit(maxHeaders)) {
    fail(`needs a plasma limit of at least ${leastPlasmaLimit(maxHeaders)}, which a call over ${maxHeaders} headers can need`)
  }
  return config
}

// A txid or block hash between Bitcoin Core's byte order and the contract's.
const reversed = (display: string) => Buffer.from(display, "hex").reverse()

async function main(configPath: string): Promise<void> {
  const start = async () => {
    try {
      const config = parseConfig(await readFile(configPath, "utf8"))
      const iface = parseInterface(JSON.parse(await readFile(config.vault.interface, "utf8")))
      return { config, iface, key: await loadKey(config.key) }
    } catch (error) {
      throw error instanceof ConfigError ? error : new ConfigError(message(error))
    }
  }
  const { config, iface, key } = await start()
  const { contract, firstCheckpoint = 0, parameters } = config.vault
  const client = await VaultClient.connect({ zenon: config.zenon, contract, iface, key, plasmaLimit: BigInt(config.plasmaLimit) })
  const outpoint = [reversed(config.deposit.txid), BigInt(config.deposit.vout)]
  const number = (value: string | null) => value === null ? null : BigInt(`0x${value}`).toString()
  const read = async (): Promise<RefundState> => {
    const { leaf } = await client.snapshot(client.beside ? "pending" : "latest", "checkpoint_fields")
    const about = (name: string) => leaf(name, outpoint)
    const fields = await leaf("checkpoint_fields")
    const height = await about("refund_anchor_heights")
    return {
      vault: {
        checkpoint: checkpointHeight(fields, firstCheckpoint), checkpointHash: await leaf("checkpoint_hash"),
        bestHash: await leaf("best_hash"), bestWork: await leaf("best_work"),
        // The Momentum of the finalization is in bytes 20 to 23.
        moved: fields === null ? null : String(Buffer.from(fields, "hex").readUInt32BE(20)),
        reorganized: number(await leaf("reorganized")), momentum: String(await client.momentum()), firstCheckpoint,
      },
      deposit: {
        registered: await about("registrations") !== null, funded: Number(number(await about("funding_heights")) ?? 0),
        recorded: await about("bitcoin_refunds"), anchor: await about("refund_anchors"),
        anchorHeight: height === null ? null : Number(number(height)), anchorWork: await about("refund_anchor_work"),
        revision: number(await about("refund_anchor_revisions")), claim: number(await about("refund_claims")),
        claimed: number(await about("refund_claim_momentums")), delivered: await about("refund_deliveries") !== null,
      },
    }
  }
  console.log("SPV_REFUND_STARTED", JSON.stringify({ caller: key.address.toString(), contract, deposit: config.deposit }))
  await refund({
    read: async () => ({ state: await retried(read), domain: (await client.domain()).domain }),
    decide: async (state) => {
      const { rpcPort, cookie } = config.bitcoin
      const { stdout } = await run("python3", [
        "-B", "-m", "vault_evidence.spv_refund", "--rpc-port", String(rpcPort), "--cookie", cookie,
        JSON.stringify({ ...state, refunds: config.refunds, ...(parameters === undefined ? {} : { parameters }) }),
      ], { cwd: config.repository, timeout: 10 * 60 * 1000, maxBuffer: 1024 * 1024 })
      return JSON.parse(stdout) as Step
    },
    submit: async (step) => {
      const evidence = step.evidence === null ? undefined : Buffer.from(step.evidence, "hex")
      await client.call(step.method ?? "", [
        ...outpoint, ...(step.block === null ? [] : [Buffer.from(step.block, "hex")]),
        ...(step.number === null ? [] : [BigInt(step.number)]), ...(evidence === undefined ? [] : [evidence]),
      ], evidence?.length ?? 0, (record) => console.log("SPV_REFUND_CALL", JSON.stringify(record)))
    },
    wait: async (ms, at) => {
      const deadline = Date.now() + ms
      while (Date.now() < deadline && (at === undefined || await client.momentum() < at)) {
        await new Promise((resolve) => setTimeout(resolve, Math.min(POLL_MS, Math.max(deadline - Date.now(), 0))))
      }
    },
    log: ({ step, reason }) => console.log("SPV_REFUND_STEP", JSON.stringify({ step, reason })),
  }, config.intervalMs)
  client.close()
}

const invoked = process.argv[1]
if (invoked !== undefined && realpathSync(invoked) === realpathSync(fileURLToPath(import.meta.url))) {
  main(process.argv[2] ?? "").then(
    () => process.exit(0),
    (error) => {
      console.log("SPV_REFUND_FAILED", message(error))
      process.exit(error instanceof ConfigError ? EXIT_CONFIG : 1)
    },
  )
}
