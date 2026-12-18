// Runs the SPV-checked vault on the isolated devnet, with no registrar.
// Bitcoin Core regtest mines the vault's funding and CSV refund for the
// devnet's chain ID and depositor, then a heavier branch that reconfirms the
// refund one block later. `vault_evidence.spv_evidence` builds each call's
// evidence from the node, for the checkpoint that the flow reads from the
// vault's proven state. The delivery's withdrawal is relayed, released and
// received on L1, after the vault's delivery delay. A standing relayer then
// takes over the checkpoint: it finalizes the pending proposal, advances twice,
// the second time by one block, and answers a proposal on a private branch
// with the public chain. It runs under a gas budget, and none of its rounds
// may raise an alert.
import assert from "node:assert/strict"
import { execFile, spawn } from "node:child_process"
import { mkdir, readFile, writeFile } from "node:fs/promises"
import { createServer } from "node:net"
import { join } from "node:path"
import { promisify } from "node:util"
import {
  contractId, parseInterface, prepareCall, prepareDeploy, sha3, zenoSelectorV1, type ReceiptResult,
} from "zeno-client"
import { AccountBlockTemplate, Hash, ZNN_ZTS, settlement, type KeyPair } from "znn-typescript-sdk"
import { CHAIN_ID, DOMAIN_ID, keyPair, waitFor } from "../src/devnet.js"
import {
  PLASMA_LIMIT, ZNN_ASSET, buyStorage, expectStatus, flow, relay, release, send, track, user, verified, type Ctx,
} from "./lib.js"
import {
  relay as runRelayer, spentGas, type Alert, type Decision, type GasBudget, type RelayerIO, type Round,
  type VaultView,
} from "./spv-relayer.js"

const GENESIS = "fab7609bae7fd78eb7d2b0d4a5023832f1a6730921b862f2415da25524698dc9"
const IMMUTABLE_METADATA = Buffer.from("0001" + "00".repeat(21), "hex")
const [artifact, work, repo] = process.argv.slice(2)
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")
const run = promisify(execFile)

// Failed Bitcoin evidence reverts with abort code 1 and the vault-spv error
// index as its one byte of return data.
const BITCOIN_EVIDENCE = 1
const STALE_CHAIN = "04"
const FUNDING_MISMATCH = "0c"
const REFUND_DELIVERY_EXISTS = 24
const DELIVERY_TOO_EARLY = 26
const CHECKPOINT_PENDING = 27
const CHECKPOINT_TOO_EARLY = 28
// The vault's DELIVERY_DELAY: Momentums between a claim and its delivery.
const DELIVERY_DELAY = 60n
// The vault's CHECKPOINT_DELAY: Momentums between a checkpoint's proposal
// and its finalization.
const CHECKPOINT_DELAY = 30n
// The first advance stops this many blocks above the genesis checkpoint, and
// the vault keeps the checkpoint hashes at its multiples.
const MAX_ADVANCE = 48
// The standing relayer polls this often while it has nothing to submit.
const RELAYER_INTERVAL_MS = 10_000
// The relayer's gas budget for a day, a little above the 22 million gas a day
// that 48-block advances cost.
const RELAYER_GAS_PER_DAY = 25_000_000
const DAY_MS = 24 * 60 * 60 * 1000

type Args = Parameters<typeof prepareCall>[2]

interface MainBranch {
  fundingTxid: string
  fundingTxidRpc: string
  fundingVout: number
  payoutSats: number
  recipient: string
  outputKey: string
  refundKey: string
  commitment: string
  refundTxidRpc: string
  fundingHeight: number
  refundHeight: number
  refundBlock: string
  tip: number
}

interface ForkBranch {
  reanchorHeight: number
  reanchorBlock: string
  tip: number
}

interface Evidence {
  method: string
  evidence: string
  checkpoint?: number
}

interface CheckpointRecord {
  after: string
  height: number
  batch: number
  kept: Record<string, boolean>
}

interface Answer {
  method: string
  evidence: string
  held: boolean
  checkpoint: number
}

interface PrivateBranch {
  tip: number
  public: string
  private: string
}

interface Proposal {
  label: string
  checkpoint: number
  hash: string
  proposed: string
  finalizableAt: string
}

interface CallRecord {
  method: string
  caller: string
  evidenceBytes: number
  payloadBytes: number
  status: string
  abortCode: number
  returnData: string
  gasUsed: number
  globalInputIndex: number
  batchId: number
  sendHash: string
}

interface Vault {
  contractId: Hash
  iface: ReturnType<typeof parseInterface>
  codeHash: string
  deployFee: bigint
  wasmBytes: number
  chunks: number
  deployInput: number
}

async function freePort(): Promise<number> {
  const server = createServer()
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", () => resolve())
  })
  const address = server.address()
  assert.ok(address !== null && typeof address === "object")
  await new Promise<void>((resolve) => server.close(() => resolve()))
  return address.port
}

async function startBitcoin() {
  const datadir = join(work, "spv-bitcoin")
  await mkdir(datadir, { mode: 0o700 })
  const port = await freePort()
  const node = spawn(join(work, "bitcoind"), [
    "-regtest", `-datadir=${datadir}`, "-server", "-networkactive=0", "-listen=0", "-dnsseed=0", "-fixedseeds=0",
    "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", `-rpcport=${port}`, "-disablewallet=1", "-printtoconsole=0",
  ], { cwd: datadir, stdio: "ignore" })
  const cookie = join(datadir, "regtest", ".cookie")
  const version = await waitFor("Bitcoin Core's regtest RPC", 30_000, async () => {
    assert.equal(node.exitCode, null, "Bitcoin Core exited during startup")
    const auth = Buffer.from((await readFile(cookie, "utf8")).trim()).toString("base64")
    const reply = await fetch(`http://127.0.0.1:${port}/`, {
      method: "POST",
      headers: { Authorization: `Basic ${auth}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getnetworkinfo", params: [] }),
    })
    if (!reply.ok) return undefined
    const { result } = (await reply.json()) as { result: { subversion: string; networkactive: boolean } }
    assert.equal(result.networkactive, false)
    return result.subversion
  })
  return { port, cookie, version, stop: () => node.kill("SIGTERM") }
}

// Runs a repository module and returns the JSON on its last line of output.
async function python<T>(args: string[]): Promise<T> {
  const { stdout } = await run("python3", ["-B", "-m", ...args], {
    cwd: repo, timeout: 4 * 60 * 1000, maxBuffer: 1024 * 1024,
  })
  const lines = stdout.trim().split("\n")
  for (const line of lines.slice(0, -1)) console.log(line)
  return JSON.parse(lines[lines.length - 1]) as T
}

async function deploy(ctx: Ctx): Promise<Vault> {
  const wasm = await readFile(`${artifact}.wasm`)
  const iface = parseInterface(JSON.parse(await readFile(`${artifact}.interface.json`, "utf8")))
  prepareDeploy(wasm, iface, { interfaceEncodings: ctx.contracts.interfaceEncodings })
  const api = ctx.zenon.embedded.settlement
  const prices = await api.getPeripheryConfig()
  assert.ok(prices)
  const plan = settlement.planDeploy(wasm, IMMUTABLE_METADATA, { znnPerByteOfBytecode: prices.znnPerByteOfBytecode }, 0)
  await send(user, api.deployContractStart(DOMAIN_ID, plan.codeHash, plan.metadataHash, plan.totalSize, plan.chunkCount, IMMUTABLE_METADATA))
  for (const chunk of plan.chunks) {
    await send(user, api.deployContractChunk(DOMAIN_ID, plan.codeHash, chunk.index, chunk.chunkHash, chunk.data))
  }
  const { hash } = await send(user, api.deployContractFinalize(DOMAIN_ID, plan.codeHash, plan.fee))
  const deployed = await track(ctx, "immutable SPV-checked vault", hash, (r) => expectStatus(r, "SUCCESS")).at("latest")
  const vault: Vault = {
    contractId: Hash.parse(deployed.receipt.contractId), iface, codeHash: hex(sha3(wasm)), deployFee: plan.fee,
    wasmBytes: wasm.length, chunks: plan.chunkCount, deployInput: deployed.globalInputIndex,
  }
  await (await buyStorage(ctx, vault, 16_384n)).at("latest")
  return vault
}

async function spvVault(ctx: Ctx) {
  assert.equal(CHAIN_ID, 69)
  assert.equal(DOMAIN_ID, 1)
  const genesis = (await ctx.zenon.ledger.getMomentumsByHeight(1, 1)).list[0]
  assert.equal(genesis?.hash.toString(), GENESIS, "Unexpected source genesis")
  const api = ctx.zenon.embedded.settlement
  const relayer = keyPair("admin")
  const vault = await deploy(ctx)
  const contract = vault.contractId.toString()
  assert.match(contract, /^[0-9a-f]{64}$/)
  const calls: CallRecord[] = []

  const call = async (
    caller: KeyPair, method: string, args: Args,
    expected: { evidence?: string; deposit?: bigint; abortCode?: number; returnData?: string; outbox?: number } = {},
  ): Promise<ReceiptResult> => {
    const data = prepareCall(vault.iface, method, args)
    const tx = expected.deposit === undefined
      ? api.callL2(DOMAIN_ID, vault.contractId, PLASMA_LIMIT, data)
      : api.callL2(DOMAIN_ID, vault.contractId, PLASMA_LIMIT, data, ZNN_ZTS, expected.deposit)
    const { hash } = await send(caller, tx)
    const code = expected.abortCode ?? 0
    const label = code === 0 ? method : `${method}, expected code ${code}`
    const receipt = await track(ctx, label, hash, (r) => {
      expectStatus(r, code === 0 ? "SUCCESS" : "REVERT")
      assert.equal(r.receipt.contractId, contract)
      assert.equal(r.receipt.abortCode, code)
      if (expected.returnData !== undefined) assert.equal(r.returnData, expected.returnData)
      assert.equal(r.outbox.length, expected.outbox ?? 0)
    }).at("latest")
    const record: CallRecord = {
      method, caller: caller.address.toString(), evidenceBytes: (expected.evidence?.length ?? 0) / 2,
      payloadBytes: data.length, status: receipt.receipt.status, abortCode: receipt.receipt.abortCode,
      returnData: receipt.returnData, gasUsed: receipt.receipt.gasUsed, globalInputIndex: receipt.globalInputIndex,
      batchId: receipt.batchId, sendHash: hash.toString(),
    }
    calls.push(record)
    console.log("SPV_VAULT_CALL", JSON.stringify(record))
    return receipt
  }

  // The vault reads the chain ID that its admission commitment binds with
  // its contract ID. The executor derives the contract ID from the same
  // chain ID, so the funding commits to this deployment alone.
  const context = await call(relayer, "context", [])
  const chainId = context.returnData
  assert.match(chainId, /^[0-9a-f]{64}$/)
  assert.equal(contractId(user.address, BigInt(vault.deployInput), Hash.parse(chainId)).toString(), contract)
  const depositor = hex(user.address.getBytes())
  assert.equal(depositor.length, 40)

  // The relayer reads the checkpoint from the vault's state, proven against
  // the batch root that Settlement records, instead of tracking it.
  const leaf = async (name: string, keys: Args = []) => {
    const read = await ctx.contracts.storage(contract, hex(zenoSelectorV1.storageKey(vault.iface, name, keys)), "latest")
    verified(read, 1)
    return read
  }
  const checkpoint = async () => {
    const read = await leaf("checkpoint_fields")
    // Until the first advance the vault starts at its constant regtest genesis.
    const height = read.result.value === null ? 0 : Buffer.from(read.result.value, "hex").readUInt32BE(0)
    return { height, batch: read.batchId }
  }
  const checkpoints: CheckpointRecord[] = []
  const expectKept = async (after: string, height: number, kept: Record<number, boolean>) => {
    const current = await checkpoint()
    assert.equal(current.height, height, `checkpoint after ${after}`)
    const found: Record<string, boolean> = {}
    for (const [stored, expected] of Object.entries(kept)) {
      found[stored] = (await leaf("checkpoint_hashes", [Number(stored)])).result.present
      assert.equal(found[stored], expected, `checkpoint hash ${stored} after ${after}`)
    }
    const record = { after, height, batch: current.batch, kept: found }
    checkpoints.push(record)
    console.log("SPV_VAULT_CHECKPOINT", JSON.stringify(record))
  }

  const bitcoin = await startBitcoin()
  const node = ["--rpc-port", String(bitcoin.port), "--cookie", bitcoin.cookie]
  const mine = (stage: "main" | "fork") =>
    python<MainBranch & ForkBranch>([
      "tests.regtest_vault_spv_core", stage, ...node, "--chain-id", chainId, "--depositor", depositor,
      "--contract-id", contract,
    ])
  const prove = async (method: string, ...flags: string[]) => {
    const { height } = await checkpoint()
    return python<Evidence>(["vault_evidence.spv_evidence", ...node, "--checkpoint", String(height), method, ...flags])
  }
  const momentum = async () => BigInt((await ctx.zenon.ledger.getFrontierMomentum()).height)
  // The vault's pending checkpoint, from its proven state.
  const pending = async () => {
    const fields = await leaf("pending_fields")
    const hash = await leaf("pending_hash")
    const proposed = await leaf("pending_momentum")
    assert.ok(fields.result.value !== null && hash.result.value !== null && proposed.result.value !== null,
      "No checkpoint is pending")
    return {
      height: Buffer.from(fields.result.value, "hex").readUInt32BE(0), hash: hash.result.value,
      momentum: BigInt(`0x${proposed.result.value}`),
    }
  }
  // What the relayer submits about the pending checkpoint: spv_evidence.py
  // compares the proposal with the node's chain.
  const answer = async () => {
    const proposal = await pending()
    const { height } = await checkpoint()
    const built = await python<Answer>([
      "vault_evidence.spv_evidence", ...node, "--checkpoint", String(height), "answer_proposal",
      "--pending-height", String(proposal.height), "--pending-hash", proposal.hash,
    ])
    return { ...built, pending: proposal }
  }
  // An advance proposes a checkpoint. The vault stores the proposal's
  // Momentum and finalizes it CHECKPOINT_DELAY Momentums later, while the
  // presented chain still holds it.
  const proposals: Proposal[] = []
  const submitProposal = async (label: string, caller: KeyPair, built: { evidence: string; checkpoint?: number }) => {
    await call(caller, "advance_checkpoint", [Buffer.from(built.evidence, "hex")], { evidence: built.evidence })
    const stored = await pending()
    assert.equal(stored.height, built.checkpoint)
    const proposal: Proposal = {
      label, checkpoint: stored.height, hash: stored.hash, proposed: stored.momentum.toString(),
      finalizableAt: (stored.momentum + CHECKPOINT_DELAY).toString(),
    }
    proposals.push(proposal)
    console.log("SPV_VAULT_PROPOSAL", JSON.stringify(proposal))
    return proposal
  }
  const propose = async (label: string, { checkEarly = false } = {}): Promise<Proposal> => {
    const built = await prove("advance_checkpoint")
    const proposal = await submitProposal(label, relayer, built)
    if (checkEarly) {
      // The proposal stands, and cannot be finalized before the delay.
      const args = [Buffer.from(built.evidence, "hex")]
      await call(relayer, "advance_checkpoint", args, {
        evidence: built.evidence, abortCode: CHECKPOINT_PENDING, returnData: "",
      })
      await call(relayer, "finalize_checkpoint", args, {
        evidence: built.evidence, abortCode: CHECKPOINT_TOO_EARLY, returnData: "",
      })
    }
    return proposal
  }
  const waitToFinalize = async (proposal: Proposal) => {
    const at = BigInt(proposal.finalizableAt)
    await waitFor(`Momentum ${at}`, Number(CHECKPOINT_DELAY) * 20_000 + 120_000, async () =>
      await momentum() >= at ? true : undefined,
    )
  }
  const finalize = async (proposal: Proposal) => {
    await waitToFinalize(proposal)
    const built = await answer()
    assert.equal(built.method, "finalize_checkpoint")
    assert.ok(built.held)
    assert.equal(built.checkpoint, proposal.checkpoint)
    assert.equal(built.pending.hash, proposal.hash)
    await call(relayer, "finalize_checkpoint", [Buffer.from(built.evidence, "hex")], { evidence: built.evidence })
    console.log("SPV_VAULT_ADVANCE", JSON.stringify({ label: proposal.label, checkpoint: proposal.checkpoint }))
    return proposal.checkpoint
  }
  // The standing relayer reads the vault's checkpoint, best tip and pending
  // checkpoint from its proven state, and spv_relayer.py decides from the
  // node what to submit. Each stage runs rounds until its condition holds.
  const relayerView = async (): Promise<VaultView> => {
    const { height } = await checkpoint()
    const values: (string | null)[] = []
    for (const name of ["checkpoint_hash", "best_hash", "best_work", "pending_fields", "pending_hash", "pending_momentum"]) {
      values.push((await leaf(name)).result.value)
    }
    const [stored, bestHash, bestWork, fields, hash, proposed] = values
    const parts = [fields, hash, proposed]
    assert.ok(parts.every((part) => part === null) || parts.every((part) => part !== null),
      "A partial pending checkpoint")
    return {
      checkpoint: height, checkpointHash: stored, bestHash, bestWork, momentum: await momentum(),
      pending: fields === null || hash === null || proposed === null ? null : {
        height: Buffer.from(fields, "hex").readUInt32BE(0), hash, momentum: BigInt(`0x${proposed}`),
      },
    }
  }
  const relayerRounds: Round[] = []
  const relayerAlerts: Alert[] = []
  const relayerBudget: GasBudget = { limit: RELAYER_GAS_PER_DAY, windowMs: DAY_MS, spent: [] }
  // The gas of the call that the relayer just made, from its record.
  const lastGas = (method: string) => {
    const last = calls[calls.length - 1]
    assert.equal(last.method, method)
    assert.equal(last.caller, relayer.address.toString())
    return last.gasUsed
  }
  let stage = ""
  const relayerIO: RelayerIO = {
    view: relayerView,
    decide: (args) => python<Decision>(["vault_evidence.spv_relayer", ...node, ...args]),
    submit: async (decision) => {
      assert.ok(decision.evidence !== null && decision.checkpoint !== null)
      if (decision.action !== "finalize") {
        await submitProposal(stage, relayer, { evidence: decision.evidence, checkpoint: decision.checkpoint })
        return lastGas("advance_checkpoint")
      }
      const proposal = [...proposals].reverse().find((entry) => entry.checkpoint === decision.checkpoint)
      assert.ok(proposal, `No proposal of block ${decision.checkpoint}`)
      await call(relayer, "finalize_checkpoint", [Buffer.from(decision.evidence, "hex")], { evidence: decision.evidence })
      const gas = lastGas("finalize_checkpoint")
      assert.equal((await checkpoint()).height, decision.checkpoint)
      console.log("SPV_VAULT_ADVANCE", JSON.stringify({ label: proposal.label, checkpoint: proposal.checkpoint }))
      return gas
    },
    waitForMomentum: async (at, timeoutMs) => {
      await waitFor(`Momentum ${at}`, timeoutMs, async () => await momentum() >= at ? true : undefined)
    },
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    log: (round) => console.log("SPV_RELAYER_ROUND", JSON.stringify(round)),
    alert: async (alert) => {
      relayerAlerts.push(alert)
      console.log("SPV_RELAYER_ALERT", JSON.stringify(alert))
    },
  }
  // Runs the relayer with a one-block refresh interval and returns the
  // calls it submitted, as action and height.
  const relayStage = async (label: string, until: (decision: Decision) => boolean) => {
    stage = label
    const rounds = await runRelayer(relayerIO, {
      refresh: 1, intervalMs: RELAYER_INTERVAL_MS, timeoutMs: 20 * 60 * 1000, until, budget: relayerBudget,
    })
    relayerRounds.push(...rounds)
    return rounds.filter((round) => ["advance", "replace", "finalize"].includes(round.action))
      .map((round) => `${round.action} ${round.target}`)
  }
  const finalized = (decision: Decision) => decision.action === "finalize"
  try {
    const main: MainBranch = await mine("main")
    assert.equal(main.tip, 114)

    // One advance over a full payload moves the checkpoint MAX_ADVANCE blocks.
    assert.equal(await finalize(await propose("first", { checkEarly: true })), MAX_ADVANCE)
    await expectKept("the first advance", MAX_ADVANCE, { [MAX_ADVANCE]: true })

    const admission = await prove("admit_funding", "--txid", main.fundingTxidRpc)
    assert.equal(admission.method, "admit_funding")
    const admit = (account: KeyPair): Args => [
      BigInt(main.fundingVout), account.address.toString(), ZNN_ASSET.getBytes(), BigInt(main.payoutSats),
      Buffer.from(main.recipient, "hex"), Buffer.from(main.outputKey, "hex"), Buffer.from(main.refundKey, "hex"),
      Buffer.from(admission.evidence, "hex"),
    ]
    // The funding commits to its depositor, so it admits for no other account.
    await call(relayer, "admit_funding", admit(relayer), {
      evidence: admission.evidence, abortCode: BITCOIN_EVIDENCE, returnData: FUNDING_MISMATCH,
    })
    await call(relayer, "admit_funding", admit(user), { evidence: admission.evidence })
    const outpoint = [Buffer.from(main.fundingTxid, "hex"), BigInt(main.fundingVout)]
    const payout = [BigInt(main.payoutSats), Buffer.from(main.recipient, "hex")]
    await call(user, "register", [...outpoint, ...payout], { deposit: BigInt(main.payoutSats) })
    await call(user, "authorize", [...outpoint, ZNN_ASSET.getBytes(), ...payout])

    const recording = await prove("record_bitcoin_refund", "--txid", main.refundTxidRpc)
    assert.equal(recording.method, "record_bitcoin_refund")
    const recorded = await call(relayer, "record_bitcoin_refund", [...outpoint, Buffer.from(recording.evidence, "hex")], {
      evidence: recording.evidence,
    })
    // A re-anchor from this branch, presented after the heavier one.
    const stale = await prove("reanchor_bitcoin_refund", "--txid", main.refundTxidRpc)
    console.log("SPV_VAULT_REFUND_RECORDED", JSON.stringify({ block: main.refundBlock, revision: recorded.globalInputIndex }))

    const fork: ForkBranch = await mine("fork")
    assert.equal(fork.tip, 120)
    const holding = await prove("hold_bitcoin_refund", "--anchor-height", String(main.refundHeight))
    assert.equal(holding.method, "hold_bitcoin_refund")
    const held = await call(relayer, "hold_bitcoin_refund", [
      ...outpoint, BigInt(recorded.globalInputIndex), Buffer.from(holding.evidence, "hex"),
    ], { evidence: holding.evidence })
    await call(relayer, "reanchor_bitcoin_refund", [
      ...outpoint, BigInt(held.globalInputIndex), Buffer.from(stale.evidence, "hex"),
    ], { evidence: stale.evidence, abortCode: BITCOIN_EVIDENCE, returnData: STALE_CHAIN })
    const reanchoring = await prove("reanchor_bitcoin_refund", "--txid", main.refundTxidRpc)
    assert.equal(reanchoring.method, "reanchor_bitcoin_refund")
    const reanchored = await call(relayer, "reanchor_bitcoin_refund", [
      ...outpoint, BigInt(held.globalInputIndex), Buffer.from(reanchoring.evidence, "hex"),
    ], { evidence: reanchoring.evidence })
    console.log("SPV_VAULT_REFUND_REANCHORED", JSON.stringify({
      original: main.refundBlock, block: fork.reanchorBlock, held: held.globalInputIndex, revision: reanchored.globalInputIndex,
    }))

    const claim = await call(user, "claim_refund", [
      ...outpoint, Buffer.from(fork.reanchorBlock, "hex"), BigInt(reanchored.globalInputIndex),
    ])
    const unreceived = await ctx.zenon.ledger.getUnreceivedBlocksByAddress(user.address)
    const existing = new Set(unreceived.list.map((block) => block.hash.toString()))
    const delivering = await prove("approve_refund_delivery", "--txid", main.refundTxidRpc)
    assert.equal(delivering.method, "approve_refund_delivery")
    const delivery: Args = [...outpoint, BigInt(claim.globalInputIndex), Buffer.from(delivering.evidence, "hex")]
    // The vault records the claim's Momentum, and delivery waits
    // DELIVERY_DELAY Momentums after it.
    const claimRead = await leaf("refund_claim_momentums", outpoint)
    assert.ok(claimRead.result.value !== null, "The claim's Momentum is not stored")
    const claimMomentum = BigInt(`0x${claimRead.result.value}`)
    await call(relayer, "approve_refund_delivery", delivery, {
      evidence: delivering.evidence, abortCode: DELIVERY_TOO_EARLY, returnData: "",
    })
    // The fork's tip at 120 lets the checkpoint move MAX_ADVANCE blocks
    // again. The proposal's delay runs during the delivery's; until its
    // finalization, the delivery evidence still starts at the current
    // checkpoint.
    const toTheFork = await propose("to the fork's tip")
    assert.equal(toTheFork.checkpoint, 2 * MAX_ADVANCE)
    const deliverableAt = claimMomentum + DELIVERY_DELAY
    await waitFor(`Momentum ${deliverableAt}`, Number(DELIVERY_DELAY) * 20_000 + 120_000, async () =>
      await momentum() >= deliverableAt ? true : undefined,
    )
    console.log("SPV_VAULT_DELIVERY_DELAY", JSON.stringify({
      claimMomentum: claimMomentum.toString(), deliverableAt: deliverableAt.toString(),
    }))
    const approved = await call(relayer, "approve_refund_delivery", delivery, { evidence: delivering.evidence, outbox: 1 })
    const item = approved.outbox[0]
    assert.equal(item.kind, "L1_WITHDRAWAL")
    assert.equal(item.sourceContract, contract)
    assert.equal(item.recipient, user.address.toString())
    assert.equal(item.assetId, ZNN_ASSET.toString())
    assert.equal(item.amount, String(main.payoutSats))
    await call(relayer, "approve_refund_delivery", delivery, {
      evidence: delivering.evidence, abortCode: REFUND_DELIVERY_EXISTS, returnData: "",
    })

    const amount = BigInt(main.payoutSats)
    const address = user.address.toString()
    const from = api.releaseWithdrawals(DOMAIN_ID).toAddress.toString()
    const releasedBefore = await relay(ctx, "SPV-proven deposit refund", item.outboxId)
    await release(ctx, "SPV-proven deposit refund", item.outboxId, amount, releasedBefore)
    const returned = await waitFor("the exact L1 refund send", 180_000, async () => {
      const blocks = await ctx.zenon.ledger.getUnreceivedBlocksByAddress(user.address)
      const matches = blocks.list.filter((block) => !existing.has(block.hash.toString()) &&
        block.address.toString() === from && block.toAddress.toString() === address &&
        block.tokenStandard.toString() === ZNN_ZTS.toString() && BigInt(block.amount.toString()) === amount)
      assert.ok(matches.length <= 1, "Multiple L1 sends matched the refund")
      return matches[0]
    })
    const received = await ctx.zenon.prepareBlock(AccountBlockTemplate.receive(returned.hash), user)
    await ctx.zenon.ledger.publishRawTransaction(received)
    await waitFor("the confirmed L1 refund receive", 180_000, async () => {
      const block = await ctx.zenon.ledger.getAccountBlockByHash(received.hash)
      if (!block?.confirmationDetail) return undefined
      assert.equal(block.address.toString(), address)
      assert.equal(block.fromBlockHash.toString(), returned.hash.toString())
      return block
    })
    console.log("SPV_VAULT_REFUND_DELIVERED", JSON.stringify({
      outboxId: item.outboxId, batch: approved.batchId, amount: amount.toString(),
      sendHash: returned.hash.toString(), receiveHash: received.hash.toString(),
    }))

    // From here a standing relayer keeps the checkpoint current. Its first
    // round finalizes the proposal of block 96, whose delay ran during the
    // delivery's.
    assert.deepEqual(await relayStage(toTheFork.label, finalized), [`finalize ${2 * MAX_ADVANCE}`])
    await expectKept("the advance to the fork's tip", 2 * MAX_ADVANCE, {
      [MAX_ADVANCE]: true, [2 * MAX_ADVANCE]: true,
    })
    // With a one-block refresh interval it advances again to the fork's tip,
    // waits out the delay and finalizes block 113. One more block lets it
    // move the checkpoint one block, which drops block 113's hash: only the
    // multiples of MAX_ADVANCE and the current checkpoint stay stored.
    assert.deepEqual(await relayStage("again to the fork's tip", finalized), ["advance 113", "finalize 113"])
    await expectKept("the second advance to the fork's tip", 113, {
      [MAX_ADVANCE]: true, [2 * MAX_ADVANCE]: true, 113: true,
    })
    const extended = await python<{ tip: number }>(["tests.regtest_vault_spv_core", "extend", ...node, "--blocks", "1"])
    assert.equal(extended.tip, 121)
    assert.deepEqual(await relayStage("one block", finalized), ["advance 114", "finalize 114"])
    await expectKept("the one-block advance", 114, {
      [MAX_ADVANCE]: true, [2 * MAX_ADVANCE]: true, 113: false, 114: true,
    })

    // A miner mines eight blocks above the checkpoint on a private branch,
    // one more than the public chain that the vault knows, and proposes its
    // own block 115.
    const hidden = await python<PrivateBranch>([
      "tests.regtest_vault_spv_core", "private", ...node, "--base", "114", "--blocks", "8",
    ])
    assert.equal(hidden.tip, 122)
    const capture = await prove("advance_checkpoint")
    const captured = await submitProposal("on a private branch", user, capture)
    assert.equal(captured.checkpoint, 115)
    assert.equal(captured.hash, Buffer.from(hidden.private, "hex").reverse().toString("hex"))
    // The rest of the network extends the public chain past the private one,
    // and the relayer's node follows it. That chain does not hold the
    // proposed block and is heavier than the private tip that the vault saw,
    // so the standing relayer answers with an advance, which replaces the
    // proposal and restarts the delay.
    const restored = await python<{ tip: number }>([
      "tests.regtest_vault_spv_core", "public", ...node, "--public", hidden.public, "--private", hidden.private,
      "--blocks", "2",
    ])
    assert.equal(restored.tip, 123)
    assert.deepEqual(await relayStage("the public chain's answer", (decision) => decision.action === "replace"),
      ["replace 116"])
    const replaced = proposals[proposals.length - 1]
    assert.equal(replaced.checkpoint, 116)
    assert.notEqual(replaced.hash, captured.hash)
    // After the delay the private branch is lighter than the vault's best
    // tip, so it cannot finalize anything.
    await waitToFinalize(replaced)
    await call(user, "finalize_checkpoint", [Buffer.from(capture.evidence, "hex")], {
      evidence: capture.evidence, abortCode: BITCOIN_EVIDENCE, returnData: STALE_CHAIN,
    })
    assert.deepEqual(await relayStage("the public chain's answer", finalized), ["finalize 116"])
    await expectKept("the public chain's answer", 116, {
      [MAX_ADVANCE]: true, [2 * MAX_ADVANCE]: true, 114: false, 116: true,
    })
    // With the checkpoint as close to the tip as an advance allows, the
    // relayer has nothing to submit.
    assert.deepEqual(await relayStage("", (decision) => decision.action === "idle"), [])
    // The budget counted each of the relayer's calls once, and no round
    // raised an alert.
    const relayerGas = relayerRounds.flatMap((round) => round.gasUsed === null ? [] : [round.gasUsed])
    assert.equal(relayerGas.length, 7)
    assert.deepEqual(relayerBudget.spent.map((entry) => entry.gas), relayerGas)
    const spent = spentGas(relayerBudget, Date.now())
    assert.equal(spent, relayerGas.reduce((sum, gas) => sum + gas, 0))
    assert.ok(spent < RELAYER_GAS_PER_DAY)
    assert.deepEqual(relayerAlerts, [])
    assert.ok(relayerRounds.every((round) => round.alerts.length === 0))

    const receipt = JSON.stringify({
      schema: 1, chainId: CHAIN_ID, domain: DOMAIN_ID, genesis: GENESIS, executorChain: chainId, contract,
      codeHash: vault.codeHash, wasmBytes: vault.wasmBytes, deployChunks: vault.chunks, deployInput: vault.deployInput,
      bitcoin: { core: bitcoin.version, depositor, main, fork, hidden, restored }, checkpointDelay: CHECKPOINT_DELAY.toString(),
      proposals, checkpoints, calls, relayer: relayerRounds,
      relayerBudget: { limit: RELAYER_GAS_PER_DAY, windowMs: DAY_MS, spent }, relayerAlerts,
      delivery: {
        claimMomentum: claimMomentum.toString(), delay: DELIVERY_DELAY.toString(),
        outboxId: item.outboxId, batch: approved.batchId, amount: amount.toString(), recipient: address,
        sendHash: returned.hash.toString(), receiveHash: received.hash.toString(),
      },
    }) + "\n"
    assert.ok(Buffer.byteLength(receipt) <= 64 * 1024, "The receipt exceeded its byte limit")
    await writeFile(join(work, "spv-vault-devnet.json"), receipt, { flag: "wx", mode: 0o600 })
  } finally {
    bitcoin.stop()
  }
}

flow("spv-vault-devnet", spvVault)
