import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { readFile, stat, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { promisify } from "node:util"
import {
  l1Caller, parseInterface, prepareCall, prepareDeploy, sha3, verifyProofs, wasmPathDerivation,
  zenoSelectorV1, type ReadResult, type ReceiptResult,
} from "zeno-client"
import { AccountBlockTemplate, Hash, QSR_ZTS, ZNN_ZTS, settlement, type KeyPair } from "znn-typescript-sdk"
import { ADMIN_DELAY, CHAIN_ID, CONFIRMATION_DEPTH, DOMAIN_ID, MAX_BATCH_WITHDRAWAL, WITHDRAWAL_DELAY, keyPair, waitFor, waitHeight } from "../src/devnet.js"
import { observeBatch, proveBatch } from "./batch-proof.js"
import {
  PLASMA_LIMIT, ZNN_ASSET, buyStorage, docker, expectStatus, flow, release, relay, send, track, user,
  type Ctx, type Tracked,
} from "./lib.js"

const GENESIS = "fab7609bae7fd78eb7d2b0d4a5023832f1a6730921b862f2415da25524698dc9"
const EXECUTOR_CHAIN = Buffer.from("fde2e7378673984ee52a4a1d79dea6d6df4061a8f3cfe3ecd33329b3592c82cf", "hex")
const IMMUTABLE_METADATA = Buffer.from("0001" + "00".repeat(21), "hex")
const [artifact, work, repo, profile = "multi-asset-handoff"] = process.argv.slice(2)
assert.ok(["multi-asset-handoff", "multi-asset-payable-capture"].includes(profile))
const capturePayable = profile === "multi-asset-payable-capture"
const bitcoinVerifier = join(work, "spv-target", "debug", "phase-a-bitcoin-spv")
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")

interface Target {
  txid: string
  vout: number
  sats: number
  recipient: string
}

interface BitcoinRefund {
  txid: string
  block: string
  signedBytesSha256: string
}

type RefundView = "recorded" | "reconfirmed" | "delivery"

function runBitcoinFixture(mode: string, view: RefundView = "recorded") {
  return promisify(execFile)(
    "python3", [
      "-B", "-m", "vault_evidence.multi_asset_regtest", mode, work, join(work, "bitcoind"),
      "--bitcoin-proof-verifier", bitcoinVerifier, "--refund-view", view,
      ...(capturePayable && mode === "prepare" ? ["--handoff"] : []),
    ],
    { cwd: repo, timeout: 4 * 60 * 1000, maxBuffer: 64 * 1024 },
  )
}

async function recheckBitcoinRefund(
  stage: "record" | "hold" | "reanchor" | "claim" | "defer-release" | "approve" | "relay" | "release",
  target: Target, refund: BitcoinRefund, view: RefundView = "recorded",
) {
  const { stdout } = await runBitcoinFixture(`recheck-${stage}`, view)
  const { newHeaders, ...receipt } = JSON.parse(stdout)
  assert.equal(receipt.stage, stage)
  assert.equal(receipt.txid, refund.txid)
  assert.equal(receipt.block, refund.block)
  assert.deepEqual(receipt.target, target)
  console.log("MULTI_ASSET_BITCOIN_REFUND_RECHECKED", JSON.stringify(receipt))
  return { receipt, newHeaders }
}

async function reconfirmBitcoinRefund(source: "recorded" | "reconfirmed", target: Target, refund: BitcoinRefund) {
  await runBitcoinFixture("reconfirm-refund", source)
  const view = source === "recorded" ? "reconfirmed" : "delivery"
  const file = join(work, `bitcoin-refund-${view}.json`)
  assert.ok((await stat(file)).size <= 96 * 1024)
  const replacement = JSON.parse(await readFile(file, "utf8"))
  assert.deepEqual(replacement.target, target)
  assert.equal(replacement.txid, refund.txid)
  assert.equal(replacement.signedBytesSha256, refund.signedBytesSha256)
  assert.match(replacement.block, /^[0-9a-f]{64}$/)
  assert.notEqual(replacement.block, refund.block)
  return replacement as BitcoinRefund
}

function refundRevision(receipt: ReceiptResult) {
  const revision = receipt.globalInputIndex
  assert.ok(Number.isSafeInteger(revision) && revision >= 0)
  return revision
}

function refundDeliveryCommitment(
  contractId: string, target: Target, claimInput: number, refund: BitcoinRefund,
  headers: { primary: string; observer: string },
) {
  const vout = Buffer.alloc(4)
  vout.writeUInt32BE(target.vout)
  const claim = Buffer.alloc(8)
  claim.writeBigUInt64BE(BigInt(claimInput))
  return hex(sha3(Buffer.concat([
    Buffer.from("zenon-btc-vault/refund-delivery/v1\0", "ascii"),
    EXECUTOR_CHAIN, Buffer.from(contractId, "hex"), Buffer.from(target.txid, "hex"), vout, claim,
    Buffer.from(refund.txid, "hex"), Buffer.from(refund.block, "hex"),
    Buffer.from(headers.primary, "hex"), Buffer.from(headers.observer, "hex"),
  ])))
}

function proveView(read: ReadResult, batch: number, root: string, view: string, params: Record<string, string>) {
  assert.equal(read.domainId, DOMAIN_ID)
  assert.equal(read.batchId, batch)
  assert.equal(read.postStateRoot, root)
  assert.equal(read.view, view)
  const leaves = verifyProofs(view, root, read.proofs)
  assert.ok(wasmPathDerivation.verifyView(view, params, read, leaves), "Unexpected view path")
}

async function deploy(ctx: Ctx) {
  const wasm = await readFile(`${artifact}.wasm`)
  const iface = parseInterface(JSON.parse(await readFile(`${artifact}.interface.json`, "utf8")))
  prepareDeploy(wasm, iface, { interfaceEncodings: ctx.contracts.interfaceEncodings })
  const codeHash = hex(sha3(wasm))
  const api = ctx.zenon.embedded.settlement
  const prices = await api.getPeripheryConfig()
  assert.ok(prices)
  const plan = settlement.planDeploy(wasm, IMMUTABLE_METADATA, { znnPerByteOfBytecode: prices.znnPerByteOfBytecode }, 0)
  await send(user, api.deployContractStart(DOMAIN_ID, plan.codeHash, plan.metadataHash, plan.totalSize, plan.chunkCount, IMMUTABLE_METADATA))
  for (const chunk of plan.chunks) {
    await send(user, api.deployContractChunk(DOMAIN_ID, plan.codeHash, chunk.index, chunk.chunkHash, chunk.data))
  }
  const { hash } = await send(user, api.deployContractFinalize(DOMAIN_ID, plan.codeHash, plan.fee))
  const deployed = await track(ctx, "immutable multi-asset vault", hash, (r) => expectStatus(r, "SUCCESS")).at("pending")
  const vault = { contractId: Hash.parse(deployed.receipt.contractId), iface, codeHash, deployFee: plan.fee }
  const storage = await buyStorage(ctx, vault, 4096n)
  await storage.at("pending")
  return { ...vault, storage }
}

async function reconcileRefund(
  ctx: Ctx, vault: Awaited<ReturnType<typeof deploy>>, registrar: KeyPair, owner: KeyPair,
  target: Target, refund: BitcoinRefund,
) {
  const api = ctx.zenon.embedded.settlement
  const contractId = vault.contractId.toString()
  const outpoint = [Buffer.from(target.txid, "hex"), BigInt(target.vout)]
  const amount = BigInt(target.sats)
  const address = owner.address.toString()
  const refundTxid = refund.txid
  const invoke = async (caller: KeyPair, method: string, args: (Buffer | Uint8Array | bigint)[], code = 0) => {
    const data = prepareCall(vault.iface, method, args)
    const { hash } = await send(caller, api.callL2(DOMAIN_ID, vault.contractId, PLASMA_LIMIT, data))
    return track(ctx, `${method}, expected code ${code}`, hash, (r) => {
      expectStatus(r, code === 0 ? "SUCCESS" : "REVERT")
      assert.equal(r.receipt.contractId, contractId)
      assert.equal(r.receipt.abortCode, code)
      if (method === "approve_refund_delivery" && code === 0) {
        assert.equal(r.outbox.length, 1)
        const item = r.outbox[0]
        assert.equal(item.kind, "L1_WITHDRAWAL")
        assert.equal(item.sourceContract, contractId)
        assert.equal(item.recipient, address)
        assert.equal(item.assetId, ZNN_ASSET.toString())
        assert.equal(item.amount, amount.toString())
      } else {
        assert.equal(r.outbox.length, 0)
      }
    })
  }

  const firstBlock = Buffer.from(refund.block, "hex")
  await invoke(owner, "claim_refund", [...outpoint, firstBlock, 0n], 15)
  const recording = await recheckBitcoinRefund("record", target, refund)
  const recorded = await (await invoke(
    registrar, "record_bitcoin_refund", [...outpoint, Buffer.from(refundTxid, "hex"), firstBlock],
  )).at("latest")
  const originalRevision = refundRevision(recorded)
  const oldClaim = [...outpoint, firstBlock, BigInt(originalRevision)]
  await invoke(owner, "authorize", [
    ...outpoint, ZNN_ASSET.getBytes(), amount, Buffer.from(target.recipient, "hex"),
  ], 14)
  await runBitcoinFixture("extend-refund-observer")
  await assert.rejects(() => recheckBitcoinRefund("hold", target, refund), /observer has a higher-work branch/)
  const held = await (await invoke(
    registrar, "update_bitcoin_refund_anchor", [...outpoint, BigInt(originalRevision), Buffer.alloc(32)],
  )).at("latest")
  const heldRevision = refundRevision(held)
  assert.ok(heldRevision > originalRevision)
  await (await invoke(owner, "claim_refund", oldClaim, 17)).at("latest")
  console.log("MULTI_ASSET_ZENON_REFUND_HELD", JSON.stringify({ originalRevision, heldRevision }))

  const replacement = await reconfirmBitcoinRefund("recorded", target, refund)
  const newBlock = Buffer.from(replacement.block, "hex")
  const reanchoring = await recheckBitcoinRefund("reanchor", target, replacement, "reconfirmed")
  const reanchored = await (await invoke(
    registrar, "update_bitcoin_refund_anchor", [...outpoint, BigInt(heldRevision), newBlock],
  )).at("latest")
  const activeRevision = refundRevision(reanchored)
  assert.ok(activeRevision > heldRevision)
  await (await invoke(owner, "claim_refund", oldClaim, 18)).at("latest")
  console.log("MULTI_ASSET_ZENON_REFUND_REANCHORED", JSON.stringify({
    txid: refundTxid, originalBlock: refund.block, block: replacement.block, heldRevision, activeRevision,
  }))
  const claiming = await recheckBitcoinRefund("claim", target, replacement, "reconfirmed")
  const activeClaim = [...outpoint, newBlock, BigInt(activeRevision)]
  const claim = await invoke(owner, "claim_refund", activeClaim)
  const latest = await claim.at("latest")
  assert.ok(Number.isSafeInteger(latest.globalInputIndex) && latest.globalInputIndex >= 0)
  const ownerOutpoint = [l1Caller(owner.address).getBytes(), ...outpoint]
  type Leaf = readonly [string, string | null, (Uint8Array | bigint)[]]
  const readLeaves = (batch: number, leaves: readonly Leaf[]) => Promise.all(leaves.map(async ([name, expected, keys]) => {
    const key = hex(zenoSelectorV1.storageKey(vault.iface, name, keys))
    const storage = await ctx.contracts.storage(contractId, key, batch)
    return { name, expected, key, storage }
  }))
  const proveLeaves = async (batch: number, reads: Awaited<ReturnType<typeof readLeaves>>) => {
    const height = (await ctx.zenon.ledger.getFrontierMomentum()).height
    const snapshot = await observeBatch(ctx.zenon.ledger, DOMAIN_ID, batch, height)
    const entry = await proveBatch(snapshot, snapshot.checkpoint, DOMAIN_ID, batch)
    const root = String(entry.postStateRoot).toLowerCase().replace(/^0x/, "")
    for (const { expected, key, storage } of reads) {
      proveView(storage, batch, root, "storage", { contractId, key })
      assert.equal(storage.result.value, expected)
      assert.equal(storage.result.present, expected !== null)
    }
    return {
      checkpoint: snapshot.checkpoint, batchProof: snapshot.stateProof,
      storage: reads.map(({ name, key, storage }) => ({ name, key, storage })),
    }
  }
  const claimReads = await readLeaves(latest.batchId, [
    ["bitcoin_refunds", refundTxid, outpoint],
    ["refund_anchors", replacement.block, outpoint],
    ["refund_anchor_revisions", BigInt(activeRevision).toString(16).padStart(16, "0"), outpoint],
    ["refund_claims", BigInt(latest.globalInputIndex).toString(16).padStart(16, "0"), outpoint],
    ["authorizations", null, ownerOutpoint],
    ["refund_deliveries", null, outpoint],
  ])
  await invoke(owner, "claim_refund", activeClaim, 16)
  const finalizedClaim = await claim.at("finalized")
  assert.equal(finalizedClaim.outbox.length, 0)
  const claimState = await proveLeaves(latest.batchId, claimReads)

  const before = await ctx.zenon.ledger.getUnreceivedBlocksByAddress(owner.address)
  const existing = new Set(before.list.map((block) => block.hash.toString()))
  const from = api.releaseWithdrawals(DOMAIN_ID).toAddress.toString()
  const beforeDelivery = await api.getAssetInfo(DOMAIN_ID, ZNN_ASSET)
  assert.ok(beforeDelivery)
  assert.equal((await api.getReleaseQueue(DOMAIN_ID, 0, 2)).list.length, 0)
  await runBitcoinFixture("extend-refund-observer", "reconfirmed")
  await assert.rejects(
    () => recheckBitcoinRefund("defer-release", target, replacement, "reconfirmed"),
    /observer has a higher-work branch/,
  )
  const queuedDuringDeferral = (await api.getReleaseQueue(DOMAIN_ID, 0, 2)).list.length
  assert.equal(queuedDuringDeferral, 0)
  assert.equal((await api.getAssetInfo(DOMAIN_ID, ZNN_ASSET))?.totalReleased, beforeDelivery.totalReleased)
  console.log("MULTI_ASSET_ZENON_REFUND_DELIVERY_DEFERRED", JSON.stringify({
    claimInput: latest.globalInputIndex, outboxItems: finalizedClaim.outbox.length, queuedDuringDeferral,
    bitcoinBlock: replacement.block,
  }))

  const delivery = await reconfirmBitcoinRefund("reconfirmed", target, replacement)
  const oldHeaders = claiming.receipt.headersSha256
  await (await invoke(registrar, "approve_refund_delivery", [
    ...outpoint, BigInt(latest.globalInputIndex) + 1n, Buffer.from(refundTxid, "hex"), newBlock,
    Buffer.from(oldHeaders.primary, "hex"), Buffer.from(oldHeaders.observer, "hex"),
  ], 21)).at("latest")
  const approving = await recheckBitcoinRefund("approve", target, delivery, "delivery")
  const headers = approving.receipt.headersSha256
  assert.match(headers.primary, /^[0-9a-f]{64}$/)
  assert.match(headers.observer, /^[0-9a-f]{64}$/)
  const approvalArgs = [
    ...outpoint, BigInt(latest.globalInputIndex), Buffer.from(refundTxid, "hex"), Buffer.from(delivery.block, "hex"),
    Buffer.from(headers.primary, "hex"), Buffer.from(headers.observer, "hex"),
  ]
  const approval = await invoke(registrar, "approve_refund_delivery", approvalArgs)
  const deliveryResult = await approval.at("latest")
  const approvalInput = refundRevision(deliveryResult)
  assert.ok(approvalInput > latest.globalInputIndex)
  const outboxId = deliveryResult.outbox[0].outboxId
  const commitment = refundDeliveryCommitment(contractId, target, latest.globalInputIndex, delivery, headers)
  const deliveryReads = await readLeaves(deliveryResult.batchId, [
    ["refund_deliveries", BigInt(approvalInput).toString(16).padStart(16, "0"), outpoint],
    ["refund_delivery_blocks", delivery.block, outpoint],
    ["refund_delivery_commitments", commitment, outpoint],
  ])
  await (await invoke(registrar, "approve_refund_delivery", approvalArgs, 22)).at("latest")
  await approval.at("finalized")
  const deliveryState = await proveLeaves(deliveryResult.batchId, deliveryReads)
  await waitFor("the refund outbox batch to finalize on Settlement", Number(WITHDRAWAL_DELAY) * 10_000 + 300_000, async () =>
    (await api.getBatch(DOMAIN_ID, deliveryResult.batchId))?.isFinalized ? true : undefined,
  )
  console.log("MULTI_ASSET_ZENON_REFUND_DELIVERY_APPROVED", JSON.stringify({
    claimInput: latest.globalInputIndex, approvalInput, outboxId, commitment, block: delivery.block,
  }))
  const relaying = await recheckBitcoinRefund("relay", target, delivery, "delivery")
  const releasedBefore = await relay(ctx, "registered deposit refund", outboxId)
  assert.equal(releasedBefore, beforeDelivery.totalReleased)
  const queue = await api.getReleaseQueue(DOMAIN_ID, 0, 2)
  assert.deepEqual(queue.list.map((item) => item.outboxId.toString()), [outboxId])
  const releasing = await recheckBitcoinRefund("release", target, delivery, "delivery")
  await release(ctx, "registered deposit refund", outboxId, amount, releasedBefore)
  const after = await api.getAssetInfo(DOMAIN_ID, ZNN_ASSET)
  assert.equal(after?.totalReleased, releasedBefore + amount, "Wrong L1 refund release amount")
  const returned = await waitFor("the exact L1 refund send", 180_000, async () => {
    const blocks = await ctx.zenon.ledger.getUnreceivedBlocksByAddress(owner.address)
    const matches = blocks.list.filter((block) => !existing.has(block.hash.toString()) &&
      block.address.toString() === from && block.toAddress.toString() === address &&
      block.tokenStandard.toString() === ZNN_ZTS.toString() && BigInt(block.amount.toString()) === amount)
    assert.ok(matches.length <= 1, "Multiple L1 sends matched the refund")
    return matches[0]
  })
  const received = await ctx.zenon.prepareBlock(AccountBlockTemplate.receive(returned.hash), owner)
  await ctx.zenon.ledger.publishRawTransaction(received)
  await waitFor("the confirmed L1 refund receive", 180_000, async () => {
    const block = await ctx.zenon.ledger.getAccountBlockByHash(received.hash)
    if (!block?.confirmationDetail) return undefined
    assert.equal(block.address.toString(), address)
    assert.equal(block.fromBlockHash.toString(), returned.hash.toString())
    return block
  })
  const evidence = {
    outboxId, batch: deliveryResult.batchId, amount: amount.toString(), recipient: address,
    bitcoinRechecks: [
      recording.receipt, reanchoring.receipt, claiming.receipt, approving.receipt, relaying.receipt, releasing.receipt,
    ],
    bitcoinRecheckHeaders: {
      ...recording.newHeaders, ...reanchoring.newHeaders, ...claiming.newHeaders, ...relaying.newHeaders, ...releasing.newHeaders,
      ...approving.newHeaders,
    },
    bitcoinRecovery: { originalRevision, heldRevision, activeRevision, replacement },
    bitcoinDelivery: { claimInput: latest.globalInputIndex, approvalInput, commitment, reconfirmed: delivery },
    claimState: {
      batch: latest.batchId, input: latest.globalInputIndex, outboxItems: finalizedClaim.outbox.length,
      queuedDuringDeferral, ...claimState,
    },
    sendHash: returned.hash.toString(), receiveHash: received.hash.toString(), ...deliveryState,
  }
  console.log("MULTI_ASSET_ZENON_REFUND_CONFIRMED", JSON.stringify({
    outboxId, batch: evidence.batch, amount: evidence.amount, sendHash: evidence.sendHash, receiveHash: evidence.receiveHash,
  }))
  return evidence
}

async function capture(ctx: Ctx) {
  assert.equal(CHAIN_ID, 69)
  assert.equal(DOMAIN_ID, 1)
  const genesis = (await ctx.zenon.ledger.getMomentumsByHeight(1, 1)).list[0]
  assert.equal(genesis?.hash.toString(), GENESIS, "Unexpected source genesis")
  const admin = keyPair("admin")
  const api = ctx.zenon.embedded.settlement
  const qsr = settlement.assetIdFromZts(QSR_ZTS)
  const qsrConfig = () => api.setAssetConfig(DOMAIN_ID, qsr, MAX_BATCH_WITHDRAWAL)
  const proposed = await send(admin, qsrConfig())
  await waitHeight(proposed.receiveHeight + ADMIN_DELAY + 2)
  await send(admin, qsrConfig())
  assert.ok(await api.getAssetInfo(DOMAIN_ID, qsr), "The second asset is not enabled")

  const vault = await deploy(ctx)
  const contractId = vault.contractId.toString()
  const owners = capturePayable ? [user, admin] : [user, admin, user]
  const tokens = [ZNN_ZTS, QSR_ZTS, ZNN_ZTS].slice(0, owners.length)
  const assets = tokens.map((token) => settlement.assetIdFromZts(token))
  const scope = { schema: 1, chainId: CHAIN_ID, domain: DOMAIN_ID, contract: contractId, module: vault.codeHash }
  const authorizers = owners.map((owner, index) => ({
    owner: hex(l1Caller(owner.address).getBytes()),
    asset: hex(assets[index].getBytes()),
  }))
  await writeFile(join(work, "registration-policy.json"), JSON.stringify({ ...scope, authorizers }), {
    flag: "wx", mode: 0o600,
  })
  const preparedBitcoin = await runBitcoinFixture("prepare")
  const fundingFile = join(work, "verified-funding.json")
  assert.ok((await stat(fundingFile)).size <= 64 * 1024)
  const bitcoinFunding = JSON.parse(await readFile(fundingFile, "utf8"))
  assert.equal(bitcoinFunding.profile, "regtest-vault-funding-v1")
  assert.match(bitcoinFunding.tip, /^[0-9a-f]{64}$/)
  assert.match(bitcoinFunding.selection.observerTip, /^[0-9a-f]{64}$/)
  assert.notEqual(bitcoinFunding.tip, bitcoinFunding.selection.observerTip)
  const targets = bitcoinFunding.targets as Target[]
  assert.equal(targets.length, owners.length)
  for (const target of targets) {
    assert.match(target.txid, /^[0-9a-f]{64}$/)
    assert.match(target.recipient, /^[0-9a-f]{64}$/)
    assert.ok(Number.isInteger(target.vout) && target.vout >= 0 && target.vout <= 0xffffffff)
    assert.ok(Number.isSafeInteger(target.sats) && target.sats >= 330)
  }
  assert.equal(new Set(targets.map((target) => `${target.txid}:${target.vout}`)).size, owners.length)
  console.log(preparedBitcoin.stdout.trim())
  const sendAdmission = (caller: KeyPair, index: number, ownerIndex: number) => {
    const { txid, vout, sats, recipient } = targets[index]
    const data = prepareCall(vault.iface, "admit_funding", [
      Buffer.from(txid, "hex"), BigInt(vout), owners[ownerIndex].address.toString(),
      assets[index].getBytes(), BigInt(sats), Buffer.from(recipient, "hex"),
    ])
    return send(caller, api.callL2(DOMAIN_ID, vault.contractId, PLASMA_LIMIT, data))
  }
  const sendVaultCall = (caller: KeyPair, method: "register" | "authorize", index: number, asset = assets[index]) => {
    const { txid, vout, sats, recipient } = targets[index]
    const args = [Buffer.from(txid, "hex"), BigInt(vout)]
    const payout = [BigInt(sats), Buffer.from(recipient, "hex")]
    const data = prepareCall(vault.iface, method, method === "register" ? [...args, ...payout] : [...args, asset.getBytes(), ...payout])
    const tx = method === "register"
      ? api.callL2(DOMAIN_ID, vault.contractId, PLASMA_LIMIT, data, tokens[index], BigInt(sats))
      : api.callL2(DOMAIN_ID, vault.contractId, PLASMA_LIMIT, data)
    return send(caller, tx)
  }

  if (capturePayable) {
    const batch = (await vault.storage.at("latest")).batchId + 1
    await docker("stop", ctx.executor)
    assert.equal(await docker("inspect", "-f", "{{.State.Running}}", ctx.executor), "false")
    const sends = [
      await sendAdmission(admin, 0, 0), await sendAdmission(admin, 1, 1),
      await sendVaultCall(user, "register", 0), await sendVaultCall(admin, "register", 1),
      await sendVaultCall(admin, "authorize", 0), await sendVaultCall(user, "authorize", 0, assets[1]),
      await sendVaultCall(user, "authorize", 0), await sendVaultCall(admin, "authorize", 1),
      await sendVaultCall(user, "authorize", 0),
    ].map(({ hash, receiveHeight }) => ({ hash: hash.toString(), receiveHeight }))
    const minimum = Math.max(...sends.map(({ receiveHeight }) => receiveHeight)) + CONFIRMATION_DEPTH
    const head = await waitFor("the nine payable calls to reach a confirmed v3 Momentum", 120_000, async () => {
      const current = await ctx.zenon.ledger.getFrontierMomentum()
      return current.height >= minimum && current.version === 3 && current.stateRoot ? current : undefined
    })
    assert.equal(head.chainIdentifier, CHAIN_ID)
    assert.equal(await api.getBatch(DOMAIN_ID, batch), null, "The payable proposal was already accepted")
    await writeFile(join(work, "pending.json"), JSON.stringify({
      schema: 2, chainId: CHAIN_ID, domain: DOMAIN_ID, batch, genesis: GENESIS, height: head.height,
      hash: head.hash.toString(), root: head.stateRoot!.toString(), contract: contractId,
      moduleHash: vault.codeHash, submitter: keyPair("executor").address.toString(), sends,
    }) + "\n", { flag: "wx", mode: 0o600 })
    console.log(`VAULT_PAYABLE_PENDING batch=${batch} height=${head.height} calls=${sends.length}`)
    return
  }

  const admit = async (caller: KeyPair, index: number, ownerIndex: number, abortCode = 0) => {
    const { hash } = await sendAdmission(caller, index, ownerIndex)
    return track(ctx, `admit funding ${index}, expected code ${abortCode}`, hash, (r) => {
      expectStatus(r, abortCode === 0 ? "SUCCESS" : "REVERT")
      assert.equal(r.receipt.contractId, contractId)
      assert.equal(r.receipt.abortCode, abortCode)
      assert.equal(r.outbox.length, 0)
    })
  }
  const foreignAdmission = await admit(user, 0, 1, 9)
  await foreignAdmission.at("latest")
  const admissions: Tracked[] = []
  for (const index of targets.keys()) {
    admissions.push(await admit(admin, index, index))
  }
  await Promise.all(admissions.map((receipt) => receipt.at("latest")))
  const duplicateAdmission = await admit(admin, 0, 1, 10)
  await duplicateAdmission.at("latest")

  const call = async (caller: KeyPair, method: "register" | "authorize", index: number, abortCode = 0, asset = assets[index]) => {
    const { hash } = await sendVaultCall(caller, method, index, asset)
    return track(ctx, `${method} vault ${index}, expected code ${abortCode}`, hash, (r) => {
      expectStatus(r, abortCode === 0 ? "SUCCESS" : "REVERT")
      assert.equal(r.receipt.contractId, contractId)
      assert.equal(r.receipt.abortCode, abortCode)
      assert.equal(r.outbox.length, 0)
    })
  }

  const registrations: Tracked[] = []
  for (const [index, owner] of owners.entries()) {
    registrations.push(await call(owner, "register", index))
  }
  await Promise.all(registrations.map((receipt) => receipt.at("latest")))
  const foreign = await call(owners[1], "authorize", 0, 5)
  const wrongAsset = await call(owners[0], "authorize", 0, 6, assets[1])
  const approvals: Tracked[] = []
  for (const [index, owner] of owners.entries()) {
    approvals.push(await call(owner, "authorize", index))
  }
  const replay = await call(owners[0], "authorize", 0, 7)
  const latestApprovals = approvals.map((receipt) => receipt.at("latest"))
  const controls = Promise.all([foreignAdmission, duplicateAdmission, foreign, wrongAsset, replay].map(async (receipt) => {
    // Settlement accepts the queued approvals before it can include the replay receipt.
    if (receipt === replay) await Promise.all(latestApprovals)
    // The finalization wait begins after the batch is visible in Settlement.
    await receipt.at("latest")
    await receipt.at("finalized")
  }))

  const captures = Promise.all(owners.map(async (owner, index) => {
    // Capture the batch's views before the gateway prunes its historical state.
    const latest: ReceiptResult = await latestApprovals[index]
    const batch = latest.batchId
    const contract = await ctx.contracts.contract(contractId, batch)
    const target = targets[index]
    const caller = l1Caller(owner.address).getBytes()
    const input = latest.globalInputIndex
    assert.ok(Number.isSafeInteger(input) && input >= 0)
    const registrationInput = (await registrations[index].at("latest")).globalInputIndex
    assert.ok(Number.isSafeInteger(registrationInput) && registrationInput >= 0 && registrationInput < input)
    const asset = hex(assets[index].getBytes())
    const outpoint = [Buffer.from(target.txid, "hex"), BigInt(target.vout)]
    const ownerOutpoint = [caller, ...outpoint]
    const storageReads = await Promise.all(([
      ["assets", asset, ownerOutpoint],
      ["payouts", BigInt(target.sats).toString(16).padStart(16, "0"), ownerOutpoint],
      ["recipients", target.recipient, ownerOutpoint],
      ["authorizations", BigInt(input).toString(16).padStart(16, "0"), ownerOutpoint],
      ["funding_owners", hex(caller), outpoint],
      ["registrations", BigInt(registrationInput).toString(16).padStart(16, "0"), outpoint],
    ] as const).map(async ([name, expected, keys]) => {
      const key = hex(zenoSelectorV1.storageKey(vault.iface, name, keys))
      const storage = await ctx.contracts.storage(contractId, key, batch)
      return { name, key, expected, storage }
    }))

    const finalized = await approvals[index].at("finalized")
    assert.equal(finalized.globalInputIndex, input)
    const height = (await ctx.zenon.ledger.getFrontierMomentum()).height
    const snapshot = await observeBatch(ctx.zenon.ledger, DOMAIN_ID, batch, height)
    const entry = await proveBatch(snapshot, snapshot.checkpoint, DOMAIN_ID, batch)
    const root = String(entry.postStateRoot).toLowerCase().replace(/^0x/, "")
    assert.match(root, /^[0-9a-f]{64}$/)
    proveView(contract, batch, root, "contract", { contractId })
    assert.equal(contract.result.sourceCodeHash, vault.codeHash)
    assert.equal(contract.result.upgradePolicy, "IMMUTABLE")
    for (const { name, key, expected, storage } of storageReads) {
      proveView(storage, batch, root, "storage", { contractId, key })
      assert.equal(storage.result.value, expected, `Wrong ${name} leaf`)
    }
    return {
      claim: { asset, owner: hex(caller), registrationInput, input, batch, target, checkpoint: snapshot.checkpoint },
      proof: { batchProof: snapshot.stateProof, contract, storage: storageReads.map(({ name, key, storage }) => ({ name, key, storage })) },
    }
  }))
  const [verified] = await Promise.all([captures, controls])
  const claims = verified.map(({ claim }) => claim)
  const proofs = verified.map(({ proof }) => proof)
  const summary = { ...scope, claims }
  const evidence = JSON.stringify({ ...summary, proofs }) + "\n"
  assert.ok(Buffer.byteLength(evidence) <= 96 * 1024, "Evidence exceeded the byte limit")
  await writeFile(join(work, "verified-authorizations.json"), evidence, { flag: "wx", mode: 0o600 })
  console.log("MULTI_ASSET_SETTLEMENT_VERIFIED", JSON.stringify(summary))
  const { stdout } = await runBitcoinFixture("confirm")
  console.log(stdout.trim())
  const bitcoinFile = join(work, "multi-asset-bitcoin.json")
  assert.ok((await stat(bitcoinFile)).size <= 128 * 1024)
  const bitcoin = JSON.parse(await readFile(bitcoinFile, "utf8"))
  assert.equal(bitcoin.contract, contractId)
  assert.equal(bitcoin.module, vault.codeHash)
  assert.deepEqual(bitcoin.bitcoinFunding, bitcoinFunding)
  assert.deepEqual(bitcoin.bitcoinRefund.target, targets[2])
  assert.equal(bitcoin.bitcoinRefund.descendants, 6)
  assert.equal(bitcoin.bitcoinRefund.proof.profile, "regtest-csv-refund-v1")
  assert.match(bitcoin.bitcoinRefund.proof.selection.observerTip, /^[0-9a-f]{64}$/)
  assert.notEqual(bitcoin.bitcoinRefund.proof.tip, bitcoin.bitcoinRefund.proof.selection.observerTip)
  assert.match(bitcoin.bitcoinRefund.txid, /^[0-9a-f]{64}$/)
  const zenonRefund = await reconcileRefund(ctx, vault, admin, owners[2], targets[2], bitcoin.bitcoinRefund)
  const final = JSON.stringify({ ...bitcoin, zenonRefund }) + "\n"
  assert.ok(Buffer.byteLength(final) <= 224 * 1024, "Combined refund evidence exceeded the byte limit")
  await writeFile(join(work, "multi-asset-release.json"), final, { flag: "wx", mode: 0o600 })
}

flow(capturePayable ? profile : "multi-asset-regtest-authorizations", capture)
