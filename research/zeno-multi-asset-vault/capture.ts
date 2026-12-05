import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { readFile, stat, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { promisify } from "node:util"
import {
  l1Caller, parseInterface, prepareCall, prepareDeploy, sha3, verifyProofs, wasmPathDerivation,
  zenoSelectorV1, type ReadResult, type ReceiptResult,
} from "zeno-client"
import { Hash, QSR_ZTS, ZNN_ZTS, settlement, type KeyPair } from "znn-typescript-sdk"
import { ADMIN_DELAY, CHAIN_ID, DOMAIN_ID, MAX_BATCH_WITHDRAWAL, keyPair, waitHeight } from "../src/devnet.js"
import { observeBatch, proveBatch } from "./batch-proof.js"
import { PLASMA_LIMIT, buyStorage, expectStatus, flow, send, track, user, type Ctx, type Tracked } from "./lib.js"

const GENESIS = "fab7609bae7fd78eb7d2b0d4a5023832f1a6730921b862f2415da25524698dc9"
const IMMUTABLE_METADATA = Buffer.from("0001" + "00".repeat(21), "hex")
const [artifact, work, repo] = process.argv.slice(2)
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")

interface Target {
  txid: string
  vout: number
  sats: number
  recipient: string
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
  await (await buyStorage(ctx, vault, 2048n)).at("pending")
  return vault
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
  const owners = [user, admin]
  const tokens = [ZNN_ZTS, QSR_ZTS]
  const assets = tokens.map((token) => settlement.assetIdFromZts(token))
  const scope = { schema: 1, chainId: CHAIN_ID, domain: DOMAIN_ID, contract: contractId, module: vault.codeHash }
  const authorizers = owners.map((owner, index) => ({
    owner: hex(l1Caller(owner.address).getBytes()),
    asset: hex(assets[index].getBytes()),
  }))
  await writeFile(join(work, "registration-policy.json"), JSON.stringify({ ...scope, authorizers }), {
    flag: "wx", mode: 0o600,
  })
  await promisify(execFile)(
    "python3", ["-B", "-m", "vault_evidence.multi_asset_regtest", "prepare", work, join(work, "bitcoind")],
    { cwd: repo, timeout: 4 * 60 * 1000 },
  )
  const targetFile = join(work, "targets.json")
  assert.ok((await stat(targetFile)).size <= 2048)
  const targets = JSON.parse(await readFile(targetFile, "utf8")) as Target[]
  assert.equal(targets.length, 2)
  for (const target of targets) {
    assert.match(target.txid, /^[0-9a-f]{64}$/)
    assert.match(target.recipient, /^[0-9a-f]{64}$/)
    assert.ok(Number.isInteger(target.vout) && target.vout >= 0 && target.vout <= 0xffffffff)
    assert.ok(Number.isSafeInteger(target.sats) && target.sats >= 330)
  }
  assert.notEqual(`${targets[0].txid}:${targets[0].vout}`, `${targets[1].txid}:${targets[1].vout}`)
  const admit = async (caller: KeyPair, index: number, ownerIndex: number, abortCode = 0) => {
    const { txid, vout, sats, recipient } = targets[index]
    const data = prepareCall(vault.iface, "admit_funding", [
      Buffer.from(txid, "hex"), BigInt(vout), Buffer.from(authorizers[ownerIndex].owner, "hex"),
      assets[index].getBytes(), BigInt(sats), Buffer.from(recipient, "hex"),
    ])
    const { hash } = await send(caller, api.callL2(DOMAIN_ID, vault.contractId, PLASMA_LIMIT, data))
    return track(ctx, `admit funding ${index}, expected code ${abortCode}`, hash, (r) => {
      expectStatus(r, abortCode === 0 ? "SUCCESS" : "REVERT")
      assert.equal(r.receipt.contractId, contractId)
      assert.equal(r.receipt.abortCode, abortCode)
      assert.equal(r.outbox.length, 0)
    })
  }
  const foreignAdmission = await admit(user, 0, 1, 9)
  await foreignAdmission.at("latest")
  for (const index of targets.keys()) {
    await (await admit(admin, index, index)).at("latest")
  }
  const duplicateAdmission = await admit(admin, 0, 1, 10)
  await duplicateAdmission.at("latest")

  const call = async (caller: KeyPair, method: string, index: number, abortCode = 0, asset = assets[index]) => {
    const { txid, vout, sats, recipient } = targets[index]
    const args = [Buffer.from(txid, "hex"), BigInt(vout)]
    const payout = [BigInt(sats), Buffer.from(recipient, "hex")]
    const data = prepareCall(vault.iface, method, method === "register" ? [...args, ...payout] : [...args, asset.getBytes(), ...payout])
    const tx = method === "register"
      ? api.callL2(DOMAIN_ID, vault.contractId, PLASMA_LIMIT, data, tokens[index], BigInt(sats))
      : api.callL2(DOMAIN_ID, vault.contractId, PLASMA_LIMIT, data)
    const { hash } = await send(caller, tx)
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
  const controls = Promise.all([foreignAdmission, duplicateAdmission, foreign, wrongAsset, replay].map(async (receipt) => {
    // The finalization wait begins after the batch is visible in Settlement.
    await receipt.at("latest")
    await receipt.at("finalized")
  }))

  const captures = Promise.all(owners.map(async (owner, index) => {
    // Capture the batch's views before the gateway prunes its historical state.
    const latest: ReceiptResult = await approvals[index].at("latest")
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
}

flow("multi-asset-regtest-authorizations", capture)
