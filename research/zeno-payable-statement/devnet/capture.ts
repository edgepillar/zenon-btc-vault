import assert from "node:assert/strict"
import { readFile, stat, writeFile } from "node:fs/promises"
import { parseInterface, prepareCall, prepareDeploy, sha3 } from "zeno-client"
import { Hash, QSR_ZTS, ZNN_ZTS, settlement } from "znn-typescript-sdk"
import { ADMIN_DELAY, CHAIN_ID, CONFIRMATION_DEPTH, DOMAIN_ID, MAX_BATCH_WITHDRAWAL, keyPair, waitFor, waitHeight } from "../src/devnet.js"
import { PLASMA_LIMIT, buyStorage, docker, expectStatus, flow, send, track, user, type Ctx } from "./lib.js"

const GENESIS = "fab7609bae7fd78eb7d2b0d4a5023832f1a6730921b862f2415da25524698dc9"
const MODULE = "2533c865cc03771e99a7a5983c209bc36c863034226ba54eb4f3444b46d9e62e"
const IMMUTABLE_METADATA = Buffer.from("0001" + "00".repeat(21), "hex")
const [artifact, targetFile, output] = process.argv.slice(2)

interface Target {
  txid: string
  vout: number
  sats: number
  recipient: string
}

async function capture(ctx: Ctx) {
  assert.equal(CHAIN_ID, 69)
  assert.equal(DOMAIN_ID, 1)
  const genesis = (await ctx.zenon.ledger.getMomentumsByHeight(1, 1)).list[0]
  assert.equal(genesis?.hash.toString(), GENESIS)
  assert.ok((await stat(targetFile)).size <= 2048)
  const targets = JSON.parse(await readFile(targetFile, "utf8")) as Target[]
  assert.equal(targets.length, 2)
  for (const [i, target] of targets.entries()) {
    assert.match(target.txid, /^[0-9a-f]{64}$/)
    assert.match(target.recipient, /^[0-9a-f]{64}$/)
    assert.ok(Number.isInteger(target.vout) && target.vout >= 0 && target.vout <= 0xffffffff)
    assert.equal(target.sats, [1_000_000, 1_250_000][i])
  }
  assert.notEqual(`${targets[0].txid}:${targets[0].vout}`, `${targets[1].txid}:${targets[1].vout}`)

  const api = ctx.zenon.embedded.settlement
  const admin = keyPair("admin")
  const qsr = settlement.assetIdFromZts(QSR_ZTS)
  const configureQSR = () => api.setAssetConfig(DOMAIN_ID, qsr, MAX_BATCH_WITHDRAWAL)
  const proposed = await send(admin, configureQSR())
  await waitHeight(proposed.receiveHeight + ADMIN_DELAY + 2)
  await send(admin, configureQSR())
  assert.ok(await api.getAssetInfo(DOMAIN_ID, qsr))

  const wasm = await readFile(`${artifact}.wasm`)
  const codeHash = Buffer.from(sha3(wasm)).toString("hex")
  assert.equal(codeHash, MODULE)
  const iface = parseInterface(JSON.parse(await readFile(`${artifact}.interface.json`, "utf8")))
  prepareDeploy(wasm, iface, { interfaceEncodings: ctx.contracts.interfaceEncodings })
  const prices = await api.getPeripheryConfig()
  assert.ok(prices)
  const plan = settlement.planDeploy(wasm, IMMUTABLE_METADATA, { znnPerByteOfBytecode: prices.znnPerByteOfBytecode }, 0)
  assert.equal(plan.chunks.length, 1)
  const started = await send(user, api.deployContractStart(
    DOMAIN_ID, plan.codeHash, plan.metadataHash, plan.totalSize, plan.chunkCount, IMMUTABLE_METADATA,
  ))
  assert.equal((await track(ctx, "deployment start", started.hash, (r) => expectStatus(r, "SUCCESS")).at("latest")).batchId, 0)
  const chunk = plan.chunks[0]
  const sentChunk = await send(user, api.deployContractChunk(DOMAIN_ID, plan.codeHash, chunk.index, chunk.chunkHash, chunk.data))
  assert.equal((await track(ctx, "deployment chunk", sentChunk.hash, (r) => expectStatus(r, "SUCCESS")).at("latest")).batchId, 1)
  const { hash } = await send(user, api.deployContractFinalize(DOMAIN_ID, plan.codeHash, plan.fee))
  const deployed = await track(ctx, "deployment finalize", hash, (r) => expectStatus(r, "SUCCESS")).at("latest")
  assert.equal(deployed.batchId, 2)
  const contractId = Hash.parse(deployed.receipt.contractId)
  const vault = { contractId, iface, codeHash, deployFee: plan.fee }
  assert.equal((await (await buyStorage(ctx, vault, 2048n)).at("latest")).batchId, 3)

  await docker("stop", ctx.executor)
  assert.equal(await docker("inspect", "-f", "{{.State.Running}}", ctx.executor), "false")
  const tokens = [ZNN_ZTS, QSR_ZTS]
  const assets = tokens.map((token) => settlement.assetIdFromZts(token))
  const sendCall = async (owner: typeof user, index: number, method: "register" | "authorize", asset = assets[index]) => {
    const { txid, vout, sats, recipient } = targets[index]
    const outpoint = [Buffer.from(txid, "hex"), BigInt(vout)]
    const payout = [BigInt(sats), Buffer.from(recipient, "hex")]
    const data = prepareCall(iface, method, method === "register" ? [...outpoint, ...payout] : [...outpoint, asset.getBytes(), ...payout])
    const tx = method === "register"
      ? api.callL2(DOMAIN_ID, contractId, PLASMA_LIMIT, data, tokens[index], BigInt(sats))
      : api.callL2(DOMAIN_ID, contractId, PLASMA_LIMIT, data)
    const accepted = await send(owner, tx)
    return { hash: accepted.hash.toString(), receiveHeight: accepted.receiveHeight }
  }
  const sends = [
    await sendCall(user, 0, "register"), await sendCall(admin, 1, "register"),
    await sendCall(admin, 0, "authorize"), await sendCall(user, 0, "authorize", assets[1]),
    await sendCall(user, 0, "authorize"), await sendCall(admin, 1, "authorize"),
    await sendCall(user, 0, "authorize"),
  ]
  const minimum = sends[6].receiveHeight + CONFIRMATION_DEPTH
  const head = await waitFor("the payable input range to reach a confirmed v3 Momentum", 120_000, async () => {
    const current = await ctx.zenon.ledger.getFrontierMomentum()
    return current.height >= minimum && current.version === 3 && current.stateRoot ? current : undefined
  })
  assert.equal(head.chainIdentifier, CHAIN_ID)
  assert.equal(await api.getBatch(DOMAIN_ID, 4), null, "The proposed batch was already accepted")
  const result = {
    schema: 2, chainId: CHAIN_ID, domain: DOMAIN_ID, batch: 4,
    genesis: GENESIS, height: head.height, hash: head.hash.toString(), root: head.stateRoot!.toString(),
    contract: contractId.toString(), moduleHash: codeHash, submitter: keyPair("executor").address.toString(), sends,
  }
  await writeFile(output, JSON.stringify(result) + "\n", { flag: "wx", mode: 0o600 })
  console.log(`PAYABLE_PENDING ${result.height} ${result.hash} ${result.root}`)
}

flow("pending payable proposal", capture)
