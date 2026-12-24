// Runs the SPV-checked vault on the isolated devnet, with no registrar.
// Bitcoin Core regtest mines the vault's funding and CSV refund for the
// devnet's chain ID and depositor, then a heavier branch that reconfirms the
// refund one block later. `vault_evidence.spv_evidence` builds each call's
// evidence from the node, for the checkpoint that the flow reads from the
// vault's proven state. The delivery's withdrawal is relayed, released and
// received on L1, after the vault's delivery delay. Beside it another
// depositor's own program, spv-refund.ts, takes a second refund out of the
// vault, in two runs, the first of which is killed. A standing relayer then
// takes over the checkpoint: it finalizes the pending proposal, advances
// twice, the second time by one block, and answers a proposal on a private
// branch with the public chain. It runs as its own process under systemd, as
// the instance spv-relayer@first.service of a template unit, in seven runs,
// from an account of its own whose key it decrypts from an encrypted key
// file. The key's password is on disk only as an encrypted systemd
// credential. Its gas budget is kept across the runs. The first run is killed
// while its proposal waits out the delay; systemd restarts the service, and
// the second run finalizes that proposal. A second node that is down raises
// an alert in each of the first three runs. Meanwhile
// spv-relayer@second.service relays a second vault, deployed from the same
// module, from another account. That vault starts with less storage quota
// than the instances' alert asks for, and the instance's account without ZNN,
// so the second instance alerts until the flow has seen to both. Then
// Settlement's administrator pauses the domain right after a miner proposed a
// block of a private branch. The proposal's delay runs out while no relayer
// can answer, but the miner's finalization, the first call after the pause,
// only starts a second delay, in which a fifth run answers. Next the domain's
// executor stops, and a sixth run answers another private proposal that only
// an executor of the operator's own shows. The seventh presents a chain that
// goes to Settlement in chunks, while a crowd pushes the price of plasma up.
import assert from "node:assert/strict"
import { execFile, spawn } from "node:child_process"
import { randomBytes } from "node:crypto"
import { mkdir, open, readFile, readdir, writeFile } from "node:fs/promises"
import { createServer as createHttpServer } from "node:http"
import { createServer, type AddressInfo } from "node:net"
import { userInfo } from "node:os"
import { dirname, join } from "node:path"
import { createInterface } from "node:readline"
import { StringDecoder } from "node:string_decoder"
import { promisify } from "node:util"
import {
  contractId, GatewayClient, nodeSendSource, nodeSettlementSource, parseInterface, prepareCall, prepareDeploy, sha3, zenoSelectorV1,
  type ReceiptResult,
} from "zeno-client"
import { AccountBlockTemplate, BlockTypeEnum, Hash, KeyFile, KeyStore, ZNN_ZTS, settlement, type KeyPair } from "znn-typescript-sdk"
import {
  CHAIN_ID, DOMAIN_ID, FUSE_QSR, GATEWAY_DEV2_URL, GATEWAY_URL, MNEMONIC, NODE_URL, RUNTIME_CONFIG, keyPair, publishBlock,
  sendAndWait, waitFor,
} from "../src/devnet.js"
import {
  IMMUTABLE_METADATA, PLASMA_LIMIT, ZNN_ASSET, buyStorage, caughtUp, compose, docker, expectStatus, flow, liftSubmitPause, quiesce,
  relay, release, send, serviceContainer, stageChunked, startExecutor, track, user, verified, type Ctx, type Tracked,
} from "./lib.js"
import { accountNode, AccountPublisher } from "./spv-account.js"
import type { DepositConfig, Step as DepositStep } from "./spv-deposit.js"
import { leastPlasmaLimit as leastOwnerPlasmaLimit, type OwnerConfig } from "./spv-owner.js"
import type { RefundConfig } from "./spv-refund.js"
import { REGTEST, type Alert, type Round } from "./spv-relayer.js"
import { leastPlasmaLimit } from "./spv-relayer-service.js"

// The plasma limit of the relayer service's calls, which may carry as many
// headers as the vault takes; the flow's own calls keep the devnet's
// PLASMA_LIMIT.
const RELAYER_PLASMA_LIMIT = leastPlasmaLimit(REGTEST.maxHeaders)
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
// The ZNN, in its smallest unit, that each admission pays for its storage.
const ADMISSION_FEE = 100_000_000n
// The vault's CHECKPOINT_DELAY: Momentums between a checkpoint's proposal
// and its finalization.
const CHECKPOINT_DELAY = 30n
// The vault's PROPOSAL_LIFE: a finalization this many Momentums after the
// proposal starts a second delay instead.
const PROPOSAL_LIFE = 60n
// The first advance stops this many blocks above the genesis checkpoint, and
// the vault keeps the checkpoint hashes at its multiples.
const MAX_ADVANCE = 48
// The standing relayer polls this often while it has nothing to submit.
const RELAYER_INTERVAL_MS = 10_000
// The relayer's gas budget for a day. It covers all of the first instance's
// calls here but the last.
const RELAYER_GAS_PER_DAY = 40_000_000
// The QSR fused for the first instance's account and for each of a crowd that
// pushes the price of plasma up: the plasma of nine chunks of 15 KiB at the
// lowest price. The second instance's account gets as much as the devnet's
// own.
const RELAYER_FUSED_QSR = 500_000_000_000n
// The accounts of the crowd, and between which multiples of the lowest price
// it keeps the network's while the relayer sends its longest call.
const CROWD = [15, 16, 17]
const [BUSY_FROM, BUSY_TO] = [1.5, 3]
// The ZNN that the operator sends to an instance's account. It pays for thirty
// calls over as many headers as the vault takes, and an instance alerts below
// twenty.
const RELAYER_ZNN = 500_000_000n
const DAY_MS = 24 * 60 * 60 * 1000
// The relayer's own account, from the devnet's mnemonic, and the second
// instance's, above those that the devnet uses.
const RELAYER_ACCOUNT = 12
const SECOND_ACCOUNT = 13
// Another depositor's, whose refund a program of its own takes out of the
// vault, and the QSR fused for it, which covers one send of 8 KiB.
const OWNER_ACCOUNT = 14
const OWNER_FUSED_QSR = 30_000_000_000n
const OWNER_INTERVAL_MS = 20_000
// The second instance polls less often: it only waits for the tip.
const SECOND_INTERVAL_MS = 60_000
// The storage quota that the flow buys for each vault, and the less that the
// second vault starts with.
const VAULT_STORAGE = 16_384n
const SECOND_STORAGE = 4_096n
// Each instance alerts while its vault has less storage quota left: 30 days
// of the checkpoint hashes that a vault keeps, one of 96 bytes for every 48
// blocks.
const STORAGE_ALERT = 8_640
// The relayer's systemd template units, the credential that each instance
// loads from its own encrypted file, and the webhook's token, which the
// instances share.
const RELAYER_TEMPLATE = "spv-relayer@.service"
const FAILURE_TEMPLATE = "spv-relayer-failure@.service"
const RELAYER_CREDENTIAL = "relayer-password"
const ALERT_CREDENTIAL = "alert-token"
const ALERT_CREDENTIAL_FILE = "/etc/spv-relayer/alert-token.cred"

type Args = Parameters<typeof prepareCall>[2]

interface MainBranch {
  fundingTxid: string
  fundingTxidRpc: string
  fundingVout: number
  payoutSats: number
  recipient: string
  outputKey: string
  refundKey: string
  cooperativeKey: string
  commitment: string
  refundTxidRpc: string
  fundingHeight: number
  refundHeight: number
  refundBlock: string
  tip: number
  // The other depositor's output, with the same terms.
  other: { fundingTxid: string; fundingTxidRpc: string; fundingVout: number; refundTxidRpc: string; commitment: string }
}

interface ForkBranch {
  other: { refundHeight: number; refundBlock: string }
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

// A deployment's batch reaches Settlement about four minutes after its pending
// receipt, close to the 300 s that the devnet's tracker allows for "latest"
// from the call that waits. The flow therefore waits for "pending" first and
// allows "latest" that long twice; a failed receipt still fails at once.
async function deployedAt(tracked: Tracked): Promise<ReceiptResult> {
  await tracked.at("pending")
  try {
    return await tracked.at("latest")
  } catch (e) {
    if (!(e instanceof Error && / receipt at latest: timed out after \d+ s$/.test(e.message))) throw e
    console.log(`${e.message}; waiting once more`)
    return await tracked.at("latest")
  }
}

async function deploy(ctx: Ctx, storage = VAULT_STORAGE): Promise<Vault> {
  const wasm = await readFile(`${artifact}.wasm`)
  const iface = parseInterface(JSON.parse(await readFile(`${artifact}.interface.json`, "utf8")))
  const payload = prepareDeploy(wasm, IMMUTABLE_METADATA, iface, {
    interfaceEncodings: ctx.contracts.interfaceEncodings, maxChunkedPayload: RUNTIME_CONFIG.maxChunkedPayload,
  })
  const { hash, fee } = await stageChunked(ctx, "SPV-checked vault", payload)
  const deployed = await deployedAt(track(ctx, "immutable SPV-checked vault", hash, (r) => expectStatus(r, "SUCCESS")))
  const vault: Vault = {
    contractId: Hash.parse(deployed.receipt.contractId), iface, codeHash: hex(sha3(wasm)), deployFee: fee,
    wasmBytes: wasm.length, deployInput: Number(deployed.globalInputIndex),
  }
  await (await buyStorage(ctx, vault, storage)).at("latest")
  return vault
}

async function spvVault(ctx: Ctx) {
  assert.equal(CHAIN_ID, 69)
  assert.equal(DOMAIN_ID, 1)
  const genesis = (await ctx.zenon.ledger.getMomentumsByHeight(1, 1)).list[0].hash.toString()
  const api = ctx.zenon.embedded.settlement
  const relayer = keyPair("admin")
  const vault = await deploy(ctx)
  const contract = vault.contractId.toString()
  assert.match(contract, /^[0-9a-f]{64}$/)
  const calls: CallRecord[] = []
  const tracked: Tracked[] = []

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
    const following = track(ctx, label, hash, (r) => {
      expectStatus(r, code === 0 ? "SUCCESS" : "REVERT")
      assert.equal(r.receipt.contractId, contract)
      assert.equal(r.receipt.abortCode, code)
      if (expected.returnData !== undefined) assert.equal(r.returnData, expected.returnData)
      assert.equal(r.outbox.length, expected.outbox ?? 0)
    })
    tracked.push(following)
    const receipt = await following.at("latest")
    const record: CallRecord = {
      method, caller: caller.address.toString(), evidenceBytes: (expected.evidence?.length ?? 0) / 2,
      payloadBytes: data.length, status: receipt.receipt.status, abortCode: receipt.receipt.abortCode,
      returnData: receipt.returnData, gasUsed: Number(receipt.receipt.gasUsed),
      globalInputIndex: Number(receipt.globalInputIndex), batchId: Number(receipt.batchId), sendHash: hash.toString(),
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
  const owner = KeyStore.fromMnemonic(MNEMONIC).getKeyPair(OWNER_ACCOUNT)

  // The relayer reads the checkpoint from the vault's state, proven against
  // the batch root that Settlement records, instead of tracking it.
  const leafOf = async (target: string, name: string, keys: Args = []) => {
    const read = await ctx.contracts.storage(target, hex(zenoSelectorV1.storageKey(vault.iface, name, keys)), "latest")
    const { present, value } = verified(read, 1)
    assert.ok(!("unverified" in read))
    return { present, value, batch: Number(read.batchId) }
  }
  const leaf = (name: string, keys: Args = []) => leafOf(contract, name, keys)
  // A vault's storage quota, proven through the leaves of its contract view.
  assert.ok(ctx.contracts.features.storageQuota, "The devnet keeps no storage quotas")
  const quotaOf = async (target: string) => {
    const { quota } = verified(await ctx.contracts.contract(target, "latest"), 5)
    assert.ok(quota !== null, `No contract holds code at ${target}`)
    return { purchased: Number(quota.purchased), used: Number(quota.used) }
  }
  const checkpoint = async () => {
    const read = await leaf("checkpoint_fields")
    // Until the first advance the vault starts at its constant regtest genesis.
    const height = read.value === null ? 0 : Buffer.from(read.value, "hex").readUInt32BE(0)
    return { height, batch: read.batch }
  }
  const checkpoints: CheckpointRecord[] = []
  const expectKept = async (after: string, height: number, kept: Record<number, boolean>) => {
    const current = await checkpoint()
    assert.equal(current.height, height, `checkpoint after ${after}`)
    const found: Record<string, boolean> = {}
    for (const [stored, expected] of Object.entries(kept)) {
      found[stored] = (await leaf("checkpoint_hashes", [Number(stored)])).present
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
      "--contract-id", contract, "--other-depositor", hex(owner.address.getBytes()),
    ])
  const prove = async (method: string, ...flags: string[]) => {
    const { height } = await checkpoint()
    return python<Evidence>(["vault_evidence.spv_evidence", ...node, "--checkpoint", String(height), method, ...flags])
  }
  const momentum = async () => BigInt((await ctx.zenon.ledger.getFrontierMomentum()).height)
  // The vault's proposed checkpoint, from its proven state. The flow keeps
  // one proposal at a time, which the bits above the checkpoint locate.
  const pending = async () => {
    const { height: base } = await checkpoint()
    const bits = await leaf("proposed")
    assert.ok(bits.value !== null, "No checkpoint is proposed")
    const set = BigInt(`0x${bits.value}`)
    assert.ok(set !== 0n && (set & (set - 1n)) === 0n, "The vault holds more than one proposal")
    const height = base + set.toString(2).length
    const hash = await leaf("proposal_hashes", [height])
    const proposed = await leaf("proposal_momentums", [height])
    assert.ok(hash.value !== null && proposed.value !== null, `The proposal at ${height} is incomplete`)
    return { height, hash: hash.value, momentum: BigInt(`0x${proposed.value}`) }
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
  // From step 6 the standing relayer runs as its own process, the service in
  // spv-relayer-service.ts, under systemd: spv-relayer@.service is this
  // repository's template unit, with a drop-in for the devnet, and each of
  // its instances relays one vault from an account of its own. An instance
  // decrypts its key from an encrypted key file whose password is on disk
  // only as an encrypted systemd credential, keeps its gas budget's state and
  // hands alerts to a command. The flow follows what each instance appends
  // to its log and the vaults' proven state, and starts, stops or kills the
  // instances between stages. The first instance relays this vault; the
  // second relays a second vault at the same time.
  const relayerFiles = join(work, "spv-relayer")
  const alertCommand = join(repo, "vault_evidence", "spv_alert.py")
  // The operator's webhook: a loopback endpoint that records each alert it
  // receives. It answers the first request with 503, so the first alert
  // takes a second attempt.
  interface Delivery { authorization: string | undefined; alert: Record<string, unknown> }
  const deliveries: Delivery[] = []
  let webhookRequests = 0
  const webhook = createHttpServer((request, response) => {
    const chunks: Buffer[] = []
    request.on("data", (chunk: Buffer) => chunks.push(chunk))
    request.on("end", () => {
      webhookRequests += 1
      if (request.method !== "POST" || request.url !== "/hooks/relayer") {
        response.writeHead(404).end()
      } else if (webhookRequests === 1) {
        response.writeHead(503).end()
      } else {
        deliveries.push({
          authorization: request.headers.authorization,
          alert: JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>,
        })
        response.writeHead(204).end()
      }
    })
  })
  // The lines that an instance appended to its log since the last read.
  // Each run begins with SPV_RELAYER_STARTED.
  interface RelayerRun { run: number; seen: Round[]; cursor: number; last: string }
  // An instance of the template unit, with its own account, files and
  // credential, and what the flow has read from its log.
  interface Instance {
    name: string
    unit: string
    failureUnit: string
    source: string
    account: number
    key: KeyPair
    refresh: number
    intervalMs: number
    files: string
    config: string
    log: string
    errors: string
    ends: string
    webhook: string
    credential: string
    password: string
    contract: string
    runs: RelayerRun[]
    rounds: Round[]
    alerts: Alert[]
    starts: { run: number; spent: number }[]
    exits: { run: number; code: number | null; signal: string | null }[]
    calls: CallRecord[]
    undelivered: number
    automaticRestarts: number
    decoder: StringDecoder
    logOffset: number
    logPartial: string
  }
  const instance = (name: string, account: number, refresh: number, intervalMs: number, records: CallRecord[]) => {
    const files = join(relayerFiles, name)
    const created: Instance = {
      name, unit: `spv-relayer@${name}.service`, failureUnit: `spv-relayer-failure@${name}.service`,
      source: `spv-devnet-${name}`, account, key: KeyStore.fromMnemonic(MNEMONIC).getKeyPair(account), refresh,
      intervalMs, files, config: join(files, "relayer.json"), log: join(files, "service.log"),
      errors: join(files, "service.err"), ends: join(files, "ends.log"), webhook: join(files, "webhook.json"),
      credential: `/etc/spv-relayer/${name}/password.cred`, password: randomBytes(24).toString("hex"), contract: "",
      runs: [], rounds: [], alerts: [], starts: [], exits: [], calls: records, undelivered: 0, automaticRestarts: 0,
      decoder: new StringDecoder("utf8"), logOffset: 0, logPartial: "",
    }
    return created
  }
  // The first instance's calls join this vault's; it advances by one block
  // at the least. The second advances only MAX_ADVANCE blocks at a time.
  const firstRelayer = instance("first", RELAYER_ACCOUNT, 1, RELAYER_INTERVAL_MS, calls)
  firstRelayer.contract = contract
  const secondRelayer = instance("second", SECOND_ACCOUNT, MAX_ADVANCE, SECOND_INTERVAL_MS, [])
  const instances = [firstRelayer, secondRelayer]
  const writeConfig = async (
    service: Instance, nodes: { rpcPort: number; cookie: string }[], address = service.key.address.toString(), executor?: string,
  ) => {
    const config = {
      zenon: { node: NODE_URL, gateway: GATEWAY_URL, chainId: CHAIN_ID, domainId: DOMAIN_ID, ...(executor && { executor }) },
      // The fixture's vault starts at regtest's genesis block.
      vault: { contract: service.contract, interface: `${artifact}.interface.json`, firstCheckpoint: 0 },
      key: {
        file: join(service.files, "key.json"), passwordCredential: RELAYER_CREDENTIAL, index: service.account, address,
      },
      repository: repo, bitcoin: nodes, refresh: service.refresh,
      intervalMs: service.intervalMs, lagAlert: 3, plasmaLimit: RELAYER_PLASMA_LIMIT.toString(),
      budget: { gasPerDay: RELAYER_GAS_PER_DAY, state: join(service.files, "budget.json") },
      alert: ["python3", "-I", "-B", alertCommand, service.webhook], storageAlert: STORAGE_ALERT,
      // A line in a file stands for a monitor elsewhere.
      heartbeat: { command: ["sh", "-c", 'echo alive >> "$0"', join(service.files, "alive")], everyMs: 60_000 },
    }
    await writeFile(service.config, JSON.stringify(config), { mode: 0o600 })
  }
  // A failed command's error also carries its standard output, where the
  // service reports why it could not start.
  const sudo = async (...args: string[]) => {
    try {
      return await run("sudo", args, { maxBuffer: 1024 * 1024 })
    } catch (error) {
      const stdout = String((error as { stdout?: unknown }).stdout ?? "").trim()
      if (error instanceof Error && stdout !== "") error.message += `\nstdout: ${stdout.slice(-4000)}`
      throw error
    }
  }
  // Runs a command with `input` on its standard input.
  const withInput = (input: string, command: string, ...args: string[]) => new Promise<void>((resolve, reject) => {
    const child = spawn(command, args, { stdio: ["pipe", "ignore", "inherit"] })
    child.once("error", reject)
    child.once("close", (code) => code === 0 ? resolve() : reject(new Error(`${command} ${args[0]} exited with ${code}`)))
    child.stdin.end(input)
  })
  // The drop-in for every instance: it runs the instance as the flow's user
  // from the devnet's checkout, with its files in its own directory of the
  // flow's work directory, which only it can write. %i is the instance.
  const instanceFile = (name: string) => join(relayerFiles, "%i", name)
  const dropIn = async (flags: string[]) => {
    const path = join(relayerFiles, "devnet.conf")
    await writeFile(path, [
      "[Service]",
      `User=${userInfo().username}`,
      `WorkingDirectory=${process.cwd()}`,
      "ExecStart=",
      `ExecStart=${[
        process.execPath, "--import", "tsx", "flows/spv-relayer-service.ts", ...flags, instanceFile("relayer.json"),
      ].join(" ")}`,
      `Environment="PATH=${process.env.PATH ?? ""}"`,
      "ProtectHome=read-only",
      `ReadWritePaths=${join(relayerFiles, "%i")}`,
      `StandardOutput=append:${instanceFile("service.log")}`,
      `StandardError=append:${instanceFile("service.err")}`,
      // systemd unloads an inactive unit that nothing references, and with it
      // how its last run ended, so the drop-in records each end itself.
      `ExecStopPost=/bin/sh -c 'echo "$$SERVICE_RESULT $$EXIT_CODE $$EXIT_STATUS" >> "$$0"' ${instanceFile("ends.log")}`,
      "",
    ].join("\n"), { mode: 0o600 })
    await sudo("install", "-D", "-m", "0644", path, `/run/systemd/system/${RELAYER_TEMPLATE}.d/devnet.conf`)
    await sudo("systemctl", "daemon-reload")
  }
  const unitState = async (service: Instance) => {
    const { stdout } = await run("systemctl", [
      "show", service.unit, "--property=ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,NRestarts",
    ])
    return Object.fromEntries(stdout.trim().split("\n").map((line) => {
      const at = line.indexOf("=")
      return [line.slice(0, at), line.slice(at + 1)]
    })) as Record<string, string>
  }
  // Each end of an instance's main process, as its ExecStopPost recorded it:
  // systemd's result, then "exited" with the status, or "killed" or "dumped"
  // with the signal.
  const unitEnds = async (service: Instance) =>
    (await readFile(service.ends, "utf8").catch(() => "")).split("\n").filter((line) => line !== "")
  const lastEnd = async (service: Instance, count: number) => {
    const ends = await unitEnds(service)
    assert.equal(ends.length, count, `${service.unit} recorded ${ends.length} ends, not ${count}`)
    const [result, how, status] = ends[count - 1].split(" ")
    if (how === "exited") return { result, code: Number(status), signal: null }
    if (how === "killed" || how === "dumped") return { result, code: null, signal: `SIG${status}` }
    throw new Error(`${service.unit} recorded no exit: ${ends[count - 1]}`)
  }
  const serviceErrors = async (service: Instance) =>
    (await readFile(service.errors, "utf8").catch(() => "")).trim().slice(-4000)

  const pump = async (service: Instance): Promise<string[]> => {
    const handle = await open(service.log, "r")
    try {
      const buffer = Buffer.alloc(64 * 1024)
      for (;;) {
        const { bytesRead } = await handle.read(buffer, 0, buffer.length, service.logOffset)
        if (bytesRead === 0) break
        service.logOffset += bytesRead
        service.logPartial += service.decoder.write(buffer.subarray(0, bytesRead))
      }
    } finally {
      await handle.close()
    }
    const lines = service.logPartial.split("\n")
    service.logPartial = lines.pop() ?? ""
    for (const line of lines) {
      console.log(service === firstRelayer ? line : `${service.name}: ${line}`)
      const space = line.indexOf(" ")
      const marker = space < 0 ? line : line.slice(0, space)
      const body = line.slice(space + 1)
      if (marker === "SPV_RELAYER_STARTED") {
        const started: RelayerRun = { run: service.runs.length + 1, seen: [], cursor: 0, last: line }
        service.runs.push(started)
        service.starts.push({ run: started.run, spent: (JSON.parse(body) as { spent: number }).spent })
        continue
      }
      const current = service.runs.at(-1)
      if (current === undefined) continue
      current.last = line
      if (marker === "SPV_RELAYER_ROUND") {
        const round = JSON.parse(body) as Round
        current.seen.push(round)
        service.rounds.push(round)
      } else if (marker === "SPV_RELAYER_CALL") {
        service.calls.push(JSON.parse(body) as CallRecord)
      } else if (marker === "SPV_RELAYER_ALERT") {
        service.alerts.push(JSON.parse(body) as Alert)
      } else if (marker === "SPV_RELAYER_ALERT_UNDELIVERED") {
        service.undelivered += 1
      }
    }
    return lines
  }
  // Follows the logs until `found` gives a value. The instance must stay
  // active, or be restarting.
  const until = async <T>(service: Instance, what: string, found: () => T | undefined, ms = 20 * 60 * 1000): Promise<T> => {
    const deadline = Date.now() + ms
    let checked = Date.now()
    for (;;) {
      for (const each of instances) await pump(each)
      const value = found()
      if (value !== undefined) return value
      if (Date.now() - checked >= 5_000) {
        checked = Date.now()
        const state = await unitState(service)
        if (state.ActiveState !== "active" && state.ActiveState !== "activating") {
          throw new Error(`${service.unit} is ${state.ActiveState} before it could ${what}: ${await serviceErrors(service)}`)
        }
      }
      if (Date.now() >= deadline) throw new Error(`${service.unit} did not ${what} in time`)
      await new Promise((resolve) => setTimeout(resolve, 500))
    }
  }
  const handle = (service: Instance, current: RelayerRun) => {
    // The first round after the last one matched that matches.
    const next = (what: string, match: (round: Round) => boolean) => until(service, what, () => {
      const index = current.seen.findIndex((round, at) => at >= current.cursor && match(round))
      if (index >= 0) {
        current.cursor = index + 1
        return current.seen[index]
      }
      if (service.runs.length > current.run) throw new Error(`Run ${current.run} of ${service.unit} ended before it could ${what}`)
      return undefined
    })
    const submittedActions = () => current.seen
      .filter((round) => ["advance", "replace", "queue", "overtake", "finalize", "renew"].includes(round.action))
      .map((round) => `${round.action} ${round.target}`)
    // systemctl stop sends SIGTERM and waits until the service has exited
    // and its ExecStopPost has run.
    const stop = async () => {
      const ends = (await unitEnds(service)).length
      await sudo("systemctl", "stop", service.unit)
      assert.equal((await unitState(service)).ActiveState, "inactive")
      const { result, ...exit } = await lastEnd(service, ends + 1)
      assert.equal(result, "success")
      service.exits.push({ run: current.run, ...exit })
      assert.deepEqual(service.exits.at(-1), { run: current.run, code: 0, signal: null }, `${service.unit} did not stop cleanly`)
      await pump(service)
      assert.equal(service.runs.length, current.run)
      assert.match(current.last, /^SPV_RELAYER_STOPPED /)
      return submittedActions()
    }
    // Ends the service at once, as a crash would. systemd sees it fail and
    // schedules its restart.
    let restartsBefore: number | undefined
    const crash = async () => {
      restartsBefore = Number((await unitState(service)).NRestarts)
      const ends = (await unitEnds(service)).length
      await sudo("systemctl", "kill", "--signal=SIGKILL", service.unit)
      const deadline = Date.now() + 20_000
      let state = await unitState(service)
      while (state.SubState !== "auto-restart") {
        assert.ok(Date.now() < deadline, `systemd did not schedule a restart: ${JSON.stringify(state)}`)
        await new Promise((resolve) => setTimeout(resolve, 100))
        state = await unitState(service)
      }
      const { result, ...exit } = await lastEnd(service, ends + 1)
      assert.equal(result, "signal")
      service.exits.push({ run: current.run, ...exit })
      assert.deepEqual(service.exits.at(-1), { run: current.run, code: null, signal: "SIGKILL" })
      await pump(service)
      return submittedActions()
    }
    // The run that systemd's restart began.
    const restarted = async () => {
      assert.ok(restartsBefore !== undefined, `${service.unit} was not killed`)
      const resumedRun = await until(service, "restart", () => service.runs[current.run], 2 * 60 * 1000)
      const state = await unitState(service)
      assert.equal(state.ActiveState, "active")
      assert.equal(Number(state.NRestarts), restartsBefore + 1)
      service.automaticRestarts += 1
      return handle(service, resumedRun)
    }
    return { next, stop, crash, restarted }
  }
  const startRelayer = async (service: Instance, nodes: { rpcPort: number; cookie: string }[], executor?: string) => {
    await writeConfig(service, nodes, undefined, executor)
    // Only a failed unit has a state to reset; systemd may have unloaded an
    // inactive one.
    if ((await unitState(service)).ActiveState === "failed") await sudo("systemctl", "reset-failed", service.unit)
    const before = service.runs.length
    await sudo("systemctl", "start", service.unit)
    return handle(service, await until(service, "start", () => service.runs.length > before ? service.runs.at(-1) : undefined,
      5 * 60 * 1000))
  }
  const submitted = (action: string, target: number) => (round: Round) =>
    round.action === action && round.target === target
  const idle = (round: Round) => round.action === "idle"
  // The proposal that the relayer's advance made, from the vault's state.
  const recordProposal = async (label: string, round: Round) => {
    const stored = await pending()
    assert.equal(stored.height, round.target)
    const proposal: Proposal = {
      label, checkpoint: stored.height, hash: stored.hash, proposed: stored.momentum.toString(),
      finalizableAt: (stored.momentum + CHECKPOINT_DELAY).toString(),
    }
    proposals.push(proposal)
    console.log("SPV_VAULT_PROPOSAL", JSON.stringify(proposal))
    return proposal
  }
  const advanced = (label: string, checkpoint: number) =>
    console.log("SPV_VAULT_ADVANCE", JSON.stringify({ label, checkpoint }))
  let pause: { proposed: string; pausedAt: number; liftedAt: number; refusedSend: string; secondDelay: number } | undefined
  try {
    // Each instance's account gets a key file and fused plasma: its calls
    // carry up to 8 KiB of evidence, above what PoW plasma covers. The key
    // file is in the Zenon wallet's encrypted format, with a random password.
    // systemd-creds reads the password on its standard input and writes it,
    // encrypted with the host's key, where the instance loads it; the flow
    // writes it nowhere else.
    await mkdir(relayerFiles, { mode: 0o700 })
    await sudo("install", "-d", "-m", "0700", dirname(ALERT_CREDENTIAL_FILE))
    for (const service of instances) {
      await mkdir(service.files, { mode: 0o700 })
      const encrypted = await new KeyFile(service.password).encrypt(KeyStore.fromMnemonic(MNEMONIC))
      await writeFile(join(service.files, "key.json"), JSON.stringify(encrypted), { flag: "wx", mode: 0o600 })
      await sudo("install", "-d", "-m", "0700", dirname(service.credential))
      await withInput(service.password, "sudo", "systemd-creds", "encrypt", `--name=${RELAYER_CREDENTIAL}`, "--with-key=host",
        "-", service.credential)
      assert.ok(!(await sudo("cat", service.credential)).stdout.includes(service.password),
        `${service.credential} holds the password`)
      await writeFile(service.log, "", { flag: "wx", mode: 0o600 })
      await writeFile(service.errors, "", { flag: "wx", mode: 0o600 })
    }
    // The webhook's token is a credential too, which every instance and its
    // failure unit load. The relayer's alert command and the failure unit
    // post to the webhook with it, each instance with a source of its own.
    const alertToken = randomBytes(24).toString("hex")
    await withInput(alertToken, "sudo", "systemd-creds", "encrypt", `--name=${ALERT_CREDENTIAL}`, "--with-key=host", "-",
      ALERT_CREDENTIAL_FILE)
    assert.ok(!(await sudo("cat", ALERT_CREDENTIAL_FILE)).stdout.includes(alertToken), "The credential holds the token")
    await new Promise<void>((resolve, reject) => {
      webhook.once("error", reject)
      webhook.listen(0, "127.0.0.1", resolve)
    })
    const webhookUrl = `http://127.0.0.1:${(webhook.address() as AddressInfo).port}/hooks/relayer`
    for (const service of instances) {
      await writeFile(service.webhook, JSON.stringify({
        url: webhookUrl, source: service.source, tokenCredential: ALERT_CREDENTIAL,
      }), { flag: "wx", mode: 0o600 })
    }
    for (const template of [RELAYER_TEMPLATE, FAILURE_TEMPLATE]) {
      await sudo("install", "-D", "-m", "0644", join(repo, "research", "zeno-multi-asset-vault", template),
        `/run/systemd/system/${template}`)
    }
    // The failure unit's drop-in: the flow's user, and the alert command from
    // the repository's checkout with the failed instance's webhook.
    const failureDropIn = join(relayerFiles, "failure.conf")
    await writeFile(failureDropIn, [
      "[Service]",
      `User=${userInfo().username}`,
      "ExecStart=",
      `ExecStart=/usr/bin/python3 -I -B ${alertCommand} --unit-failed ${instanceFile("webhook.json")}`,
      "ProtectHome=read-only",
      "",
    ].join("\n"), { mode: 0o600 })
    await sudo("install", "-D", "-m", "0644", failureDropIn, `/run/systemd/system/${FAILURE_TEMPLATE}.d/devnet.conf`)
    // First the check that the unit's comment gives, as a transient unit with
    // the same user, directory and credential: it opens the key without
    // connecting to any node.
    const mainNode = { rpcPort: bitcoin.port, cookie: bitcoin.cookie }
    await writeConfig(firstRelayer, [mainNode])
    const checked = { caller: firstRelayer.key.address.toString(), contract, nodes: 1, spent: 0 }
    const transient = await sudo("systemd-run", "--pipe", "--wait", "--collect", "--quiet",
      "-p", `User=${userInfo().username}`, "-p", `WorkingDirectory=${process.cwd()}`,
      "-p", `LoadCredentialEncrypted=${RELAYER_CREDENTIAL}:${firstRelayer.credential}`,
      process.execPath, "--import", "tsx", "flows/spv-relayer-service.ts", "--check", firstRelayer.config)
    console.log(transient.stdout.trim())
    assert.equal(transient.stdout, `SPV_RELAYER_CHECKED ${JSON.stringify(checked)}\n`)
    // Then the first instance itself with --check: with that configuration,
    // and with the second instance's address, which ends it with 78. systemd
    // leaves it failed and does not restart it.
    await dropIn(["--check"])
    await sudo("systemctl", "start", "--wait", firstRelayer.unit)
    assert.deepEqual(await pump(firstRelayer), [`SPV_RELAYER_CHECKED ${JSON.stringify(checked)}`])
    const other = secondRelayer.key.address.toString()
    await writeConfig(firstRelayer, [mainNode], other)
    await assert.rejects(sudo("systemctl", "start", "--wait", firstRelayer.unit))
    const failed = await unitState(firstRelayer)
    const { result: refusedResult, ...refusedExit } = await lastEnd(firstRelayer, 2)
    assert.equal(refusedResult, "exit-code")
    const refused = {
      state: `${failed.ActiveState}/${failed.SubState}`, result: failed.Result, ...refusedExit,
      restarts: Number(failed.NRestarts),
    }
    assert.deepEqual(refused, { state: "failed/failed", result: "exit-code", code: 78, signal: null, restarts: 0 })
    assert.deepEqual(await pump(firstRelayer), [
      `SPV_RELAYER_FAILED Account ${RELAYER_ACCOUNT} of the key file is ${firstRelayer.key.address}, not ${other}`,
    ])
    // systemd will not restart it, so OnFailure= started its failure unit,
    // which posted its alert to the webhook on the second attempt.
    const deadline = Date.now() + 2 * 60 * 1000
    while (deliveries.length === 0) {
      if (Date.now() >= deadline) {
        const journal = await sudo("journalctl", "-u", firstRelayer.failureUnit, "--no-pager", "-o", "cat")
          .catch(() => ({ stdout: "" }))
        throw new Error(`The failure unit posted no alert: ${journal.stdout.trim().slice(-2000)}`)
      }
      await new Promise((resolve) => setTimeout(resolve, 500))
    }
    const unitFailed = {
      key: "unit-failed", state: "raised", message: `${firstRelayer.unit} failed with exit-code, exited 78`,
    }
    assert.deepEqual(deliveries, [{
      authorization: `Bearer ${alertToken}`,
      alert: {
        source: firstRelayer.source, ...unitFailed, text: `${firstRelayer.source}: unit-failed raised: ${unitFailed.message}`,
      },
    }])
    assert.equal(webhookRequests, 2)
    await dropIn([])
    // As in the devnet's own configuration, the fused amount shows the result.
    for (const [service, qsr] of [[firstRelayer, RELAYER_FUSED_QSR], [secondRelayer, FUSE_QSR]] as const) {
      await sendAndWait(keyPair("admin"), ctx.zenon.embedded.plasma.fuse(service.key.address, qsr))
      assert.equal((await ctx.zenon.embedded.plasma.get(service.key.address)).qsrAmount, qsr,
        `${service.unit}'s account has other fused plasma`)
    }
    // The first instance finds a payment waiting when it starts. The second
    // one alerts until the flow sends it one too. Only the instances extend
    // their accounts' chains, so they receive their payments themselves.
    const pay = (service: Instance) =>
      publishBlock(user, AccountBlockTemplate.send(service.key.address, ZNN_ZTS, RELAYER_ZNN))
    await pay(firstRelayer)

    // The other depositor gets plasma and ZNN for its deposit and its calls.
    await sendAndWait(keyPair("admin"), ctx.zenon.embedded.plasma.fuse(owner.address, OWNER_FUSED_QSR))
    const lent = await publishBlock(user, AccountBlockTemplate.send(owner.address, ZNN_ZTS, RELAYER_ZNN))
    await waitFor(`the confirmation of ${lent}`, 180_000, async () =>
      (await ctx.zenon.ledger.getAccountBlockByHash(lent))?.confirmationDetail ?? undefined)
    await publishBlock(owner, AccountBlockTemplate.receive(lent))

    const main: MainBranch = await mine("main")
    assert.equal(main.tip, 114)

    // One advance over a longer chain moves the checkpoint MAX_ADVANCE blocks.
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
    // A failed admission returns its fee through the outbox.
    await call(relayer, "admit_funding", admit(relayer), {
      evidence: admission.evidence, deposit: ADMISSION_FEE, abortCode: BITCOIN_EVIDENCE, returnData: FUNDING_MISMATCH,
      outbox: 1,
    })
    await call(relayer, "admit_funding", admit(user), { evidence: admission.evidence, deposit: ADMISSION_FEE })
    const outpoint = [Buffer.from(main.fundingTxid, "hex"), BigInt(main.fundingVout)]
    const payout = [BigInt(main.payoutSats), Buffer.from(main.recipient, "hex")]
    await call(user, "register", [...outpoint, ...payout], { deposit: BigInt(main.payoutSats) })
    await call(user, "authorize", [...outpoint, ZNN_ASSET.getBytes(), ...payout])

    // Another output of the same vault, in block 103, backs another deposit,
    // whose owner uses the programs. The first says what a wallet would pay for
    // it, and then proves the output and hands the deposit over.
    const ownerFiles = join(work, "spv-owner")
    await mkdir(ownerFiles, { mode: 0o700 })
    const ownerPassword = randomBytes(32).toString("hex")
    const ownerFile = async (name: string, content: string) => {
      const path = join(ownerFiles, name)
      await writeFile(path, content, { flag: "wx", mode: 0o600 })
      return path
    }
    const ownerConfig = {
      zenon: { node: NODE_URL, gateway: GATEWAY_URL, chainId: CHAIN_ID, domainId: DOMAIN_ID },
      vault: { contract, interface: `${artifact}.interface.json` },
      key: {
        file: await ownerFile("key.json",
          JSON.stringify(await new KeyFile(ownerPassword).encrypt(KeyStore.fromMnemonic(MNEMONIC)))),
        passwordFile: await ownerFile("password", ownerPassword), index: OWNER_ACCOUNT, address: owner.address.toString(),
      },
      repository: repo, bitcoin: mainNode, intervalMs: OWNER_INTERVAL_MS,
      plasmaLimit: leastOwnerPlasmaLimit(REGTEST.maxHeaders).toString(),
    } satisfies OwnerConfig
    // Runs one of the owner's programs until it ends, or kills it once it has
    // made the call `last`.
    const runOwner = async (program: "deposit" | "refund", config: string, last?: string) => {
      const child = spawn(process.execPath, ["--import", "tsx", `flows/spv-${program}.ts`, config], {
        stdio: ["ignore", "pipe", "inherit"],
      })
      const ended = new Promise<[number | null, NodeJS.Signals | null]>((resolve, reject) => {
        child.once("error", reject)
        child.once("close", (code, signal) => resolve([code, signal]))
      })
      const calls: CallRecord[] = []
      const steps: string[] = []
      let payment: DepositStep["payment"] = null
      for await (const line of createInterface({ input: child.stdout })) {
        console.log(line)
        const { groups } = /^SPV_(?:DEPOSIT|REFUND)_(?<kind>CALL|STEP|PAYMENT) (?<body>.*)$/.exec(line) ?? {}
        if (groups === undefined) continue
        const body: unknown = JSON.parse(groups.body)
        if (groups.kind === "STEP") steps.push((body as { step: string }).step)
        if (groups.kind === "PAYMENT") payment = body as DepositStep["payment"]
        if (groups.kind !== "CALL") continue
        calls.push(body as CallRecord)
        if ((body as CallRecord).method === last) child.kill("SIGKILL")
      }
      return { ended: await ended, calls, steps, payment }
    }
    const depositConfig: DepositConfig = {
      ...ownerConfig, vault: { ...ownerConfig.vault, codeHash: vault.codeHash }, network: "devnet", confirmations: 6,
      deposit: {
        asset: "ZNN", amount: main.payoutSats, recipient: main.recipient, refundKey: main.refundKey, cooperativeKey: main.cooperativeKey,
      },
    }
    const asked = await runOwner("deposit", await ownerFile("payment.json", JSON.stringify(depositConfig)))
    assert.deepEqual([asked.ended, asked.steps, asked.calls], [[0, null], ["pay"], []])
    const [output, data] = asked.payment?.outputs ?? []
    assert.deepEqual([Object.values(output), data], [["0.01250000"], { data: main.other.commitment }])
    const funded: DepositConfig = { ...depositConfig, deposit: { ...depositConfig.deposit, txid: main.other.fundingTxidRpc } }
    const handedOver = await runOwner("deposit", await ownerFile("deposit.json", JSON.stringify(funded)))
    assert.deepEqual([handedOver.ended, handedOver.steps], [[0, null], ["admit", "register", "registered"]])
    assert.deepEqual(handedOver.calls.map((made) => [made.method, made.status]),
      [["admit_funding", "SUCCESS"], ["register", "SUCCESS"]])

    const recording = await prove("record_bitcoin_refund", "--txid", main.refundTxidRpc)
    assert.equal(recording.method, "record_bitcoin_refund")
    const recorded = await call(user, "record_bitcoin_refund", [...outpoint, Buffer.from(recording.evidence, "hex")], {
      evidence: recording.evidence,
    })
    // A re-anchor from this branch, presented after the heavier one.
    const stale = await prove("reanchor_bitcoin_refund", "--txid", main.refundTxidRpc)
    console.log("SPV_VAULT_REFUND_RECORDED", JSON.stringify({
      block: main.refundBlock, revision: Number(recorded.globalInputIndex),
    }))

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
      original: main.refundBlock, block: fork.reanchorBlock, held: Number(held.globalInputIndex),
      revision: Number(reanchored.globalInputIndex),
    }))

    // The other deposit's refund is in the fork's block 110. Its owner's second
    // program takes it out of the vault from here on, while the flow does the
    // same by hand for the first. The flow kills the program once it has
    // claimed, and starts it again. It keeps no state, so the second run finds
    // the claim in the vault and waits for it.
    const refundConfig = await ownerFile("refund.json", JSON.stringify({
      ...ownerConfig, deposit: { txid: main.other.fundingTxidRpc, vout: main.other.fundingVout }, refunds: [main.other.refundTxidRpc],
    } satisfies RefundConfig))
    const ownerRuns = (async () =>
      [await runOwner("refund", refundConfig, "claim_refund"), await runOwner("refund", refundConfig)])()
    // They are awaited once the first deposit is out.
    ownerRuns.catch(() => undefined)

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
    assert.ok(claimRead.value !== null, "The claim's Momentum is not stored")
    const claimMomentum = BigInt(`0x${claimRead.value}`)
    await call(relayer, "approve_refund_delivery", delivery, {
      evidence: delivering.evidence, abortCode: DELIVERY_TOO_EARLY, returnData: "",
    })
    // The fork's tip at 120 lets the checkpoint move MAX_ADVANCE blocks
    // again. The proposal's delay runs during the delivery's; until its
    // finalization, the delivery evidence still starts at the current
    // checkpoint.
    const toTheFork = await propose("to the fork's tip")
    assert.equal(toTheFork.checkpoint, 2 * MAX_ADVANCE)
    // While the delivery waits out its delay, the same module is deployed as
    // a second vault, with less storage quota than the alert asks for, and
    // the second instance starts relaying it, with Core alone, from the
    // second vault's genesis checkpoint.
    const secondVault = await deploy(ctx, SECOND_STORAGE)
    secondRelayer.contract = secondVault.contractId.toString()
    assert.notEqual(secondRelayer.contract, contract)
    assert.equal(secondVault.codeHash, vault.codeHash)
    assert.equal(
      contractId(user.address, BigInt(secondVault.deployInput), Hash.parse(chainId)).toString(), secondRelayer.contract,
    )
    const secondRun = await startRelayer(secondRelayer, [mainNode])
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
      outboxId: item.outboxId, batch: Number(approved.batchId), amount: amount.toString(),
      sendHash: returned.hash.toString(), receiveHash: received.hash.toString(),
    }))

    // The other depositor's program has had its deposit paid out too, for the
    // block that the fork holds. Nobody relays that withdrawal for it but the
    // domain's executor.
    const refunding = await ownerRuns
    assert.deepEqual(refunding.map(({ ended }) => ended), [[null, "SIGKILL"], [0, null]])
    const refundSteps = refunding.flatMap(({ steps }) => steps)
    assert.deepEqual(refundSteps.filter((step) => step !== "wait"), ["record", "claim", "approve", "delivered"])
    const refundCalls = refunding.flatMap(({ calls: made }) => made)
    assert.deepEqual(refundCalls.map((record) => `${record.method} ${record.status}`), [
      "record_bitcoin_refund SUCCESS", "claim_refund SUCCESS", "approve_refund_delivery SUCCESS",
    ])
    const otherOutpoint = [Buffer.from(main.other.fundingTxid, "hex"), BigInt(main.other.fundingVout)]
    assert.equal((await leaf("refund_delivery_blocks", otherOutpoint)).value, fork.other.refundBlock)

    // From here the standing relayer keeps the checkpoint current. Its node
    // is the flow's Bitcoin Core; a port with nothing behind it stands for a
    // second node that is down. The proposal of block 96 has waited for more
    // than PROPOSAL_LIFE during the delivery, so the first finalization only
    // starts a second delay, and the next one stores the block.
    const downNode = { rpcPort: await freePort(), cookie: bitcoin.cookie }
    const first = await startRelayer(firstRelayer, [mainNode, downNode])
    await first.next("start a second delay for block 96", submitted("renew", 2 * MAX_ADVANCE))
    await first.next("finalize block 96", submitted("finalize", 2 * MAX_ADVANCE))
    advanced(toTheFork.label, 2 * MAX_ADVANCE)
    await expectKept("the advance to the fork's tip", 2 * MAX_ADVANCE, {
      [MAX_ADVANCE]: true, [2 * MAX_ADVANCE]: true,
    })
    // With a one-block refresh interval it advances again to the fork's tip.
    // While that proposal waits out its delay the service is killed. The
    // budget's file already holds its three calls, since the service saves it
    // before it reports a round. systemd restarts it after RestartSec, with
    // the same configuration, and the second run finds the proposal in the
    // vault's state and finalizes block 113 after the delay. One more block
    // lets it move the checkpoint one block, which drops block 113's hash:
    // only the multiples of MAX_ADVANCE and the current checkpoint stay
    // stored.
    await recordProposal("again to the fork's tip", await first.next("advance to block 113", submitted("advance", 113)))
    assert.deepEqual(await first.crash(), ["renew 96", "finalize 96", "advance 113"])
    const saved = JSON.parse(await readFile(join(firstRelayer.files, "budget.json"), "utf8")) as { spent: unknown[] }
    assert.equal(saved.spent.length, 3)
    const resumed = await first.restarted()
    await resumed.next("finalize block 113", submitted("finalize", 113))
    advanced("again to the fork's tip", 113)
    await expectKept("the second advance to the fork's tip", 113, {
      [MAX_ADVANCE]: true, [2 * MAX_ADVANCE]: true, 113: true,
    })
    const extended = await python<{ tip: number }>(["tests.regtest_vault_spv_core", "extend", ...node, "--blocks", "1"])
    assert.equal(extended.tip, 121)
    await recordProposal("one block", await resumed.next("advance one block", submitted("advance", 114)))
    await resumed.next("finalize block 114", submitted("finalize", 114))
    advanced("one block", 114)
    await resumed.next("find nothing to submit", idle)
    assert.deepEqual(await resumed.stop(), ["finalize 113", "advance 114", "finalize 114"])
    await expectKept("the one-block advance", 114, {
      [MAX_ADVANCE]: true, [2 * MAX_ADVANCE]: true, 113: false, 114: true,
    })
    // Meanwhile the second instance moved the second vault's checkpoint from
    // its genesis to block 48 and then to block 96, each after the delay.
    // Further moves would be shorter than its refresh interval of MAX_ADVANCE
    // blocks, so it finds nothing to submit. Its vault has had less storage
    // quota left than its alert asks for since its first round, and its own
    // account no ZNN. The flow buys the quota and sends the ZNN, both alerts
    // clear, and the flow stops it before the private branch. Both vaults hold
    // the same blocks 48 and 96.
    await secondRun.next("finalize block 96", submitted("finalize", 2 * MAX_ADVANCE))
    const lastShort = await secondRun.next("find nothing to submit", idle)
    const short = await quotaOf(secondRelayer.contract)
    assert.equal(short.purchased, Number(SECOND_STORAGE))
    assert.equal(lastShort.storageLeft, short.purchased - short.used)
    await (await buyStorage(ctx, secondVault, VAULT_STORAGE)).at("latest")
    const bought = await quotaOf(secondRelayer.contract)
    assert.deepEqual(bought, { purchased: Number(SECOND_STORAGE + VAULT_STORAGE), used: short.used })
    await pay(secondRelayer)
    const cleared = await secondRun.next("clear both of its alerts", (round) => round.alerts.length === 0)
    assert.equal(cleared.action, "idle")
    assert.equal(cleared.storageLeft, bought.purchased - bought.used)
    assert.deepEqual(await secondRun.stop(), ["advance 48", "finalize 48", "advance 96", "finalize 96"])
    const secondFields = await leafOf(secondRelayer.contract, "checkpoint_fields")
    assert.ok(secondFields.value !== null)
    assert.equal(Buffer.from(secondFields.value, "hex").readUInt32BE(0), 2 * MAX_ADVANCE)
    const secondKept: Record<string, string> = {}
    for (const height of [MAX_ADVANCE, 2 * MAX_ADVANCE]) {
      const theirs = await leafOf(secondRelayer.contract, "checkpoint_hashes", [height])
      const ours = await leaf("checkpoint_hashes", [height])
      assert.ok(theirs.value !== null, `The second vault holds no hash at ${height}`)
      assert.equal(theirs.value, ours.value, `The vaults hold different blocks at ${height}`)
      secondKept[height] = theirs.value
    }
    console.log("SPV_VAULT_SECOND", JSON.stringify({
      contract: secondRelayer.contract, checkpoint: 2 * MAX_ADVANCE, kept: secondKept,
    }))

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
    // so the relayer, started again for its third run, answers with an
    // advance, which replaces the proposal and restarts the delay.
    const restored = await python<{ tip: number }>([
      "tests.regtest_vault_spv_core", "public", ...node, "--public", hidden.public, "--private", hidden.private,
      "--blocks", "2",
    ])
    assert.equal(restored.tip, 123)
    const third = await startRelayer(firstRelayer, [mainNode, downNode])
    const replaced = await recordProposal("the public chain's answer",
      await third.next("answer the private proposal", (round) => round.action === "replace"))
    assert.deepEqual(await third.stop(), ["replace 116"])
    assert.equal(replaced.checkpoint, 116)
    assert.notEqual(replaced.hash, captured.hash)
    // After the delay the private branch is lighter than the vault's best
    // tip, so it cannot finalize anything.
    await waitToFinalize(replaced)
    await call(user, "finalize_checkpoint", [Buffer.from(capture.evidence, "hex")], {
      evidence: capture.evidence, abortCode: BITCOIN_EVIDENCE, returnData: STALE_CHAIN,
    })
    // The fourth run, with the one node, finalizes block 116. With the
    // checkpoint as close to the tip as an advance allows, its next round
    // finds nothing to submit.
    const fourth = await startRelayer(firstRelayer, [mainNode])
    await fourth.next("finalize block 116", submitted("finalize", 116))
    advanced("the public chain's answer", 116)
    await fourth.next("find nothing to submit", idle)
    assert.deepEqual(await fourth.stop(), ["finalize 116"])
    await expectKept("the public chain's answer", 116, {
      [MAX_ADVANCE]: true, [2 * MAX_ADVANCE]: true, 114: false, 116: true,
    })

    // A miner proposes its own block 117 from a private branch, and
    // Settlement's administrator pauses the domain at once. The rest of the
    // network extends the public chain meanwhile, but Settlement refuses the
    // relayer's call. The proposal's delay runs out all the same. After the
    // pause the miner calls first, and its finalization, too late to count,
    // moves nothing and starts a second delay.
    const again = await python<PrivateBranch>([
      "tests.regtest_vault_spv_core", "private", ...node, "--base", "116", "--blocks", "8",
    ])
    assert.equal(again.tip, 124)
    const ambush = await prove("advance_checkpoint")
    const proposedBefore = await submitProposal("just before a pause", user, ambush)
    assert.equal(proposedBefore.checkpoint, 117)
    const admin = keyPair("admin")
    const setPause = (active: boolean) =>
      send(admin, api.pause(DOMAIN_ID, false, settlement.PauseScope.PAUSE_SUBMIT, active))
    let paused = true
    try {
      const { receiveHeight: pausedAt } = await setPause(true)
      const public126 = await python<{ tip: number }>([
        "tests.regtest_vault_spv_core", "public", ...node, "--public", again.public, "--private", again.private,
        "--blocks", "3",
      ])
      assert.equal(public126.tip, 126)
      const refusedAnswer = await prove("advance_checkpoint")
      const answerData = prepareCall(vault.iface, "advance_checkpoint", [Buffer.from(refusedAnswer.evidence, "hex")])
      const { hash: refusedSend } = await send(relayer, api.callL2(DOMAIN_ID, vault.contractId, PLASMA_LIMIT, answerData), false)
      const lateFrom = BigInt(proposedBefore.proposed) + PROPOSAL_LIFE
      await waitFor(`Momentum ${lateFrom}`, Number(PROPOSAL_LIFE) * 20_000 + 120_000, async () =>
        await momentum() >= lateFrom ? true : undefined,
      )
      const { receiveHeight: liftedAt } = await setPause(false)
      paused = false
      await call(user, "finalize_checkpoint", [Buffer.from(ambush.evidence, "hex")], { evidence: ambush.evidence })
      const { height: unmoved } = await checkpoint()
      assert.equal(unmoved, 116, "A proposal from before the pause became the checkpoint")
      const stillWaiting = await pending()
      assert.deepEqual([stillWaiting.height, stillWaiting.hash], [117, proposedBefore.hash])
      const { value: late } = await leaf("late")
      assert.ok(late !== null)
      const secondDelay = Number(BigInt(`0x${late}`))
      assert.ok(secondDelay >= liftedAt && secondDelay > pausedAt)
      pause = {
        proposed: proposedBefore.proposed, pausedAt, liftedAt, refusedSend: refusedSend.toString(), secondDelay,
      }
      console.log("SPV_VAULT_PAUSE", JSON.stringify(pause))
    } finally {
      if (paused) await liftSubmitPause(ctx, admin, false, true)
    }
    // The fifth run answers within the second delay: the public chain drops
    // the miner's block, and its own block 119 waits out a whole delay.
    const fifth = await startRelayer(firstRelayer, [mainNode])
    await recordProposal("the answer after the pause",
      await fifth.next("answer the proposal from before the pause", (round) => round.action === "replace"))
    await fifth.next("finalize block 119", submitted("finalize", 119))
    advanced("the answer after the pause", 119)
    await fifth.next("find nothing to submit", idle)
    assert.deepEqual(await fifth.stop(), ["replace 119", "finalize 119"])
    await expectKept("the answer after the pause", 119, {
      [MAX_ADVANCE]: true, [2 * MAX_ADVANCE]: true, 116: false, 117: false, 119: true,
    })

    // The operator now runs an executor of its own, under the name of a pillar
    // that has no executor in the domain's set, so it settles nothing. Then
    // the domain's only executor and its gateway stop, once nothing in the
    // flow asks that gateway any more. Settlement goes on taking calls, but
    // its newest state stays the one of the last batch. A miner uses that time
    // and proposes block 120 from a private branch. The sixth run sees the
    // proposal in its own executor's state, replaces it with public block 122
    // and finalizes that one after its delay, while Settlement still holds
    // block 119.
    await compose("start", "executor-dev2")
    const ownExecutor = await serviceContainer("executor-dev2")
    await startExecutor(ownExecutor)
    await docker("start", await serviceContainer("gateway-dev2"))
    const ownGateway = await GatewayClient.connect(GATEWAY_DEV2_URL, {
      settlement: nodeSettlementSource(ctx.zenon.ledger), sends: nodeSendSource(ctx.zenon.ledger),
    })
    await caughtUp(ctx, ownGateway, ownExecutor, "the operator's executor", 600_000)
    await quiesce(ctx, 600_000)
    for (const each of tracked) await each.at("finalized")
    const before = await checkpoint()
    const unwatched = await python<PrivateBranch>([
      "tests.regtest_vault_spv_core", "private", ...node, "--base", "119", "--blocks", "8",
    ])
    assert.equal(unwatched.tip, 127)
    const unseen = await prove("advance_checkpoint")
    const unseenData = prepareCall(vault.iface, "advance_checkpoint", [Buffer.from(unseen.evidence, "hex")])
    const domainGateway = await serviceContainer("gateway")
    await docker("stop", ctx.executor, domainGateway)
    const { hash: attack } = await send(user, api.callL2(DOMAIN_ID, vault.contractId, PLASMA_LIMIT, unseenData))
    const attacked = track({ ...ctx, gateway: ownGateway }, "a proposal while nothing settles", attack, (r) =>
      expectStatus(r, "SUCCESS"))
    await attacked.at("pending")
    const public129 = await python<{ tip: number }>([
      "tests.regtest_vault_spv_core", "public", ...node, "--public", unwatched.public, "--private", unwatched.private,
      "--blocks", "3",
    ])
    assert.equal(public129.tip, 129)
    const sixth = await startRelayer(firstRelayer, [mainNode], GATEWAY_DEV2_URL)
    const seen = await sixth.next("answer the proposal that nobody settled", submitted("replace", 122))
    assert.deepEqual(seen.proposals, [120])
    await sixth.next("finalize block 122", submitted("finalize", 122))
    const quiet = await sixth.next("find nothing to submit", idle)
    assert.equal(quiet.checkpoint, 122)
    assert.deepEqual(await sixth.stop(), ["replace 122", "finalize 122"])
    const domain = await api.getDomainInfo(DOMAIN_ID)
    assert.ok(domain !== null && domain.inputCursor !== null && domain.backlogSinceHeight > 0)
    assert.equal(domain.inputCursor.nextBatchId, before.batch + 1, "Settlement holds a batch that no executor could settle")
    const outage = { settled: before, attack: attack.toString(), backlogSince: domain.backlogSinceHeight }
    console.log("SPV_VAULT_OUTAGE", JSON.stringify(outage))
    // Once the domain's executor is back it settles the same calls with the
    // same results, in one batch or in several. The operator's executor had
    // cut its own batches, and cuts them again where Settlement took others.
    await docker("start", domainGateway)
    await startExecutor(ctx.executor)
    await quiesce(ctx, 600_000)
    await caughtUp(ctx, ctx.gateway, ctx.executor, "the domain's executor", 600_000)
    await caughtUp(ctx, ownGateway, ownExecutor, "the operator's executor after the outage", 600_000)
    advanced("the answer without a settled batch", 122)
    await expectKept("the outage", 122, {
      [MAX_ADVANCE]: true, [2 * MAX_ADVANCE]: true, 119: false, 120: false, 122: true,
    })

    // 360 more blocks take the tip further above the checkpoint than one send
    // carries headers. A seventh run, which reads both executors again,
    // presents them all in one call, which goes to Settlement in two chunks
    // and costs its account some ZNN. Meanwhile the network is busy. Three
    // accounts fill three quarters of every Momentum with blocks of 15 KiB, so
    // the price of plasma rises by up to a tenth with each. They pay it too,
    // and pause at three times the lowest one. A block that paid only the
    // lowest price would stay out until they stop.
    let busy = true
    const crowd = CROWD.map((index) => KeyStore.fromMnemonic(MNEMONIC).getKeyPair(index))
    for (const each of crowd) await sendAndWait(keyPair("admin"), ctx.zenon.embedded.plasma.fuse(each.address, RELAYER_FUSED_QSR))
    const noise = (each: KeyPair) => new AccountBlockTemplate({
      blockType: BlockTypeEnum.UserSend, toAddress: each.address, tokenStandard: ZNN_ZTS, amount: 0n, data: Buffer.alloc(15 * 1024, 1),
    })
    const priceNow = async () => {
      const { asked, base } = await accountNode(ctx.zenon, crowd[0]).quote(noise(crowd[0]))
      return asked / base
    }
    const crowding = Promise.all(crowd.map(async (each) => {
      const publisher = new AccountPublisher(accountNode(ctx.zenon, each), each, (what, poll) => waitFor(what, 600_000, poll))
      while (busy) {
        if (await priceNow() < BUSY_TO) await publisher.publish(noise(each))
        else await new Promise((resolve) => setTimeout(resolve, 2_000))
      }
    }))
    // It is awaited once the relayer's call is in.
    crowding.catch(() => undefined)
    await waitFor("the price of plasma to rise", 600_000, async () => await priceNow() >= BUSY_FROM ? true : undefined)
    const grown = await python<{ tip: number; block: string }>([
      "tests.regtest_vault_spv_core", "extend", ...node, "--blocks", "360",
    ])
    assert.equal(grown.tip, 489)
    const seventh = await startRelayer(firstRelayer, [mainNode], GATEWAY_DEV2_URL)
    const long = await seventh.next("present 367 headers", submitted("advance", 170))
    const busiest = await priceNow()
    busy = false
    await crowding
    assert.deepEqual(await seventh.stop(), ["advance 170"])
    // The run saw its call in the operator's executor, before Settlement held
    // it in a batch.
    await quiesce(ctx, 600_000)
    await caughtUp(ctx, ctx.gateway, ctx.executor, "the domain's executor after the long call", 600_000)
    await recordProposal("a chain in two chunks", long)
    const chunked = calls[calls.length - 1]
    const chunks = Math.ceil(chunked.payloadBytes / settlement.MaxChunkData)
    assert.deepEqual([chunked.method, chunked.evidenceBytes, chunks], ["advance_checkpoint", 2 + 44 * 367, 2])
    // The block that finished the payload paid more than the lowest price.
    const last = await ctx.zenon.ledger.getAccountBlockByHash(Hash.parse(chunked.sendHash))
    assert.ok(last !== null && last.fusedPlasma > BUSY_FROM * last.basePlasma, "The call paid the lowest price for its plasma")
    const paid = { price: busiest, fusedPlasma: last.fusedPlasma, basePlasma: last.basePlasma }
    console.log("SPV_VAULT_BUSY", JSON.stringify(paid))
    const prices = await api.getPeripheryConfig()
    const account = await ctx.zenon.ledger.getAccountInfoByAddress(firstRelayer.key.address)
    assert.ok(prices !== null && account !== null)
    assert.equal(account.balanceInfoMap[ZNN_ZTS.toString()].balance,
      RELAYER_ZNN - BigInt(chunked.payloadBytes) * prices.znnPerByteOfPayload, "The account did not pay for the chunks alone")
    assert.equal((await leaf("best_hash")).value, grown.block, "The vault's best tip is another block")
    console.log("SPV_VAULT_CHUNKS", JSON.stringify({ headers: 367, chunks, gasUsed: chunked.gasUsed, tip: grown.tip }))

    // The first instance's account made its thirteen calls. Its budget, kept
    // across the seven runs and the crash, counted each once at the gas of its
    // receipt. Only the last call may have used it up.
    const budgetOf = async (service: Instance, records: CallRecord[]) => {
      const kept = JSON.parse(await readFile(join(service.files, "budget.json"), "utf8")) as {
        spent: { at: number; gas: number }[]
      }
      assert.deepEqual(kept.spent.map((entry) => entry.gas), records.map((record) => record.gasUsed))
      const total = kept.spent.reduce((sum, entry) => sum + entry.gas, 0)
      assert.ok(total - kept.spent[kept.spent.length - 1].gas < RELAYER_GAS_PER_DAY)
      return total
    }
    const relayerCalls = calls.filter((record) => record.caller === firstRelayer.key.address.toString())
    assert.deepEqual(relayerCalls.map((record) => `${record.method} ${record.status}`), [
      "finalize_checkpoint SUCCESS",
      "finalize_checkpoint SUCCESS", "advance_checkpoint SUCCESS", "finalize_checkpoint SUCCESS",
      "advance_checkpoint SUCCESS", "finalize_checkpoint SUCCESS", "advance_checkpoint SUCCESS",
      "finalize_checkpoint SUCCESS", "advance_checkpoint SUCCESS", "finalize_checkpoint SUCCESS",
      "advance_checkpoint SUCCESS", "finalize_checkpoint SUCCESS", "advance_checkpoint SUCCESS",
    ])
    const spent = await budgetOf(firstRelayer, relayerCalls)
    assert.deepEqual(firstRelayer.starts, [
      { run: 1, spent: 0 }, { run: 2, spent: 3 }, { run: 3, spent: 6 }, { run: 4, spent: 7 }, { run: 5, spent: 8 },
      { run: 6, spent: 10 }, { run: 7, spent: 12 },
    ])
    assert.deepEqual(firstRelayer.exits, [
      { run: 1, code: null, signal: "SIGKILL" }, { run: 2, code: 0, signal: null }, { run: 3, code: 0, signal: null },
      { run: 4, code: 0, signal: null }, { run: 5, code: 0, signal: null }, { run: 6, code: 0, signal: null },
      { run: 7, code: 0, signal: null },
    ])
    assert.equal(firstRelayer.automaticRestarts, 1)
    // How every run of the first instance ended: the check, the refused
    // start, the killed run and the six that were stopped.
    const ends = await unitEnds(firstRelayer)
    assert.deepEqual(ends, [
      "success exited 0", "exit-code exited 78", "signal killed KILL", "success exited 0", "success exited 0",
      "success exited 0", "success exited 0", "success exited 0", "success exited 0",
    ])
    // The second instance's account made its four calls for the second
    // vault, in one run that the flow stopped. It raised two alerts in its
    // first round, and cleared one once the flow had bought more quota and the
    // other once the flow had sent it ZNN.
    const secondCalls = secondRelayer.calls
    assert.deepEqual(secondCalls.map((record) => `${record.method} ${record.status}`), [
      "advance_checkpoint SUCCESS", "finalize_checkpoint SUCCESS", "advance_checkpoint SUCCESS",
      "finalize_checkpoint SUCCESS",
    ])
    assert.ok(secondCalls.every((record) => record.caller === secondRelayer.key.address.toString()))
    assert.ok(!calls.some((record) => record.caller === secondRelayer.key.address.toString()))
    const secondSpent = await budgetOf(secondRelayer, secondCalls)
    assert.deepEqual(secondRelayer.starts, [{ run: 1, spent: 0 }])
    assert.deepEqual(secondRelayer.exits, [{ run: 1, code: 0, signal: null }])
    assert.equal(secondRelayer.automaticRestarts, 0)
    const secondEnds = await unitEnds(secondRelayer)
    assert.deepEqual(secondEnds, ["success exited 0"])
    const storageShort = `The vault has fewer than ${STORAGE_ALERT} bytes of storage quota left`
    const penniless = `The relayer's account ${secondRelayer.key.address} holds 0 ZNN, and a call over ${REGTEST.maxHeaders} headers ` +
      "costs 0.1629"
    assert.deepEqual(secondRelayer.alerts, [
      { key: "storage", state: "raised", message: storageShort }, { key: "funds", state: "raised", message: penniless },
      { key: "storage", state: "cleared", message: storageShort }, { key: "funds", state: "cleared", message: penniless },
    ])
    const clearedAt = secondRelayer.rounds.findIndex((round) => round.alerts.length === 0)
    assert.ok(clearedAt > 0)
    assert.ok(secondRelayer.rounds.slice(0, clearedAt).every((round) => round.storageLeft !== undefined &&
      round.alerts.join() === (round.storageLeft < STORAGE_ALERT ? "storage,funds" : "funds")))
    assert.ok(secondRelayer.rounds.slice(clearedAt).every((round) =>
      round.alerts.length === 0 && round.storageLeft !== undefined && round.storageLeft >= STORAGE_ALERT))
    // Each instance gave a sign of life about every minute while it ran.
    for (const [service, least] of [[firstRelayer, 20], [secondRelayer, 10]] as const) {
      const signs = (await readFile(join(service.files, "alive"), "utf8")).split("\n").length - 1
      assert.ok(signs >= least, `${service.unit} gave ${signs} signs of life`)
    }
    // The first vault kept more quota than the alert asks for in every round.
    const firstQuota = await quotaOf(contract)
    assert.ok(firstRelayer.rounds.every((round) => round.storageLeft !== undefined && round.storageLeft >= STORAGE_ALERT))
    // No file of either instance holds a password or the webhook's token.
    for (const directory of [relayerFiles, ...instances.map((service) => service.files)]) {
      for (const entry of await readdir(directory, { withFileTypes: true })) {
        if (!entry.isFile()) continue
        const text = await readFile(join(directory, entry.name), "utf8")
        assert.ok(instances.every((service) => !text.includes(service.password)) && !text.includes(alertToken),
          `${join(directory, entry.name)} holds a password or the token`)
      }
    }
    // The down node raised one alert in each of the first three runs of the
    // first instance. The sixth raised one for the domain's gateway and one
    // once an input had waited for a batch for a whole delay. The operator's
    // webhook received those five and the second instance's four, each on its
    // first attempt, with the token and the instance's own source.
    const down = { key: "node-2-failed", state: "raised", message: "Node 2's RPC failed" }
    const unsettled = {
      key: "unsettled", state: "raised",
      message: `The domain's inputs have waited for a batch since Momentum ${outage.backlogSince}`,
    }
    const silent = firstRelayer.alerts[3]
    assert.deepEqual([silent.key, silent.state], ["gateway", "raised"])
    assert.match(silent.message, /^The domain's gateway shows no state: /)
    assert.deepEqual(firstRelayer.alerts, [down, down, down, silent, unsettled])
    const delivered = deliveries.slice(1)
    assert.equal(delivered.length, firstRelayer.alerts.length + secondRelayer.alerts.length)
    for (const service of instances) {
      const theirs = delivered.filter(({ alert }) => alert.source === service.source)
      assert.deepEqual(theirs.map(({ alert }) => ({ key: alert.key, state: alert.state, message: alert.message })),
        service.alerts)
      for (const { authorization, alert } of theirs) {
        assert.equal(authorization, `Bearer ${alertToken}`)
        assert.equal(alert.text, `${service.source}: ${alert.key} ${alert.state}: ${alert.message}`)
      }
    }
    assert.equal(webhookRequests, deliveries.length + 1)
    assert.equal(firstRelayer.undelivered + secondRelayer.undelivered, 0)
    const rounds = firstRelayer.rounds
    const lastDown = rounds.length - rounds.slice().reverse().findIndex((round) => round.alerts.includes("node-2-failed"))
    assert.ok(rounds.slice(0, lastDown).every((round) => round.alerts.join() === "node-2-failed"))
    assert.ok(rounds.slice(lastDown).every((round) => round.alerts.every((key) => key === "unsettled" || key === "gateway")))

    // By now the domain's executor has sent the other deposit to its owner.
    const ownerPayment = await waitFor("the other depositor's payment", 600_000, async () => {
      const { list } = await ctx.zenon.ledger.getUnreceivedBlocksByAddress(owner.address)
      return list.find((block) => block.address.toString() === from && block.tokenStandard.toString() === ZNN_ZTS.toString() &&
        BigInt(block.amount.toString()) === amount)
    })

    const receipt = JSON.stringify({
      schema: 2, chainId: CHAIN_ID, domain: DOMAIN_ID, genesis, executorChain: chainId, contract,
      codeHash: vault.codeHash, wasmBytes: vault.wasmBytes, deployInput: vault.deployInput, pause, outage,
      bitcoin: { core: bitcoin.version, depositor, main, fork, hidden, restored, grown }, checkpointDelay: CHECKPOINT_DELAY.toString(),
      proposals, checkpoints, calls, busy: paid, relayer: rounds,
      relayerService: {
        account: firstRelayer.key.address.toString(), starts: firstRelayer.starts, exits: firstRelayer.exits,
        alerts: firstRelayer.alerts, budget: { limit: RELAYER_GAS_PER_DAY, windowMs: DAY_MS, spent },
        supervisor: {
          unit: firstRelayer.unit, credential: RELAYER_CREDENTIAL, checked, refused,
          automaticRestarts: firstRelayer.automaticRestarts, ends,
        },
        alertChannel: {
          webhook: "loopback", credential: ALERT_CREDENTIAL, failureUnit: firstRelayer.failureUnit,
          unitFailed: unitFailed.message, requests: webhookRequests, delivered: deliveries.length,
        },
        storage: { alert: STORAGE_ALERT, quota: firstQuota },
      },
      secondVault: {
        contract: secondRelayer.contract, deployInput: secondVault.deployInput, checkpoint: 2 * MAX_ADVANCE,
        kept: secondKept, storage: { bought: [Number(SECOND_STORAGE), Number(VAULT_STORAGE)], short, quota: bought },
        relayer: {
          unit: secondRelayer.unit, account: secondRelayer.key.address.toString(), refresh: secondRelayer.refresh,
          intervalMs: secondRelayer.intervalMs, starts: secondRelayer.starts, exits: secondRelayer.exits,
          ends: secondEnds, budget: { limit: RELAYER_GAS_PER_DAY, windowMs: DAY_MS, spent: secondSpent },
          alerts: secondRelayer.alerts, calls: secondCalls, rounds: secondRelayer.rounds,
        },
      },
      owner: {
        account: owner.address.toString(), payment: asked.payment, deposit: handedOver.calls, steps: refundSteps, calls: refundCalls,
        sendHash: ownerPayment.hash.toString(),
      },
      delivery: {
        claimMomentum: claimMomentum.toString(), delay: DELIVERY_DELAY.toString(),
        outboxId: item.outboxId, batch: Number(approved.batchId), amount: amount.toString(), recipient: address,
        sendHash: returned.hash.toString(), receiveHash: received.hash.toString(),
      },
    }) + "\n"
    assert.ok(Buffer.byteLength(receipt) <= 64 * 1024, "The receipt exceeded its byte limit")
    await writeFile(join(work, "spv-vault-devnet.json"), receipt, { flag: "wx", mode: 0o600 })
  } finally {
    // A run that is still going ends at once, and systemd does not restart it.
    for (const service of instances) {
      await sudo("systemctl", "kill", "--signal=SIGKILL", service.unit).catch(() => undefined)
      await sudo("systemctl", "stop", service.unit).catch(() => undefined)
      const errors = await serviceErrors(service)
      if (errors !== "") console.log("SPV_RELAYER_STDERR", service.name, JSON.stringify(errors))
    }
    webhook.closeAllConnections()
    webhook.close()
    bitcoin.stop()
  }
}

flow("spv-vault-devnet", spvVault)
