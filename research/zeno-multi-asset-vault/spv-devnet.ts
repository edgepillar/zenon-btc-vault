// Runs the SPV-checked vault on the isolated devnet, with no registrar.
// Bitcoin Core regtest mines the vault's funding and CSV refund for the
// devnet's chain ID and depositor, then a heavier branch that reconfirms the
// refund one block later. `vault_evidence.spv_evidence` builds each call's
// evidence from the node, for the checkpoint that the flow reads from the
// vault's proven state. The delivery's withdrawal is relayed, released and
// received on L1, after the vault's delivery delay. A standing relayer then
// takes over the checkpoint: it finalizes the pending proposal, advances twice,
// the second time by one block, and answers a proposal on a private branch
// with the public chain. It runs as its own process under systemd, as
// spv-relayer.service, in four runs, from an account of its own whose key it
// decrypts from an encrypted key file. The key's password is on disk only as
// an encrypted systemd credential. Its gas budget is kept across the runs.
// The first run is killed while its proposal waits out the delay; systemd
// restarts the service, and the second run finalizes that proposal. A second
// node that is down raises an alert in each of the first three runs.
import assert from "node:assert/strict"
import { execFile, spawn } from "node:child_process"
import { randomBytes } from "node:crypto"
import { mkdir, open, readFile, readdir, writeFile } from "node:fs/promises"
import { createServer as createHttpServer } from "node:http"
import { createServer, type AddressInfo } from "node:net"
import { userInfo } from "node:os"
import { dirname, join } from "node:path"
import { StringDecoder } from "node:string_decoder"
import { promisify } from "node:util"
import {
  contractId, parseInterface, prepareCall, prepareDeploy, sha3, zenoSelectorV1, type ReceiptResult,
} from "zeno-client"
import { AccountBlockTemplate, Hash, KeyFile, KeyStore, ZNN_ZTS, settlement, type KeyPair } from "znn-typescript-sdk"
import {
  CHAIN_ID, DOMAIN_ID, FUSE_QSR, GATEWAY_URL, MNEMONIC, NODE_URL, keyPair, sendAndWait, waitFor,
} from "../src/devnet.js"
import {
  PLASMA_LIMIT, ZNN_ASSET, buyStorage, expectStatus, flow, relay, release, send, track, user, verified, type Ctx,
} from "./lib.js"
import type { Alert, Round } from "./spv-relayer.js"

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
// The relayer's own account, from the devnet's mnemonic.
const RELAYER_ACCOUNT = 11
// The relayer's systemd unit, and the credential and its encrypted file that
// the unit loads.
const RELAYER_UNIT = "spv-relayer.service"
const RELAYER_CREDENTIAL = "relayer-password"
const RELAYER_CREDENTIAL_FILE = "/etc/spv-relayer/password.cred"
const ALERT_CREDENTIAL = "alert-token"
const ALERT_CREDENTIAL_FILE = "/etc/spv-relayer/alert-token.cred"
const FAILURE_UNIT = "spv-relayer-failure.service"
const ALERT_SOURCE = "spv-devnet"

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
  // From step 6 the standing relayer runs as its own process, the service in
  // spv-relayer-service.ts, under systemd: spv-relayer.service is this
  // repository's unit with a drop-in for the devnet. It signs from an
  // account of its own, with an encrypted key file whose password is on
  // disk only as an encrypted systemd credential, keeps its gas budget's
  // state and hands alerts to a command. The flow follows what the service
  // appends to its log and the vault's proven state, and starts, stops or
  // kills the unit between stages.
  const relayerKey = KeyStore.fromMnemonic(MNEMONIC).getKeyPair(RELAYER_ACCOUNT)
  const relayerFiles = join(work, "spv-relayer")
  const relayerConfig = join(relayerFiles, "relayer.json")
  const relayerLog = join(relayerFiles, "service.log")
  const relayerErrors = join(relayerFiles, "service.err")
  const relayerEnds = join(relayerFiles, "ends.log")
  const webhookConfig = join(relayerFiles, "webhook.json")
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
  let undeliveredAlerts = 0
  const relayerRounds: Round[] = []
  const relayerAlerts: Alert[] = []
  const relayerStarts: { run: number; spent: number }[] = []
  const relayerExits: { run: number; code: number | null; signal: string | null }[] = []
  const writeConfig = async (nodes: { rpcPort: number; cookie: string }[], address = relayerKey.address.toString()) => {
    const config = {
      zenon: { node: NODE_URL, gateway: GATEWAY_URL, chainId: CHAIN_ID, domainId: DOMAIN_ID },
      vault: { contract, interface: `${artifact}.interface.json` },
      key: { file: join(relayerFiles, "key.json"), passwordCredential: RELAYER_CREDENTIAL, index: RELAYER_ACCOUNT, address },
      repository: repo, bitcoin: nodes, refresh: 1,
      intervalMs: RELAYER_INTERVAL_MS, lagAlert: 3, plasmaLimit: PLASMA_LIMIT.toString(),
      budget: { gasPerDay: RELAYER_GAS_PER_DAY, state: join(relayerFiles, "budget.json") },
      alert: ["python3", "-I", "-B", alertCommand, webhookConfig],
    }
    await writeFile(relayerConfig, JSON.stringify(config), { mode: 0o600 })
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
  // The drop-in that runs the unit as the flow's user from the devnet's
  // checkout, with its files in the flow's work directory.
  const dropIn = async (flags: string[]) => {
    const path = join(relayerFiles, "devnet.conf")
    await writeFile(path, [
      "[Service]",
      `User=${userInfo().username}`,
      `WorkingDirectory=${process.cwd()}`,
      "ExecStart=",
      `ExecStart=${[process.execPath, "--import", "tsx", "flows/spv-relayer-service.ts", ...flags, relayerConfig].join(" ")}`,
      `Environment="PATH=${process.env.PATH ?? ""}"`,
      "ProtectHome=read-only",
      `ReadWritePaths=${relayerFiles}`,
      `StandardOutput=append:${relayerLog}`,
      `StandardError=append:${relayerErrors}`,
      // systemd unloads an inactive unit that nothing references, and with it
      // how its last run ended, so the drop-in records each end itself.
      `ExecStopPost=/bin/sh -c 'echo "$$SERVICE_RESULT $$EXIT_CODE $$EXIT_STATUS" >> "$$0"' ${relayerEnds}`,
      "",
    ].join("\n"), { mode: 0o600 })
    await sudo("install", "-D", "-m", "0644", path, `/run/systemd/system/${RELAYER_UNIT}.d/devnet.conf`)
    await sudo("systemctl", "daemon-reload")
  }
  const unitState = async () => {
    const { stdout } = await run("systemctl", [
      "show", RELAYER_UNIT, "--property=ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,NRestarts",
    ])
    return Object.fromEntries(stdout.trim().split("\n").map((line) => {
      const at = line.indexOf("=")
      return [line.slice(0, at), line.slice(at + 1)]
    })) as Record<string, string>
  }
  // Each end of the unit's main process, as its ExecStopPost recorded it:
  // systemd's result, then "exited" with the status, or "killed" or "dumped"
  // with the signal.
  const unitEnds = async () => (await readFile(relayerEnds, "utf8").catch(() => "")).split("\n").filter((line) => line !== "")
  const lastEnd = async (count: number) => {
    const ends = await unitEnds()
    assert.equal(ends.length, count, `The relayer's unit recorded ${ends.length} ends, not ${count}`)
    const [result, how, status] = ends[count - 1].split(" ")
    if (how === "exited") return { result, code: Number(status), signal: null }
    if (how === "killed" || how === "dumped") return { result, code: null, signal: `SIG${status}` }
    throw new Error(`The relayer's unit recorded no exit: ${ends[count - 1]}`)
  }
  const serviceErrors = async () => (await readFile(relayerErrors, "utf8").catch(() => "")).trim().slice(-4000)

  // The lines that the service appended to its log since the last read.
  // Each run begins with SPV_RELAYER_STARTED.
  interface RelayerRun { run: number; seen: Round[]; cursor: number; last: string }
  const runs: RelayerRun[] = []
  const decoder = new StringDecoder("utf8")
  let logOffset = 0
  let logPartial = ""
  const pump = async (): Promise<string[]> => {
    const handle = await open(relayerLog, "r")
    try {
      const buffer = Buffer.alloc(64 * 1024)
      for (;;) {
        const { bytesRead } = await handle.read(buffer, 0, buffer.length, logOffset)
        if (bytesRead === 0) break
        logOffset += bytesRead
        logPartial += decoder.write(buffer.subarray(0, bytesRead))
      }
    } finally {
      await handle.close()
    }
    const lines = logPartial.split("\n")
    logPartial = lines.pop() ?? ""
    for (const line of lines) {
      console.log(line)
      const space = line.indexOf(" ")
      const marker = space < 0 ? line : line.slice(0, space)
      const body = line.slice(space + 1)
      if (marker === "SPV_RELAYER_STARTED") {
        const started: RelayerRun = { run: runs.length + 1, seen: [], cursor: 0, last: line }
        runs.push(started)
        relayerStarts.push({ run: started.run, spent: (JSON.parse(body) as { spent: number }).spent })
        continue
      }
      const current = runs.at(-1)
      if (current === undefined) continue
      current.last = line
      if (marker === "SPV_RELAYER_ROUND") {
        const round = JSON.parse(body) as Round
        current.seen.push(round)
        relayerRounds.push(round)
      } else if (marker === "SPV_RELAYER_CALL") {
        calls.push(JSON.parse(body) as CallRecord)
      } else if (marker === "SPV_RELAYER_ALERT") {
        relayerAlerts.push(JSON.parse(body) as Alert)
      } else if (marker === "SPV_RELAYER_ALERT_UNDELIVERED") {
        undeliveredAlerts += 1
      }
    }
    return lines
  }
  // Follows the log until `found` gives a value. The unit must stay active,
  // or be restarting.
  const until = async <T>(what: string, found: () => T | undefined, ms = 20 * 60 * 1000): Promise<T> => {
    const deadline = Date.now() + ms
    let checked = Date.now()
    for (;;) {
      await pump()
      const value = found()
      if (value !== undefined) return value
      if (Date.now() - checked >= 5_000) {
        checked = Date.now()
        const state = await unitState()
        if (state.ActiveState !== "active" && state.ActiveState !== "activating") {
          throw new Error(`The relayer's unit is ${state.ActiveState} before it could ${what}: ${await serviceErrors()}`)
        }
      }
      if (Date.now() >= deadline) throw new Error(`The relayer did not ${what} in time`)
      await new Promise((resolve) => setTimeout(resolve, 500))
    }
  }
  let automaticRestarts = 0
  const handle = (current: RelayerRun) => {
    // The first round after the last one matched that matches.
    const next = (what: string, match: (round: Round) => boolean) => until(what, () => {
      const index = current.seen.findIndex((round, at) => at >= current.cursor && match(round))
      if (index >= 0) {
        current.cursor = index + 1
        return current.seen[index]
      }
      if (runs.length > current.run) throw new Error(`Run ${current.run} of the relayer ended before it could ${what}`)
      return undefined
    })
    const submittedActions = () => current.seen
      .filter((round) => ["advance", "replace", "finalize"].includes(round.action))
      .map((round) => `${round.action} ${round.target}`)
    // systemctl stop sends SIGTERM and waits until the service has exited
    // and its ExecStopPost has run.
    const stop = async () => {
      const ends = (await unitEnds()).length
      await sudo("systemctl", "stop", RELAYER_UNIT)
      assert.equal((await unitState()).ActiveState, "inactive")
      const { result, ...exit } = await lastEnd(ends + 1)
      assert.equal(result, "success")
      relayerExits.push({ run: current.run, ...exit })
      assert.deepEqual(relayerExits.at(-1), { run: current.run, code: 0, signal: null }, "The relayer did not stop cleanly")
      await pump()
      assert.equal(runs.length, current.run)
      assert.match(current.last, /^SPV_RELAYER_STOPPED /)
      return submittedActions()
    }
    // Ends the service at once, as a crash would. systemd sees it fail and
    // schedules its restart.
    let restartsBefore: number | undefined
    const crash = async () => {
      restartsBefore = Number((await unitState()).NRestarts)
      const ends = (await unitEnds()).length
      await sudo("systemctl", "kill", "--signal=SIGKILL", RELAYER_UNIT)
      const deadline = Date.now() + 20_000
      let state = await unitState()
      while (state.SubState !== "auto-restart") {
        assert.ok(Date.now() < deadline, `systemd did not schedule a restart: ${JSON.stringify(state)}`)
        await new Promise((resolve) => setTimeout(resolve, 100))
        state = await unitState()
      }
      const { result, ...exit } = await lastEnd(ends + 1)
      assert.equal(result, "signal")
      relayerExits.push({ run: current.run, ...exit })
      assert.deepEqual(relayerExits.at(-1), { run: current.run, code: null, signal: "SIGKILL" })
      await pump()
      return submittedActions()
    }
    // The run that systemd's restart began.
    const restarted = async () => {
      assert.ok(restartsBefore !== undefined, "The relayer was not killed")
      const resumedRun = await until("restart", () => runs[current.run], 2 * 60 * 1000)
      const state = await unitState()
      assert.equal(state.ActiveState, "active")
      assert.equal(Number(state.NRestarts), restartsBefore + 1)
      automaticRestarts += 1
      return handle(resumedRun)
    }
    return { next, stop, crash, restarted }
  }
  const startRelayer = async (nodes: { rpcPort: number; cookie: string }[]) => {
    await writeConfig(nodes)
    // Only a failed unit has a state to reset; systemd may have unloaded an
    // inactive one.
    if ((await unitState()).ActiveState === "failed") await sudo("systemctl", "reset-failed", RELAYER_UNIT)
    const before = runs.length
    await sudo("systemctl", "start", RELAYER_UNIT)
    return handle(await until("start", () => runs.length > before ? runs.at(-1) : undefined, 5 * 60 * 1000))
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
  try {
    // The relayer's account gets a key file and fused plasma: its calls carry
    // up to 8 KiB of evidence, above what PoW plasma covers.
    await mkdir(relayerFiles, { mode: 0o700 })
    // The key file is in the Zenon wallet's encrypted format, with a random
    // password. systemd-creds reads the password on its standard input and
    // writes it, encrypted with the host's key, where the unit loads it; the
    // flow writes it nowhere else.
    const password = randomBytes(24).toString("hex")
    const encrypted = await new KeyFile(password).encrypt(KeyStore.fromMnemonic(MNEMONIC))
    await writeFile(join(relayerFiles, "key.json"), JSON.stringify(encrypted), { flag: "wx", mode: 0o600 })
    await sudo("install", "-d", "-m", "0700", dirname(RELAYER_CREDENTIAL_FILE))
    await withInput(password, "sudo", "systemd-creds", "encrypt", `--name=${RELAYER_CREDENTIAL}`, "--with-key=host", "-",
      RELAYER_CREDENTIAL_FILE)
    assert.ok(!(await sudo("cat", RELAYER_CREDENTIAL_FILE)).stdout.includes(password), "The credential holds the password")
    // The webhook's token is a credential too, which both units load. The
    // relayer's alert command and the failure unit post to the webhook with
    // it.
    const alertToken = randomBytes(24).toString("hex")
    await withInput(alertToken, "sudo", "systemd-creds", "encrypt", `--name=${ALERT_CREDENTIAL}`, "--with-key=host", "-",
      ALERT_CREDENTIAL_FILE)
    assert.ok(!(await sudo("cat", ALERT_CREDENTIAL_FILE)).stdout.includes(alertToken), "The credential holds the token")
    await new Promise<void>((resolve, reject) => {
      webhook.once("error", reject)
      webhook.listen(0, "127.0.0.1", resolve)
    })
    const webhookUrl = `http://127.0.0.1:${(webhook.address() as AddressInfo).port}/hooks/relayer`
    await writeFile(webhookConfig, JSON.stringify({ url: webhookUrl, source: ALERT_SOURCE, tokenCredential: ALERT_CREDENTIAL }),
      { flag: "wx", mode: 0o600 })
    await sudo("install", "-D", "-m", "0644", join(repo, "research", "zeno-multi-asset-vault", RELAYER_UNIT),
      `/run/systemd/system/${RELAYER_UNIT}`)
    await sudo("install", "-D", "-m", "0644", join(repo, "research", "zeno-multi-asset-vault", FAILURE_UNIT),
      `/run/systemd/system/${FAILURE_UNIT}`)
    // The failure unit's drop-in: the flow's user, and the alert command from
    // the repository's checkout.
    const failureDropIn = join(relayerFiles, "failure.conf")
    await writeFile(failureDropIn, [
      "[Service]",
      `User=${userInfo().username}`,
      "ExecStart=",
      `ExecStart=/usr/bin/python3 -I -B ${alertCommand} --unit-failed ${webhookConfig}`,
      "ProtectHome=read-only",
      "",
    ].join("\n"), { mode: 0o600 })
    await sudo("install", "-D", "-m", "0644", failureDropIn, `/run/systemd/system/${FAILURE_UNIT}.d/devnet.conf`)
    await writeFile(relayerLog, "", { flag: "wx", mode: 0o600 })
    await writeFile(relayerErrors, "", { flag: "wx", mode: 0o600 })
    // First the check that the unit's comment gives, as a transient unit with
    // the same user, directory and credential: it opens the key without
    // connecting to any node.
    const mainNode = { rpcPort: bitcoin.port, cookie: bitcoin.cookie }
    await writeConfig([mainNode])
    const checked = { caller: relayerKey.address.toString(), contract, nodes: 1, spent: 0 }
    const transient = await sudo("systemd-run", "--pipe", "--wait", "--collect", "--quiet",
      "-p", `User=${userInfo().username}`, "-p", `WorkingDirectory=${process.cwd()}`,
      "-p", `LoadCredentialEncrypted=${RELAYER_CREDENTIAL}:${RELAYER_CREDENTIAL_FILE}`,
      process.execPath, "--import", "tsx", "flows/spv-relayer-service.ts", "--check", relayerConfig)
    console.log(transient.stdout.trim())
    assert.equal(transient.stdout, `SPV_RELAYER_CHECKED ${JSON.stringify(checked)}\n`)
    // Then the unit itself with --check: with that configuration, and with
    // another account's address, which ends it with 78. systemd leaves it
    // failed and does not restart it.
    await dropIn(["--check"])
    await sudo("systemctl", "start", "--wait", RELAYER_UNIT)
    assert.deepEqual(await pump(), [`SPV_RELAYER_CHECKED ${JSON.stringify(checked)}`])
    const other = KeyStore.fromMnemonic(MNEMONIC).getKeyPair(RELAYER_ACCOUNT + 1).address.toString()
    await writeConfig([mainNode], other)
    await assert.rejects(sudo("systemctl", "start", "--wait", RELAYER_UNIT))
    const failed = await unitState()
    const { result: refusedResult, ...refusedExit } = await lastEnd(2)
    assert.equal(refusedResult, "exit-code")
    const refused = {
      state: `${failed.ActiveState}/${failed.SubState}`, result: failed.Result, ...refusedExit,
      restarts: Number(failed.NRestarts),
    }
    assert.deepEqual(refused, { state: "failed/failed", result: "exit-code", code: 78, signal: null, restarts: 0 })
    assert.deepEqual(await pump(), [
      `SPV_RELAYER_FAILED Account ${RELAYER_ACCOUNT} of the key file is ${relayerKey.address}, not ${other}`,
    ])
    // systemd will not restart it, so OnFailure= started the failure unit,
    // which posted its alert to the webhook on the second attempt.
    const deadline = Date.now() + 2 * 60 * 1000
    while (deliveries.length === 0) {
      if (Date.now() >= deadline) {
        const journal = await sudo("journalctl", "-u", FAILURE_UNIT, "--no-pager", "-o", "cat").catch(() => ({ stdout: "" }))
        throw new Error(`The failure unit posted no alert: ${journal.stdout.trim().slice(-2000)}`)
      }
      await new Promise((resolve) => setTimeout(resolve, 500))
    }
    const unitFailed = { key: "unit-failed", state: "raised", message: `${RELAYER_UNIT} failed with exit-code, exited 78` }
    assert.deepEqual(deliveries, [{
      authorization: `Bearer ${alertToken}`,
      alert: { source: ALERT_SOURCE, ...unitFailed, text: `${ALERT_SOURCE}: unit-failed raised: ${unitFailed.message}` },
    }])
    assert.equal(webhookRequests, 2)
    await dropIn([])
    // As the devnet's own configuration fuses for its accounts, the fused
    // amount shows the result.
    await sendAndWait(keyPair("admin"), ctx.zenon.embedded.plasma.fuse(relayerKey.address, FUSE_QSR))
    assert.ok((await ctx.zenon.embedded.plasma.get(relayerKey.address)).qsrAmount >= FUSE_QSR,
      "The relayer's account has no fused plasma")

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

    // From here the standing relayer keeps the checkpoint current. Its node
    // is the flow's Bitcoin Core; a port with nothing behind it stands for a
    // second node that is down. The first round finalizes the proposal of
    // block 96, whose delay ran during the delivery's.
    const downNode = { rpcPort: await freePort(), cookie: bitcoin.cookie }
    const first = await startRelayer([mainNode, downNode])
    await first.next("finalize block 96", submitted("finalize", 2 * MAX_ADVANCE))
    advanced(toTheFork.label, 2 * MAX_ADVANCE)
    await expectKept("the advance to the fork's tip", 2 * MAX_ADVANCE, {
      [MAX_ADVANCE]: true, [2 * MAX_ADVANCE]: true,
    })
    // With a one-block refresh interval it advances again to the fork's tip.
    // While that proposal waits out its delay the service is killed. The
    // budget's file already holds both calls, since the service saves it
    // before it reports a round. systemd restarts it after RestartSec, with
    // the same configuration, and the second run finds the proposal in the
    // vault's state and finalizes block 113 after the delay. One more block lets it move the checkpoint one block, which drops
    // block 113's hash: only the multiples of MAX_ADVANCE and the current
    // checkpoint stay stored.
    await recordProposal("again to the fork's tip", await first.next("advance to block 113", submitted("advance", 113)))
    assert.deepEqual(await first.crash(), ["finalize 96", "advance 113"])
    const saved = JSON.parse(await readFile(join(relayerFiles, "budget.json"), "utf8")) as { spent: unknown[] }
    assert.equal(saved.spent.length, 2)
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
    const third = await startRelayer([mainNode, downNode])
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
    const fourth = await startRelayer([mainNode])
    await fourth.next("finalize block 116", submitted("finalize", 116))
    advanced("the public chain's answer", 116)
    await fourth.next("find nothing to submit", idle)
    assert.deepEqual(await fourth.stop(), ["finalize 116"])
    await expectKept("the public chain's answer", 116, {
      [MAX_ADVANCE]: true, [2 * MAX_ADVANCE]: true, 114: false, 116: true,
    })

    // The relayer's account made its seven calls. Its budget, kept across
    // the four runs and the crash, counted each once at the gas of its
    // receipt.
    const relayerCalls = calls.filter((record) => record.caller === relayerKey.address.toString())
    assert.deepEqual(relayerCalls.map((record) => `${record.method} ${record.status}`), [
      "finalize_checkpoint SUCCESS", "advance_checkpoint SUCCESS", "finalize_checkpoint SUCCESS",
      "advance_checkpoint SUCCESS", "finalize_checkpoint SUCCESS", "advance_checkpoint SUCCESS",
      "finalize_checkpoint SUCCESS",
    ])
    const budget = JSON.parse(await readFile(join(relayerFiles, "budget.json"), "utf8")) as {
      spent: { at: number; gas: number }[]
    }
    assert.deepEqual(budget.spent.map((entry) => entry.gas), relayerCalls.map((record) => record.gasUsed))
    const spent = budget.spent.reduce((sum, entry) => sum + entry.gas, 0)
    assert.ok(spent < RELAYER_GAS_PER_DAY)
    assert.deepEqual(relayerStarts, [
      { run: 1, spent: 0 }, { run: 2, spent: 2 }, { run: 3, spent: 5 }, { run: 4, spent: 6 },
    ])
    assert.deepEqual(relayerExits, [
      { run: 1, code: null, signal: "SIGKILL" }, { run: 2, code: 0, signal: null }, { run: 3, code: 0, signal: null },
      { run: 4, code: 0, signal: null },
    ])
    assert.equal(automaticRestarts, 1)
    // How every run of the unit ended: the check, the refused start, the
    // killed run and the three that were stopped.
    const ends = await unitEnds()
    assert.deepEqual(ends, [
      "success exited 0", "exit-code exited 78", "signal killed KILL", "success exited 0", "success exited 0",
      "success exited 0",
    ])
    // No file of the relayer's holds the password or the webhook's token.
    for (const name of await readdir(relayerFiles)) {
      const text = await readFile(join(relayerFiles, name), "utf8")
      assert.ok(!text.includes(password) && !text.includes(alertToken), `${name} holds the password or the token`)
    }
    // The down node raised one alert in each of the first three runs, and the
    // operator's webhook received all three, each on its first attempt, with
    // the token.
    const down = { key: "node-2-failed", state: "raised", message: "Node 2's RPC failed" }
    assert.deepEqual(relayerAlerts, [down, down, down])
    const delivered = deliveries.slice(1)
    assert.deepEqual(delivered.map(({ alert }) => ({ key: alert.key, state: alert.state, message: alert.message })),
      relayerAlerts)
    for (const { authorization, alert } of delivered) {
      assert.equal(authorization, `Bearer ${alertToken}`)
      assert.equal(alert.source, ALERT_SOURCE)
      assert.equal(alert.text, `${ALERT_SOURCE}: ${alert.key} ${alert.state}: ${alert.message}`)
    }
    assert.equal(webhookRequests, deliveries.length + 1)
    assert.equal(undeliveredAlerts, 0)
    const lastRun = relayerRounds.length - relayerRounds.slice().reverse().findIndex((round) => round.alerts.length > 0)
    assert.ok(relayerRounds.slice(0, lastRun).every((round) => round.alerts.join() === "node-2-failed"))
    assert.ok(relayerRounds.slice(lastRun).every((round) => round.alerts.length === 0))

    const receipt = JSON.stringify({
      schema: 1, chainId: CHAIN_ID, domain: DOMAIN_ID, genesis: GENESIS, executorChain: chainId, contract,
      codeHash: vault.codeHash, wasmBytes: vault.wasmBytes, deployChunks: vault.chunks, deployInput: vault.deployInput,
      bitcoin: { core: bitcoin.version, depositor, main, fork, hidden, restored }, checkpointDelay: CHECKPOINT_DELAY.toString(),
      proposals, checkpoints, calls, relayer: relayerRounds,
      relayerService: {
        account: relayerKey.address.toString(), starts: relayerStarts, exits: relayerExits, alerts: relayerAlerts,
        budget: { limit: RELAYER_GAS_PER_DAY, windowMs: DAY_MS, spent },
        supervisor: { unit: RELAYER_UNIT, credential: RELAYER_CREDENTIAL, checked, refused, automaticRestarts, ends },
        alertChannel: {
          webhook: "loopback", credential: ALERT_CREDENTIAL, failureUnit: FAILURE_UNIT, unitFailed: unitFailed.message,
          requests: webhookRequests, delivered: deliveries.length,
        },
      },
      delivery: {
        claimMomentum: claimMomentum.toString(), delay: DELIVERY_DELAY.toString(),
        outboxId: item.outboxId, batch: approved.batchId, amount: amount.toString(), recipient: address,
        sendHash: returned.hash.toString(), receiveHash: received.hash.toString(),
      },
    }) + "\n"
    assert.ok(Buffer.byteLength(receipt) <= 64 * 1024, "The receipt exceeded its byte limit")
    await writeFile(join(work, "spv-vault-devnet.json"), receipt, { flag: "wx", mode: 0o600 })
  } finally {
    // A run that is still going ends at once, and systemd does not restart it.
    await sudo("systemctl", "kill", "--signal=SIGKILL", RELAYER_UNIT).catch(() => undefined)
    await sudo("systemctl", "stop", RELAYER_UNIT).catch(() => undefined)
    const errors = await serviceErrors()
    if (errors !== "") console.log("SPV_RELAYER_STDERR", JSON.stringify(errors))
    webhook.closeAllConnections()
    webhook.close()
    bitcoin.stop()
  }
}

flow("spv-vault-devnet", spvVault)
