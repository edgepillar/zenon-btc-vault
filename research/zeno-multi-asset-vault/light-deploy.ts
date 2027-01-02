// Deploys the vault that holds a Bitcoin light client, and buys storage quota for it, as a process of its own.
//
// Without a `contract` in its configuration it deploys the module so that nobody can ever change it, says the contract's ID,
// and buys the storage. With one it deploys nothing and only buys what the contract's quota lacks of `storage` bytes, so it
// can run again at any time, and anybody can top a vault up with it. The module has to have the hash that the
// configuration names, the one that the parties have agreed on.
//
// Before anything goes out it says what it costs, and it stops there if the account holds less. With --costs it says so and
// ends. The module goes to Settlement in chunks of up to 15 KiB.
//
// A domain can take long for a batch, and its executor can be down. So the program waits for the batch with its deployment
// and for that with its purchase for as long as it takes. It can be stopped at any time. Started again it goes on with the
// chunks that are missing, finds a deployment of the same module that its account has made before, and reads the quota only
// from a state that holds the account's last call. So it neither deploys nor buys twice.
//
//   tsx light-deploy.ts [--costs] deploy.json
import { readFile } from "node:fs/promises"
import { chainId, contractId, parseInterface, prepareDeploy, sha3, WASM_DEPLOYER } from "zeno-client"
import { EMPTY_ADDRESS, Hash, settlement, ZNN_ZTS, type Address } from "znn-typescript-sdk"
import { checkModule, checkNetwork, HEAD_KEY, OwnCalls } from "./light-owner.js"
import {
  checkCommon, ConfigError, isInteger, isText, loadKey, message, retried, STAYS, TimedOut, VaultClient, type KeyConfig, type ZenonConfig,
} from "./spv-client.js"
import { isHash, runProgram } from "./spv-owner.js"

export interface LightDeployConfig {
  zenon: ZenonConfig
  vault: {
    // The module and its interface, as contract-light-client/check.sh leaves them, and the module's hash.
    module: string
    interface: string
    codeHash: string
    // The contract, once there is one.
    contract?: string
  }
  // The name of the domain's network, from which its chain ID follows.
  network: string
  key: KeyConfig
  // The input gas budget of the deployment, as Settlement's calls take it.
  plasmaLimit: string
  // The storage quota that the contract has to have, in bytes.
  storage: number
}

function fail(message: string): never {
  throw new ConfigError(`The deployment's configuration ${message}`)
}

export function parseDeployConfig(text: string): LightDeployConfig {
  const config = JSON.parse(text) as LightDeployConfig
  if (typeof config !== "object" || config === null || typeof config.vault !== "object" || config.vault === null) {
    fail("needs the module, its interface and its hash")
  }
  const { vault, network, plasmaLimit, storage } = config
  if (vault.contract !== undefined && !isHash(vault.contract)) fail("needs the contract's ID in hex, or none before there is one")
  // The other parts are those of every program that calls the vault. This one decides nothing with a Bitcoin node.
  checkCommon({ ...config, vault: { ...vault, contract: vault.contract ?? "00".repeat(32) }, repository: "none" }, fail)
  if (!isText(vault.module) || !isHash(vault.codeHash)) fail("needs the module's file and the hash that the parties have agreed on")
  if (!isText(network)) fail("needs the name of the domain's network")
  if (!/^[1-9][0-9]*$/.test(plasmaLimit)) fail("needs a plasma limit")
  if (!isInteger(storage, 1)) fail("needs the storage quota in bytes")
  return config
}

export interface Costs {
  // What Settlement takes for the module's bytes and for the storage, and what the account holds, in ZNN's smallest unit.
  deploy: bigint
  storage: bigint
  held: bigint
}

// Why the account cannot pay, if it cannot.
export function poor({ deploy, storage, held }: Costs): string | undefined {
  return held >= deploy + storage ? undefined
    : `The account holds ${held} of the ${deploy + storage} units of ZNN that this takes. What it has not received yet does not count`
}

// What the program asks and does. A send is named by its hash.
export interface DeployIO {
  // The send of an earlier run with which the account deployed the same module.
  earlier(): Promise<Hash | undefined>
  deliver(): Promise<Hash>
  // The contract of a deployment, once Settlement holds a batch with it, or undefined if the deployment failed.
  deployed(sent: Hash): Promise<string | undefined>
  // The bytes of the contract's quota, in a state that holds every call that the account has made.
  quota(contract: string): Promise<number>
  // What the module costs, unless it is deployed already, and so many bytes of quota.
  costs(deploys: boolean, bytes: number): Promise<Costs>
  buy(contract: string, bytes: number): Promise<void>
}

// Deploys the module unless there is a contract, and buys what its quota lacks of `storage` bytes. With `only` it says what
// that costs and does nothing.
export async function deploy(io: DeployIO, storage: number, named?: string, only = false): Promise<string | undefined> {
  const before = named === undefined ? await io.earlier() : undefined
  let contract = before === undefined ? named : await io.deployed(before)
  const lacks = async (of: string) => Math.max(storage - await io.quota(of), 0)
  let bytes = contract === undefined ? storage : await lacks(contract)
  const costs = await io.costs(contract === undefined, bytes)
  if (only) return contract
  const reason = poor(costs)
  if (reason !== undefined) throw new Error(reason)
  if (contract === undefined) {
    contract = await io.deployed(await io.deliver())
    if (contract === undefined) throw new Error("The module is not deployed")
    // A second run of this program may have found the contract and bought for it.
    bytes = await lacks(contract)
  }
  if (bytes > 0) await io.buy(contract, bytes)
  return contract
}

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")

// The module's bytes, which have to be those that the parties have agreed on.
export async function readModule(path: string, codeHash: string): Promise<Uint8Array> {
  const wasm = await readFile(path)
  const found = hex(sha3(wasm))
  if (found !== codeHash) throw new ConfigError(`${path} has the hash ${found}, not the agreed one`)
  return wasm
}

const shown = (value: object) => JSON.stringify(value, (_, each: unknown) => typeof each === "bigint" ? each.toString() : each)
const say = (what: string, value: object) => console.log(`LIGHT_DEPLOY_${what}`, shown(value))
const WAIT_MS = 10_000

// What a deployment hands over, and what Settlement asks for it.
export interface Order {
  domainId: number
  network: string
  address: Address
  payload: Uint8Array
  codeHash: string
  prices: { znnPerByteOfPayload: bigint; znnPerByteOfState: bigint }
}

// What the program does with its clients. `connect` opens one for a contract that is there only later. `say` takes its lines.
export function deploying(
  first: VaultClient, connect: (contract: string) => Promise<VaultClient>, order: Order, say: (what: string, value: object) => void,
): DeployIO & { close(): void } {
  let client = first
  const { domainId, network, address, payload, codeHash, prices } = order
  // Says each reason to wait once.
  let told = ""
  const waits = (reason: string) => {
    if (reason !== told) say("WAITS", { reason })
    told = reason
  }
  const own = new OwnCalls({ newest: () => client.newest(), received: async () => (await client.domain()).received })
  // The receipt of a call that is out, however long its batch takes. A longer chain can still change the place of a new call among
  // the domain's inputs, from which a contract's ID follows, and Settlement can refuse there what it has accepted here.
  const landed = async (what: string, hash: Hash) => {
    say("SENT", { what, sendHash: hash.toString() })
    await client.accepted(hash, STAYS)
    for (;;) {
      try {
        const result = await client.receipt(hash)
        const { receipt: { status } } = result
        if (status !== "SUCCESS") say("FAILED", { what, status, gasUsed: Number(result.receipt.gasUsed) })
        return status === "SUCCESS" ? result : undefined
      } catch (error) {
        if (!(error instanceof TimedOut)) throw error
        waits(await client.momentum().then(() => message(error), message))
      }
    }
  }
  return {
    earlier: async () => await client.handedOver(payload),
    deliver: async () => await client.deliver(payload),
    deployed: async (sent) => {
      const result = await landed("deployment", sent)
      if (result === undefined) return undefined
      const { receipt: { contractId: made, gasUsed }, globalInputIndex } = result
      // The ID follows from the account and the place of its input, so nobody else can have made another contract of it.
      const expected = contractId(address, globalInputIndex, chainId(network)).toString()
      if (made !== expected) throw new Error(`The receipt names the contract ${made}, not ${expected}`)
      say("CONTRACT", { contract: made, codeHash, gasUsed: Number(gasUsed) })
      client.close()
      client = await connect(made)
      await retried(async () => await checkModule(client, network, made, codeHash))
      return made
    },
    quota: async () => {
      for (;;) {
        const state = await retried(async () => await client.snapshot("latest", `0x${HEAD_KEY}`))
        const lacking = await own.lacking(async () => await retried(async () => await state.inputs()))
        if (lacking === undefined) {
          const found = await retried(async () => await state.quota())
          if (found === undefined) throw new ConfigError("The domain keeps no storage quotas")
          return found.purchased
        }
        waits(lacking)
        await new Promise((resolve) => setTimeout(resolve, WAIT_MS))
      }
    },
    costs: async (deploys, bytes) => {
      const costs: Costs = {
        deploy: deploys ? settlement.planChunkedInput(payload, { znnPerByteOfPayload: prices.znnPerByteOfPayload }, 0).fee : 0n,
        storage: BigInt(bytes) * prices.znnPerByteOfState,
        held: await client.balance(ZNN_ZTS),
      }
      say("COSTS", { caller: address.toString(), payloadBytes: payload.length, storageBytes: bytes, ...costs })
      return costs
    },
    buy: async (made, bytes) => {
      const price = BigInt(bytes) * prices.znnPerByteOfState
      const block = client.zenon.embedded.settlement.buyStorage(domainId, Hash.parse(made), BigInt(bytes), price)
      if (await landed("purchase", await client.publish(block)) === undefined) throw new Error("The storage is not bought")
    },
    close: () => client.close(),
  }
}

async function main(configPath: string, only: boolean): Promise<void> {
  const config = parseDeployConfig(await readFile(configPath, "utf8"))
  const { zenon, vault, network, storage } = config
  const wasm = await readModule(vault.module, vault.codeHash)
  const iface = parseInterface(JSON.parse(await readFile(vault.interface, "utf8")))
  const key = await loadKey(config.key)
  const connect = async (contract: string) =>
    await VaultClient.connect({ zenon, contract, iface, key, plasmaLimit: BigInt(config.plasmaLimit) })

  const client = await connect(vault.contract ?? WASM_DEPLOYER.toString())
  // A node that lags would show less ZNN than the account has, and no deployment of an earlier run.
  await client.momentum()
  await checkNetwork(client, network)
  const { interfaceEncodings } = (await client.source("latest")).contracts
  const forGood = { upgradePolicy: settlement.UpgradePolicy.IMMUTABLE, owner: EMPTY_ADDRESS }
  const payload = prepareDeploy(wasm, forGood, iface, { interfaceEncodings })
  const prices = await client.zenon.embedded.settlement.getPeripheryConfig()
  if (prices === null) throw new Error("Settlement names no prices")
  if (vault.contract !== undefined) await checkModule(client, network, vault.contract, vault.codeHash)
  const order = { domainId: zenon.domainId, network, address: key.address, payload, codeHash: vault.codeHash, prices }
  const io = deploying(client, connect, order, say)
  const contract = await deploy(io, storage, vault.contract, only)
  if (!only) say("STORAGE", { contract, purchased: await io.quota(contract ?? "") })
  io.close()
}

const only = process.argv[2] === "--costs"
if (only) process.argv.splice(2, 1)
runProgram(import.meta.url, "LIGHT_DEPLOY", async (path) => await main(path, only))
