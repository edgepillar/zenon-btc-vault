// Deploys the vault that holds a Bitcoin light client, and buys storage quota for it, as a process of its own.
//
// Without a `contract` in its configuration it deploys the module so that nobody can ever change it, says the contract's ID,
// and buys the storage. With one it deploys nothing and only buys what the contract's quota lacks of `storage` bytes, so it
// can run again at any time, and anybody can top a vault up with it. The module has to have the hash that the
// configuration names, the one that the parties have agreed on.
//
// Before anything goes out it says what it costs, and it stops there if the account holds less. With --costs it says so and
// ends. The module goes to Settlement in chunks of up to 15 KiB. A program that was stopped between two of them goes on
// with the rest when it is started again.
//
//   tsx light-deploy.ts [--costs] deploy.json
import { readFile } from "node:fs/promises"
import { chainId, contractId, parseInterface, prepareDeploy, sha3, WASM_DEPLOYER } from "zeno-client"
import { EMPTY_ADDRESS, Hash, settlement, ZNN_ZTS } from "znn-typescript-sdk"
import { HEAD_KEY, checkModule } from "./light-owner.js"
import {
  checkCommon, ConfigError, isInteger, isText, loadKey, retried, VaultClient, type KeyConfig, type ZenonConfig,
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

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")
const shown = (value: object) => JSON.stringify(value, (_, each: unknown) => typeof each === "bigint" ? each.toString() : each)

async function main(configPath: string, only: boolean): Promise<void> {
  const config = parseDeployConfig(await readFile(configPath, "utf8"))
  const { zenon, vault, network, storage } = config
  const wasm = await readFile(vault.module)
  if (hex(sha3(wasm)) !== vault.codeHash) throw new ConfigError(`${vault.module} has the hash ${hex(sha3(wasm))}, not the agreed one`)
  const iface = parseInterface(JSON.parse(await readFile(vault.interface, "utf8")))
  const key = await loadKey(config.key)
  const connect = async (contract: string) =>
    await VaultClient.connect({ zenon, contract, iface, key, plasmaLimit: BigInt(config.plasmaLimit) })

  // The bytes of the quota that somebody has bought already.
  const quota = async (client: VaultClient) => {
    const found = await retried(async () => await (await client.snapshot("latest", `0x${HEAD_KEY}`)).quota())
    if (found === undefined) throw new ConfigError("The domain keeps no storage quotas")
    return found.purchased
  }
  let client = await connect(vault.contract ?? WASM_DEPLOYER.toString())
  if (await client.chain() !== chainId(network).toString()) throw new ConfigError(`The gateway's domain is not on the network ${network}`)
  const { interfaceEncodings } = (await client.source("latest")).contracts
  const forGood = { upgradePolicy: settlement.UpgradePolicy.IMMUTABLE, owner: EMPTY_ADDRESS }
  const payload = prepareDeploy(wasm, forGood, iface, { interfaceEncodings })
  const prices = await client.zenon.embedded.settlement.getPeripheryConfig()
  if (prices === null) throw new Error("Settlement names no prices")
  if (vault.contract !== undefined) await checkModule(client, network, vault.contract, vault.codeHash)
  const lacks = Math.max(storage - (vault.contract === undefined ? 0 : await quota(client)), 0)
  const { fee } = settlement.planChunkedInput(payload, { znnPerByteOfPayload: prices.znnPerByteOfPayload }, 0)
  const costs: Costs = {
    deploy: vault.contract === undefined ? fee : 0n,
    storage: BigInt(lacks) * prices.znnPerByteOfState,
    held: await client.balance(ZNN_ZTS),
  }
  console.log("LIGHT_DEPLOY_COSTS", shown({ caller: key.address.toString(), payloadBytes: payload.length, storageBytes: lacks, ...costs }))
  if (only) return client.close()
  const reason = poor(costs)
  if (reason !== undefined) throw new Error(reason)

  let contract = vault.contract
  if (contract === undefined) {
    const { receipt, globalInputIndex } = await client.receipt(await client.deliver(payload))
    if (receipt.status !== "SUCCESS") throw new Error(`The deployment ended with ${receipt.status}`)
    contract = receipt.contractId
    // The ID follows from the account and the place of its input, so nobody else can have made another contract of it.
    const expected = contractId(key.address, globalInputIndex, chainId(network)).toString()
    if (contract !== expected) throw new Error(`The receipt names the contract ${contract}, not ${expected}`)
    console.log("LIGHT_DEPLOY_CONTRACT", JSON.stringify({ contract, codeHash: vault.codeHash, gasUsed: Number(receipt.gasUsed) }))
    client.close()
    client = await connect(contract)
    await retried(async () => await checkModule(client, network, contract ?? "", vault.codeHash))
  }
  if (lacks > 0) {
    const { settlement: api } = client.zenon.embedded
    const bought = await client.publish(api.buyStorage(zenon.domainId, Hash.parse(contract), BigInt(lacks), costs.storage))
    const { receipt } = await client.receipt(await client.accepted(bought))
    if (receipt.status !== "SUCCESS") throw new Error(`The purchase of storage ended with ${receipt.status}`)
  }
  console.log("LIGHT_DEPLOY_STORAGE", JSON.stringify({ contract, purchased: await quota(client) }))
  client.close()
}

const only = process.argv[2] === "--costs"
if (only) process.argv.splice(2, 1)
runProgram(import.meta.url, "LIGHT_DEPLOY", async (path) => await main(path, only))
