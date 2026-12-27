// Takes the ZNN and QSR that others have sent to the account of one of the vault's programs, as a process of its own. On
// Zenon a payment counts only once the account has received it with a block of its own. The configuration is that of any
// program with a key, and only the node and the key in it matter here.
//
// Such a block costs plasma, and anybody can send an account many tiny payments or tokens of their own. So the program
// leaves those alone and says how many there are.
//
//   tsx vault-receive.ts deposit.json
import { readFile } from "node:fs/promises"
import { AccountBlockTemplate, QSR_ZTS, Zenon, ZNN_ZTS, type Hash } from "znn-typescript-sdk"
import { accountNode, AccountPublisher } from "./spv-account.js"
import { checkKey, ConfigError, isInteger, isText, loadKey, settle, type KeyConfig, type ZenonConfig } from "./spv-client.js"
import { runProgram } from "./spv-owner.js"

export interface ReceiveConfig {
  zenon: Pick<ZenonConfig, "node" | "chainId">
  key: KeyConfig
}

// A payment as the node lists it.
export interface Payment {
  hash: Hash
  address: { toString(): string }
  amount: { toString(): string }
  tokenStandard: { toString(): string }
}

const NAMES = new Map([[ZNN_ZTS.toString(), "ZNN"], [QSR_ZTS.toString(), "QSR"]])
// A hundredth of a coin, in the smallest unit of either.
const LEAST = 1_000_000n
// The node lists 50 payments on a page.
const PAGES = 10

function fail(message: string): never {
  throw new ConfigError(`The configuration ${message}`)
}

export function parseReceiveConfig(text: string): ReceiveConfig {
  const config = JSON.parse(text) as ReceiveConfig
  if (typeof config !== "object" || config === null) fail("is not an object")
  if (!isText(config.zenon?.node) || !isInteger(config.zenon.chainId, 1)) fail("needs the Zenon node's URL and its chain ID")
  checkKey(config.key, fail)
  return config
}

// Every payment that waits, or the first 500 of them. The list gets shorter with each one that is taken, so it is read first.
export async function waiting<P extends Payment>(page: (index: number) => Promise<{ list: P[]; more?: boolean }>): Promise<P[]> {
  const found: P[] = []
  for (let index = 0; index < PAGES; index += 1) {
    const { list, more } = await page(index)
    found.push(...list)
    if (!more) break
  }
  return found
}

// The name of the payment's token, if the payment is worth a block.
export function worth({ amount, tokenStandard }: Payment): string | undefined {
  return BigInt(amount.toString()) >= LEAST ? NAMES.get(tokenStandard.toString()) : undefined
}

async function main(configPath: string): Promise<void> {
  const { zenon: { node, chainId }, key: named } = parseReceiveConfig(await readFile(configPath, "utf8"))
  const key = await loadKey(named)
  Zenon.setChainID(chainId)
  Zenon.setNetworkID(chainId)
  const zenon = Zenon.getInstance()
  await zenon.initialize(node)
  const publisher = new AccountPublisher(accountNode(zenon, key), key, settle)
  let left = 0
  for (const payment of await waiting(async (index) => await zenon.ledger.getUnreceivedBlocksByAddress(key.address, index))) {
    const token = worth(payment)
    if (token === undefined) {
      left += 1
      continue
    }
    const received = await publisher.publish(AccountBlockTemplate.receive(payment.hash))
    console.log("VAULT_RECEIVED", JSON.stringify({
      token, amount: payment.amount.toString(), from: payment.address.toString(), sendHash: payment.hash.toString(),
      receiveHash: received.toString(),
    }))
  }
  const info = await zenon.ledger.getAccountInfoByAddress(key.address)
  const held = [...NAMES].map(([standard, name]) => [name, (info?.balanceInfoMap[standard]?.balance ?? 0n).toString()])
  console.log("VAULT_HOLDS", JSON.stringify({ address: named.address, ...Object.fromEntries(held), left }))
}

runProgram(import.meta.url, "VAULT_RECEIVE", main)
