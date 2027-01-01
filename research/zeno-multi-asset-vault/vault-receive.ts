// Takes the ZNN and QSR that others have sent to the account of one of the vault's programs, as a process of its own. On
// Zenon a payment counts only once the account has received it with a block of its own. The configuration is that of any
// program with a key, and only the node and the key in it matter here.
//
// Such a block costs plasma, and anybody can send an account many tiny payments or tokens of their own. So the program
// leaves those alone and says how many there are.
//
//   tsx vault-receive.ts deposit.json
import { readFile } from "node:fs/promises"
import { AccountBlockTemplate, QSR_ZTS, Zenon, ZNN_ZTS, type Address, type Hash } from "znn-typescript-sdk"
import { accountNode, AccountPublisher } from "./spv-account.js"
import {
  checkKey, ConfigError, frontier, isInteger, isText, loadKey, settle, waiting, type KeyConfig, type ZenonConfig,
} from "./spv-client.js"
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
// The node lists 50 payments on a page, and looks at 10,000 at most.
const PAGES = 200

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

// The name of the payment's token, if the payment is worth a block.
export function worth({ amount, tokenStandard }: Pick<Payment, "amount" | "tokenStandard">): string | undefined {
  return BigInt(amount.toString()) >= LEAST ? NAMES.get(tokenStandard.toString()) : undefined
}

// Takes every payment that is worth a block, and says each and what the account holds then. An earlier run can have left a
// block behind that is still on its way. The node lists that one's payment until a Momentum holds the block, and it takes no
// second block for the same payment.
export async function receiveAll(
  ledger: Pick<Zenon["ledger"], "getUnreceivedBlocksByAddress" | "getAccountInfoByAddress">, address: Address,
  publisher: Pick<AccountPublisher, "finish" | "publish">, say: (line: string, what: object) => void,
): Promise<void> {
  await publisher.finish()
  let left = 0
  for (const payment of await waiting(async (index) => await ledger.getUnreceivedBlocksByAddress(address, index), PAGES)) {
    const token = worth(payment)
    if (token === undefined) {
      left += 1
      continue
    }
    const received = await publisher.publish(AccountBlockTemplate.receive(payment.hash))
    say("RECEIVED", {
      token, amount: payment.amount.toString(), from: payment.address.toString(), sendHash: payment.hash.toString(),
      receiveHash: received.toString(),
    })
  }
  const info = await ledger.getAccountInfoByAddress(address)
  const held = [...NAMES].map(([standard, name]) => [name, (info?.balanceInfoMap[standard]?.balance ?? 0n).toString()])
  say("HOLDS", { address: address.toString(), ...Object.fromEntries(held), left })
}

async function main(configPath: string): Promise<void> {
  const { zenon: { node, chainId }, key: named } = parseReceiveConfig(await readFile(configPath, "utf8"))
  const key = await loadKey(named)
  Zenon.setChainID(chainId)
  Zenon.setNetworkID(chainId)
  const zenon = Zenon.getInstance()
  await zenon.initialize(node)
  // A node that lags does not know every payment yet.
  await frontier(zenon)
  const publisher = new AccountPublisher(accountNode(zenon, key), key, settle)
  await receiveAll(zenon.ledger, key.address, publisher, (line, what) => console.log(`VAULT_${line}`, JSON.stringify(what)))
}

runProgram(import.meta.url, "VAULT_RECEIVE", main)
