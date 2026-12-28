// The rules of a module of the vault that holds a Bitcoin light client, as the relayer and the programs of a deposit have to
// know them. contract-light-client/check.sh writes them into a file beside the module, with the module's hash, so nobody
// copies them by hand.
import { readFile } from "node:fs/promises"
import { ConfigError, isInteger, message, type VaultClient } from "./spv-client.js"

// How deep a block has to be in the client's best chain, and for how many Momentums of its clock.
export interface Settled {
  depth: number
  delay: number
}

export interface ModuleRules {
  codeHash: string
  // The client's root, after how many Momentums without an input its clock stands, how many steps the root takes at once, and
  // how many of the blocks that it has passed share a kept hash.
  client: Settled & { patience: number; steps: number; kept: number }
  // A payment before a deposit, and a refund of it.
  funding: Settled
  refund: Settled
  // How many blocks after the payment its depositor alone can take the bitcoin back.
  csvDelay: number
  // For how many blocks to come the vault has to have room before it takes a deposit.
  room: number
  // What a deposit pays, in the asset's smallest unit.
  fees: { ZNN: number; QSR: number }
}

// Reads them. With `codeHash` they have to be those of that module.
export async function readRules(path: string, codeHash?: string): Promise<ModuleRules> {
  let rules: ModuleRules | null
  try {
    rules = JSON.parse(await readFile(path, "utf8")) as ModuleRules | null
  } catch (error) {
    throw new ConfigError(`The rules in ${path} cannot be read: ${message(error)}`)
  }
  const numbers = [
    rules?.client?.depth, rules?.client?.delay, rules?.client?.patience, rules?.client?.steps, rules?.client?.kept,
    rules?.funding?.depth, rules?.funding?.delay, rules?.refund?.depth, rules?.refund?.delay, rules?.csvDelay, rules?.room,
    rules?.fees?.ZNN, rules?.fees?.QSR,
  ]
  if (rules === null || !/^[0-9a-f]{64}$/.test(rules.codeHash) || !numbers.every((number) => isInteger(number, 0))) {
    throw new ConfigError(`${path} does not hold the rules of a module`)
  }
  if (codeHash !== undefined && rules.codeHash !== codeHash) {
    throw new ConfigError(`${path} holds the rules of another module, ${rules.codeHash}`)
  }
  return rules
}

// The contract has to have the module whose rules a program goes by.
export async function checkRules(client: Pick<VaultClient, "module">, contract: string, rules: ModuleRules): Promise<void> {
  const { codeHash } = await client.module()
  if (codeHash !== rules.codeHash) {
    throw new ConfigError(`The contract ${contract} has the module ${codeHash}, and the rules are those of ${rules.codeHash}`)
  }
}
