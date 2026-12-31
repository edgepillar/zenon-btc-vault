// Makes a key file for one of the vault's programs, with a new random key, and says the address of its account, the one of
// index 0. The key file is in the Zenon wallet's encrypted format. Its password comes on standard input, so neither the
// shell's history nor the list of processes shows it, and a line's end after it does not count. An existing file stays as it
// is.
//
//   tsx vault-key.ts key.json < password
import { open, unlink } from "node:fs/promises"
import { text } from "node:stream/consumers"
import { KeyFile, KeyStore } from "znn-typescript-sdk"
import { ConfigError } from "./spv-client.js"
import { runProgram } from "./spv-owner.js"

export async function makeKey(path: string, typed: string): Promise<string> {
  const password = typed.replace(/\r?\n$/, "")
  if (password.length === 0) throw new ConfigError("The password on standard input is empty")
  const store = KeyStore.newRandom()
  const encrypted = await new KeyFile(password).encrypt(store)
  const file = await open(path, "wx", 0o600)
  try {
    await file.writeFile(`${JSON.stringify(encrypted)}\n`)
    // It is on the disk before anybody hears of the account, or a power cut could take the only key to what it holds.
    await file.sync()
  } catch (error) {
    // Half a file would keep the next try from making a whole one.
    await unlink(path)
    throw error
  } finally {
    await file.close()
  }
  return store.getKeyPair(0).address.toString()
}

runProgram(import.meta.url, "VAULT_KEY", async (path) => {
  if (path === "") throw new ConfigError("Name the key file to make")
  console.log("VAULT_KEY", JSON.stringify({ address: await makeKey(path, await text(process.stdin)) }))
})
