import assert from "node:assert/strict"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { checkRules, readRules, type ModuleRules } from "./light-rules.js"
import { ConfigError } from "./spv-client.js"

const HASH = "01".repeat(32)
const RULES: ModuleRules = {
  codeHash: HASH, client: { depth: 576, delay: 2_160, patience: 360, steps: 4, kept: 8 },
  funding: { depth: 144, delay: 2_160 }, refund: { depth: 144, delay: 2_160 }, csvDelay: 1_008, room: 2_500,
  fees: { ZNN: 100_000_000, QSR: 1_000_000_000 },
}

test("the rules are those of one module, and whole", async () => {
  const directory = await mkdtemp(join(tmpdir(), "light-rules-"))
  const path = join(directory, "module.rules.json")
  const read = async (text: string, codeHash?: string) => {
    await writeFile(path, text)
    return await readRules(path, codeHash)
  }
  try {
    assert.deepEqual(await read(JSON.stringify(RULES)), RULES)
    assert.deepEqual(await read(JSON.stringify(RULES), HASH), RULES)
    await assert.rejects(read(JSON.stringify(RULES), "02".repeat(32)), new ConfigError(
      `${path} holds the rules of another module, ${HASH}`))
    for (const change of [
      { codeHash: "01" }, { codeHash: undefined }, { client: { ...RULES.client, patience: undefined } }, { client: undefined },
      { funding: { depth: 144 } }, { refund: null }, { csvDelay: "1008" }, { room: -1 }, { fees: { ZNN: 1 } },
    ]) {
      await assert.rejects(read(JSON.stringify({ ...RULES, ...change })), ConfigError, JSON.stringify(change))
    }
    for (const text of ["null", "[]", "{", ""]) await assert.rejects(read(text), ConfigError, text)
    await assert.rejects(readRules(join(directory, "missing.json")), ConfigError)
  } finally {
    await rm(directory, { recursive: true })
  }
})

test("the contract has the module of the rules", async () => {
  const holding = (codeHash: string | null) => ({ module: async () => ({ codeHash, immutable: true }) })
  await checkRules(holding(HASH), "ab", RULES)
  for (const other of ["02".repeat(32), null]) {
    await assert.rejects(checkRules(holding(other), "ab", RULES), new ConfigError(
      `The contract ab has the module ${other}, and the rules are those of ${HASH}`))
  }
})
