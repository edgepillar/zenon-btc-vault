import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { test } from "node:test"
import { parseDeployConfig, poor, type LightDeployConfig } from "./light-deploy.js"
import { ConfigError } from "./spv-client.js"

test("takes the configuration that the contract's page shows, before and after there is a contract", async () => {
  // check-relayer.sh copies the page here.
  const page = await readFile(new URL("light-relayer.md", import.meta.url), "utf8")
  const [, shown] = /```json\n(.*?)```/s.exec(page) ?? []
  const config = parseDeployConfig(shown ?? "")
  assert.equal(config.vault.contract, undefined)
  const { vault } = config
  const deployed: LightDeployConfig = { ...config, vault: { ...vault, contract: "ab".repeat(32) } }
  assert.deepEqual(parseDeployConfig(JSON.stringify(deployed)), deployed)
  for (const change of [
    { vault: undefined }, { zenon: undefined }, { key: undefined }, { network: "" }, { plasmaLimit: "0" }, { storage: 0 }, { storage: 1.5 },
    ...[{ module: "" }, { interface: undefined }, { codeHash: "01" }, { contract: "ab" }].map((part) => ({ vault: { ...vault, ...part } })),
  ]) {
    assert.throws(() => parseDeployConfig(JSON.stringify({ ...config, ...change })), ConfigError, JSON.stringify(change))
  }
})

test("says what is missing before it pays anything", () => {
  assert.equal(poor({ deploy: 5n, storage: 7n, held: 12n }), undefined)
  assert.match(poor({ deploy: 5n, storage: 7n, held: 11n }) ?? "", /holds 11 of the 12 units of ZNN/)
})
