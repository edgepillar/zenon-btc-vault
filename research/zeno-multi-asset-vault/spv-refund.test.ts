// The refund's configuration, without a devnet or Bitcoin Core.
import assert from "node:assert/strict"
import { test } from "node:test"
import { ConfigError } from "./spv-client.js"
import { parseConfig, type RefundConfig } from "./spv-refund.js"

const TXID = "ab".repeat(32)
const CONFIG: RefundConfig = {
  zenon: { node: "http://127.0.0.1:35997", gateway: "http://127.0.0.1:35999", chainId: 69, domainId: 1 },
  vault: { contract: "cd".repeat(32), interface: "vault.interface.json" },
  key: { file: "owner.key.json", passwordFile: "owner.password", index: 0, address: `z1${"q".repeat(38)}` },
  repository: ".",
  bitcoin: { rpcPort: 18443, cookie: ".cookie" },
  deposit: { txid: TXID, vout: 0 },
  refunds: [TXID],
  intervalMs: 60_000,
  plasmaLimit: "24610000",
}

test("accepts a complete configuration and refuses a broken one", () => {
  assert.deepEqual(parseConfig(JSON.stringify(CONFIG)), CONFIG)
  const parameters = { maxHeaders: 1_700, depth: 576, confirmations: 7, deliveryDelay: 360, claimLife: 720, moveDelay: 60 }
  const mainnet = { ...CONFIG, vault: { ...CONFIG.vault, parameters }, plasmaLimit: "95100000" }
  assert.deepEqual(parseConfig(JSON.stringify(mainnet)), mainnet)
  const broken: [unknown, RegExp][] = [
    [null, /not an object/],
    [{ ...CONFIG, zenon: { ...CONFIG.zenon, gateway: "" } }, /node and gateway/],
    [{ ...CONFIG, key: { ...CONFIG.key, passwordFile: undefined } }, /password file or a password credential/],
    [{ ...CONFIG, bitcoin: { rpcPort: 0, cookie: "x" } }, /Bitcoin node/],
    [{ ...CONFIG, deposit: { txid: "ab", vout: 0 } }, /Bitcoin output/],
    [{ ...CONFIG, refunds: [] }, /refunds/],
    [{ ...CONFIG, intervalMs: 0 }, /interval/],
    [{ ...CONFIG, plasmaLimit: "24609999" }, /at least 24610000/],
    [{ ...mainnet, plasmaLimit: "95099999" }, /at least 95100000/],
    [{ ...mainnet, vault: { ...mainnet.vault, parameters: { ...parameters, claimLife: 360 } } }, /deliveryDelay below claimLife/],
    [{ ...mainnet, vault: { ...mainnet.vault, parameters: { ...parameters, confirmations: 577 } } }, /confirmations within depth/],
  ]
  for (const [config, expected] of broken) {
    assert.throws(() => parseConfig(JSON.stringify(config)), (error: unknown) =>
      error instanceof ConfigError && expected.test(error.message))
  }
})
