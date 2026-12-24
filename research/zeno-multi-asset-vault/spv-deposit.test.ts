// The deposit's configuration, without a devnet or Bitcoin Core.
import assert from "node:assert/strict"
import { test } from "node:test"
import { ConfigError } from "./spv-client.js"
import { parseConfig, type DepositConfig } from "./spv-deposit.js"

const CONFIG: DepositConfig = {
  zenon: { node: "http://127.0.0.1:35997", gateway: "http://127.0.0.1:35999", chainId: 69, domainId: 1 },
  vault: { contract: "cd".repeat(32), interface: "vault.interface.json", codeHash: "ef".repeat(32) },
  network: "devnet",
  key: { file: "owner.key.json", passwordFile: "owner.password", index: 0, address: `z1${"q".repeat(38)}` },
  repository: ".",
  bitcoin: { rpcPort: 18443, cookie: ".cookie" },
  deposit: {
    asset: "ZNN", amount: 1_250_000, recipient: "42".repeat(32), refundKey: "11".repeat(32), cooperativeKey: "22".repeat(32),
  },
  confirmations: 6,
  intervalMs: 60_000,
  plasmaLimit: "24610000",
}

test("accepts a complete configuration and refuses a broken one", () => {
  assert.deepEqual(parseConfig(JSON.stringify(CONFIG)), CONFIG)
  const parameters = { maxHeaders: 1_700, depth: 576, confirmations: 6, csvDelay: 1_008, admissionFee: "100000000" }
  const mainnet = {
    ...CONFIG, vault: { ...CONFIG.vault, parameters }, deposit: { ...CONFIG.deposit, txid: "ab".repeat(32) }, plasmaLimit: "95100000",
  }
  assert.deepEqual(parseConfig(JSON.stringify(mainnet)), mainnet)
  const { deposit, vault } = CONFIG
  const broken: [unknown, RegExp][] = [
    [null, /not an object/],
    [{ ...CONFIG, zenon: { ...CONFIG.zenon, node: "" } }, /node and gateway/],
    [{ ...CONFIG, vault: { ...vault, codeHash: undefined } }, /vault's module/],
    [{ ...CONFIG, network: "" }, /network/],
    [{ ...CONFIG, deposit: { ...deposit, asset: "BTC" } }, /ZNN or QSR/],
    [{ ...CONFIG, deposit: { ...deposit, amount: 329 } }, /at least 330 satoshis/],
    [{ ...CONFIG, deposit: { ...deposit, amount: "1250000" } }, /at least 330 satoshis/],
    [{ ...CONFIG, deposit: { ...deposit, recipient: "42" } }, /recipient/],
    [{ ...CONFIG, deposit: { ...deposit, cooperativeKey: deposit.refundKey } }, /another cooperative key/],
    [{ ...CONFIG, deposit: { ...deposit, txid: "" } }, /txid/],
    [{ ...CONFIG, confirmations: 1 }, /2 confirmations/],
    [{ ...CONFIG, plasmaLimit: "24609999" }, /at least 24610000/],
    [{ ...mainnet, confirmations: 5 }, /6 confirmations/],
    [{ ...mainnet, vault: { ...mainnet.vault, parameters: { ...parameters, csvDelay: 65_536 } } }, /CSV delay/],
    [{ ...mainnet, vault: { ...mainnet.vault, parameters: { ...parameters, admissionFee: "1.0" } } }, /admission fee/],
    [{ ...mainnet, vault: { ...mainnet.vault, parameters: { ...parameters, confirmations: 577 } } }, /confirmations within depth/],
  ]
  for (const [config, expected] of broken) {
    assert.throws(() => parseConfig(JSON.stringify(config)), (error: unknown) =>
      error instanceof ConfigError && expected.test(error.message))
  }
})
