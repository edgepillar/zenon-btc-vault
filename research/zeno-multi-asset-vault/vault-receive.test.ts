import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { test } from "node:test"
import { Hash, QSR_ZTS, ZNN_ZTS } from "znn-typescript-sdk"
import { ConfigError } from "./spv-client.js"
import { parseReceiveConfig, waiting, worth, type Payment } from "./vault-receive.js"

const payment = (tokenStandard: Payment["tokenStandard"], amount: bigint): Payment =>
  ({ hash: Hash.parse("ab".repeat(32)), address: "z1from", amount, tokenStandard })

test("takes the configuration of every program with a key that the light vault's page shows", async () => {
  // check-relayer.sh copies the page here.
  const page = await readFile(new URL("light-relayer.md", import.meta.url), "utf8")
  const shown = [...page.matchAll(/```json\n(.*?)```/gs)].map(([, json]) => json ?? "").filter((json) => json.includes('"zenon"'))
  const keyed = shown.filter((json) => json.includes('"key"'))
  assert.deepEqual([shown.length, keyed.length], [6, 4])
  for (const json of keyed) assert.equal(parseReceiveConfig(json).zenon.chainId, 1)
  for (const json of shown.filter((each) => !keyed.includes(each))) assert.throws(() => parseReceiveConfig(json), ConfigError)
  const config = parseReceiveConfig(keyed[0] ?? "")
  for (const change of [{ zenon: undefined }, { zenon: { node: "ws://node" } }, { zenon: { chainId: 1 } }]) {
    assert.throws(() => parseReceiveConfig(JSON.stringify({ ...config, ...change })), ConfigError, JSON.stringify(change))
  }
})

test("takes ZNN and QSR, and leaves dust and other tokens", () => {
  assert.equal(worth(payment(ZNN_ZTS, 1_000_000n)), "ZNN")
  assert.equal(worth(payment(QSR_ZTS, 5_000_000_000n)), "QSR")
  assert.equal(worth(payment(ZNN_ZTS, 999_999n)), undefined)
  assert.equal(worth(payment("zts1other", 5_000_000_000n)), undefined)
})

test("reads every page of what waits, and ten at most", async () => {
  const one = payment(ZNN_ZTS, 1n)
  const asked: number[] = []
  const pages = (last: number) => async (index: number) => {
    asked.push(index)
    return { list: Array.from({ length: index === last ? 1 : 50 }, () => one), more: index !== last }
  }
  assert.equal((await waiting(pages(2))).length, 101)
  assert.equal((await waiting(pages(99))).length, 500)
  assert.deepEqual(asked, [0, 1, 2, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
})
