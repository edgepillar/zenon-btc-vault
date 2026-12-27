import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { test } from "node:test"
import { Hash, QSR_ZTS, ZNN_ZTS } from "znn-typescript-sdk"
import { ConfigError, waiting } from "./spv-client.js"
import { parseReceiveConfig, worth, type Payment } from "./vault-receive.js"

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

test("reads every page of what waits, as the node counts it", async () => {
  // The node looks at 500 payments and further only as far as a page needs. It says `more` when it has stopped looking.
  const asked: number[] = []
  const node = (all: number) => async (index: number) => {
    asked.push(index)
    const [start, looks] = [50 * index, Math.max(500, 50 * (index + 1))]
    const count = Math.min(all, looks)
    return { list: Array.from({ length: Math.max(0, Math.min(50, count - start)) }, (_, at) => start + at), count, more: all >= looks }
  }
  for (const [all, pages] of [[0, 1], [1, 1], [50, 1], [51, 2], [120, 3], [500, 11], [501, 11], [730, 15]] as const) {
    asked.length = 0
    assert.deepEqual([await waiting(node(all), 200), asked.length], [Array.from({ length: all }, (_, at) => at), pages], `${all} payments`)
  }
  assert.equal((await waiting(node(730), 10)).length, 500)
})
