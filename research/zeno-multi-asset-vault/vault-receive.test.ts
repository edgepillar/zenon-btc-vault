import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { test } from "node:test"
import { Hash, QSR_ZTS, ZNN_ZTS } from "znn-typescript-sdk"
import { ConfigError, waiting } from "./spv-client.js"
import { parseReceiveConfig, receiveAll, worth, type Payment } from "./vault-receive.js"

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

test("receives what is worth a block, once each, and says what it has left and what the account holds", async () => {
  const from = (id: string, tokenStandard: Payment["tokenStandard"], amount: bigint) =>
    ({ ...payment(tokenStandard, amount), hash: Hash.parse(id.repeat(32)) })
  // `behind` is the payment whose block an earlier run has left on its way.
  const run = async (list: Payment[], known: boolean, behind?: Payment) => {
    const [received, lines]: [string[], [string, object][]] = [[], []]
    const ledger = {
      getUnreceivedBlocksByAddress: async () => ({ list, count: list.length, more: false }),
      getAccountInfoByAddress: async () => known ? { balanceInfoMap: { [ZNN_ZTS.toString()]: { balance: 7n } } } : null,
    } as unknown as Parameters<typeof receiveAll>[0]
    const finish = async () => { list = list.filter((each) => each !== behind) }
    await receiveAll(ledger, "z1me" as unknown as Parameters<typeof receiveAll>[1], { finish, publish: async (block) => {
      if (block.fromBlockHash.toString() === behind?.hash.toString()) throw new Error("account-block from-block already received")
      received.push(block.fromBlockHash.toString().slice(0, 2))
      return Hash.parse("ee".repeat(32))
    } }, (line, what) => lines.push([line, what]))
    return [received, lines]
  }
  const [znn, qsr] = [from("0a", ZNN_ZTS, 1_000_000n), from("0b", QSR_ZTS, 5_000_000n)]
  const said = (token: string, amount: string, id: string) => ["RECEIVED", {
    token, amount, from: "z1from", sendHash: id.repeat(32), receiveHash: "ee".repeat(32),
  }]
  assert.deepEqual(await run([from("0c", ZNN_ZTS, 5n), znn, from("0d", "zts1other", 5_000_000n), qsr], true), [["0a", "0b"], [
    said("ZNN", "1000000", "0a"), said("QSR", "5000000", "0b"), ["HOLDS", { address: "z1me", ZNN: "7", QSR: "0", left: 2 }],
  ]])
  assert.deepEqual((await run([znn, qsr], true, znn))[0], ["0b"])
  // An account that has never had a block is none that the node knows.
  assert.deepEqual(await run([], false), [[], [["HOLDS", { address: "z1me", ZNN: "0", QSR: "0", left: 0 }]]])
})

test("reads every page of what waits, as the node counts it", async () => {
  // The node looks at 500 payments and further only as far as a page needs. It says `more` when it has stopped looking.
  const asked: number[] = []
  const payments = (length: number, start = 0) => Array.from({ length }, (_, at) => ({ hash: String(start + at) }))
  const node = (all: number) => async (index: number) => {
    asked.push(index)
    const [start, looks] = [50 * index, Math.max(500, 50 * (index + 1))]
    const count = Math.min(all, looks)
    return { list: payments(Math.max(0, Math.min(50, count - start)), start), count, more: all >= looks }
  }
  for (const [all, pages] of [[0, 1], [1, 1], [50, 1], [51, 2], [120, 3], [500, 11], [501, 11], [730, 15]] as const) {
    asked.length = 0
    assert.deepEqual([await waiting(node(all), 200), asked.length], [payments(all), pages], `${all} payments`)
  }
  assert.equal((await waiting(node(730), 10)).length, 500)
})

test("lists a payment once, also if another one moves it to the next page", async () => {
  const all = Array.from({ length: 120 }, (_, at) => ({ hash: String(at) }))
  const found = await waiting(async (index) => {
    if (index > 0) all.unshift({ hash: `new ${index}` })
    return { list: all.slice(50 * index, 50 * index + 50), count: all.length, more: false }
  }, 200)
  assert.deepEqual(found.map(({ hash }) => hash), Array.from({ length: 120 }, (_, at) => String(at)))
})
