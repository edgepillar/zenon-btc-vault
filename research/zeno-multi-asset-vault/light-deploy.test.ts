import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { test } from "node:test"
import { Hash } from "znn-typescript-sdk"
import { deploy, parseDeployConfig, poor, type DeployIO, type LightDeployConfig } from "./light-deploy.js"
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

// A domain where one account deploys and buys, and a program that is stopped after so many of its sends.
function domain(held = 1_000n) {
  const sent: string[] = []
  const world = { sent, held, failing: 0, purchased: 0, stopAfter: Infinity }
  const send = (what: string) => {
    sent.push(what)
    if (sent.length >= world.stopAfter) throw new Error("stopped")
  }
  const io: DeployIO = {
    earlier: async () => sent.includes("deploy") ? Hash.parse("01".repeat(32)) : undefined,
    deliver: async () => {
      send("deploy")
      return Hash.parse("01".repeat(32))
    },
    deployed: async () => sent.filter((what) => what === "deploy").length > world.failing ? "contract" : undefined,
    quota: async () => world.purchased,
    costs: async (deploys, bytes) => ({ deploy: deploys ? 100n : 0n, storage: BigInt(bytes), held: world.held }),
    buy: async (contract, bytes, price) => {
      assert.deepEqual([contract, price], ["contract", BigInt(bytes)])
      world.purchased += bytes
      send(`buy ${bytes}`)
    },
  }
  return { world, run: async (storage: number, contract?: string, only?: boolean) => await deploy(io, storage, contract, only) }
}

test("deploys once and buys what is missing, wherever an earlier run was stopped", async () => {
  for (const stopAfter of [1, 2, Infinity]) {
    const { world, run } = domain()
    world.stopAfter = stopAfter
    if (stopAfter === Infinity) assert.equal(await run(50), "contract")
    else await assert.rejects(run(50), /stopped/)
    world.stopAfter = Infinity
    assert.equal(await run(50), "contract")
    assert.deepEqual(world.sent, ["deploy", "buy 50"])
    // Somebody who knows the contract adds to it.
    assert.equal(await run(80, "contract"), "contract")
    assert.deepEqual(world.sent, ["deploy", "buy 50", "buy 30"])
  }
})

test("deploys again after a deployment that failed, and only then", async () => {
  const { world, run } = domain()
  world.failing = 1
  await assert.rejects(run(50), /not deployed/)
  assert.equal(await run(50), "contract")
  assert.deepEqual(world.sent, ["deploy", "deploy", "buy 50"])
})

test("sends nothing if it is only asked for the costs or the account holds too little", async () => {
  const { world, run } = domain(149n)
  assert.equal(await run(50, undefined, true), undefined)
  await assert.rejects(run(50), /holds 149 of the 150 units of ZNN/)
  assert.deepEqual(world.sent, [])
})
