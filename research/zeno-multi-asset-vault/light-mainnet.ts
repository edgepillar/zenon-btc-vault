// Rehearses a deployment on Bitcoin's mainnet: the vault that holds a Bitcoin light client runs on the isolated devnet
// with mainnet's rules, and its client follows mainnet's own blocks while they come. The module has a root that lies some
// 590 blocks below the tip, as contract-light-client/check.sh pins it. The relayer and the look from outside have the
// configurations that the contract's page shows, but for their addresses and files.
//
// Nobody pays anything. A deposit needs bitcoin on mainnet, and light-signet.ts runs one on Signet. This shows that the
// module can be deployed, that a relayer brings its client from four days behind to the tip, and that it stays there with
// the documented settings, without an alert.
//
//   tsx light-mainnet.ts <module without its ending> <directory> <repository> <rpc port> <cookie> [<rpc port> <cookie>]
//
// The nodes are those of tests.header_node, which know headers alone.
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { join } from "node:path"
import { setTimeout as sleep } from "node:timers/promises"
import { waitFor } from "../src/devnet.js"
import { flow, type Ctx } from "./lib.js"
import { bitcoinRpc, openVault, saveReceipt, watchBlocks, type RunningRelayer } from "./light-flow.js"
import type { LightServiceConfig } from "./light-relayer-service.js"
import type { LightStatusConfig } from "./light-status.js"
import type { NodeConfig } from "./spv-client.js"

const [artifact, work, repo, ...places] = process.argv.slice(2)
const nodes: NodeConfig[] = []
for (let at = 0; at < places.length; at += 2) nodes.push({ rpcPort: Number(places[at]), cookie: places[at + 1] })

// The blocks above the root, the room for more, and what the page asks to keep in reserve.
const STORAGE = 1_048_576n
// The devnet settles about a batch a minute, and the way from four days behind takes some eighty inputs.
const CATCH_UP_MS = 200 * 60_000
// Then somebody outside looks at the vault every quarter of an hour, for an hour.
const LOOKS = 5
const LOOK_MS = 15 * 60_000

async function lightMainnet(ctx: Ctx) {
  const [node] = nodes
  assert.ok(node !== undefined, "Expected a node with mainnet's headers")
  // check-relayer.sh copies the page here.
  const page = await readFile(new URL("light-relayer.md", import.meta.url), "utf8")
  const shown = [...page.matchAll(/```json\n(.*?)```/gs)].map(([, json]) => JSON.parse(json ?? "") as object)
  const { vault: { rules }, intervalMs, lagAlert, margin, lost, storageAlert, budget: { gasPerDay } } = shown[0] as LightServiceConfig
  const { limits } = shown.at(-1) as LightStatusConfig
  assert.ok(rules !== undefined)
  const vault = await openVault(ctx, {
    artifact, work, repo, storage: STORAGE, rules: { relayer: rules },
    relayer: { intervalMs, lagAlert, margin, lost, storageAlert, gasPerDay, bitcoin: nodes },
    owner: { intervalMs, bitcoin: node },
  })
  const { peek, roomFor, startRelayer, status } = vault

  let running: RunningRelayer | undefined
  let watch: ReturnType<typeof watchBlocks> | undefined
  try {
    const start = Date.now()
    running = startRelayer()
    const began = await waitFor("the relayer to put the client into the contract", 30 * 60_000, peek)
    const behind = await bitcoinRpc<number>(node, "getblockcount") - began.root
    assert.ok(behind >= rules.depth, `The root lies ${behind} blocks deep only`)
    await waitFor("the client to be level with mainnet", CATCH_UP_MS, async () => {
      await sleep(10_000)
      const missing = await bitcoinRpc<number>(node, "getblockcount") - ((await peek())?.tip ?? 0)
      return missing <= rules.steps ? true : undefined
    })
    // A deposit would be taken from here on.
    await roomFor(rules.room)
    const caughtUp = { blocks: behind, minutes: Math.round((Date.now() - start) / 60_000), calls: vault.relayed.length }
    console.log("LIGHT_MAINNET_LEVEL", JSON.stringify(caughtUp))
    watch = watchBlocks("LIGHT_MAINNET_CLIENT", node, peek)
    for (let look = 1; look <= LOOKS; look += 1) {
      if (look > 1) await sleep(LOOK_MS)
      assert.deepEqual(await status(`status-${look}.json`, limits), { ended: 0, deposit: null, findings: [] })
    }
    const blocks = await watch.end()
    assert.deepEqual(await running.end("SIGTERM"), [0, null])
    running = undefined
    const alerts = (await vault.alerts()).map(({ state, key }) => `${state} ${key}`)
    await saveReceipt(join(work, "light-vault-mainnet.json"), "LIGHT_VAULT_MAINNET", {
      schema: "zenon-btc-vault/light-vault-mainnet/v2", firstRoot: began.root, caughtUp, blocks, looks: LOOKS, alerts,
      ...await vault.receipt(),
    })
    assert.ok(blocks.count > 0, "No block came")
    assert.ok(vault.relayed.every(({ status }) => status === "SUCCESS"))
    // A read can fail for a moment while the gateway and the node are some batches apart.
    assert.deepEqual(alerts.filter((alert) => !alert.endsWith(" failed")), [])
  } finally {
    await watch?.end()
    await running?.end("SIGKILL")
  }
}

flow("light-vault-mainnet", lightMainnet)
