// Runs the vault that holds a Bitcoin light client on the isolated devnet, while its client follows the public Signet. So
// the blocks come from a network that nobody here controls, when they come, and the relayer's nodes find their peers
// there. The module has the rules of contract-light-client/src/signet.rs, with a root that tests.signet_light_vault has
// just pinned.
//
// The relayer runs with the configuration that the contract's page shows for mainnet, but for the module's rules. The
// depositor's program says what to pay, tests.signet_light_vault pays it with the pilot's coins, and the program
// registers the deposit. The depositor takes the one authorization. With LIGHT_SIGNET_WAY=payout light-release.ts, the
// program of whoever holds the cooperative key, then says that the payout may go out, and that key sends it. Otherwise no
// payout comes. So the bitcoin goes back once the CSV delay lets it, and the depositor's other program gets the deposit
// back.
//
//   tsx light-signet.ts <module without its ending> <directory> <repository> <rpc port> <cookie> [<rpc port> <cookie>]
//
// The first node is that of the two parties, and the relayer follows them all. LANE_A_SIGNET_FUNDING holds the coins' key, which
// only the payments get.
import assert from "node:assert/strict"
import { writeFile } from "node:fs/promises"
import { join } from "node:path"
import { setTimeout as sleep } from "node:timers/promises"
import { flow, user, ZNN_ASSET, type Ctx } from "./lib.js"
import { waitFor } from "../src/devnet.js"
import { KEPT, bitcoinRpc, bitcoinVersion, openVault, python, saveReceipt, type RunningRelayer } from "./light-flow.js"
import type { NodeConfig } from "./spv-client.js"

const [artifact, work, repo, ...places] = process.argv.slice(2)
const nodes: NodeConfig[] = []
for (let at = 0; at < places.length; at += 2) nodes.push({ rpcPort: Number(places[at]), cookie: places[at + 1] })
const { LANE_A_SIGNET_FUNDING: funding, ...environment } = process.env
delete process.env.LANE_A_SIGNET_FUNDING
const pays = process.env.LIGHT_SIGNET_WAY === "payout"

const RULES = {
  relayer: { depth: 9, patience: 120, steps: 4 },
  deposit: { kept: KEPT, settled: { depth: 2, delay: 30 }, csvDelay: 12 },
  refund: { kept: KEPT, settled: { depth: 4, delay: 60 } },
  release: { depth: 2, csvDelay: 12 },
}
// How many blocks the payout has to have for itself.
const PAYOUT_BLOCKS = 3
// Sats for a virtual byte, more than for the payment, since the payout has to confirm before a refund could.
const PAYOUT_FEERATE = "0.4"
const RELAYER = { intervalMs: 60_000, lagAlert: 3, margin: 30, lost: 180, storageAlert: 16_384, gasPerDay: 500_000_000 }
const STORAGE = 131_072n
const LOOK_MS = 15_000

interface Terms { amount: number; recipient: string; refundKey: string; cooperativeKey: string }

async function lightSignet(ctx: Ctx) {
  const [node] = nodes
  assert.ok(node !== undefined && funding, "Expected a Signet node and the key of the pilot's coins")
  const from = await bitcoinRpc<number>(node, "getblockcount")
  const vault = await openVault(ctx, {
    artifact, work, repo, storage: STORAGE, rules: RULES, relayer: { ...RELAYER, bitcoin: nodes },
    owner: { intervalMs: 30_000, from, bitcoin: node },
  })
  const { contract, call, peek, startRelayer, runDeposit, runRelease, paidBack } = vault
  const bitcoin = async <T>(command: string, ...args: string[]) => await python<T>(repo, [
    "tests.signet_light_vault", command, "--rpc-port", String(node.rpcPort), "--cookie", node.cookie, "--contract", contract, ...args,
  ], { ...environment, LANE_A_SIGNET_FUNDING: funding })

  // The height of the block that holds an output which nobody has spent.
  const heightOf = async (txid: string) => {
    const tip = await bitcoinRpc<number>(node, "getblockcount")
    const held = await bitcoinRpc<{ confirmations: number } | null>(node, "gettxout", txid, 0, false)
    if (held === null) throw new Error(`No block holds an unspent output of ${txid}`)
    return tip + 1 - held.confirmations
  }

  // When the node had each block, and when Settlement held the batch in which the client took it.
  const seen = new Map<number, number>()
  const taken = new Map<number, number>()
  let done = false
  const watch = async () => {
    let [known, tip] = [await bitcoinRpc<number>(node, "getblockcount"), 0]
    while (!done) {
      await sleep(LOOK_MS)
      try {
        const height = await bitcoinRpc<number>(node, "getblockcount")
        for (; known < height; known += 1) seen.set(known + 1, Date.now())
        const client = await peek()
        if (client === undefined) continue
        if (tip !== client.tip) console.log("LIGHT_SIGNET_CLIENT", JSON.stringify({ root: client.root, tip: client.tip, node: height }))
        tip = client.tip
        for (const each of seen.keys()) if (each <= tip && !taken.has(each)) taken.set(each, Date.now())
      } catch (error) {
        console.log(`The watch missed a look: ${error instanceof Error ? error.message : String(error)}`)
      }
    }
  }

  let running: RunningRelayer | undefined
  let watching: Promise<void> | undefined
  try {
    running = startRelayer()
    const began = await waitFor("the relayer to put the client into the contract", 30 * 60_000, peek)
    watching = watch()
    await waitFor("the client to be level with the node", 60 * 60_000, async () =>
      (await peek())?.tip === await bitcoinRpc<number>(node, "getblockcount") ? true : undefined)

    const terms = await bitcoin<Terms>("terms")
    const deposit = { asset: "ZNN", ...terms } as const
    const asked = await runDeposit("payment.json", deposit)
    assert.deepEqual([asked.ended, asked.steps, asked.made], [0, ["pay"], []])
    const { txid } = await bitcoin<{ txid: string }>("pay", JSON.stringify(asked.payment?.outputs))
    // Whoever finds this file and has the key can bring the bitcoin back.
    await writeFile(join(work, "light-signet-paid.json"), JSON.stringify({ contract, txid }))
    console.log("LIGHT_SIGNET_PAID", JSON.stringify({ contract, txid, amount: terms.amount }))
    const handedOver = await runDeposit("deposit.json", { ...deposit, txid })
    assert.deepEqual([handedOver.ended, handedOver.steps], [0, ["register", "registered"]])
    const amount = BigInt(terms.amount)
    const funded = await heightOf(txid)
    const reversed = Buffer.from(txid, "hex").reverse()
    await call(user, "authorize", [reversed, 0n, ZNN_ASSET.getBytes(), amount, Buffer.from(terms.recipient, "hex")])

    // The refund key takes the bitcoin back as soon as it can.
    const refunded = async () => {
      let refund: { txid: string; sent: boolean; amount: number }
      for (;;) {
        refund = await bitcoin("refund", txid, String(terms.amount))
        if (refund.sent) break
        await sleep(60_000)
      }
      console.log("LIGHT_SIGNET_REFUND", JSON.stringify(refund))
      const back = await paidBack({ txid, refunds: [refund.txid] }, amount)
      return { refund: { txid: refund.txid, sats: refund.amount, height: await heightOf(refund.txid), ...back } }
    }
    // The recipient is the pilot's own address, to which the cooperative key can pay at any time.
    const paidOut = async () => {
      const released = await runRelease("release.json", { ...deposit, txid }, PAYOUT_BLOCKS)
      assert.deepEqual([released.ended, released.steps.at(-1)], [0, "release"])
      const payout = await bitcoin<{ txid: string }>("sweep", txid, "--feerate", PAYOUT_FEERATE)
      console.log("LIGHT_SIGNET_PAYOUT", JSON.stringify({ ...payout, ...released.payout }))
      const height = await waitFor("the payout's block", 90 * 60_000, async () => await heightOf(payout.txid))
      assert.ok(height < (released.payout?.before ?? 0), "A refund could have come first")
      return { payout: { txid: payout.txid, height, refundFrom: released.payout?.before } }
    }
    const end = pays ? await paidOut() : await refunded()

    done = true
    await watching
    assert.deepEqual(await running.end("SIGTERM"), [0, null])
    running = undefined
    const waits = [...taken].map(([height, at]) => Math.round((at - (seen.get(height) ?? at)) / 1_000)).sort((a, b) => a - b)
    const alerts = (await vault.alerts()).map(({ state, key }) => `${state} ${key}`)
    const receipt = await vault.receipt()
    await saveReceipt(join(work, "light-vault-signet.json"), "LIGHT_VAULT_SIGNET", {
      schema: "zenon-btc-vault/light-vault-signet/v1", bitcoinCore: await bitcoinVersion(node), firstRoot: began.root,
      funding: { txid, sats: terms.amount, height: funded },
      ...end,
      // The blocks that came while the relayer ran, and how many seconds after the node the client had them.
      blocks: { count: waits.length, medianSeconds: waits[waits.length >> 1], mostSeconds: waits.at(-1) },
      alerts, ...receipt,
    })
    assert.ok(vault.relayed.every(({ status }) => status === "SUCCESS"))
    assert.ok(receipt.root > began.root, "The client's root has not moved")
    // A read can fail for a moment while the gateway and the node are some batches apart.
    assert.deepEqual(alerts.filter((alert) => !alert.endsWith(" failed")), [])
  } finally {
    done = true
    await running?.end("SIGKILL")
  }
}

flow("light-vault-signet", lightSignet)
