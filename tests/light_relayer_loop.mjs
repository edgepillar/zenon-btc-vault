// Runs the loop of the light vault's relayer in the world of `light_vault_world.py`. Each reading of the vault, decision,
// call and pause is a line of JSON for the world, which answers with the result, the time and what has become of earlier
// calls. Node.js strips the types, and the hook finds the sources that the devnet's tools would have compiled.
import { registerHooks } from "node:module"
import { createInterface } from "node:readline"

registerHooks({ resolve: (name, context, next) => next(name.replace(/^(\.\/.*)\.js$/, "$1.ts"), context) })
const { relayLight } = await import("../research/zeno-multi-asset-vault/light-relayer.ts")
const { RevertedCall } = await import("../research/zeno-multi-asset-vault/spv-relayer.ts")

const answers = createInterface({ input: process.stdin })[Symbol.asyncIterator]()
// The calls of which the proven state shows nothing yet.
const calls = new Map()
let now = 0

const say = (op, fields = {}) => process.stdout.write(JSON.stringify({ op, ...fields }) + "\n")

async function ask(op, fields) {
  say(op, fields)
  const { done, value } = await answers.next()
  if (done) process.exit(0)
  const answer = JSON.parse(value)
  now = answer.now
  for (const { id, status, abortCode, gasUsed } of answer.shown) {
    const { method, resolve, reject } = calls.get(id)
    calls.delete(id)
    if (status === "SUCCESS") resolve(gasUsed)
    else reject(new RevertedCall(method, status, abortCode, gasUsed))
  }
  if (answer.error !== undefined) throw new Error(answer.error)
  return answer.value
}

const options = JSON.parse(process.argv[2])
await relayLight({
  open: async () => {
    const momentum = BigInt(await ask("open"))
    return { momentum, read: (key) => ask("read", { key }) }
  },
  decide: (values, momentum, last, sent, cap) => ask("decide", {
    values, momentum: Number(momentum), last: Number(last), sent: sent && [sent.height, sent.hash], cap,
  }),
  submit: async ({ method, height, parent, records }) => {
    const id = await ask("submit", { method, height, parent, records })
    return { gas: new Promise((resolve, reject) => calls.set(id, { method, resolve, reject })) }
  },
  sleep: (ms) => ask("sleep", { ms }),
  alert: (alert) => ask("alert", alert),
  log: () => undefined,
}, { ...options, stopped: () => false, now: () => now })
