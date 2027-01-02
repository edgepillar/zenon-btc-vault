// Runs the loop of the light vault's relayer in the world of `light_vault_world.py`.
import { ask as question, clock, domain, load } from "./light_questions.mjs"

const { relayLight } = await load("light-relayer")
const { RevertedCall } = await load("spv-relayer")

// The calls of which the proven state shows nothing yet. Each answer of the world says what has become of some.
const calls = new Map()
const ask = (op, fields) => question(op, fields, ({ shown }) => {
  for (const { id, status, abortCode, gasUsed } of shown) {
    const { method, resolve, reject } = calls.get(id)
    calls.delete(id)
    if (status === null) reject(new Error(`Timed out waiting for the receipt of ${id}`))
    else if (status === "SUCCESS") resolve(gasUsed)
    else reject(new RevertedCall(method, status, abortCode, gasUsed))
  }
})

const options = JSON.parse(process.argv[2])
await relayLight({
  open: async () => {
    const { momentum, inputs, closed, storageLeft } = await ask("open")
    return { momentum: BigInt(momentum), inputs: BigInt(inputs), read: (key) => ask("read", { key }), storageLeft, ...domain(closed) }
  },
  decide: (values, momentum, { last, sent, cap, filling, spare, hold }) => ask("decide", {
    values, momentum: Number(momentum), last: Number(last), sent: sent.map(({ height, hash }) => [height, hash]), cap, filling, spare,
    hold,
  }),
  submit: async ({ method, height, parent, records }) => {
    const { id, inputs } = await ask("submit", { method, height, parent, records })
    return { inputs: BigInt(inputs), gas: new Promise((resolve, reject) => calls.set(id, { method, resolve, reject })) }
  },
  sleep: (ms) => ask("sleep", { ms }),
  alert: (alert) => ask("alert", alert),
  log: () => undefined,
}, { ...options, stopped: () => false, now: () => clock.now })
