// Runs the standing relayer's own loop in the world of `spv_vault_world.py`. Each reading of the vault, decision, call
// and pause is a line of JSON for the world, which answers with the result and the time. After each round it also
// writes the gas that its budget has counted, which the service keeps in a file. Node.js strips the types.
import { createInterface } from "node:readline"
import { relay, RevertedCall } from "../research/zeno-multi-asset-vault/spv-relayer.ts"

const answers = createInterface({ input: process.stdin })[Symbol.asyncIterator]()
let now = 0

const say = (op, fields = {}) => process.stdout.write(JSON.stringify({ op, ...fields }) + "\n")

async function ask(op, fields) {
  say(op, fields)
  const { done, value } = await answers.next()
  if (done) process.exit(0)
  const answer = JSON.parse(value)
  now = answer.now
  if (answer.error !== undefined) throw new Error(answer.error)
  return answer.value
}

const options = JSON.parse(process.argv[2])
await relay({
  view: async () => {
    const view = await ask("view")
    const proposals = view.proposals.map((proposal) => ({ ...proposal, momentum: BigInt(proposal.momentum) }))
    const { closed } = view.domain
    const domain = closed?.until === undefined ? view.domain : { closed: { ...closed, until: BigInt(closed.until) } }
    return { ...view, momentum: BigInt(view.momentum), late: BigInt(view.late), proposals, domain }
  },
  decide: (args) => ask("decide", { args }),
  submit: async ({ method, evidence }) => {
    const { status, abortCode, gasUsed } = await ask("submit", { method, evidence })
    if (status !== "SUCCESS") throw new RevertedCall(method, status, abortCode, gasUsed)
    return gasUsed
  },
  waitForMomentum: (at, timeoutMs) => ask("wait", { at: Number(at), timeoutMs }),
  sleep: (ms) => ask("sleep", { ms }),
  alert: (alert) => ask("alert", alert),
  log: () => say("log", { spent: options.budget?.spent ?? [] }),
}, { ...options, timeoutMs: Infinity, keepRunning: true, until: () => false, now: () => now })
