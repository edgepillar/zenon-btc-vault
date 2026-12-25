// Runs the loop of a depositor's programs for the light vault in the world of `light_vault_world.py`: `follow`, which
// takes one step after another, and `decided`, which reads what a decision asks for.
import { ask, domain, load, say } from "./light_questions.mjs"

const { follow } = await load("spv-owner")
const { decided, HEAD_KEY } = await load("light-owner")
const { RevertedCall } = await load("spv-relayer")

const { key, intervalMs } = JSON.parse(process.argv[2])
await follow({
  read: async () => {
    const { momentum, head, record, closed } = await ask("open", { key })
    return { state: { vault: { momentum: String(momentum), head }, deposit: { record } }, domain: domain(closed) }
  },
  decide: ({ vault: { momentum, head }, deposit: { record } }) => decided(
    { [HEAD_KEY]: head, [key]: record }, (values) => ask("decide", { momentum: Number(momentum), values }),
    (missing) => ask("read", { key: missing }),
  ),
  pays: ({ step }) => step === "register",
  submit: async (step) => {
    const { status, abortCode, gasUsed } = await ask("submit", { step })
    if (status !== "SUCCESS") throw new RevertedCall(step.method, status, abortCode, gasUsed)
  },
  wait: (ms, at) => ask("wait", { ms, at: at === undefined ? null : Number(at) }),
  log: ({ step, reason }) => say("log", { step, reason }),
}, intervalMs)
process.exit(0)
