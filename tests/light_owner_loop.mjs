// Runs the loop of a depositor's programs for the light vault in the world of `light_vault_world.py`: `follow`, which
// takes one step after another, `decided`, which reads what a decision asks for, and `OwnCalls`, which tells whether the
// state lacks a call that the account has made.
import { ask, domain, load, say } from "./light_questions.mjs"

const { follow } = await load("spv-owner")
const { decided, HEAD_KEY, OwnCalls } = await load("light-owner")
const { RevertedCall } = await load("spv-relayer")

const { key, intervalMs } = JSON.parse(process.argv[2])
const own = new OwnCalls({
  newest: async () => await ask("newest") ?? undefined, received: async () => BigInt(await ask("received")),
})
let inputs
await follow({
  read: async () => {
    const { momentum, head, record, closed, spare, ...state } = await ask("open", { key })
    inputs = BigInt(state.inputs)
    return { state: { vault: { momentum: String(momentum), head, spare }, deposit: { record } }, domain: domain(closed) }
  },
  decide: ({ vault: { momentum, head, spare }, deposit: { record } }) => decided(
    { [HEAD_KEY]: head, [key]: record }, (values) => ask("decide", { momentum: Number(momentum), values, spare }),
    (missing) => ask("read", { key: missing }),
  ),
  pays: ({ step }) => step === "register",
  lacks: () => own.lacking(async () => inputs),
  submit: async (step) => {
    const { status, abortCode, gasUsed, input } = await ask("submit", { step })
    own.made({ sendHash: String(input), globalInputIndex: input - 1 })
    if (status !== "SUCCESS") throw new RevertedCall(step.method, status, abortCode, gasUsed)
  },
  wait: (ms, at) => ask("wait", { ms, at: at === undefined ? null : Number(at) }),
  log: ({ step, reason }) => say("log", { step, reason }),
}, intervalMs)
process.exit(0)
