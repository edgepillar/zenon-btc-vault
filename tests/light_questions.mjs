// What the light vault's programs share in the world of `light_vault_world.py`: each reading, decision, call and pause
// is a line of JSON for the world, which answers with the result and the time. Node.js strips the types. The hooks find
// the sources that the devnet's tools would have compiled, and stand in for its packages, which no loop calls.
import { readFileSync } from "node:fs"
import { registerHooks } from "node:module"
import { createInterface } from "node:readline"

const PACKAGES = new Set(["zeno-client", "znn-typescript-sdk"])
// Every name that a source takes from a package.
const names = new Map([...PACKAGES].map((name) => [name, new Set()]))

registerHooks({
  resolve: (name, context, next) => {
    if (!PACKAGES.has(name)) return next(name.replace(/^(\.\/.*)\.js$/, "$1.ts"), context)
    const source = readFileSync(new URL(context.parentURL), "utf8")
    const taken = [...source.matchAll(/import \{([^}]*)\} from "([^"]+)"/g)].filter(([, , from]) => from === name)
    for (const [, list] of taken) {
      for (const each of list.split(",").map((part) => part.trim())) {
        if (each !== "" && !each.startsWith("type ")) names.get(name).add(each)
      }
    }
    // Each importer gets a module of its own, since a later one may take more.
    return { url: `package:${name}/${[...names.get(name)].join("+")}`, shortCircuit: true, format: "module" }
  },
  load: (url, context, next) => {
    if (!url.startsWith("package:")) return next(url, context)
    const list = url.slice(url.indexOf("/") + 1).split("+").filter((name) => name !== "")
    return { format: "module", shortCircuit: true, source: list.map((name) => `export const ${name} = {}`).join("\n") }
  },
})

const answers = createInterface({ input: process.stdin })[Symbol.asyncIterator]()
// The world's time in milliseconds.
export const clock = { now: 0 }

export const say = (op, fields = {}) => process.stdout.write(JSON.stringify({ op, ...fields }) + "\n")

// `seen` gets the whole answer before its value or its error comes back.
export async function ask(op, fields, seen) {
  say(op, fields)
  const { done, value } = await answers.next()
  if (done) process.exit(0)
  const answer = JSON.parse(value)
  clock.now = answer.now
  seen?.(answer)
  if (answer.error !== undefined) throw new Error(answer.error)
  return answer.value
}

// What the world says of a pause, as Settlement's own word on the domain has it.
export const domain = (closed) => closed === null ? {} : {
  closed: { ...closed, ...(closed.until === undefined ? {} : { until: BigInt(closed.until) }) },
}

export const load = async (name) => await import(`../research/zeno-multi-asset-vault/${name}.ts`)
