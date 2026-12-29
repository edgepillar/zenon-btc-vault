// The relayer of a run on the devnet, installed as the contract's page says: a service of systemd with a user of its own,
// which reads its Bitcoin node's cookie as a member of the node's group and tells a webhook of each alert.
// tests/install_light_relayer.py runs the page's commands. They change the machine, so this is for a disposable runner.
import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { randomBytes } from "node:crypto"
import { readFile, writeFile } from "node:fs/promises"
import { createServer } from "node:http"
import type { AddressInfo } from "node:net"
import { homedir } from "node:os"
import { join } from "node:path"
import { createInterface } from "node:readline"
import { setTimeout as sleep } from "node:timers/promises"
import type { LightServiceConfig } from "./light-relayer-service.js"
import { run, type NodeConfig } from "./spv-client.js"
import type { Alert } from "./spv-relayer.js"

const UNIT = "spv-relayer@light.service"
const GROUP = "bitcoin"
const HEARTBEAT_MS = 60_000

const sudo = async (...args: string[]) => await run("sudo", args)

// Runs a repository module and returns the JSON on its last line of output.
export async function python<T>(repo: string, args: string[], env = process.env): Promise<T> {
  const { stdout } = await run("python3", ["-B", "-m", ...args], { cwd: repo, env, timeout: 4 * 60 * 1000, maxBuffer: 1024 * 1024 })
  const lines = stdout.trim().split("\n")
  for (const line of lines.slice(0, -1)) console.log(line)
  return JSON.parse(lines[lines.length - 1]) as T
}

// The directory where a node of this run puts its cookie, which its group can read.
export async function cookieDirectory(name: string): Promise<string> {
  const path = join("/var/lib", name)
  await sudo("groupadd", "--system", "--force", GROUP)
  // What is made in it gets the directory's group.
  await sudo("install", "-d", "-o", String(process.getuid?.()), "-g", GROUP, "-m", "2750", path)
  return path
}

// Until `found` gives a value, or for a minute and a half.
async function until<T>(what: string, found: () => Promise<T | undefined> | T | undefined): Promise<T> {
  for (let left = 180; left > 0; left -= 1) {
    const value = await found()
    if (value !== undefined) return value
    await sleep(500)
  }
  throw new Error(`Timed out waiting for ${what}`)
}

export type Ended = [number | null, NodeJS.Signals | null]

// Installs the service with a new key and says its address. `artifact` is the module without its ending, and `seen` gets each
// line of the service's log.
export async function installRelayer(repo: string, artifact: string, seen: (line: string) => void) {
  const token = randomBytes(24).toString("hex")
  const alerts: Alert[] = []
  let signs = 0
  const webhook = createServer((request, response) => {
    const chunks: Buffer[] = []
    request.on("data", (chunk: Buffer) => chunks.push(chunk))
    request.on("end", () => {
      const asked = `${request.method} ${request.url}`
      const posts = asked === "POST /hooks/relayer" && request.headers.authorization === `Bearer ${token}`
      if (posts) alerts.push(JSON.parse(Buffer.concat(chunks).toString("utf8")) as Alert)
      if (asked === "GET /ping/light") signs += 1
      response.writeHead(posts || asked === "GET /ping/light" ? 204 : 403).end()
    })
  })
  await new Promise<void>((resolve, reject) => {
    webhook.once("error", reject)
    webhook.listen(0, "127.0.0.1", resolve)
  })
  webhook.unref()
  const own = `http://127.0.0.1:${(webhook.address() as AddressInfo).port}`

  const page = async <T>(...command: string[]) =>
    await python<T>(repo, ["tests.install_light_relayer", ...command], { ...process.env, ALERT_TOKEN: token })
  const { address, relayer, hook } = await page<{ address: string; relayer: LightServiceConfig; hook: object }>(
    "key", process.cwd(), artifact)

  let starts = 0
  let stopped = 0
  const state = async () => {
    const { stdout } = await run("systemctl", ["show", UNIT, "--property=ActiveState,SubState,ExecMainCode,ExecMainStatus"])
    return Object.fromEntries(stdout.trim().split("\n").map((line) => line.split("="))) as Record<string, string>
  }
  // How the process ended, as Node.js says it of a child.
  const how = ({ ExecMainCode, ExecMainStatus }: Record<string, string>): Ended =>
    ExecMainCode === "1" ? [Number(ExecMainStatus), null] : [null, ExecMainStatus === "9" ? "SIGKILL" : null]
  const kill = async () => {
    await sudo("systemctl", "kill", "--signal=SIGKILL", UNIT)
    // systemd has seen it once it waits for the next start.
    return await until("systemd to see the relayer's end", async () => {
      const now = await state()
      return now.SubState === "auto-restart" ? now : undefined
    })
  }

  return {
    address, alerts, signs: () => signs,
    // The page's configuration with this run's values, and the user's own copy of a cookie that lies elsewhere. The page's
    // last command checks it.
    configure: async (change: (shown: LightServiceConfig) => LightServiceConfig) => {
      const config = change(relayer)
      const lend = async (node: NodeConfig, at: number): Promise<NodeConfig> => {
        if (node.cookie.startsWith("/var/lib/")) return node
        const cookie = `/var/lib/bitcoind-${at}/.cookie`
        await sudo("install", "-D", "-g", GROUP, "-m", "0640", node.cookie, cookie)
        return { ...node, cookie }
      }
      await writeFile(join(homedir(), "relayer.json"), JSON.stringify({
        ...config, bitcoin: await Promise.all(config.bitcoin.map(lend)),
        heartbeat: {
          command: ["/usr/bin/curl", "--fail", "--silent", "--max-time", "20", "--output", "/dev/null", `${own}/ping/light`],
          everyMs: HEARTBEAT_MS,
        },
      } satisfies LightServiceConfig), { mode: 0o600 })
      await writeFile(join(homedir(), "webhook.json"), JSON.stringify({ ...hook, url: `${own}/hooks/relayer` }), { mode: 0o600 })
      await page("units")
      const log = spawn("sudo", ["journalctl", "--follow", "--lines=all", "--output=cat", `--unit=${UNIT}`], {
        stdio: ["ignore", "pipe", "inherit"],
      })
      log.unref()
      createInterface({ input: log.stdout }).on("line", (line) => {
        if (line.startsWith("LIGHT_RELAYER_STARTED ")) starts += 1
        if (line.startsWith("LIGHT_RELAYER_STOPPED ")) stopped += 1
        seen(line)
      })
    },
    // Gives the next process another configuration, installed as on the page.
    change: async (edit: (config: LightServiceConfig) => LightServiceConfig) => {
      const path = join(homedir(), "relayer.json")
      await writeFile(path, JSON.stringify(edit(JSON.parse(await readFile(path, "utf8")) as LightServiceConfig)))
      await sudo("install", "-o", "spv-relayer", "-m", "0400", path, "/etc/spv-relayer/light/")
    },
    // The first time as the page starts it.
    start: async () => {
      const before = starts
      if (before === 0) await page("start")
      else await sudo("systemctl", "start", UNIT)
      await until("the relayer to start", () => starts > before ? true : undefined)
    },
    // Ends the process as a crash would, and waits until systemd has started it again.
    crash: async (): Promise<Ended> => {
      const before = starts
      const ended = how(await kill())
      await until("systemd to start the relayer again", () => starts > before ? true : undefined)
      return ended
    },
    // Ends the service for good, in its own time with SIGTERM.
    end: async (signal: "SIGTERM" | "SIGKILL"): Promise<Ended> => {
      const killed = signal === "SIGKILL" ? await kill() : undefined
      const before = stopped
      await sudo("systemctl", "stop", UNIT)
      const now = await state()
      assert.equal(now.ActiveState, "inactive")
      if (killed !== undefined) return how(killed)
      await until("the relayer's last words", () => stopped > before ? true : undefined)
      return how(now)
    },
  }
}
