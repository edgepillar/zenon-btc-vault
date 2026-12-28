// A way to the Zenon node that a run can cut, as a node does that starts anew. The programs keep one WebSocket to their
// node, and lose the answers to what they have asked when it closes. The worst moment for that is right after the node
// has taken a call: its sender cannot know then whether it went out.
import { once } from "node:events"
import { connect, createServer, type AddressInfo, type Socket } from "node:net"
import { setTimeout as sleep } from "node:timers/promises"

export interface Link {
  // The node's address through this link.
  url: string
  // Cuts every connection. Nobody reaches the node until what it returns is called.
  cut(): () => Promise<void>
  // Cuts every connection once the node has taken the next call, and keeps its answer back. Nobody reaches the node for so
  // long then. Resolves once the link is back, with the hash of the call's block.
  cutAtCall(ms: number): Promise<string>
  close(): void
}

// The question by which a client publishes an account block, if one of the frames of text in a chunk asks that: its number
// and the block's hash. A client masks what it sends with the four bytes before it. A block is short enough to come in one
// piece.
export function published(chunk: Buffer): { id: number; hash: string } | undefined {
  for (let at = 0; at + 6 <= chunk.length;) {
    if (chunk[at] !== 0x81 || (chunk[at + 1] & 0x80) === 0) return undefined
    const short = chunk[at + 1] & 0x7f
    const start = at + (short < 126 ? 6 : short === 126 ? 8 : 14)
    if (start > chunk.length) return undefined
    const length = short < 126 ? short : short === 126 ? chunk.readUInt16BE(at + 2) : Number(chunk.readBigUInt64BE(at + 2))
    const mask = chunk.subarray(start - 4, start)
    const text = Buffer.from(chunk.subarray(start, start + length).map((byte, place) => byte ^ mask[place % 4])).toString("utf8")
    if (text.includes('"ledger.publishRawTransaction"')) {
      const { id, params: [{ hash }] } = JSON.parse(text) as { id: number; params: [{ hash: string }] }
      return { id, hash }
    }
    at = start + length
  }
  return undefined
}

export async function openLink(node: string): Promise<Link> {
  const { hostname, port } = new URL(node)
  const sockets = new Set<Socket>()
  // Set while a cut waits for a call, and which answer that is once the node has it.
  let armed: ((hash: string) => void) | undefined
  let call: { from: Socket; answer: RegExp; hash: string } | undefined
  const server = createServer((program) => {
    const upstream = connect(Number(port), hostname)
    for (const [socket, other] of [[program, upstream], [upstream, program]]) {
      sockets.add(socket)
      socket.unref()
      socket.on("error", () => undefined)
      socket.on("close", () => {
        sockets.delete(socket)
        other.destroy()
      })
    }
    program.on("data", (chunk: Buffer) => {
      const asked = armed === undefined || call !== undefined ? undefined : published(chunk)
      if (asked !== undefined) call = { from: upstream, answer: new RegExp(`"id":${asked.id}\\b`), hash: asked.hash }
      upstream.write(chunk)
    })
    upstream.on("data", (chunk: Buffer) => {
      if (call?.from === upstream && call.answer.test(chunk.toString("latin1"))) armed?.(call.hash)
      else program.write(chunk)
    })
  })
  const listen = async (at: number) => {
    server.listen(at, "127.0.0.1")
    await once(server, "listening")
    server.unref()
    return (server.address() as AddressInfo).port
  }
  const at = await listen(0)
  const cut = () => {
    server.close()
    for (const socket of sockets) socket.destroy()
    return async () => { await listen(at) }
  }
  return {
    url: `ws://127.0.0.1:${at}`,
    cut,
    cutAtCall: async (ms) => {
      const hash = await new Promise<string>((resolve) => { armed = resolve })
      armed = call = undefined
      const back = cut()
      await sleep(ms)
      await back()
      return hash
    },
    close: () => { cut() },
  }
}
