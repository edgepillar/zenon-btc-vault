// A way to the Zenon node that a run can cut, as a node does that starts anew. The programs keep one WebSocket to their
// node, and lose the answers to what they have asked when it closes. The worst moment for that is right after the node
// has taken a call: its sender cannot know then whether it went out.
import { once } from "node:events"
import { connect, createServer, type AddressInfo, type Socket } from "node:net"
import { setTimeout as sleep } from "node:timers/promises"

export interface Link {
  // The node's address through this link.
  url: string
  // Cuts every connection once the node has taken the next call and before its answer arrives. Nobody reaches the node
  // for so long then. Resolves once the link is back.
  cutAtCall(ms: number): Promise<void>
  close(): void
}

// A frame of text from a client whose length takes two bytes and is at least that of an account block. Everything else
// that the programs ask is shorter.
export function isCall(chunk: Buffer): boolean {
  return chunk.length >= 4 && chunk[0] === 0x81 && chunk[1] === 0xfe && chunk.readUInt16BE(2) >= 500
}

export async function openLink(node: string): Promise<Link> {
  const { hostname, port } = new URL(node)
  const sockets = new Set<Socket>()
  // Set while a cut waits for a call, and then for the node's next word.
  let armed: (() => void) | undefined
  let taken = false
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
      taken ||= armed !== undefined && isCall(chunk)
      upstream.write(chunk)
    })
    upstream.on("data", (chunk: Buffer) => {
      if (taken) armed?.()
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
  return {
    url: `ws://127.0.0.1:${at}`,
    cutAtCall: async (ms) => {
      await new Promise<void>((resolve) => { armed = resolve })
      armed = undefined
      taken = false
      server.close()
      for (const socket of sockets) socket.destroy()
      await sleep(ms)
      await listen(at)
    },
    close: () => {
      server.close()
      for (const socket of sockets) socket.destroy()
    },
  }
}
