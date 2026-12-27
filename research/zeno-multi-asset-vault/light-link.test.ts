import assert from "node:assert/strict"
import { once } from "node:events"
import { connect, createServer, type AddressInfo } from "node:net"
import test from "node:test"
import { isCall, openLink } from "./light-link.js"

// What a client sends as a frame of text, as far as the link reads it.
const frame = (length: number) => length < 126
  ? Buffer.concat([Buffer.from([0x81, 0x80 + length]), Buffer.alloc(4 + length)])
  : Buffer.concat([Buffer.from([0x81, 0xfe, length >> 8, length & 0xff]), Buffer.alloc(4 + length)])

test("only a frame as long as an account block is a call", () => {
  assert.deepEqual([20, 125, 126, 499, 500, 9_000].map((length) => isCall(frame(length))), [false, false, false, false, true, true])
  assert.equal(isCall(Buffer.from("GET / HTTP/1.1\r\n")), false)
  assert.equal(isCall(Buffer.from([0x81])), false)
})

test("the link passes everything on, and cuts once the node has taken a call", async () => {
  // A node that answers each frame with its length.
  const got: number[] = []
  const node = createServer((socket) => socket.on("error", () => undefined).on("data", (chunk: Buffer) => {
    got.push(chunk.length)
    socket.write(String(chunk.length))
  }))
  node.listen(0, "127.0.0.1")
  await once(node, "listening")
  const link = await openLink(`ws://127.0.0.1:${(node.address() as AddressInfo).port}`)
  const port = Number(new URL(link.url).port)
  const program = async () => {
    const socket = connect(port, "127.0.0.1")
    await once(socket, "connect")
    return socket
  }
  const ask = async (socket: Awaited<ReturnType<typeof program>>, length: number) => {
    socket.write(frame(length))
    return Number(String((await once(socket, "data"))[0]))
  }
  const [first, other] = [await program(), await program()]
  assert.deepEqual([await ask(first, 600), await ask(other, 20)], [608, 26])

  const back = link.cutAtCall(200)
  // A question changes nothing. The call reaches the node, and nobody hears its answer.
  assert.equal(await ask(first, 60), 66)
  const heard: Buffer[] = []
  for (const socket of [first, other]) socket.on("data", (chunk: Buffer) => heard.push(chunk)).on("error", () => undefined)
  const closed = Promise.all([once(first, "close"), once(other, "close")])
  first.write(frame(700))
  await closed
  assert.deepEqual([got, heard], [[608, 26, 66, 708], []])
  await assert.rejects(program(), /ECONNREFUSED/)

  // The link is back at the same place, and the next call goes through.
  await back
  const again = await program()
  assert.equal(await ask(again, 700), 708)
  again.destroy()
  link.close()
  node.close()
})
