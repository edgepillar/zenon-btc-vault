import assert from "node:assert/strict"
import { randomBytes } from "node:crypto"
import { once } from "node:events"
import { connect, createServer, type AddressInfo } from "node:net"
import test from "node:test"
import { openLink, published } from "./light-link.js"

// What a client sends as a frame of text.
function frame(text: string): Buffer {
  const [mask, body] = [randomBytes(4), Buffer.from(text)]
  const length = body.length < 126 ? [0x80 + body.length] : [0xfe, body.length >> 8, body.length & 0xff]
  return Buffer.concat([Buffer.from([0x81, ...length]), mask, body.map((byte, at) => byte ^ mask[at % 4])])
}
const question = (method: string, id: number, size = 0) =>
  JSON.stringify({ jsonrpc: "2.0", method, params: [{ data: "x".repeat(size), hash: `block ${id}` }], id })
const PUBLISH = "ledger.publishRawTransaction"

test("only a frame that publishes an account block is a call", () => {
  assert.deepEqual([question(PUBLISH, 7), question(PUBLISH, 8, 900), question("embedded.plasma.getRequiredPoWForAccountBlock", 9, 900)]
    .map((text) => published(frame(text))), [{ id: 7, hash: "block 7" }, { id: 8, hash: "block 8" }, undefined])
  // A chunk can hold several frames.
  assert.equal(published(Buffer.concat([frame(question("ledger.getFrontierMomentum", 5)), frame(question(PUBLISH, 6))]))?.id, 6)
  for (const chunk of [Buffer.from("GET / HTTP/1.1\r\n"), Buffer.from([0x81]), Buffer.from(question(PUBLISH, 1)), frame("no JSON")]) {
    assert.equal(published(chunk), undefined)
  }
})

test("the link passes everything on, and cuts once the node has taken a call", async () => {
  // A node that answers a question with its number, and what it has got.
  const got: string[] = []
  const node = createServer((socket) => socket.on("error", () => undefined).on("data", (chunk: Buffer) => {
    const id = published(chunk)?.id
    got.push(id === undefined ? "question" : `call ${id}`)
    socket.write(`{"jsonrpc":"2.0","id":${id ?? 1}}`)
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
  const ask = async (socket: Awaited<ReturnType<typeof program>>, text: string) => {
    socket.write(frame(text))
    return (JSON.parse(String((await once(socket, "data"))[0])) as { id: number }).id
  }
  const [first, other] = [await program(), await program()]
  assert.equal(await ask(first, question(PUBLISH, 12)), 12)

  const back = link.cutAtCall(200)
  // A question changes nothing. The call reaches the node, and nobody hears its answer.
  assert.equal(await ask(first, question("embedded.plasma.getRequiredPoWForAccountBlock", 1, 900)), 1)
  const heard: Buffer[] = []
  for (const socket of [first, other]) socket.on("data", (chunk: Buffer) => heard.push(chunk)).on("error", () => undefined)
  const closed = Promise.all([once(first, "close"), once(other, "close")])
  first.write(frame(question(PUBLISH, 13)))
  await closed
  assert.deepEqual([got, heard], [["call 12", "question", "call 13"], []])
  await assert.rejects(program(), /ECONNREFUSED/)

  // The link is back at the same place, and the next call goes through.
  assert.equal(await back, "block 13")
  const again = await program()
  assert.equal(await ask(again, question(PUBLISH, 14)), 14)
  const lost = once(again.on("error", () => undefined), "close")
  const restore = link.cut()
  await lost
  await assert.rejects(program(), /ECONNREFUSED/)
  await restore()
  const last = await program()
  assert.equal(await ask(last, question(PUBLISH, 15)), 15)
  last.destroy()
  link.close()
  node.close()
})
