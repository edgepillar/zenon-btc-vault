// The publisher on an imitated node, whose price of plasma and room in each
// Momentum the tests choose.
import assert from "node:assert/strict"
import { test } from "node:test"
import {
  AccountBlockTemplate, computeAccountBlockHash, EMPTY_HASH, Hash, HashHeight, KeyStore, SETTLEMENT_ADDRESS, ZNN_ZTS, type Zenon,
} from "znn-typescript-sdk"
import { MNEMONIC } from "../src/devnet.js"
import { draws, seeds } from "./random-draws.js"
import { accountNode, AccountPublisher, offer, type AccountNode } from "./spv-account.js"

const key = KeyStore.fromMnemonic(MNEMONIC).getKeyPair(12)
const call = (data: string, toAddress = SETTLEMENT_ADDRESS) =>
  new AccountBlockTemplate({ blockType: 2, toAddress, tokenStandard: ZNN_ZTS, amount: 0n, data: Buffer.from(data) })
const BASE = 100_000

// One Momentum passes with every unsuccessful poll. `price` is what the next
// one asks, in thousandths, and `fits` whether it has room for a block that
// pays so much.
class Network implements AccountNode {
  now = 100n
  readonly pool = new Map<number, AccountBlockTemplate>()
  readonly taken: AccountBlockTemplate[] = []
  readonly published: number[] = []
  proofs = 0
  constructor(
    private readonly plasma: number, private readonly price: (now: bigint) => number = () => 1_000,
    private readonly fits: (pays: number, now: bigint) => boolean = () => true,
  ) {}

  private asked = () => Math.ceil(BASE * this.price(this.now) / 1_000)
  quote = async () => ({
    available: this.plasma - [...this.pool.values()].reduce((sum, block) => sum + block.fusedPlasma, 0),
    base: BASE, asked: this.asked(),
  })
  most = async () => this.plasma
  momentum = async () => this.now
  next = async () => {
    const last = [...this.taken, ...this.pool.values()].at(-1)
    return {
      height: (last?.height ?? 0) + 1, previousHash: last?.hash ?? EMPTY_HASH, momentumAcknowledged: new HashHeight(EMPTY_HASH, 100),
    }
  }
  pending = async () => [...this.pool.values()][0]
  confirmed = async (hash: Hash) => this.taken.some((block) => block.hash.toString() === hash.toString())
  made = async (height: number) => [...this.taken, ...this.pool.values()].find((block) => block.height === height)?.hash
  prove = async (tx: AccountBlockTemplate) => {
    this.proofs += 1
    const block = new AccountBlockTemplate({ ...tx, ...await this.next(), fusedPlasma: this.plasma, difficulty: 1 })
    block.hash = computeAccountBlockHash({ ...block, nonce: "00".repeat(8) })
    return block
  }
  publish = async (block: AccountBlockTemplate) => {
    const other = this.pool.get(block.height)
    if (this.taken.some(({ height }) => height === block.height)) throw new Error("the height is taken")
    if (other !== undefined && block.fusedPlasma <= other.fusedPlasma) throw new Error("the price is worse")
    if (block.difficulty === 0 && block.fusedPlasma < this.asked()) throw new Error("block price is too small")
    assert.equal(block.previousHash.toString(), (this.taken.at(-1)?.hash ?? EMPTY_HASH).toString())
    this.pool.set(block.height, block)
    this.published.push(block.fusedPlasma)
  }
  pass() {
    for (const [height, block] of this.pool) {
      const pays = block.fusedPlasma + (block.difficulty > 0 ? BASE : 0)
      if (pays < this.asked() || !this.fits(pays, this.now)) continue
      this.pool.delete(height)
      this.taken.push(block)
    }
    this.now += 1n
  }
}

function publisher(network: Network) {
  return new AccountPublisher(network, key, async (what, poll) => {
    for (let polls = 0; polls < 40; polls += 1) {
      const value = await poll()
      if (value !== undefined) return value
      network.pass()
    }
    throw new Error(`Timed out waiting for ${what}`)
  })
}

test("pays a quarter more than is asked, or what the account has", () => {
  assert.equal(offer(1_000, 5_000), 1_250)
  assert.equal(offer(1_001, 5_000), 1_252)
  assert.equal(offer(1_000, 1_100), 1_100)
})

test("signs a block that lands in the next Momentum, and the next one after it", async () => {
  const network = new Network(1_000_000)
  const publish = publisher(network)
  const [first, second] = [await publish.publish(call("one")), await publish.publish(call("two"))]
  assert.deepEqual(network.published, [125_000, 125_000])
  assert.deepEqual(network.taken.map((block) => [block.height, block.data.toString()]), [[1, "one"], [2, "two"]])
  assert.deepEqual(network.taken.map((block) => block.hash.toString()), [first.toString(), second.toString()])
  for (const block of network.taken) {
    assert.equal(block.hash.toString(), computeAccountBlockHash(block).toString())
    assert.ok(block.signature.length === 64 && block.address.toString() === key.address.toString())
  }
})

test("signs a block again as the price rises and while others pay more", async () => {
  // The price rises by a tenth in every Momentum, which take only what pays
  // twice the lowest price for the first eight.
  const network = new Network(1_000_000, (now) => 1_000 * 1.1 ** Number(now - 100n), (pays, now) => pays >= 2 * BASE || now > 108n)
  const hash = await publisher(network).publish(call("answer"))
  const [landed] = network.taken
  assert.equal(network.taken.length, 1)
  assert.equal(hash.toString(), landed.hash.toString())
  assert.equal(landed.height, 1)
  assert.equal(landed.data.toString(), "answer")
  assert.ok(network.published.length > 2 && landed.fusedPlasma === network.published.at(-1) && landed.fusedPlasma >= 2 * BASE)
  assert.ok(network.published.every((pays, version) => version === 0 || pays > network.published[version - 1]))
})

test("pays more after two Momentums without the block, or as soon as the price has passed it", async () => {
  // What it has published by each Momentum, from the first on.
  const seen = async (plasma: number, price: (now: bigint) => number, until: bigint) => {
    const network = new Network(plasma, price, (_, now) => now >= until)
    const counts: number[] = []
    const { pass } = network
    network.pass = () => {
      counts.push(network.published.length)
      pass.call(network)
    }
    await publisher(network).publish(call("slow"))
    return [counts, network.published]
  }
  assert.deepEqual(await seen(1_000_000, () => 1_000, 105n), [[1, 1, 2, 2, 3, 3], [125_000, 156_250, 195_313]])
  // The price is what the block pays, and then above it.
  assert.deepEqual(await seen(1_000_000, (now) => now < 101n ? 1_000 : 1_250, 102n), [[1, 1, 2], [125_000, 156_250]])
  assert.deepEqual(await seen(1_000_000, (now) => now < 101n ? 1_000 : 1_251, 102n), [[1, 2, 2], [125_000, 156_375]])
  // What the first version pays counts for the next one. All that the account has may be just the price.
  assert.deepEqual(await seen(250_000, () => 1_000, 103n), [[1, 1, 2, 2], [125_000, 156_250]])
  assert.deepEqual(await seen(130_000, (now) => now < 101n ? 1_000 : 1_300, 102n), [[1, 2, 2], [125_000, 130_000]])
  // An account that has given all it has waits, also while the price lies above that.
  assert.deepEqual(await seen(125_000, () => 1_000, 105n), [[1, 1, 1, 1, 1, 1], [125_000]])
  assert.deepEqual(await seen(125_000, (now) => now > 100n && now < 105n ? 1_300 : 1_000, 105n), [[1, 1, 1, 1, 1, 1], [125_000]])
  // One that could give more keeps it while even that is less than the price.
  assert.deepEqual(await seen(130_000, (now) => now > 100n && now < 105n ? 1_500 : 1_000, 105n), [[1, 1, 1, 1, 1, 2], [125_000, 130_000]])
})

test("an account with just enough plasma for the price publishes at once", async () => {
  const network = new Network(BASE)
  await publisher(network).publish(call("just enough"))
  assert.deepEqual([network.published, network.proofs, network.now], [[BASE], 0, 101n])
})

test("waits for the price to fall if the account cannot pay it", async () => {
  // It could pay 1.1 times the lowest price, and the node asks for more until Momentum 110.
  const network = new Network(110_000, (now) => now < 110n ? 1_500 : 1_050)
  await publisher(network).publish(call("later"))
  assert.deepEqual([network.published, network.proofs, network.taken.length], [[110_000], 0, 1])
  // Its QSR may give the lowest price and nothing more.
  const least = new Network(BASE, (now) => now < 110n ? 1_500 : 1_000)
  await publisher(least).publish(call("later"))
  assert.deepEqual([least.published, least.proofs, least.taken.length], [[BASE], 0, 1])
})

test("needs no newer version once a Momentum has taken the last one on its way", async () => {
  const network = new Network(1_000_000, () => 1_000, () => false)
  const { publish } = network
  network.publish = async (block) => {
    const last = network.pool.get(1)
    if (last !== undefined) {
      network.pool.clear()
      network.taken.push(last)
    }
    await publish(block)
  }
  const hash = await publisher(network).publish(call("taken"))
  assert.deepEqual([network.published, network.taken.map((block) => block.hash.toString())], [[125_000], [hash.toString()]])
})

test("reads the account's next height, its oldest open block and the price as the node gives them", async () => {
  const at = (height: number) => new AccountBlockTemplate({ ...call(String(height)), height, hash: EMPTY_HASH })
  const read = (frontier: AccountBlockTemplate | null, open: number[], answer: object = {}) => accountNode({
    ledger: {
      getFrontierAccountBlock: async () => frontier, getFrontierMomentum: async () => ({ hash: EMPTY_HASH, height: 900 }),
      getUnconfirmedBlocksByAddress: async () => ({ list: open.map(at) }),
      getAccountBlockByHash: async () => open.length > 0 ? { confirmationDetail: open.length > 1 ? {} : undefined } : null,
    },
    embedded: { plasma: {} }, client: { sendRequest: async () => ({ availablePlasma: 5, basePlasma: 6, ...answer }) },
  } as unknown as Zenon, key)
  assert.deepEqual([(await read(null, []).next()).height, (await read(at(7), []).next()).height], [1, 8])
  assert.equal((await read(at(7), []).next()).momentumAcknowledged.height, 900)
  assert.deepEqual([await read(null, []).pending(), (await read(null, [9, 7, 8]).pending())?.height], [undefined, 7])
  // One that the node does not know, one that no Momentum holds yet, and one in a Momentum.
  const confirmed = await Promise.all([[], [1], [1, 2]].map(async (open) => await read(null, open).confirmed(EMPTY_HASH)))
  assert.deepEqual(confirmed, [false, false, true])
  // A node before Dynamic Plasma names no price of the moment.
  assert.deepEqual(await read(null, []).quote(call("price")), { available: 5, base: 6, asked: 6 })
  assert.deepEqual(await read(null, [], { requiredFusedPlasma: 9 }).quote(call("price")), { available: 5, base: 6, asked: 9 })
})

test("counts an earlier version that a Momentum took after all", async () => {
  // The first version is in a Momentum although the pool already holds the
  // second, as where a producer had not seen that one yet.
  const network = new Network(1_000_000, () => 1_000, () => false)
  const { publish } = network
  network.publish = async (block) => {
    const first = network.pool.get(1)
    await publish(block)
    if (first !== undefined) {
      network.pool.clear()
      network.taken.push(first)
    }
  }
  const hash = await publisher(network).publish(call("either"))
  assert.equal(network.published.length, 2)
  assert.equal(hash.toString(), network.taken[0].hash.toString())
  assert.equal(network.taken[0].fusedPlasma, 125_000)
})

test("finds a block again whose answer a broken connection kept back", async () => {
  // The first version pays too little for the room there is, and both answers are lost.
  const network = new Network(1_000_000, () => 1_000, (pays) => pays > 125_000)
  const { publish } = network
  network.publish = async (block) => {
    await publish(block)
    throw new Error("Connection closed before the node replied")
  }
  const hash = await publisher(network).publish(call("once"))
  assert.equal(network.published.length, 2)
  assert.deepEqual(network.taken.map((block) => [block.hash.toString(), block.fusedPlasma]), [[hash.toString(), network.published[1]]])
})

test("says why the node has not got a block", async () => {
  const network = new Network(1_000_000)
  network.publish = async () => { throw new Error("Connection closed before the node replied") }
  await assert.rejects(publisher(network).publish(call("lost")), /^Error: Connection closed before the node replied$/)
  assert.deepEqual([network.published, network.taken], [[], []])
})

test("says that another program of the account has taken the block's place", async () => {
  const other = new AccountBlockTemplate({
    ...call("another's"), height: 1, previousHash: EMPTY_HASH, momentumAcknowledged: new HashHeight(EMPTY_HASH, 100), fusedPlasma: 200_000,
  })
  other.hash = computeAccountBlockHash({ ...other, nonce: "00".repeat(8) })
  const said = /^Error: Another program of the same account has made its block 1$/
  // It has gone out just before this one, and the node takes only what pays more.
  const before = new Network(1_000_000)
  const { publish } = before
  before.publish = async (block) => {
    before.pool.set(1, other)
    await publish(block)
  }
  await assert.rejects(publisher(before).publish(call("mine")), said)
  // It pays more, so it takes this one's place in the pool, and a Momentum has it. That holds for a proof of work too.
  for (const plasma of [1_000_000, 0]) {
    const after = new Network(plasma, () => 1_000, () => false)
    const { publish: take } = after
    after.publish = async (block) => {
      await take(block)
      after.pool.clear()
      after.taken.push(other)
    }
    await assert.rejects(publisher(after).publish(call("mine")), said)
    assert.deepEqual([after.published.length, after.now], [1, 100n])
  }
})

test("pays more than another program's block that no Momentum has taken yet", async () => {
  // It has taken this one's place in the node's pool, for a little more.
  const network = new Network(1_000_000, () => 1_000, (pays) => pays > 140_000)
  const { publish } = network
  let first = true
  network.publish = async (block) => {
    await publish(block)
    if (!first) return
    first = false
    const other = new AccountBlockTemplate({ ...block, data: Buffer.from("another's"), fusedPlasma: 130_000 })
    other.hash = computeAccountBlockHash({ ...other, nonce: "00".repeat(8) })
    network.pool.set(1, other)
  }
  await publisher(network).publish(call("mine"))
  assert.deepEqual(network.taken.map((block) => [block.data.toString(), block.fusedPlasma]), [["mine", 156_250]])
})

test("does the proof of work only if the account lacks QSR at the lowest price", async () => {
  const network = new Network(BASE - 1)
  await publisher(network).publish(call("poor"))
  assert.deepEqual([network.proofs, network.taken.length], [1, 1])
})

test("asks for the price again, and does the proof of work again, if the node refuses a block for that", async () => {
  const seen = async (refusals: string[], plasma = 0) => {
    const network = new Network(plasma)
    const { publish } = network
    network.publish = async (block) => {
      const refusal = refusals.shift()
      if (refusal !== undefined) throw new Error(refusal)
      await publish(block)
    }
    const said = await publisher(network).publish(call("poor")).then(() => "landed", String)
    return [said, network.proofs, network.taken.length, refusals.length]
  }
  const cheap = "block price is too small"
  assert.deepEqual(await seen([cheap, cheap]), ["landed", 3, 1, 0])
  assert.deepEqual(await seen(Array<string>(6).fill(cheap)),
    ["Error: The price of plasma has risen during each of 5 proofs of work. Fuse QSR for the account", 5, 0, 1])
  // No other refusal goes away with more work, and with QSR there is none to do.
  assert.deepEqual(await seen(["insufficient balance for transfer", cheap]), ["Error: insufficient balance for transfer", 1, 0, 1])
  const gone = "account-block momentum-acknowledged points to missing momentum"
  assert.deepEqual(await seen([cheap, "not enough plasma on account", gone], 1_000_000), ["landed", 0, 1, 0])
  assert.deepEqual(await seen(Array<string>(5).fill(gone)), [`Error: ${gone}`, 5, 0, 0])
  assert.deepEqual(await seen(Array<string>(6).fill(cheap), 1_000_000), [`Error: ${cheap}`, 0, 0, 1])
})

test("pays the price that has risen since the node named it", async () => {
  // The account has a tenth more than the price at first, and a Momentum comes right after that.
  const network = new Network(110_000, (now) => now === 101n ? 1_200 : 1_000)
  const { quote } = network
  network.quote = async () => {
    const answer = await quote()
    if (network.now === 100n) network.pass()
    return answer
  }
  await publisher(network).publish(call("just enough"))
  assert.deepEqual(network.taken.map((block) => [block.fusedPlasma, block.data.toString()]), [[110_000, "just enough"]])
})

test("lets a block that an earlier run left behind land first", async () => {
  // The run before signed it at the lowest price, which has doubled since.
  const network = new Network(1_000_000, () => 2_000)
  const behind = new AccountBlockTemplate({ ...call("left behind"), ...await network.next(), fusedPlasma: BASE })
  behind.hash = computeAccountBlockHash({ ...behind, nonce: "00".repeat(8) })
  network.pool.set(1, behind)
  await publisher(network).publish(call("new"))
  assert.deepEqual(network.taken.map((block) => [block.height, block.data.toString(), block.fusedPlasma]), [
    [1, "left behind", 250_000], [2, "new", 250_000],
  ])
})

test("goes on when a Momentum takes an older version of a block that an earlier run left behind", async () => {
  // That run had signed it twice. The node shows the second version, and this run knows nothing of the first.
  const network = new Network(1_000_000)
  const versions = await Promise.all([BASE, 2 * BASE].map(async (fusedPlasma) => {
    const block = new AccountBlockTemplate({ ...call("left behind"), ...await network.next(), fusedPlasma })
    block.hash = computeAccountBlockHash({ ...block, nonce: "00".repeat(8) })
    return block
  }))
  const [first, second] = versions as [AccountBlockTemplate, AccountBlockTemplate]
  network.pool.set(1, second)
  network.pass = () => {
    network.pass = Network.prototype.pass
    network.pool.clear()
    network.taken.push(first)
  }
  await publisher(network).publish(call("new"))
  assert.deepEqual(network.taken.map((block) => [block.height, block.data.toString(), block.fusedPlasma]), [
    [1, "left behind", BASE], [2, "new", 125_000],
  ])
})

test("only waits for a pending block of another kind", async () => {
  const network = new Network(1_000_000, () => 1_000, (_, now) => now > 110n)
  const payment = new AccountBlockTemplate({ ...call("payment", key.address), ...await network.next(), fusedPlasma: BASE })
  payment.hash = computeAccountBlockHash({ ...payment, nonce: "00".repeat(8) })
  network.pool.set(1, payment)
  await publisher(network).publish(call("new"))
  assert.equal(network.taken[0].hash.toString(), payment.hash.toString())
  assert.deepEqual(network.taken.map((block) => block.fusedPlasma), [BASE, 125_000])
})

// A network whose node lets go of every block at the Momentum `at`, as it does with those that name a Momentum which a longer
// chain has replaced. It takes none before that.
function forgetful(plasma: number, at: bigint) {
  const network = new Network(plasma, () => 1_000, (_, now) => now > at)
  const [next, pass] = [network.next, network.pass.bind(network)]
  network.next = async () => ({ ...await next(), momentumAcknowledged: new HashHeight(EMPTY_HASH, Number(network.now)) })
  network.pass = () => {
    pass()
    if (network.now === at) network.pool.clear()
  }
  return network
}

test("signs a block again that the node has let go of, with a newer Momentum", async () => {
  // The account's plasma does not do for both versions.
  const network = forgetful(130_000, 101n)
  const hash = await publisher(network).publish(call("answer"))
  assert.deepEqual(network.published, [125_000, 130_000])
  assert.deepEqual(network.taken.map((block) => [block.hash.toString(), block.momentumAcknowledged.height]), [[hash.toString(), 101]])
})

test("goes right after the block that its caller has seen as the last one, or not at all", async () => {
  for (const plasma of [1_000_000, 0]) {
    const network = new Network(plasma)
    const publish = publisher(network)
    const first = await publish.publish(call("first"), EMPTY_HASH)
    const second = publish.publish(call("second"), EMPTY_HASH)
    await assert.rejects(second, /^Error: The account has another last block than the program has seen$/)
    assert.deepEqual([network.taken.length, network.proofs], [1, plasma === 0 ? 1 : 0])
    await publish.publish(call("second"), first)
    await publish.publish(call("third"))
    assert.deepEqual(network.taken.map(({ data }) => data.toString()), ["first", "second", "third"])
  }
  // Another block lands during the proof of work.
  const network = new Network(0)
  const { prove } = network
  network.prove = async (tx) => {
    network.taken.push(await prove(call("meanwhile")))
    return await prove(tx)
  }
  await assert.rejects(publisher(network).publish(call("first"), EMPTY_HASH), /^Error: The account has another last block than /)
  assert.deepEqual([network.taken.length, network.pool.size], [1, 0])
})

test("signs no dropped block again on another one than before", async () => {
  // The version of an earlier run, which another node had kept, takes the place of the block below.
  const network = forgetful(1_000_000, 101n)
  const [below, earlier] = await Promise.all(["another's", "deposit"].map(async (data) => {
    const block = new AccountBlockTemplate({ ...call(data), ...await network.next(), fusedPlasma: BASE })
    block.hash = computeAccountBlockHash({ ...block, nonce: "00".repeat(8) })
    return block
  }))
  const { pass } = network
  network.pass = () => {
    pass()
    if (network.now === 101n) network.taken.splice(0, 1, earlier)
  }
  network.taken.push(below)
  await assert.rejects(publisher(network).publish(call("deposit")), /^Error: The node no longer has the account's block 2\. /)
  assert.deepEqual([network.published, network.taken.map(({ data }) => data.toString())], [[125_000], ["deposit"]])
})

test("says so if the node has let go of a block with proof of work", async () => {
  const network = forgetful(0, 101n)
  await assert.rejects(publisher(network).publish(call("answer")), /^Error: The node no longer has the account's block 1\. /)
  assert.deepEqual([network.proofs, network.taken.length], [1, 0])
})

test("signs nothing again that an earlier run has left and the node has let go of", async () => {
  const network = forgetful(1_000_000, 101n)
  const left = new AccountBlockTemplate({ ...call("deposit"), ...await network.next(), fusedPlasma: BASE })
  left.hash = computeAccountBlockHash({ ...left, nonce: "00".repeat(8) })
  network.pool.set(1, left)
  await publisher(network).finish()
  assert.deepEqual([network.published, network.taken.length, network.now], [[], 0, 101n])
})

// A node and a network that go wrong at random, always in the same way for a seed. Every answer can be lost, also that to a
// block which the node has taken. The price moves, a Momentum may take an older version of a block, and another program of the
// account makes one or outbids this one's. A longer chain replaces the last Momentums, and then no node keeps or takes a block
// that names one of those. The program is killed and started again. Some accounts have no QSR and do proof of work, which takes
// a while. `WORLDS=<n>` plays more of them.
class Killed extends Error {}

async function world(seed: number) {
  const { chance, below } = draws(seed)
  // In whole units, as the node counts it.
  const poor = chance(0.15)
  const plasma = poor ? BASE - 1 : chance(0.2) ? 110_000 : BASE * (chance(0.3) ? 3 : 10)
  const [lost, busy, kills, strange] = [chance(0.5) ? 0.2 : 0, chance(0.5) ? 0.6 : 0.1, chance(0.5) ? 0.03 : 0, chance(0.3) ? 0.02 : 0]
  const forks = chance(0.4) ? 0.05 : 0
  let price = 1_000
  const network = new Network(plasma, () => price)
  const older = new Map<number, AccountBlockTemplate>()
  // What a block with proof of work pays: the price when the work began.
  const worked = new Map<string, number>()
  const pays = ({ hash, fusedPlasma }: AccountBlockTemplate) => worked.get(hash.toString()) ?? fusedPlasma
  const momentums = new Map<number, string>()
  let [made, voids] = [0, 0]
  const momentum = (height: number) => momentums.set(height, (made += 1).toString(16).padStart(64, "0"))
  momentum(Number(network.now))
  const newest = () => new HashHeight(Hash.parse(momentums.get(Number(network.now)) ?? ""), Number(network.now))
  const stands = ({ momentumAcknowledged: { hash, height } }: AccountBlockTemplate) => momentums.get(Number(height)) === hash.toString()
  const fork = () => {
    for (let height = Number(network.now), left = 1 + below(3); left > 0 && momentums.has(height); height -= 1, left -= 1) momentum(height)
    for (const [height, block] of older) if (!stands(block)) older.delete(height)
    // The blocks above stand on this one.
    for (const [height, block] of network.pool) {
      if (stands(block)) continue
      voids += 1
      for (const each of [...network.pool.keys()]) if (each >= height) network.pool.delete(each)
    }
  }
  const pass = () => {
    if (chance(forks)) fork()
    network.now += 1n
    momentum(Number(network.now))
    price = Math.min(4_000, Math.max(1_000, price * (chance(0.5) ? 1.1 : 0.9)))
    if (chance(strange)) other()
    const [height, last] = [...network.pool][0] ?? []
    if (height === undefined || last === undefined || chance(busy)) return
    const before = older.get(height)
    const fits = before?.previousHash.toString() === last.previousHash.toString()
    const block = before !== undefined && fits && chance(0.3) ? before : last
    if (pays(block) < BASE * price / 1_000) return
    if (block !== last) network.pool.delete(height + 1)
    network.pool.delete(height)
    network.taken.push(block)
  }
  let others = 0
  const other = () => {
    const last = network.taken.at(-1)
    const [mine] = network.pool.values()
    const height = (last?.height ?? 0) + 1
    const block = new AccountBlockTemplate({
      ...call(`another's ${others += 1}`), height, previousHash: last?.hash ?? EMPTY_HASH,
      momentumAcknowledged: newest(), fusedPlasma: (mine?.fusedPlasma ?? BASE) + 1,
    })
    block.hash = computeAccountBlockHash({ ...block, nonce: "00".repeat(8) })
    // What stood on the block before is gone with it.
    network.pool.set(height, block)
    network.pool.delete(height + 1)
  }
  // Once the program is killed nothing of it goes on.
  let dead = false
  const drop = () => {
    if (dead) throw new Killed()
    if (chance(lost)) throw new Error("Connection closed before the node replied")
  }
  const flaky = <A extends unknown[], R>(ask: (...asked: A) => Promise<R>) => async (...asked: A) => {
    drop()
    const answer = await ask(...asked)
    // The world goes on between two questions too.
    if (chance(0.05)) pass()
    drop()
    return answer
  }
  const node: AccountNode = {
    quote: flaky(network.quote), most: flaky(network.most), momentum: flaky(network.momentum),
    pending: flaky(network.pending), confirmed: flaky(network.confirmed), made: flaky(network.made),
    prove: flaky(async (tx) => {
      const paid = BASE * price / 1_000
      const block = new AccountBlockTemplate({ ...await network.prove(tx), momentumAcknowledged: newest() })
      block.hash = computeAccountBlockHash({ ...block, nonce: "00".repeat(8) })
      worked.set(block.hash.toString(), paid)
      for (let left = below(4); left > 0; left -= 1) pass()
      return block
    }),
    next: flaky(async () => ({ ...await network.next(), momentumAcknowledged: newest() })),
    // A block can also stand on one of another program that no Momentum has yet.
    publish: flaky(async (block) => {
      const { height, fusedPlasma, previousHash } = block
      const at = (place: number) => [...network.taken, ...network.pool.values()].find((each) => each.height === place)
      const before = network.pool.get(height)
      const left = (await network.quote()).available + (before?.fusedPlasma ?? 0)
      if (!stands(block)) throw new Error("account-block momentum-acknowledged points to missing momentum")
      if (block.difficulty === 0 && fusedPlasma > left || network.taken.length >= height ||
        before !== undefined && fusedPlasma <= before.fusedPlasma ||
        previousHash.toString() !== (at(height - 1)?.hash ?? EMPTY_HASH).toString()) throw new Error("The node refuses the block")
      if (pays(block) < BASE * price / 1_000) throw new Error("block price is too small")
      network.pool.set(height, block)
      if (before !== undefined) older.set(height, before)
    }),
  }
  // As `settle` in spv-client.ts it puts up with errors, unless nothing else comes for a while.
  const start = () => new AccountPublisher(node, key, async (what, poll) => {
    let silent = 0
    for (let polls = 0; polls < 5_000; polls += 1) {
      dead ||= chance(kills)
      try {
        drop()
        const value = await poll()
        if (value !== undefined) return value
        silent = 0
      } catch (error) {
        silent += 1
        if (dead || silent === (lost > 0 ? 30 : 5)) throw error
      }
      if (chance(0.5)) pass()
    }
    throw new Error(`Timed out waiting for ${what}`)
  })
  const payloads = () => network.taken.map(({ data }) => data.toString()).filter((text) => !text.startsWith("another's"))
  const seen = { killed: 0, failed: 0 }
  let publisher = start()
  // Only a block that the node has not got, or that another program was faster with, ends a call.
  const ends = (error: unknown) => {
    if (error instanceof assert.AssertionError) throw error
    seen[error instanceof Killed ? "killed" : "failed"] += 1
    const why = error instanceof Killed ? "Killed" : String(error)
    const beside = new RegExp("^Error: (The node refuses the block|Another program of the same account has made its block \\d+|" +
      "The node no longer has the account's block \\d+\\. .*|The account has another last block than the program has seen)$")
    // Where many answers get lost, whatever went wrong last ends a long silence. And while another program's block has
    // the place, a new version names the same Momentum as the last one.
    const moved = /^Error: (block price is too small|account-block momentum-acknowledged points to missing momentum)$/
    const usual = ["Killed", "Error: Connection closed before the node replied"].includes(why) ||
      (lost > 0 || strange > 0) && moved.test(why)
    // A block with proof of work is not made anew when the node has let go of it.
    const unpaid = new RegExp("^Error: (The node refuses the block|The node no longer has the account's block \\d+\\. .*|" +
      "The price of plasma has .*|account-block momentum-acknowledged points to missing momentum)$")
    assert.ok(usual || strange > 0 && beside.test(why) || poor && unpaid.test(why), `world ${seed}: ${why}`)
  }
  const wanted = Array.from({ length: 8 }, (_, at) => `call ${at}`)
  for (const payload of wanted) {
    for (;;) {
      try {
        const hash = await publisher.publish(call(payload), network.taken.at(-1)?.hash ?? EMPTY_HASH)
        const block = network.taken.find((each) => each.hash.toString() === hash.toString())
        assert.equal(block?.data.toString(), payload, `world ${seed}: the hash of ${payload} is another block's`)
        break
      } catch (error) {
        ends(error)
        // Started again it waits, as `OwnCalls` does, until no block of the account is left, and looks what became of the call.
        do {
          dead = false
          publisher = start()
          await publisher.finish().catch(ends)
        } while (network.pool.size > 0)
        if (payloads().includes(payload)) break
      }
    }
  }
  while (network.pool.size > 0) pass()
  assert.deepEqual(payloads(), wanted, `world ${seed}`)
  return { ...seen, voids, proofs: network.proofs }
}

test("in random networks each call lands once, in its order", async () => {
  const seen = { killed: 0, failed: 0, voids: 0, proofs: 0 }
  for (const seed of seeds(200)) {
    const { killed, failed, voids, proofs } = await world(seed)
    seen.killed += killed
    seen.failed += failed
    seen.voids += voids
    seen.proofs += proofs
  }
  assert.ok(seen.killed > 20 && seen.failed > 5 && seen.voids > 20 && seen.proofs > 200, JSON.stringify(seen))
})
