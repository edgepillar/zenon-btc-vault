// Two programs of one account at the same time: for two deposits, as the vault's page allows, or for the same one, as when a copy of
// the owner's files runs on a second machine. What decides whether a deposit goes out is the programs' own code: the loop, the rule
// against a second deposit, the client and the publisher. Below lie a node for both or one for each, the network and a domain that a
// seed draws. In some worlds others pay the account, and a third program takes that in.
import assert from "node:assert/strict"
import { test, type TestContext } from "node:test"
import {
  AccountBlockTemplate, EMPTY_HASH, Hash, HashHeight, KeyStore, QSR_ZTS, SETTLEMENT_ADDRESS, ZNN_ZTS, type TokenStandard,
} from "znn-typescript-sdk"
import { MNEMONIC } from "../src/devnet.js"
import { OwnCalls } from "./light-owner.js"
import { draws, seeds } from "./random-draws.js"
import { AccountPublisher, type AccountNode } from "./spv-account.js"
import { awaited, settle, VaultClient } from "./spv-client.js"
import { follow } from "./spv-owner.js"
import { RevertedCall } from "./spv-relayer.js"
import { receiveAll, worth, type Payment } from "./vault-receive.js"

const key = KeyStore.fromMnemonic(MNEMONIC).getKeyPair(12)
const BASE = 100_000
// A program that needs longer than so many Momentums waits for something that never comes.
const LONG = 20_000

// What Settlement has received: a send of the account, which it may refuse, or another one's input.
interface Input { send?: AccountBlockTemplate; refused: boolean; reverts: boolean }
// A Momentum with the account's blocks in it, the payments to the account, what Settlement receives with it, and how many inputs its
// newest batch holds by then.
interface Momentum { id: string; blocks: AccountBlockTemplate[]; payments: Payment[]; inputs: Input[]; batch: number }

// A longer chain can replace the last Momentums. Then the node lets go of each block that names one of those, and keeps the others for
// a later one. Other nodes may still have every version of a block that ever went out, and any of them can land, or come to a node
// again. The programs lose answers, and each is killed and started again.
async function world(t: TestContext, seed: number) {
  const { chance, below } = draws(seed)
  const [lost, kills, faults, busy] = [chance(0.5) ? 0.03 : 0, chance(0.5) ? 0.01 : 0, chance(0.5) ? 0.3 : 0, chance(0.5) ? 0.7 : 0.2]
  const [forks, strays, plasma] = [chance(0.7) ? 0.15 : 0, chance(0.7) ? 0.6 : 0, BASE * (2 + below(9))]
  // How often a Momentum comes while a program waits for an answer.
  const between = chance(0.5) ? 0.1 : 0
  const deposits = chance(0.3) ? ["the deposit", "the deposit"] : ["deposit 1", "deposit 2"]
  const pays = chance(0.5) ? 0.05 : 0
  const seen = { killed: 0, forks: 0, strays: 0, again: -new Set(deposits).size, took: 0, twice: "" }
  let [named, spent, down, price] = [0, 0, 0, BASE]
  const id = () => (named += 1).toString(16).padStart(64, "0")
  const chain: Momentum[] = Array.from({ length: 10 }, () => ({ id: id(), blocks: [], payments: [], inputs: [], batch: 0 }))
  // The blocks that no Momentum has yet, as each node has them.
  type Pool = Map<number, AccountBlockTemplate>
  const pools: Pool[] = Array.from({ length: chance(0.5) ? 2 : 1 }, () => new Map())
  const known: AccountBlockTemplate[] = []
  const last = <T>(of: T[]): T | undefined => of[of.length - 1]
  const taken = () => chain.flatMap(({ blocks }) => blocks)
  const calls = () => taken().filter(({ toAddress }) => toAddress.toString() === SETTLEMENT_ADDRESS.toString())
  const paid = () => chain.flatMap(({ payments }) => payments)
  const accepted = () => chain.flatMap(({ inputs }) => inputs).filter(({ refused }) => !refused)
  const batch = () => last(chain)?.batch ?? 0
  const pending = (pool: Pool) => [...pool.values()].sort((a, b) => Number(a.height) - Number(b.height))
  const same = (a: { toString(): string }, b: { toString(): string }) => a.toString() === b.toString()
  const receives = ({ blockType }: AccountBlockTemplate) => blockType === 3
  // Whether the block can come right after another one on this chain. What it receives has to be there, and not received yet.
  const fits = (block: AccountBlockTemplate, before?: AccountBlockTemplate) =>
    Number(block.height) === Number(before?.height ?? 0) + 1 && same(block.previousHash, before?.hash ?? EMPTY_HASH) &&
    chain[Number(block.momentumAcknowledged.height)]?.id === block.momentumAcknowledged.hash.toString() &&
    (!receives(block) || paid().some(({ hash }) => same(hash, block.fromBlockHash)) &&
      !taken().some((each) => receives(each) && same(each.fromBlockHash, block.fromBlockHash)))
  const tidy = () => {
    for (const pool of pools) {
      let before = last(taken())
      for (const block of pending(pool)) {
        if (fits(block, before)) before = block
        else pool.delete(Number(block.height))
      }
    }
  }
  const fork = () => {
    const gone = chain.splice(chain.length - 1 - below(3))
    for (const pool of pools) for (const block of gone.flatMap(({ blocks }) => blocks)) pool.set(Number(block.height), block)
    // The payments come again.
    for (const { payments } of gone) chain.push({ id: id(), blocks: [], payments, inputs: [], batch: batch() })
    tidy()
    seen.forks += 1
  }
  const pass = () => {
    if (chance(forks)) fork()
    price = Math.min(4 * BASE, Math.max(BASE, Math.round(price * (chance(0.5) ? 1.1 : 0.9))))
    const next: Momentum = { id: id(), blocks: [], payments: [], inputs: [], batch: batch() }
    const before = last(taken())
    const mine = pending(pools[below(pools.length)] as Pool)[0]
    const stray = chance(strays) ? known.filter((block) => block !== mine && fits(block, before)) : []
    const block = stray.length > 0 ? stray[below(stray.length)] : mine
    if (block !== undefined && !chance(busy) && block.fusedPlasma >= price) {
      next.blocks.push(block)
      if (block !== mine) seen.strays += 1
    }
    if (chance(0.3)) next.inputs.push({ refused: false, reverts: false })
    if (chance(pays)) {
      const tokenStandard = chance(0.1) ? "zts1other" : chance(0.5) ? ZNN_ZTS : QSR_ZTS
      next.payments.push({ hash: Hash.parse(id()), address: "z1other", amount: chance(0.1) ? 5n : 10n ** 9n, tokenStandard })
    }
    // Settlement receives an account's blocks in their order, each in a later Momentum.
    const send = calls()[chain.flatMap(({ inputs }) => inputs).filter((input) => input.send !== undefined).length]
    if (send !== undefined && chance(0.7)) next.inputs.push({ send, refused: chance(faults / 3), reverts: chance(faults) })
    if (chance(0.01)) down = chain.length + 80
    if (chain.length >= down && chance(0.4)) next.batch = Math.min(accepted().length, next.batch + 4)
    chain.push(next)
    tidy()
    // A node gets a block from another one: a new one, one that it had let go of, or one that pays more than its own.
    for (const pool of pools) {
      const came = known.filter((each) => {
        const own = pool.get(Number(each.height))
        return fits(each, pool.get(Number(each.height) - 1) ?? last(taken())) && (own === undefined || own.fusedPlasma < each.fusedPlasma)
      })
      const block = came[below(came.length)]
      if (block !== undefined && chance(pools.length > 1 ? 0.5 : strays / 3)) pool.set(Number(block.height), block)
    }
    tidy()
    // A deposit counts once the contract has not reverted it. From then on another one is one too many.
    for (const deposit of deposits) {
      const paid = accepted().filter((input) => input.send?.data.toString() === deposit)
      const first = paid.findIndex(({ reverts }) => !reverts)
      if (first >= 0 && paid.length > first + 1) seen.twice ||= `${deposit} goes out again by Momentum ${chain.length}`
    }
  }
  t.mock.method(Date, "now", () => 10_000 * chain.length + spent)
  t.mock.method(globalThis, "setTimeout", (done: () => void, ms = 0) => {
    for (spent += ms; spent >= 10_000; spent -= 10_000) pass()
    setImmediate(done)
  })

  // What one run of a program sees of its node. `die` ends it, and then nothing that it has asked for comes back.
  const seeing = (pool: Pool, die: () => void) => {
    let dead = false
    const answer = async <T>(value: () => T): Promise<T> => {
      if (!dead && chance(kills)) {
        dead = true
        die()
      }
      if (dead) return await new Promise<never>(() => {})
      if (chance(between)) pass()
      const found = value()
      if (chance(lost)) throw new Error("Connection closed before the node replied")
      return found
    }
    const node: AccountNode = {
      quote: async () => await answer(() => ({
        available: plasma - pending(pool).reduce((sum, block) => sum + block.fusedPlasma, 0), base: BASE, asked: price,
      })),
      most: async () => await answer(() => plasma),
      next: async () => await answer(() => {
        const [before, height] = [last(pending(pool)) ?? last(taken()), chain.length - 1]
        return {
          height: Number(before?.height ?? 0) + 1, previousHash: before?.hash ?? EMPTY_HASH,
          momentumAcknowledged: new HashHeight(Hash.parse(chain[height]?.id ?? ""), height),
        }
      }),
      momentum: async () => await answer(() => BigInt(chain.length)),
      pending: async () => await answer(() => pending(pool)[0]),
      confirmed: async (hash) => await answer(() => taken().some((block) => same(block.hash, hash))),
      made: async (height) => await answer(() => [...taken(), ...pending(pool)].find((block) => Number(block.height) === height)?.hash),
      prove: async () => { throw new Error("The account has the plasma") },
      publish: async (block) => await answer(() => {
        const height = Number(block.height)
        const other = pool.get(height)
        const left = plasma - pending(pool).reduce((sum, each) => sum + each.fusedPlasma, 0) + (other?.fusedPlasma ?? 0)
        if (!fits(block, pool.get(height - 1) ?? last(taken())) || block.fusedPlasma > left ||
          other !== undefined && block.fusedPlasma <= other.fusedPlasma ||
          receives(block) && pending(pool).some((each) =>
            each !== other && receives(each) && same(each.fromBlockHash, block.fromBlockHash))) {
          throw new Error("The node refuses the block")
        }
        pool.set(height, block)
        known.push(block)
        tidy()
        seen.again += receives(block) || other?.data.toString() === block.data.toString() ? 0 : 1
      }),
    }
    return { answer, node }
  }
  const still = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms))

  // One run of a deposit's program.
  const start = async (deposit: string, pool: Pool, die: () => void) => {
    const { answer, node } = seeing(pool, die)
    const receive = ({ hash }: AccountBlockTemplate) => {
      const found = chain.find(({ inputs }) => inputs.some(({ send }) => send !== undefined && same(send.hash, hash)))
      const input = found?.inputs.find(({ send }) => send !== undefined && same(send.hash, hash))
      return found && input && {
        hash: `${found.id}${hash}`, data: Buffer.from([0, 0, 0, 0, 0, 0, 0, input.refused ? 0 : 1]),
        confirmationDetail: { numConfirmations: chain.length - chain.indexOf(found) },
      }
    }
    const shown = (block: AccountBlockTemplate) => {
      const { hash, height, toAddress, data } = block
      return { hash, height, toAddress, data, pairedAccountBlock: receive(block) ?? null }
    }
    const client = Object.assign(Object.create(VaultClient.prototype) as object, {
      options: { zenon: { domainId: 1 } }, beside: false, contractId: Hash.parse("00".repeat(32)),
      signer: { key, plasmaLimit: 1n, account: node, publisher: new AccountPublisher(node, key, settle) },
      zenon: {
        ledger: {
          getAccountBlocksByPage: async (_address: object, page = 0, size = 1_000) => await answer(() =>
            ({ list: [...taken(), ...pending(pool)].reverse().slice(page * size, page * size + size).map(shown) })),
          getAccountBlockByHash: async (hash: { toString(): string }) => await answer(() => {
            const block = taken().find((each) => hash.toString().endsWith(each.hash.toString()))
            if (block === undefined) return null
            if (same(hash, block.hash)) return shown(block)
            const found = receive(block)
            return found !== undefined && same(found.hash, hash) ? found : null
          }),
        },
        embedded: { settlement: {
          callL2: (_domain: number, _contract: Hash, _limit: bigint, data: Buffer, tokenStandard: TokenStandard, amount: bigint) =>
            new AccountBlockTemplate({ blockType: 2, toAddress: SETTLEMENT_ADDRESS, tokenStandard, amount, data }),
        } },
      },
    }) as unknown as VaultClient
    let held = 0
    const own = new OwnCalls({
      newest: async () => await client.newest(), received: async () => await answer(() => BigInt(accepted().length)),
    })
    return await follow({
      read: async () => {
        held = await answer(() => chain[chain.length - 1 - below(4)]?.batch ?? 0)
        const made = accepted().slice(0, held).some(({ send, reverts }) => send?.data.toString() === deposit && !reverts)
        return { state: { vault: { momentum: String(chain.length), head: String(held) }, deposit: { made } } }
      },
      decide: async ({ deposit: { made } }) => ({
        step: made ? "done" : "register", reason: "", method: made ? null : "register", evidence: null, wakeAt: null,
      }),
      pays: () => true,
      lacks: async () => await own.lacking(async () => await answer(() => BigInt(held))),
      submit: async () => {
        const hash = await client.deliver(Buffer.from(deposit), { token: ZNN_ZTS, amount: 5n })
        const { reverts } = await awaited("the receipt", async () => await answer(() => {
          const at = accepted().findIndex(({ send }) => send !== undefined && same(send.hash, hash))
          return at >= 0 && at < batch() ? { reverts: accepted()[at]?.reverts } : undefined
        }))
        if (reverts) throw new RevertedCall("register", "REVERTED", 1, 1)
      },
      wait: async (ms) => {
        assert.ok(chain.length < LONG, `world ${seed}: ${deposit} never ends`)
        await still(ms)
      },
      log: () => {},
    }, 60_000)
  }
  // Runs a program again until nobody has killed it.
  const run = async (program: (die: () => void) => Promise<unknown>) => {
    for (let done = false; !done;) {
      let die = () => {}
      const killed = new Promise<boolean>((resolve) => { die = () => resolve(false) })
      done = await Promise.race([program(() => die()).then(() => true), killed])
      if (!done) seen.killed += 1
    }
  }
  const waits = () => paid().filter((payment) => worth(payment) && !taken().some((each) =>
    receives(each) && same(each.fromBlockHash, payment.hash)))
  // One run of the program that takes payments in. One that ends by itself has left none of those that it could see at its start.
  const receiving = async (pool: Pool, die: () => void) => {
    const { answer, node } = seeing(pool, die)
    const [before, forks] = [waits(), seen.forks]
    const ledger = {
      getUnreceivedBlocksByAddress: async (_address: object, page = 0) => await answer(() => {
        const all = paid().filter(({ hash }) => !taken().some((each) => receives(each) && same(each.fromBlockHash, hash)))
        return { list: all.slice(50 * page, 50 * page + 50), count: all.length, more: false }
      }),
      getAccountInfoByAddress: async () => await answer(() => null),
    } as unknown as Parameters<typeof receiveAll>[0]
    const publisher = new AccountPublisher(node, key, settle)
    const ended = await receiveAll(ledger, key.getAddress(), publisher, (line) => {
      if (line === "RECEIVED") seen.took += 1
    }).then(() => true, () => false)
    if (ended && forks === seen.forks) {
      const left = before.filter((payment) => waits().includes(payment))
      assert.deepEqual(left, [], `world ${seed}: the program leaves ${left.length} payments`)
    }
  }
  let open = deposits.length
  await Promise.all([...deposits.map(async (deposit, at) => {
    await run(async (die) => await start(deposit, pools[at % pools.length] as Pool, die))
    open -= 1
  }), ...pays > 0 ? [(async () => {
    while (open > 0) {
      for (let some = 1 + below(60); some > 0; some -= 1) await still(10_000)
      await run(async (die) => await receiving(pools[0] as Pool, die))
    }
  })()] : []])
  // Left alone, the program takes all that waits before long.
  for (let tries = 0; waits().length > 0 && pays > 0; tries += 1) {
    assert.ok(tries < 100, `world ${seed}: ${waits().length} payments still wait`)
    await still(10_000)
    await run(async (die) => await receiving(pools[0] as Pool, die))
  }
  return seen
}

test("in random networks two programs of one account never pay a deposit twice", async (t) => {
  const all = { killed: 0, forks: 0, strays: 0, again: 0, took: 0 }
  for (const seed of seeds(150)) {
    const { killed, forks, strays, again, took, twice } = await world(t, seed)
    t.mock.reset()
    assert.equal(twice, "", `world ${seed}: ${twice}`)
    all.killed += killed
    all.forks += forks
    all.strays += strays
    all.again += again
    all.took += took
  }
  assert.ok(all.killed > 30 && all.forks > 100 && all.strays > 5 && all.again > 50 && all.took > 50, JSON.stringify(all))
})
