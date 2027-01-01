// Publishes the blocks of one account and sees that they land, whatever the
// network asks for them. On a network with Dynamic Plasma a Momentum takes a
// block only if it pays the price of the moment for its plasma. That price
// rises by up to a tenth with every Momentum that is more than a quarter full,
// and those that pay more come first. The SDK signs every block at the lowest
// price, so one that is signed while others push the price up stays out until
// it falls again, for as long as they like. A relayer cannot wait for that.
//
// A block here pays a quarter more than the node asks, so that it still lands
// if it misses two Momentums, and as much as the account has if that is less.
// While it is out, it is signed again with more plasma once it no longer pays
// the price, or has missed two Momentums: a node's pool replaces a block by one
// at the same height that pays more. Both versions carry the same send, so
// either one counts. The next block is made only once this one is in a
// Momentum, so that a new version never drops a later block. Plasma is not
// spent: a Momentum later it is back.
//
// A block names the newest Momentum. If a longer chain replaces that one, no
// Momentum can take the block any more, and the node lets go of it. Then it is
// signed again with a Momentum of the longer chain.
//
// A connection that breaks says nothing about a block that is on its way. So
// the node is asked whether it has the block once it is back, and the block
// is made anew only if it has not.
//
// Another program that signs for the same account can take the place of a block.
// The node then says no more than that a hash is wrong, so the publisher looks
// whose block the account has at that height.
//
// The node refuses a block that pays less than the price of the moment. That can
// have risen since the node named it, if the account has just enough for it, or
// during the minutes of proof of work that an account without enough QSR does.
// Then the publisher asks for the price again, and the work starts again too. It
// does the same if a longer chain has replaced the Momentum that the block
// names before the node has the block.
import {
  AccountBlockTemplate, computeAccountBlockHash, EMPTY_HASH, GetRequiredPowParam, HashHeight, SETTLEMENT_ADDRESS, type Hash,
  type KeyPair, type Zenon,
} from "znn-typescript-sdk"

// The plasma of a block at the node's frontier.
export interface Quote {
  // What the account has left besides its unconfirmed blocks.
  available: number
  // What the block costs at the lowest price, and at the price of the moment.
  base: number
  asked: number
}

// A block pays a quarter more than the node asks.
const MARGIN = 1.25
// The Momentums that a block may miss before it pays more.
const MISSED = 2n

// How often the network may move on before the node has one block, and so how
// often the publisher does proof of work for that.
const TRIES = 5

// The plasma that a block pays.
export const offer = (asked: number, available: number): number => Math.min(available, Math.ceil(asked * MARGIN))

// Where the account's next block goes.
export interface Place {
  height: number
  previousHash: Hash
  momentumAcknowledged: HashHeight
}

// What the publisher needs from a node, for one account.
export interface AccountNode {
  quote(tx: AccountBlockTemplate): Promise<Quote>
  // The plasma of all QSR fused for the account.
  most(): Promise<number>
  next(): Promise<Place>
  momentum(): Promise<bigint>
  // The account's lowest block that no Momentum holds yet.
  pending(): Promise<AccountBlockTemplate | undefined>
  confirmed(hash: Hash): Promise<boolean>
  publish(block: AccountBlockTemplate): Promise<void>
  // The account's block at a height, in a Momentum or not yet.
  made(height: number): Promise<Hash | undefined>
  // Signs the block with proof of work for the plasma that the account lacks.
  prove(tx: AccountBlockTemplate): Promise<AccountBlockTemplate>
}

// Tries `poll` again until it gives a value, or throws after a while. It puts
// up with a node that does not answer for a moment.
export type Settle = <T>(what: string, poll: () => Promise<T | undefined>) => Promise<T>

const among = (hash: Hash, blocks: AccountBlockTemplate[]) => blocks.some((block) => block.hash.toString() === hash.toString())
const taken = (height: number) => new Error(`Another program of the same account has made its block ${height}`)
const moved = () => new Error("The account has another last block than the program has seen")
// What the node says if the network has moved on since the publisher looked: the price has risen, somebody has taken
// back QSR that he had fused for the account, or a longer chain lacks the Momentum that the block names.
const outrun = (error: unknown) =>
  /block price is too small|not enough plasma on account|momentum-acknowledged points to missing momentum/.test(String(error))
const dropped = (height: number) => new Error(`The node no longer has the account's block ${height}. A longer chain may have ` +
  "replaced the Momentum that it names")

export class AccountPublisher {
  private readonly node: AccountNode
  private readonly key: KeyPair
  private readonly settle: Settle

  constructor(node: AccountNode, key: KeyPair, settle: Settle) {
    this.node = node
    this.key = key
    this.settle = settle
  }

  // Publishes the block and returns its hash once a Momentum holds it. With
  // `after` it goes right after that block or not at all. That one was the
  // account's last when the caller saw that the account has not made this call.
  // An earlier version of the call can lie at another node and still land. But
  // no chain that holds it has this block after `after`, so only one of them
  // counts.
  async publish(tx: AccountBlockTemplate, after?: Hash): Promise<Hash> {
    await this.finish()
    const fits = ({ previousHash }: { previousHash: Hash }) => {
      if (after !== undefined && previousHash.toString() !== after.toString()) throw moved()
    }
    for (let tries = 1; ; tries += 1) {
      const pays = await this.settle("the plasma of a block", async () => {
        const { available, asked, base } = await this.node.quote(tx)
        if (available >= asked) return offer(asked, available)
        // The blocks before may still hold some, or the price is too high and
        // falls again. An account whose QSR would not do even at the lowest
        // price does the proof of work, many minutes for one with 8 or 15 KiB.
        return await this.node.most() < base ? 0 : undefined
      })
      const place = await this.node.next()
      // Before minutes of proof of work, and after them.
      fits(place)
      const block = pays === 0 ? await this.node.prove(tx) : this.sign(tx, place, pays)
      fits(block)
      try {
        await this.hand(block)
      } catch (error) {
        if (!outrun(error)) throw error
        if (tries < TRIES) continue
        if (pays > 0 || !/price/.test(String(error))) throw error
        throw new Error(`The price of plasma has risen during each of ${TRIES} proofs of work. Fuse QSR for the account`, { cause: error })
      }
      return await this.land(block, pays > 0)
    }
  }

  // Waits for a block that an earlier run left behind, which goes first. Only
  // a call to Settlement is this program's own to sign again. That run may
  // have signed it more than once, and a Momentum can take a version that this
  // one never saw. So any block in its place ends the wait.
  async finish(): Promise<void> {
    const left = await this.node.pending()
    if (left !== undefined) await this.land(left, left.toAddress.toString() === SETTLEMENT_ADDRESS.toString(), true)
  }

  private sign(tx: AccountBlockTemplate, place: Place, fusedPlasma: number): AccountBlockTemplate {
    const { height, previousHash, momentumAcknowledged } = place
    const block = new AccountBlockTemplate({
      blockType: tx.blockType, toAddress: tx.toAddress, amount: BigInt(tx.amount.toString()), tokenStandard: tx.tokenStandard,
      fromBlockHash: tx.fromBlockHash, data: tx.data, address: this.key.getAddress(), publicKey: this.key.getPublicKey(),
      height, previousHash, momentumAcknowledged, fusedPlasma, difficulty: 0, nonce: "0000000000000000",
    })
    block.hash = computeAccountBlockHash(block)
    block.signature = this.key.sign(block.hash.getBytes())
    return block
  }

  // Gives the node a block. If it did not answer, or refused, it says itself
  // whether it has the block. `versions` are those that went before.
  private async hand(block: AccountBlockTemplate, versions: AccountBlockTemplate[] = []): Promise<void> {
    try {
      await this.node.publish(block)
    } catch (error) {
      const { made } = await this.settle(`the node to say whether it has ${block.hash}`, async () =>
        ({ made: await this.node.made(block.height) }))
      if (made !== undefined && among(made, [block])) return
      throw made === undefined || among(made, versions) ? error : taken(block.height)
    }
  }

  // Waits until a Momentum holds the block or, if `again`, another version of
  // it, which pays more or names a newer Momentum. With `any` it takes whatever
  // block has its place, or none if the node has let go of it.
  private async land(block: AccountBlockTemplate, again: boolean, any = false): Promise<Hash> {
    const versions = [block]
    let since: bigint | undefined
    return await this.settle(`a Momentum to take ${block.hash}`, async () => {
      for (const { hash } of versions) {
        if (await this.node.confirmed(hash)) return hash
      }
      const made = await this.node.made(block.height)
      if (made !== undefined && !among(made, versions) && await this.node.confirmed(made)) {
        if (any) return made
        throw taken(block.height)
      }
      const gone = made === undefined
      if (gone && any) return block.hash
      if (!again && gone) throw dropped(block.height)
      if (!again) return undefined
      const last = versions[versions.length - 1]
      const { fusedPlasma: pays } = last
      const { available, asked } = await this.node.quote(block)
      const now = await this.node.momentum()
      since ??= now
      if (!gone && asked <= pays && now < since + MISSED) return undefined
      // The new version takes the plasma of the last one too, which is free
      // again if the node has let go of that.
      const more = offer(Math.max(asked, pays), gone ? available : available + pays)
      if (more < asked || !gone && more <= pays) return undefined
      // If the block before has changed as well, that may be this call in a
      // version that another node had kept. So the caller has to look again.
      const place = gone ? await this.node.next() : last
      if (place.height !== last.height || place.previousHash.toString() !== last.previousHash.toString()) throw dropped(block.height)
      const next = this.sign(block, place, more)
      try {
        await this.hand(next, versions)
      } catch (error) {
        // A Momentum may have taken the last version meanwhile.
        if (await this.node.confirmed(last.hash)) return undefined
        throw error
      }
      versions.push(next)
      since = now
      return undefined
    })
  }
}

// The node behind the SDK's client. The SDK leaves out what the node asks at
// the price of the moment, so the quote is read as the node gives it.
export function accountNode(zenon: Zenon, key: KeyPair): AccountNode {
  const address = key.getAddress()
  const { ledger, embedded: { plasma } } = zenon
  return {
    quote: async (tx) => {
      const param = new GetRequiredPowParam(address, tx.blockType, tx.toAddress, tx.data)
      if (zenon.client === undefined) throw new Error("The Zenon node is not connected")
      const answer = await zenon.client.sendRequest("embedded.plasma.getRequiredPoWForAccountBlock", [param.toJson()]) as {
        availablePlasma: number; basePlasma: number; requiredFusedPlasma?: number
      }
      return { available: answer.availablePlasma, base: answer.basePlasma, asked: answer.requiredFusedPlasma ?? answer.basePlasma }
    },
    most: async () => (await plasma.get(address)).maxPlasma,
    next: async () => {
      const [frontier, momentum] = [await ledger.getFrontierAccountBlock(address), await ledger.getFrontierMomentum()]
      return {
        height: (frontier?.height ?? 0) + 1, previousHash: frontier?.hash ?? EMPTY_HASH,
        momentumAcknowledged: new HashHeight(momentum.hash, momentum.height),
      }
    },
    momentum: async () => BigInt((await ledger.getFrontierMomentum()).height),
    pending: async () => {
      const { list } = await ledger.getUnconfirmedBlocksByAddress(address)
      return list.reduce<AccountBlockTemplate | undefined>((lowest, block) =>
        lowest === undefined || block.height < lowest.height ? block : lowest, undefined)
    },
    confirmed: async (hash) => (await ledger.getAccountBlockByHash(hash))?.confirmationDetail !== undefined,
    publish: async (block) => { await ledger.publishRawTransaction(block) },
    made: async (height) => {
      const { list: [block] } = await ledger.getAccountBlocksByHeight(address, height, 1)
      return block?.hash
    },
    prove: async (tx) => await zenon.prepareBlock(tx, key),
  }
}
