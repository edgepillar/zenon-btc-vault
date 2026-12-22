"""Evaluate the block and time budgets for the Lane A research profile."""

from dataclasses import dataclass
from math import ceil, exp
from typing import Optional

from regtest import RegtestError, require
from regtest_taproot import REFUND_DELAY, current_funding_tip
from withdrawal_authorization import REGTEST_GENESIS

from vault_evidence.proofs import digest32


# The PTLC contract's point type for a BIP 340 key, which a Schnorr signature by the scalar opens.
BIP340_POINT = 1
# A Zenon node drops at most this many Momentums to follow a longer chain, LegacyMaxReorgDepth in go-zenon-v1.
ZENON_REORG_MOMENTUMS = 30


class NotYet(RegtestError):
    """A check that a later look at the same swap can pass."""


def require_by_now(condition, message):
    if not condition:
        raise NotYet(message)


@dataclass(frozen=True)
class AgreedLock:
    """What the depositor expects of the Zenon lock, from the swap's terms and not from the lock itself."""

    amount: str
    token: str
    recipient: str
    point: str


@dataclass(frozen=True)
class ZenonLockObservation:
    chain_id: int
    momentum_hash: str
    height: int
    timestamp: int
    ptlc_id: str
    expiry: Optional[int] = None
    lock_sha256: Optional[str] = None
    amount: Optional[str] = None
    token: Optional[str] = None
    recipient: Optional[str] = None
    point_type: Optional[int] = None
    point: Optional[str] = None
    # The Momentum in which the contract created the lock.
    lock_height: Optional[int] = None

    def __post_init__(self):
        require(all(type(value) is int and 0 < value <= (1 << 64) - 1
                    for value in (self.chain_id, self.height, self.timestamp)),
                "Lane A requires a positive Zenon frontier")
        digest32(self.momentum_hash)
        digest32(self.ptlc_id)
        lock = (self.expiry, self.lock_sha256, self.amount, self.token, self.recipient, self.point_type, self.point,
                self.lock_height)
        require(len({value is None for value in lock}) == 1, "Incomplete Zenon PTLC observation")
        if self.expiry is not None:
            require(type(self.expiry) is int and 0 < self.expiry <= (1 << 63) - 1,
                    "Lane A requires a positive Zenon expiration")
            require(type(self.lock_height) is int and 0 < self.lock_height <= self.height,
                    "The Zenon lock is newer than the frontier")
            digest32(self.lock_sha256)


# Bitcoin Core's limit on the size of a TRUC child, in virtual bytes, and the least value of a Taproot output.
TRUC_CHILD_VSIZE = 1_000
TAPROOT_DUST_SATS = 330


def unpinnable_fee(parent_vsize, child_vsize, feerate, increment=1):
    """The fee, in sats, with which the payout's fee child outbids any other child on the same anchor.

    Anyone can spend the payout's anchor. A node that saw a stranger's child first takes ours only if ours pays more
    sats than that child did, and `increment` sat/vB for its own size besides. A TRUC child has at most 1,000 vB. If
    the stranger's package paid `feerate`, the rate that confirms in time, the payout would confirm with it and at the
    stranger's cost. So the most that ours ever has to outbid is a package of that size that pays just less.
    """
    return ceil((parent_vsize + TRUC_CHILD_VSIZE) * feerate) + ceil(child_vsize * increment)


def require_fee_reserve(sponsor_sats, parent_vsize, child_vsize, feerate):
    """The counterparty's check before it reveals the secret: its sponsor coin can pay `unpinnable_fee` and still
    leave a change output. Returns that fee.

    Once the payout is public the depositor knows the secret, and it gains if the payout does not confirm before the
    CSV refund. The counterparty's own node would not show a stranger's child that holds the payout back elsewhere.
    """
    fee = unpinnable_fee(parent_vsize, child_vsize, feerate)
    require(sponsor_sats - fee >= TAPROOT_DUST_SATS, "The sponsor coin cannot outbid a hostile fee child")
    return fee


@dataclass(frozen=True)
class DisclosureBudget:
    funding_confirmations: int
    bitcoin_inclusion_blocks: int
    payout_confirmations: int
    bitcoin_wait_seconds: int
    zenon_claim_seconds: int
    bitcoin_block_seconds: int

    def __post_init__(self):
        require(all(type(value) is int and value > 0 for value in (
            self.funding_confirmations, self.bitcoin_inclusion_blocks, self.payout_confirmations,
            self.bitcoin_wait_seconds, self.zenon_claim_seconds, self.bitcoin_block_seconds,
        )), "Lane A disclosure budgets must be positive integers")
        # The Zenon claim deadline counts this wait, so it has to cover the blocks that the
        # Bitcoin payout budget plans for, at the assumed block interval.
        planned_blocks = self.bitcoin_inclusion_blocks + self.payout_confirmations - 1
        require(self.bitcoin_wait_seconds >= planned_blocks * self.bitcoin_block_seconds,
                "The Bitcoin wait is shorter than its planned blocks")


def late_probability(blocks, seconds, block_seconds):
    """The chance that `blocks` more blocks take longer than `seconds`, if they arrive independently, one every
    `block_seconds` on average."""
    expected = seconds / block_seconds
    term = total = 1.0
    for count in range(1, blocks):
        term *= expected / count
        total += term
    return exp(-expected) * total


def block_wait_seconds(blocks, block_seconds, tolerance):
    """The shortest whole number of seconds that `blocks` more blocks outlast with a chance of at most
    `tolerance`."""
    low, high = 0, block_seconds
    while late_probability(blocks, high, block_seconds) > tolerance:
        low, high = high, 2 * high
    while high - low > 1:
        middle = (low + high) // 2
        if late_probability(blocks, middle, block_seconds) > tolerance:
            low = middle
        else:
            high = middle
    return high


@dataclass(frozen=True)
class RefundBudget:
    """What the depositor assumes about the Zenon lock and its CSV refund before it signs.

    The lock has `lock_confirmations`, counting the Momentum that created it. The refund confirms in one of its
    first `refund_inclusion_blocks` valid blocks and needs `refund_confirmations`. `bitcoin_block_seconds` is the
    slowest average interval to plan for, and `tolerance` the accepted chance that the blocks still take longer.
    """

    lock_confirmations: int
    refund_inclusion_blocks: int
    refund_confirmations: int
    zenon_claim_seconds: int
    bitcoin_block_seconds: int
    tolerance: float

    def __post_init__(self):
        require(all(type(value) is int and value > 0 for value in (
            self.lock_confirmations, self.refund_inclusion_blocks, self.refund_confirmations,
            self.zenon_claim_seconds, self.bitcoin_block_seconds,
        )), "Lane A refund budgets must be positive integers")
        require(type(self.tolerance) is float and 1e-12 <= self.tolerance <= 1e-3,
                "The refund budget must accept a small chance of slow blocks")

    def seconds(self, blocks_to_maturity):
        """The time from now until the refund has confirmed and a late Zenon claim could still follow."""
        blocks = blocks_to_maturity + self.refund_inclusion_blocks + self.refund_confirmations - 2
        return block_wait_seconds(blocks, self.bitcoin_block_seconds, self.tolerance) + self.zenon_claim_seconds


def observed_funding_tip(rpc, withdrawal, funding, approved_lock, observe_lock, genesis):
    """The Bitcoin tip, read while the approved Zenon lock stayed in place."""
    require(approved_lock.expiry is not None and withdrawal.source_network == f"zenon:{approved_lock.chain_id}" and
            withdrawal.outbox_id == approved_lock.ptlc_id, "The Bitcoin registration differs from the approved Zenon PTLC")

    def require_current_lock():
        current = observe_lock(approved_lock.ptlc_id)
        require(current.expiry is not None, "The Zenon PTLC is absent from the current frontier")
        require_by_now(current == approved_lock, "The approved Zenon PTLC observation changed")

    require_current_lock()
    best = rpc.call("getbestblockhash")
    try:
        tip_height = current_funding_tip(rpc, withdrawal, funding, genesis)
    except RegtestError:
        require_by_now(rpc.call("getbestblockhash") == best, "The Bitcoin tip moved during the check")
        raise
    require_current_lock()
    return tip_height


def require_agreed_lock(lock, agreed):
    """The lock pays the agreed amount of the agreed token to the depositor, for the scalar of the agreed point.

    The payout reveals that one scalar and nothing else, so a lock to another point, to another address or of
    another amount leaves the depositor with less than it gave its signature for.
    """
    require(lock.expiry is not None, "The Zenon PTLC is absent from the current frontier")
    require(lock.point_type == BIP340_POINT and lock.point == agreed.point,
            "The Zenon lock opens with another secret than the payout reveals")
    require(lock.recipient == agreed.recipient, "The Zenon lock pays another address than the depositor's")
    require((lock.token, lock.amount) == (agreed.token, agreed.amount), "The Zenon lock holds another amount or token")


def require_buried_lock(lock, confirmations):
    """The Zenon chain can no longer drop the lock.

    If it did, the counterparty could spend the same ZNN elsewhere on the other branch and still complete the
    payout. A node keeps every Momentum that has `ZENON_REORG_MOMENTUMS` others on top.
    """
    require_by_now(lock.height - lock.lock_height + 1 >= confirmations,
                   "The Zenon lock is not buried deeply enough to sign")


def require_lock_before_signing(rpc, withdrawal, funding, *, approved_lock, observe_lock, agreed, budget,
                                genesis=REGTEST_GENESIS):
    """All that the depositor checks about the Zenon lock before it signs: its terms, then its depth, then that it
    outlasts the depositor's refund."""
    require_agreed_lock(approved_lock, agreed)
    require_buried_lock(approved_lock, budget.lock_confirmations)
    return require_refund_first(rpc, withdrawal, funding, approved_lock=approved_lock, observe_lock=observe_lock,
                                budget=budget, genesis=genesis)


def require_refund_first(rpc, withdrawal, funding, *, approved_lock, observe_lock, budget, genesis=REGTEST_GENESIS):
    """The depositor's check before it signs: its refund must confirm before the Zenon lock can expire.

    Once the depositor has signed, only the counterparty decides when to complete the payout. If the lock expired
    first, the counterparty could reclaim the ZNN and then still take the BTC, until the refund confirms. No check
    that the counterparty runs protects the depositor from that.
    """
    tip_height = observed_funding_tip(rpc, withdrawal, funding, approved_lock, observe_lock, genesis)
    blocks_to_maturity = max(1, funding.height + REFUND_DELAY - tip_height)
    require(approved_lock.timestamp + budget.seconds(blocks_to_maturity) < approved_lock.expiry,
            "The Zenon lock could expire before the depositor's refund confirms")
    return tip_height


def require_disclosure_window(rpc, withdrawal, funding, *, approved_lock, observe_lock, budget,
                              genesis=REGTEST_GENESIS):
    """Check the approved PTLC on both sides of the Bitcoin funding read, before the payout is completed.

    Completing the payout makes the secret public. If the funding could still leave the chain, the depositor could
    claim the ZNN and spend the same coins elsewhere, so the funding first has to be buried.

    The observer reads the named lock and the frontier from one validated
    state view. Bitcoin's separate time budget includes relay, fee recovery,
    confirmation and observation.
    """
    tip_height = observed_funding_tip(rpc, withdrawal, funding, approved_lock, observe_lock, genesis)
    require_by_now(tip_height - funding.height + 1 >= budget.funding_confirmations,
                   "The vault's funding is not buried deeply enough to reveal the secret")
    refund_height = funding.height + REFUND_DELAY
    payout_ready_height = tip_height + budget.bitcoin_inclusion_blocks + budget.payout_confirmations - 1
    require(payout_ready_height < refund_height, "Bitcoin payout confirmation budget reaches CSV maturity")
    claim_ready_time = approved_lock.timestamp + budget.bitcoin_wait_seconds + budget.zenon_claim_seconds
    require(claim_ready_time < approved_lock.expiry, "Zenon claim budget reaches PTLC expiration")
    return tip_height
