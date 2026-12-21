"""Evaluate the block and time budgets for the Lane A research profile."""

from dataclasses import dataclass
from typing import Optional

from regtest import require
from regtest_taproot import REFUND_DELAY, current_funding_tip
from withdrawal_authorization import REGTEST_GENESIS

from .proofs import digest32


@dataclass(frozen=True)
class ZenonLockObservation:
    chain_id: int
    momentum_hash: str
    height: int
    timestamp: int
    ptlc_id: str
    expiry: Optional[int] = None
    lock_sha256: Optional[str] = None

    def __post_init__(self):
        require(all(type(value) is int and 0 < value <= (1 << 64) - 1
                    for value in (self.chain_id, self.height, self.timestamp)),
                "Lane A requires a positive Zenon frontier")
        digest32(self.momentum_hash)
        digest32(self.ptlc_id)
        require((self.expiry is None) == (self.lock_sha256 is None), "Incomplete Zenon PTLC observation")
        if self.expiry is not None:
            require(type(self.expiry) is int and 0 < self.expiry <= (1 << 63) - 1,
                    "Lane A requires a positive Zenon expiration")
            digest32(self.lock_sha256)


@dataclass(frozen=True)
class DisclosureBudget:
    bitcoin_inclusion_blocks: int
    payout_confirmations: int
    bitcoin_wait_seconds: int
    zenon_claim_seconds: int
    bitcoin_block_seconds: int

    def __post_init__(self):
        require(all(type(value) is int and value > 0 for value in (
            self.bitcoin_inclusion_blocks, self.payout_confirmations,
            self.bitcoin_wait_seconds, self.zenon_claim_seconds, self.bitcoin_block_seconds,
        )), "Lane A disclosure budgets must be positive integers")
        # The Zenon claim deadline counts this wait, so it has to cover the blocks that the
        # Bitcoin payout budget plans for, at the assumed block interval.
        planned_blocks = self.bitcoin_inclusion_blocks + self.payout_confirmations - 1
        require(self.bitcoin_wait_seconds >= planned_blocks * self.bitcoin_block_seconds,
                "The Bitcoin wait is shorter than its planned blocks")


def require_disclosure_window(rpc, withdrawal, funding, *, approved_lock, observe_lock, budget,
                              genesis=REGTEST_GENESIS):
    """Check the approved PTLC on both sides of the Bitcoin funding read.

    The observer reads the named lock and the frontier from one validated
    state view. Bitcoin's separate time budget includes relay, fee recovery,
    confirmation and observation.
    """
    require(approved_lock.expiry is not None and withdrawal.source_network == f"zenon:{approved_lock.chain_id}" and
            withdrawal.outbox_id == approved_lock.ptlc_id, "The Bitcoin registration differs from the approved Zenon PTLC")

    def require_current_lock():
        current = observe_lock(approved_lock.ptlc_id)
        require(current.expiry is not None, "The Zenon PTLC is absent from the current frontier")
        require(current == approved_lock, "The approved Zenon PTLC observation changed")

    require_current_lock()
    tip_height = current_funding_tip(rpc, withdrawal, funding, genesis)
    require_current_lock()
    refund_height = funding.height + REFUND_DELAY
    payout_ready_height = tip_height + budget.bitcoin_inclusion_blocks + budget.payout_confirmations - 1
    require(payout_ready_height < refund_height, "Bitcoin payout confirmation budget reaches CSV maturity")
    claim_ready_time = approved_lock.timestamp + budget.bitcoin_wait_seconds + budget.zenon_claim_seconds
    require(claim_ready_time < approved_lock.expiry, "Zenon claim budget reaches PTLC expiration")
    return tip_height
