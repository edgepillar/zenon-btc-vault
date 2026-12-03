"""Evaluate the block and time budgets for the Lane A research profile."""

from dataclasses import dataclass

from regtest import require
from regtest_taproot import REFUND_DELAY, current_funding_tip


@dataclass(frozen=True)
class DisclosureBudget:
    bitcoin_inclusion_blocks: int
    payout_confirmations: int
    bitcoin_wait_seconds: int
    zenon_claim_seconds: int

    def __post_init__(self):
        require(all(type(value) is int and value > 0 for value in (
            self.bitcoin_inclusion_blocks, self.payout_confirmations,
            self.bitcoin_wait_seconds, self.zenon_claim_seconds,
        )), "Lane A disclosure budgets must be positive integers")


def require_disclosure_window(rpc, withdrawal, funding, *, momentum_time, ptlc_expiry, budget):
    """Check timing for a validated, still-open PTLC and registered regtest outpoint.

    The caller supplies the Zenon state from a validated observation. The
    Bitcoin wait budget is elapsed time. It includes relay, fee recovery,
    confirmation and observation, without converting heights to seconds.
    """
    require(type(momentum_time) is int and type(ptlc_expiry) is int and
            0 < momentum_time <= (1 << 63) - 1 and 0 < ptlc_expiry <= (1 << 63) - 1,
            "Lane A requires positive Zenon timestamps")
    tip_height = current_funding_tip(rpc, withdrawal, funding)
    refund_height = funding.height + REFUND_DELAY
    payout_ready_height = tip_height + budget.bitcoin_inclusion_blocks + budget.payout_confirmations - 1
    require(payout_ready_height < refund_height, "Bitcoin payout confirmation budget reaches CSV maturity")
    claim_ready_time = momentum_time + budget.bitcoin_wait_seconds + budget.zenon_claim_seconds
    require(claim_ready_time < ptlc_expiry, "Zenon claim budget reaches PTLC expiration")
    return tip_height
