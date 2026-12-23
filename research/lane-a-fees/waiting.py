"""Price the payout's offers against miners that look ahead.

The payout has to be in a block before the depositor's refund can be. With each
block that leaves it out, the counterparty offers more: at least twice the last
offer, at least what a place costs, and at least a share of the vault
(`Terms.payout_floor`). A miner can leave the payout out of its block for the
next, larger offer, and gets that if it finds the next block as well. Once the
refund can come, a hostile depositor can offer miners nearly the whole vault for
it. That costs it no more than an honest swap, since it has the ZNN already.

`play` finds, from the last block backwards, what each mining pool does with its
block if all pools take what earns them most from this payout. It gives the fee
that the counterparty pays on average, how often the payout waits for the last
block before the refund, and how often a hostile depositor's refund comes first.
An honest depositor sends no refund, and then the payout goes on doubling its
offer.

The pools' shares are those that mempool.space counted in the week to 23 December
2026, 895 blocks, and others with a pool of 30 and of 35 percent. Miners that do
not look ahead take the first offer that pays for a place.

`tests/test_lane_a_waiting.py` checks that the offers are those of the
counterparty's program, and requires `report.txt`.

Usage, from the repository root:
    python3 -B research/lane-a-fees/waiting.py
"""

from dataclasses import replace
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lane_a.swap import FEE_CHILD_VSIZE, PAYOUT_VSIZE  # noqa: E402
from lane_a.timing import TAPROOT_DUST_SATS  # noqa: E402

COIN = 100_000_000
# The blocks that each pool found in that week. The rest found fewer than two.
WEEK = {"Foundry USA": 225, "AntPool": 187, "F2Pool": 130, "SpiderPool": 91, "ViaBTC": 80, "MARA Pool": 49,
        "Luxor": 43, "SECPOOL": 43, "Braiins Pool": 20, "OCEAN": 18, "WhitePool": 4, "Unknown": 2}
WEEK_BLOCKS = 895
# The share of a vault in the offer for the last block before the refund, and how many times each offer for a block
# before is smaller: now, and in the two versions before, both of 23 December 2026.
SCHEDULES = {"a third, threefold": (3, 3), "a quarter, fourfold": (4, 4), "a quarter, sixteenfold": (4, 16)}


def pools():
    """The shares of the hash rate, by the name of their distribution."""
    week = [blocks / WEEK_BLOCKS for blocks in WEEK.values()]
    small = [1 / WEEK_BLOCKS] * (WEEK_BLOCKS - sum(WEEK.values()))

    def with_largest(share):
        others = sorted([*week, *small], reverse=True)[1:]
        return [share, *(other * (1 - share) / sum(others) for other in others)]
    return {"none looks ahead": [1e-9] * 1_000, "the week's shares": [*week, *small],
            "one with 30 percent": with_largest(0.30), "one with 35 percent": with_largest(0.35)}


def offers(vault_sats, feerate, blocks, last=3, step=3):
    """The payout's offers with `blocks` to 1 blocks left before one that can hold the refund, if each leaves it out."""
    fee, fees = 0, {}
    for left in range(blocks, 0, -1):
        floor = vault_sats // last // step ** (left - 1)
        limit = vault_sats // 2 if left > 1 else vault_sats - TAPROOT_DUST_SATS
        fee = min(max(2 * fee, round(feerate * (PAYOUT_VSIZE + FEE_CHILD_VSIZE)), floor), limit)
        fees[left] = fee
    return fees


def play(shares, fees, vault_sats, *, hostile=False):
    """The counterparty's fee on average, as a part of the vault, how often the payout waits for the last block, and how
    often it is not in by then."""
    most = vault_sats - TAPROOT_DUST_SATS
    # What a pool can expect once the refund can come: the refund's fee, or the payout's next offer.
    values = [share * (most if hostile else min(2 * fees[1], most)) for share in shares]
    waiting = {}
    for left in sorted(fees):
        waiting[left] = [fees[left] < value for value in values]
        rest = sum(share for share, waits in zip(shares, waiting[left]) if waits)
        values = [share * max(fees[left], value) + (rest - (share if waits else 0)) * value
                  for share, value, waits in zip(shares, values, waiting[left])]
    reached, fee, last = 1.0, 0.0, 0.0
    for left in sorted(fees, reverse=True):
        rest = sum(share for share, waits in zip(shares, waiting[left]) if waits)
        fee += reached * (1 - rest) * fees[left]
        if left == 1:
            last = reached
        reached *= rest
    return fee / vault_sats, last, reached


def percent(part):
    return "0" if part == 0 else "<0.1%" if part < 0.0005 else f"{part:.1%}" if part < 0.1 else f"{part:.0%}"


def report():
    lines = []
    for vault_sats, feerate in (COIN, 5), (100_000, 5):
        lines += [f"A vault of {vault_sats:,} sats, while a place costs {feerate} sats per vB. Each cell: the part of "
                  "the vault that the counterparty pays as a fee on average, how often the payout waits for the last "
                  "block before the refund, and how often a hostile depositor's refund comes first", "",
                  "| Offers | Blocks left at first | " + " | ".join(pools()) + " |",
                  "| --- | ---: | " + " | ".join("---:" for _ in pools()) + " |"]
        for name, (last, step) in SCHEDULES.items():
            for blocks in (4, 3):
                fees = offers(vault_sats, feerate, blocks, last, step)
                cells = []
                for shares in pools().values():
                    fee, waits, _ = play(shares, fees, vault_sats)
                    _, _, lost = play(shares, fees, vault_sats, hostile=True)
                    cells.append(f"{percent(fee)}, {percent(waits)}, {percent(lost)}")
                lines.append(f"| {name} | {blocks} | " + " | ".join(cells) + " |")
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    print(report(), end="")
