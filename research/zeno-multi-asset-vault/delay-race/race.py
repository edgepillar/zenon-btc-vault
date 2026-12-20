"""Price the checkpoint and delivery delays against a miner's private branch.

The SPV-checked vault finalizes a proposed checkpoint only if no relayer
presents a heavier chain without it during `CHECKPOINT_DELAY`. It delivers a
refund only if the chain that holds the refund is still the best tip
`DELIVERY_DELAY` Momentums after the claim. A miner with a share `q` of the
hashrate can mine a private branch from the public tip and show it only to
the vault. It wins either race if its branch holds enough blocks while
being at least as heavy as the public chain, and stays at least as heavy for
the whole delay. A checkpoint on the branch needs `CHECKPOINT_DEPTH + 1`
private blocks, 8 in the fixture. A forged refund needs 7: the refund block
and its six descendants.

The miner here follows one simple strategy. It withholds every block it
finds and restarts its branch from the public tip whenever the public chain
gets ahead. It proposes as soon as its branch holds enough blocks. Every
block that it mines during the campaign is forfeited: the blocks of the
branches that it abandons, and those of the winning branch, which the vault
follows but the public chain orphans. Other strategies may do better, so
the figures bound from above the time and the rewards that a capture needs.

The model also favours the miner:

- Blocks arrive as a Poisson process, one every ten minutes on average.
  Each is the miner's with probability `q`, and every block carries the same
  work.
- The miner wins ties, because the standing relayer answers only a strictly
  heavier chain.
- Relayers present the public chain as soon as it is heavier than a best
  tip that their node's chain does not hold, as the standing relayer does,
  so a relayer's response time shortens the delay below the one modelled
  here. A recent delivery must prove the claim's anchor, so the branch that
  races is the one that recorded the refund.

Within this model the figures are exact. `tests/test_delay_race.py` checks
them against a simulation.

Usage, from the repository root:
    python3 -B research/zeno-multi-asset-vault/delay-race/race.py
"""

from dataclasses import dataclass
import math

BLOCK_SECONDS = 600
MOMENTUM_SECONDS = 10
# The average reward per block over the 15 blocks up to height 979,560,
# which `registrar-spv.md` quotes from mempool.space.
BLOCK_REWARD_BTC = 3.14
SHARES = (0.10, 0.20, 0.30, 0.40, 0.45)
# The fixture's CHECKPOINT_DEPTH, and the private blocks that a checkpoint
# and a forged refund need.
FIXTURE_DEPTH = 7
REFUND_BLOCKS = 7
CHECKPOINT_DELAYS = (30, 360, 720, 1440, 2160)
DELIVERY_DELAYS = (60, 360, 2160, 8640)
# The most blocks one finalization moves the checkpoint. Bitcoin mines them
# in eight hours on average, so a checkpoint delay of six hours leaves a
# quarter of the checkpoint's pace as slack.
MAX_ADVANCE = 48
LONGEST_DELAY = 2160
SHORTEST_DELAY = 30
# Before a finalization a recent proof can need every header from the
# checkpoint to the tip. A relayer that moves the checkpoint MAX_ADVANCE
# blocks at a time leaves the depth, the cap and the delay's blocks there.
# One that proposes again after every finalization leaves the depth and two
# delays' blocks. Above the checkpoint a call carries 44-byte compact
# headers, and 172 of them leave 624 bytes of the 8,192-byte payload for the
# call's other arguments and its transaction proof, enough on the regtest
# chains. An advance alone holds 185 headers.
PROOF_HEADERS = 172
ADVANCE_HEADERS = 185
DEPTHS = (7, 31, 55, 79, 103, 123)
# Delays for a relayer that proposes after every finalization. An hour or
# more leaves relayers time to answer a proposal.
CADENCE_DELAYS = (360, 720, 1080, 1440)
# The gas of a proposal and of a finalization on Core's blocks over 8 and
# 54 headers, from the contract tests that `registrar-spv.md` quotes.
ADVANCE_GAS = ((8, 1_294_602), (54, 3_617_326))
FINALIZE_GAS = ((8, 1_365_439), (54, 3_722_994))


def expected_blocks(momentums):
    """The Bitcoin blocks expected while `momentums` Momentums pass."""
    return momentums * MOMENTUM_SECONDS / BLOCK_SECONDS


@dataclass(frozen=True)
class Window:
    """What happens once the miner presents a branch `lead` blocks ahead,
    while a delay passes in which `blocks` blocks are expected. Expectations
    are taken over the whole window, so each one already includes the
    chance of its outcome."""

    held: float
    # The miner's blocks mined during a window that it holds.
    held_private: float
    lost: float
    # The miner's blocks mined, and the time in block intervals, until the
    # public chain gets ahead in a window that it loses.
    lost_private: float
    lost_time: float


def window(q, lead, blocks):
    p = 1 - q
    # The Poisson tail beyond this many blocks is below 1e-30 for every mean
    # used here.
    steps = int(blocks + 12 * math.sqrt(blocks) + 40)
    weights = [math.exp(-blocks)]
    for n in range(1, steps + 2):
        weights.append(weights[-1] * blocks / n)
    # at_least[n]: the probability that at least n blocks arrive in the delay.
    at_least = [0.0] * (steps + 3)
    for n in range(steps + 1, -1, -1):
        at_least[n] = at_least[n + 1] + weights[n]
    # The miner's lead after n blocks, over the paths on which it never fell
    # behind.
    leads = {lead: 1.0}
    held = weights[0]
    held_private = lost = lost_private = lost_time = 0.0
    for n in range(1, steps + 1):
        moved = {}
        behind = 0.0
        for ahead, chance in leads.items():
            moved[ahead + 1] = moved.get(ahead + 1, 0.0) + chance * q
            if ahead:
                moved[ahead - 1] = moved.get(ahead - 1, 0.0) + chance * p
            else:
                behind += chance * p
        leads = moved
        alive = sum(leads.values())
        # Of the n blocks, the miner mined (n + ahead - lead) / 2.
        mined = sum(chance * (n + ahead - lead) / 2 for ahead, chance in leads.items())
        held += weights[n] * alive
        held_private += weights[n] * mined
        # The public chain first gets ahead at the n-th block; that happens
        # within the delay if at least n blocks arrive in it.
        lost += behind * at_least[n]
        lost_private += behind * at_least[n] * (n - lead - 1) / 2
        # The n-th block's expected time on the paths where it falls within
        # the delay.
        lost_time += behind * n * at_least[n + 1]
    return Window(held, held_private, lost, lost_private, lost_time)


@dataclass(frozen=True)
class Campaign:
    # The chance that one branch captures, and the expected blocks that the
    # miner mines and the block intervals that pass on one branch.
    chance: float
    private: float
    time: float

    @property
    def days(self):
        return self.time / self.chance * BLOCK_SECONDS / 86400

    @property
    def forfeited_btc(self):
        return self.private / self.chance * BLOCK_REWARD_BTC


def campaign(q, needed, blocks):
    """One branch of the restarting miner, which needs `needed` private
    blocks and a delay in which `blocks` blocks are expected."""
    p = 1 - q
    windows = {}
    chance = private = time = 0.0
    # (miner's blocks, public blocks) on the branch, while it is not behind.
    paths = {(0, 0): 1.0}
    while paths:
        moved = {}
        for (mine, theirs), reach in paths.items():
            if mine + 1 == needed:
                lead = needed - theirs
                if lead not in windows:
                    windows[lead] = window(q, lead, blocks)
                outcome = windows[lead]
                weight = reach * q
                chance += weight * outcome.held
                private += weight * (needed * (outcome.held + outcome.lost)
                                     + outcome.held_private + outcome.lost_private)
                time += weight * (needed + theirs + outcome.held * blocks + outcome.lost_time)
            else:
                moved[(mine + 1, theirs)] = moved.get((mine + 1, theirs), 0.0) + reach * q
            if theirs + 1 <= mine:
                moved[(mine, theirs + 1)] = moved.get((mine, theirs + 1), 0.0) + reach * p
            else:
                # The public chain gets ahead: the miner abandons the branch.
                weight = reach * p
                private += weight * mine
                time += weight * (mine + theirs + 1)
        paths = moved
    return Campaign(chance, private, time)


def significant(value):
    """A value to two significant figures, with thousands separators."""
    value = float(f"{value:.2g}")
    return f"{value:,.0f}" if value >= 10 else f"{value:g}"


def days(value):
    if value < 1:
        return f"{significant(value * 24)} hours"
    if value < 365:
        text = significant(value)
        return f"{text} day" + ("" if text == "1" else "s")
    years = value / 365.25
    if years >= 1e6:
        return "over a million years"
    return f"{significant(years)} years"


def btc(value):
    if value > 21e6:
        return "over 21 million BTC"
    if value >= 1e6:
        return f"{significant(value / 1e6)} million BTC"
    return f"{significant(value)} BTC"


def cell(q, needed, momentums):
    result = campaign(q, needed, expected_blocks(momentums))
    return f"{days(result.days)}, {btc(result.forfeited_btc)}"


def deepest_delay(depth):
    """The longest checkpoint delay, within the bounds above, that keeps a
    recent proof within `PROOF_HEADERS` at `depth` when the checkpoint moves
    `MAX_ADVANCE` blocks at a time."""
    room = (PROOF_HEADERS - MAX_ADVANCE - depth) * BLOCK_SECONDS // MOMENTUM_SECONDS
    return max(SHORTEST_DELAY, min(LONGEST_DELAY, room))


def cadence_depth(momentums):
    """The deepest checkpoint that keeps a recent proof within
    `PROOF_HEADERS` when relayers propose after every finalization."""
    return int(PROOF_HEADERS - 2 * expected_blocks(momentums))


def call_gas(measured, headers):
    """A call's gas over `headers` headers, on the line through two
    measured calls."""
    (low, low_gas), (high, high_gas) = measured
    return low_gas + (high_gas - low_gas) * (headers - low) / (high - low)


def stepped_gas(depth, momentums):
    """Relaying gas a day when the checkpoint moves `MAX_ADVANCE` blocks at
    a time: each proposal presents the cap and the depth, and each
    finalization also the blocks mined during the delay."""
    moves = 86400 / BLOCK_SECONDS / MAX_ADVANCE
    headers = depth + MAX_ADVANCE
    return moves * (call_gas(ADVANCE_GAS, headers)
                    + call_gas(FINALIZE_GAS, headers + expected_blocks(momentums)))


def cadence_gas(depth, momentums):
    """Relaying gas a day when relayers propose after every finalization:
    each proposal presents the depth and one delay's blocks, and each
    finalization two delays' blocks."""
    blocks = expected_blocks(momentums)
    moves = 86400 / BLOCK_SECONDS / blocks
    return moves * (call_gas(ADVANCE_GAS, depth + blocks) + call_gas(FINALIZE_GAS, depth + 2 * blocks))


def gas(value):
    return f"{significant(value / 1e6)} million"


def duration(momentums):
    minutes = momentums * MOMENTUM_SECONDS // 60
    hours, rest = divmod(minutes, 60)
    parts = []
    if hours:
        parts.append(f"{hours} hour" + ("" if hours == 1 else "s"))
    if rest:
        parts.append(f"{rest} minutes")
    return " ".join(parts)


def header(*first):
    columns = len(first) + len(SHARES)
    return [
        "| " + " | ".join(first) + " | " + " | ".join(f"{share:.0%} share" for share in SHARES) + " |",
        "| --- | " + " | ".join("---:" for _ in range(columns - 1)) + " |",
    ]


def report():
    lines = [f"Checkpoint at depth {FIXTURE_DEPTH}, by checkpoint delay", ""]
    lines += header("Checkpoint delay")
    for momentums in CHECKPOINT_DELAYS:
        cells = [cell(q, FIXTURE_DEPTH + 1, momentums) for q in SHARES]
        lines.append(f"| {duration(momentums)} ({momentums:,} Momentums) | " + " | ".join(cells) + " |")
    lines += ["", f"Checkpoint moved {MAX_ADVANCE} blocks at a time, by depth, with the longest delay up to "
              f"{duration(LONGEST_DELAY)} that keeps a recent proof within {PROOF_HEADERS} headers", ""]
    lines += header("Checkpoint depth", "Checkpoint delay", "Relaying gas a day")
    for depth in DEPTHS:
        momentums = deepest_delay(depth)
        cells = [cell(q, depth + 1, momentums) for q in SHARES]
        lines.append(f"| {depth} | {duration(momentums)} ({momentums:,} Momentums) | "
                     f"{gas(stepped_gas(depth, momentums))} | " + " | ".join(cells) + " |")
    lines += ["", "Checkpoint moved after every delay, at the deepest checkpoint that keeps a recent proof "
              f"within {PROOF_HEADERS} headers", ""]
    lines += header("Checkpoint delay", "Checkpoint depth", "Relaying gas a day")
    for momentums in CADENCE_DELAYS:
        depth = cadence_depth(momentums)
        cells = [cell(q, depth + 1, momentums) for q in SHARES]
        lines.append(f"| {duration(momentums)} ({momentums:,} Momentums) | {depth} | "
                     f"{gas(cadence_gas(depth, momentums))} | " + " | ".join(cells) + " |")
    lines += ["", f"Forged refund of {REFUND_BLOCKS} private blocks, by delivery delay", ""]
    lines += header("Delivery delay")
    for momentums in DELIVERY_DELAYS:
        cells = [cell(q, REFUND_BLOCKS, momentums) for q in SHARES]
        lines.append(f"| {duration(momentums)} ({momentums:,} Momentums) | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(report(), end="")
