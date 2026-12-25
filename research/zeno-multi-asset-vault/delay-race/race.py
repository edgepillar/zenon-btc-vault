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

The miner here plays as well as it can. At any time it may give up its
branch and start another one at the public tip, also if it goes on with one
that has fallen behind for a while. `best` finds the strategy that captures
soonest on average, and the one that loses the fewest blocks. A block is lost
if its branch is given up while it is not ahead, or wins, since the public
chain then orphans it. A branch that is ahead can be published instead,
which returns its rewards. So no other strategy does better in this model.

The model favours the miner:

- Blocks arrive as a Poisson process, one every ten minutes on average.
  Each is the miner's with probability `q`, and every block carries the same
  work.
- The miner wins ties, because the standing relayer answers only a strictly
  heavier chain.
- A branch may stay behind for any time. In the vault the public chain's own
  proposals would pass their delay meanwhile, and end the branch.

It favours the vault in one point. Relayers present the public chain as soon
as it is heavier than a best tip that their node's chain does not hold. A
real one takes some minutes, and nobody shows a lead of the public chain that
ends before. `through` counts that, and the last table says how much more
often a miner then gets through a delay. The prices fall by no more than
that. A recent delivery must prove the claim's anchor, so the branch that
races is the one that holds it.

A pool with more than a third of the hashrate can also gain by holding its
blocks back at first, which this does not count. For such a pool the time
says more than the lost rewards.

`tests/test_delay_race.py` checks the figures against a simulation of the
strategies that `best` finds.

Usage, from the repository root:
    python3 -B research/zeno-multi-asset-vault/delay-race/race.py
"""

from dataclasses import dataclass
from functools import lru_cache
import math
from operator import mul

BLOCK_SECONDS = 600
MOMENTUM_SECONDS = 10
# The average reward per block over the 15 blocks up to height 979,560,
# which `registrar-spv.md` quotes from mempool.space.
BLOCK_REWARD_BTC = 3.14
SHARES = (0.10, 0.20, 0.30, 0.40, 0.45)
# The fixture's CHECKPOINT_DEPTH.
FIXTURE_DEPTH = 7
CHECKPOINT_DELAYS = (30, 360, 720, 1440, 2160)
# Refund depths with their delivery delays: the fixture's depth with longer
# delays, then deeper refunds with a day's delay.
DELIVERIES = ((7, 60), (7, 360), (7, 2160), (7, 8640), (72, 8640), (144, 8640))
# The vault on a light client, under its rules for mainnet: a forged refund
# needs a branch with 144 blocks from the refund on that has led for six
# hours, and the client's root moves onto one with 576.
LIGHT = (("A forged refund", 144, 2160), ("The client's root", 576, 2160))
# The most blocks one finalization moves the checkpoint. Bitcoin mines them
# in eight hours on average, so a checkpoint delay of six hours leaves a
# quarter of the checkpoint's pace as slack.
MAX_ADVANCE = 48
LONGEST_DELAY = 2160
# How long relayers take to show the public chain, for the last table.
RESPONSES = (6, 18, 60)
# The most headers above the checkpoint that one call carries on a mainnet
# deployment, about 90 million gas of the 100 million that an input may use.
MAX_HEADERS = 1700
# The longest that one pause of Settlement's submissions lasts, in days.
PAUSE_DAYS = 7
# Checkpoint depths with their delays: the fixture's depth at the longest
# delay, then deeper ones at an hour and at that delay.
SETTINGS = ((7, 2160), (144, 360), (144, 2160), (288, 360), (288, 2160), (432, 360), (432, 2160), (576, 360),
            (576, 2160))
# The gas of a proposal and of a finalization on Core's blocks over 8 and
# 54 headers, from the contract tests that `registrar-spv.md` quotes.
ADVANCE_GAS = ((8, 1_340_384), (54, 3_672_952))
FINALIZE_GAS = ((8, 1_493_494), (54, 3_869_860))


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


@lru_cache(maxsize=None)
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
    # The chance of each lead of the miner after n blocks, over the paths on
    # which it never fell behind.
    leads = [0.0] * lead + [1.0]
    held = weights[0]
    held_private = lost = lost_private = lost_time = 0.0
    for n in range(1, steps + 1):
        behind = leads[0] * p
        leads = [up * q + down * p for up, down in zip([0.0, *leads], [*leads[1:], 0.0, 0.0])]
        alive = sum(leads)
        # Of the n blocks, the miner mined (n + ahead - lead) / 2.
        mined = ((n - lead) * alive + sum(map(mul, leads, range(len(leads))))) / 2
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


def through(q, momentums, response):
    """The chance that a branch level with the public chain gets through a
    delay, if relayers show a lead of the public chain `response` Momentums
    after it began. It goes on by Momentums, with one block in each at most.

    Against an instant answer the chance grows by about the exponential of
    the public chain's blocks in that time, however long the delay is."""
    found = 1 - math.exp(-MOMENTUM_SECONDS / BLOCK_SECONDS)
    up, down, stay = found * q, found * (1 - q), 1 - found
    # More blocks than these ahead or behind come too seldom to count.
    ahead, behind = [1.0] + [0.0] * 120, 10
    # By the lead's age, and then by the blocks that the branch is behind.
    leads = [[0.0] * (behind + 2) for _ in range(response)]
    for _ in range(momentums):
        level = sum(row[1] for row in leads) * up
        begun = [0.0, ahead[0] * down] + [0.0] * behind
        # A lead that has lasted for the response time is shown, and ends the delay.
        leads = [begun, *([0.0, *(row[k] * stay + (row[k - 1] * down if k > 1 else 0.0) + row[k + 1] * up
                                  for k in range(1, behind + 1)), 0.0] for row in leads[:-1])][:response]
        ahead = [level + ahead[0] * stay + ahead[1] * down,
                 *(ahead[k] * stay + ahead[k - 1] * up + ahead[k + 1] * down for k in range(1, 120)), 0.0]
    return sum(ahead) + sum(map(sum, leads))


def catch_up(q, behind, end):
    """The chance that a branch `behind` blocks behind draws level before it
    is `end` blocks behind, and the blocks expected until either."""
    if behind >= end:
        return 0.0, 0.0
    ratio = q / (1 - q)
    lost = (1 - ratio ** behind) / (1 - ratio ** end)
    return 1 - lost, (behind - end * lost) / (2 * q - 1)


@dataclass(frozen=True)
class Strategy:
    """The best strategy for one aim. `cost` is the expected price of one
    capture: block intervals, or blocks that the miner loses. While its
    branch holds fewer than `needed` blocks the miner goes on with it at each
    of the `stays`, its own and the public blocks since the fork. Later it
    gives up when it is `end` blocks behind."""

    cost: float
    stays: frozenset
    end: int


def best(q, needed, blocks, *, soonest):
    """The strategy that captures soonest on average, or the one that loses
    the fewest blocks. The miner needs `needed` private blocks and a delay in
    which `blocks` blocks are expected.

    A capture is worth a prize, and the best strategy for a prize is found
    from the end backwards. What that strategy costs per capture is the next
    prize, until no strategy is worth more than it costs."""
    p = 1 - q
    # What a block costs, on average and when it is the public chain's.
    share, theirs = (1.0, 1.0) if soonest else (q, 0.0)
    windows = [window(q, lead, blocks) for lead in range(needed + 1)]
    spent = [w.held * blocks + w.lost_time if soonest else w.held_private + w.lost_private for w in windows]

    def plan(prize, stays=None):
        """The chance and the cost of the best strategy for a prize, and
        where it gives up. It adds the states in which it goes on to `stays`."""
        # With enough blocks, a branch that is behind has to draw level, and then to hold that for the delay. If it
        # falls behind again, it may draw level again.
        level, top = windows[0], None
        for end in range(1, 400):
            chance, steps = catch_up(q, 1, end)
            again = 1 - level.lost * chance
            wins, costs = level.held / again, (spent[0] + level.lost * steps * share) / again
            worth = chance * (prize * wins - costs) - steps * share
            if top is None or worth > top[0]:
                top = worth, end, wins, costs
            elif end > top[1] + 40:
                break
        _, end, wins, costs = top
        # The chance of a capture and the expected cost, by the public blocks, for a branch with one block more.
        ahead = [catch_up(q, behind, end) for behind in range(end + 1)]
        ahead = [(chance * wins, steps * share + chance * costs) for chance, steps in ahead]
        chances = [w.held + w.lost * ahead[1][0] for w in reversed(windows)] + [chance for chance, _ in ahead[1:]]
        outlay = [cost + w.lost * ahead[1][1] for w, cost in zip(reversed(windows), reversed(spent))]
        outlay += [cost for _, cost in ahead[1:]]
        for a in range(needed - 1, -1, -1):
            chance = cost = 0.0
            # So far behind that the miner gives up a branch with one block more, it gives up this one as well.
            while chances and chances[-1] == outlay[-1] == 0:
                chances.pop()
                outlay.pop()
            if not chances:
                return 0.0, 0.0, end
            for b in range(len(chances) - 1, -1, -1):
                if a == b == 0:
                    # If the public chain finds the first block, the miner starts from that.
                    chance = cost = 0.0
                chance = q * chances[b] + p * chance
                cost = q * (outlay[b] + 1) + p * (cost + theirs)
                # A branch that is ahead gets its rewards back when the miner publishes it.
                returned = float(a) if a > b and not soonest else 0.0
                if prize * chance - cost <= returned and a + b:
                    chance, cost = 0.0, -returned
                elif stays is not None:
                    stays.add((a, b))
                chances[b], outlay[b] = chance, cost
        return chances[0], outlay[0], end
    prize = 1e300
    chance, cost, _ = plan(prize)
    while chance > 0 and cost / chance < prize * (1 - 1e-9):
        prize = cost / chance
        chance, cost, _ = plan(prize)
    # A little more than the capture costs, so that rounding does not end the strategy at once.
    stays = set()
    _, _, end = plan(prize * (1 + 1e-9), stays)
    return Strategy(prize, frozenset(stays), end)


def days_until(strategy):
    return strategy.cost * BLOCK_SECONDS / 86400


def lost_btc(strategy):
    return strategy.cost * BLOCK_REWARD_BTC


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
    """The shortest expected time until a capture, and the fewest rewards
    that one can cost. Two different strategies reach them."""
    blocks = expected_blocks(momentums)
    return (f"{days(days_until(best(q, needed, blocks, soonest=True)))}, "
            f"{btc(lost_btc(best(q, needed, blocks, soonest=False)))}")


def standstill(depth, momentums):
    """How many days the checkpoint may stand still before the public chain
    is `MAX_HEADERS` above it. Before a finalization the tip is already the
    depth, the cap and the delay's blocks above it."""
    return (MAX_HEADERS - depth - MAX_ADVANCE - expected_blocks(momentums)) * BLOCK_SECONDS / 86400


def recovery(momentums):
    """How many days after a pause of `PAUSE_DAYS` the checkpoint is as close
    to the tip as before, when it moves `MAX_ADVANCE` blocks a delay."""
    return PAUSE_DAYS / (MAX_ADVANCE / expected_blocks(momentums) - 1)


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
    lines += ["", f"Checkpoint moved {MAX_ADVANCE} blocks at a time, by depth and delay, with the time that it may "
              f"stand still before the public chain is {MAX_HEADERS:,} blocks above it, and that it needs to catch up "
              f"after a pause of {PAUSE_DAYS} days", ""]
    lines += header("Checkpoint depth", "Checkpoint delay", "Standstill", "Catching up", "Relaying gas a day")
    for depth, momentums in SETTINGS:
        cells = [cell(q, depth + 1, momentums) for q in SHARES]
        pauses = f"{days(standstill(depth, momentums))} | {days(recovery(momentums))}"
        lines.append(f"| {depth} | {duration(momentums)} | {pauses} | {gas(stepped_gas(depth, momentums))} | "
                     + " | ".join(cells) + " |")
    lines += ["", "Forged refund, by the blocks that the vault asks for and the delivery delay", ""]
    lines += header("Refund depth", "Delivery delay")
    for blocks, momentums in DELIVERIES:
        cells = [cell(q, blocks, momentums) for q in SHARES]
        lines.append(f"| {blocks} | {duration(momentums)} ({momentums:,} Momentums) | " + " | ".join(cells) + " |")
    lines += ["", "The vault on a light client, by what a miner captures with a private branch", ""]
    lines += header("Capture", "Blocks", "Delay")
    for name, blocks, momentums in LIGHT:
        cells = [cell(q, blocks, momentums) for q in SHARES]
        lines.append(f"| {name} | {blocks} | {duration(momentums)} | " + " | ".join(cells) + " |")
    lines += ["", "How much more often a miner gets through a delay of any length if relayers take a time to answer",
              ""]
    lines += header("Response")
    for response in RESPONSES:
        cells = [f"{through(q, 360, response) / through(q, 360, 0):.2f} times" for q in SHARES]
        minutes = response * MOMENTUM_SECONDS // 60
        lines.append(f"| {minutes} minute{'' if minutes == 1 else 's'} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(report(), end="")
