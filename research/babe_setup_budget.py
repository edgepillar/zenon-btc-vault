"""Estimate BABE cut-and-choose storage using the paper's serialized instance size."""

from decimal import Decimal
from math import comb, log2


# BABE §9 describes a two-party setup, with N candidates and M finalized instances.
# https://docs.babylonlabs.io/papers/BABE_Research_Paper_Jan_2026.pdf#page=45
INSTANCE_MIB = Decimal("22.16")
TARGET_BITS = 100
SESSIONS = 8


def minimum_candidates(finalized, target):
    lower, upper = finalized, 2 * finalized
    while comb(upper, finalized) < target:
        upper *= 2
    while upper - lower > 1:
        midpoint = (lower + upper) // 2
        if comb(midpoint, finalized) >= target:
            upper = midpoint
        else:
            lower = midpoint
    return upper


def minimum_serialized_peak(sessions, target):
    finalized = 1
    candidates = minimum_candidates(finalized, target)
    best_count = (sessions - 1) * finalized + candidates
    best = candidates, finalized
    # Each candidate batch contains at least its own finalized instances.
    while finalized * sessions <= best_count:
        candidates = minimum_candidates(finalized, target)
        count = (sessions - 1) * finalized + candidates
        if count < best_count:
            best_count = count
            best = candidates, finalized
        finalized += 1
    return best


def gib(instances):
    return INSTANCE_MIB * instances / 1024


def main():
    per_selection = 1 << TARGET_BITS
    best = minimum_serialized_peak(SESSIONS, per_selection)
    rows = [(307, 6), (2_268, 4)]
    rows += [(minimum_candidates(m, per_selection), m) for m in (6, 16, 20, 24, 32)]
    rows.append(best)
    print("| Candidates | Finalized | Setup bits | Retained GiB | Sequential GiB |")
    print("| ---: | ---: | ---: | ---: | ---: |")
    for candidates, finalized in rows:
        retained = gib(finalized * SESSIONS)
        sequential = gib(candidates + finalized * (SESSIONS - 1))
        bits = log2(comb(candidates, finalized))
        print(f"| {candidates:,} | {finalized} | {bits:.3f} | {retained:,.3f} | {sequential:,.3f} |")

    # Bound any failed selection across the sessions by SESSIONS / C(N, M).
    candidates, finalized = minimum_serialized_peak(SESSIONS, SESSIONS * per_selection)
    bits = log2(comb(candidates, finalized)) - log2(SESSIONS)
    retained = gib(finalized * SESSIONS)
    sequential = gib(candidates + finalized * (SESSIONS - 1))
    print(f"\n{SESSIONS} selections combined, at least {TARGET_BITS} bits:")
    print(f"{candidates:,} candidates, {finalized} finalized, combined bound {bits:.3f} bits, "
          f"{retained:,.3f} GiB retained, {sequential:,.3f} GiB sequential peak")


if __name__ == "__main__":
    main()
