"""Reproduce Praxis v1 checks for the vault's BW6-761 and BN254 layouts."""

from argparse import ArgumentParser
from fractions import Fraction
from json import dumps
from math import comb, gcd, isqrt, log2


MATRIX_GRIDS = {
    77: (104, 24),
    103: (128, 26),
    127: (128, 32),
}
COMPACT_WITNESS_BITS = 5_990_415
COMPACT_ROW_POINTS = 4_194_304
SP1_WITNESS_BITS = 654_480
SP1_ROW_POINTS = 8_388_608
SP1_COSET_SIZE = 1_024
SP1_FIXTURE_PAYLOAD_BYTES = 35
SP1_MAX_PAYOUT_BYTES = 16_384
SP1_MAX_CIPHERTEXT_BYTES = 10 * 1024**3
BN254_RING_DEGREE = 64
BN254_QUOTIENT_CHUNKS = 11
BN254_REMAINDER_CHUNKS = 8
PRAXIS_SEARCH_RANGE = 1_736_375_024_658_487
MAX_BN254_SEARCH_RANGE = (1 << 64) - 2
BN254_SCALAR_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def coordinate_points(grid):
    left, right = grid
    return 2 * left + 1 + 12 * right


def generic_extraction_bounds(q, points, forms, left_legs, g1_labels, g2_labels, theta):
    """Return the two endpoint bounds from Definition B.1, at lambda=100."""
    labels = g1_labels + g2_labels + 2
    query_bound = 2**100
    free_labels = 2**q.bit_length() - labels - 6 * query_bound - 1
    epsilon = Fraction(3 * points + 2 * forms + 2 * left_legs + 67, q - points)

    def generic_bound(u):
        initial = (comb(g1_labels, 2) + comb(g2_labels, 2) + 1 + labels) * epsilon
        comparisons = (u * labels + u * (u + 1) // 2) * (theta + epsilon)
        guesses = (comb(labels + 3 * u, 2) + labels + 3 * u) * epsilon
        return (initial + comparisons + guesses + (8 * u + 8) * epsilon
                + Fraction(2 * labels + 4 * u + 4 * query_bound, free_labels)
                + Fraction(4 * u, 2**126) + Fraction(1, 2**128))

    early = generic_bound(2)
    slack = 1 - (generic_bound(2 * query_bound) - early)
    return early, slack


def check_compact_profile(matrix_rows=77, *, witness_bits=COMPACT_WITNESS_BITS, row_points=COMPACT_ROW_POINTS):
    q = int("1ae3a4617c510eac63b05c06ca1493b1a22d9f300f5138f1ef3622fba094800170b5d44300000008508c00000000001", 16)
    coset = 128
    ring_degree = 64
    left_legs, right_legs = MATRIX_GRIDS[matrix_rows]
    quotient_chunks, remainder_chunks = 11, 8
    search_range = PRAXIS_SEARCH_RANGE
    forms = (matrix_rows + 1) * ring_degree
    points = witness_bits + 2 + row_points
    if witness_bits < 1 or points > 1 << 26 or row_points < coset * remainder_chunks or row_points & (row_points - 1):
        raise ValueError("Expected a positive witness size and a supported power-of-two row domain")
    quotient_width = (points + quotient_chunks - 1) // quotient_chunks
    remainder_width = row_points // remainder_chunks

    # The labels include the three generators and the target group key copy.
    g1_labels = (1 + (witness_bits + 1) * (2 * left_legs + 1)
                 + quotient_width + remainder_width - remainder_width // coset)
    g2_labels = (1 + (witness_bits + 1) * 12 * right_legs
                 + 2 * (3 * right_legs + (3 * forms // 2) * (quotient_chunks + remainder_chunks)
                        + 3 * (forms - 1) + 5 * (2 * forms - 1)))
    labels = g1_labels + g2_labels + 2
    point_bytes = 96
    ciphertext_bytes = 696 + 35 + 16 + point_bytes * (g1_labels + g2_labels - 2)
    half_forms = forms // 2
    grids = [(left, half_forms // left) for left in range(1, half_forms + 1) if half_forms % left == 0]
    smallest_grid = min(grids, key=coordinate_points)
    record_bytes = point_bytes * coordinate_points((left_legs, right_legs))
    minimum_record_bytes = point_bytes * coordinate_points(smallest_grid)
    label_bits = q.bit_length()
    query_bound = 2**100
    theta = Fraction(2**20 - 1, 2**221)

    # Witness constants for Lemma B.7. Bound sqrt(2) and sqrt(3) by 2,
    # pi by 4, and the exponential in (I2) using e > 5/2 and R = 20.
    g = search_range
    b, trimming_radius, a_inv, p1, p2 = 44, 20, 2, 8, 4
    eps_tr = Fraction(1, 2**240)
    mu = theta - 100 * eps_tr
    xi = (1 + Fraction(2, g))**254
    h3 = xi / (g**3 * mu - xi / g)
    root = isqrt(witness_bits - 1) + 1
    t_upper = Fraction(trimming_radius * g * root, 3)
    lambda1 = 4 * trimming_radius * root
    lambda2 = 216 * trimming_radius**2 * witness_bits
    lambda3 = 1152 * trimming_radius**3 * witness_bits * root
    gamma3 = 2
    gamma2 = a_inv * lambda1 * gamma3 * p2
    gamma1 = a_inv * max(lambda1 * gamma2, lambda2 * gamma3) * p1
    h1, h2 = gamma1 / (g * mu), gamma2 / (g**2 * mu)
    beta = 2**269
    early, slack = generic_extraction_bounds(q, points, forms, left_legs, g1_labels, g2_labels, theta)
    checks = {
        "section_5_1_dimensions": (q % (2 * ring_degree) == 1 and q % 4 == 1 and (q - 1) % forms == 0
                                   and (q - 1) % coset == 0 and row_points % (coset * remainder_chunks) == 0
                                   and 2 * left_legs * right_legs == forms and 2 * (witness_bits + 1) * (g + 1) + 1 < q
                                   and all(pow(5, (q - 1) // p, q) != 1 for p in (2, 3, 13) if forms % p == 0)),
        "P1": forms <= points <= quotient_chunks * quotient_width <= points + forms,
        "P2": 3 * (labels + 6 * query_bound + 1) <= q,
        "I1": b >= 7 and 2**b <= g < 2**254,
        "I2": (trimming_radius >= 20 and 1000 * Fraction(2, 5)**(99 * trimming_radius**2 // 200) <= eps_tr < mu
               and g**3 * mu > xi / g),
        "I3": (lambda1**2 >= 12 * trimming_radius**2 * witness_bits
               and lambda2**2 >= 27**2 * 32 * trimming_radius**4 * witness_bits**2
               and lambda3**2 >= 144**2 * 32 * trimming_radius**6 * witness_bits**3),
        "I4": (gamma3 >= xi * (1 + h3 / g) and a_inv >= mu / (mu - eps_tr)
               and p2**(b - 1) >= (Fraction(1, g**3) + eps_tr) / mu
               and p1**(b - 1) >= (Fraction(1, g**2) + 2 * eps_tr) / mu
               and gamma2**(b - 1) >= Fraction(1, g**2) / mu and gamma1**(b - 1) >= Fraction(1, g) / mu
               and gamma2 >= a_inv * lambda1 * gamma3 * p2 and gamma1 >= a_inv * max(lambda1 * gamma2, lambda2 * gamma3) * p1),
        "I5": (all(bound < mu * q for bound in (lambda1 * gamma1, lambda2 * gamma2, lambda3 * gamma3))
               and Fraction(1, g**4) < mu and h1 * t_upper < q and 4 * h2 * t_upper**2 < q and 54 * h3 * t_upper**3 < q),
        "I6": 2 * beta < q and h1 <= beta and 2 * h2 * q <= beta**2 and 6 * int(h3) * q**2 <= beta**3,
        "P4": 24 * beta**4 < q**3,
        "P5": early <= 1 / Fraction(query_bound) and slack >= 1 / Fraction(query_bound),
    }
    if (matrix_rows, witness_bits, row_points) == (77, COMPACT_WITNESS_BITS, COMPACT_ROW_POINTS):
        checks["measured_layout"] = ciphertext_bytes == 285_993_340_779
    return {
        "witness_bits": witness_bits,
        "row_points": row_points,
        "evaluation_points": points,
        "generic_model_labels": labels,
        "generic_model_label_bits": label_bits,
        "forms": forms,
        "grid_legs": [left_legs, right_legs],
        "coordinate_layout": {
            "records": witness_bits + 1,
            "record_bytes": record_bytes,
            "coordinate_bytes": (witness_bits + 1) * record_bytes,
            "grid_options": len(grids),
            "minimum_record_grid_legs": list(smallest_grid),
            "minimum_record_bytes": minimum_record_bytes,
            "minimum_coordinate_bytes": (witness_bits + 1) * minimum_record_bytes,
        },
        "projected_ciphertext_bytes_for_35_byte_payload": ciphertext_bytes,
        "msis_input": {"modulus": q, "ring_degree": ring_degree, "rows": matrix_rows,
                       "columns": (witness_bits + ring_degree - 1) // ring_degree, "norm_bound": beta},
        "log2_e_at_two": log2(early.numerator) - log2(early.denominator),
        "generic_bound_slack": float(slack),
        "numeric_checks": checks,
    }


def floor_nth_root(value, degree):
    low, high = 0, 1 << ((value.bit_length() + degree - 1) // degree)
    while low + 1 < high:
        midpoint = (low + high) // 2
        if midpoint**degree <= value:
            low = midpoint
        else:
            high = midpoint
    return low


def has_extension_order(q, forms, extension_constant):
    if (q - 1) % forms:
        return False
    remaining = forms
    factor = 2
    while factor * factor <= remaining:
        if remaining % factor == 0:
            if pow(extension_constant, (q - 1) // factor, q) == 1:
                return False
            while remaining % factor == 0:
                remaining //= factor
        factor += 1
    return remaining == 1 or pow(extension_constant, (q - 1) // remaining, q) != 1


def bn254_inverse_limits(q, search_range):
    """Necessary Lemma B.7 limits at lambda=100 for one search range."""
    if not 2**7 <= search_range <= MAX_BN254_SEARCH_RANGE:
        raise ValueError("Expected a BN254 search range from 2^7 through 2^64-2")
    b = search_range.bit_length() - 1
    theta_denominator = 2**201
    precision = 2**20

    def p_lower(power):
        # (I4) gives P1^(b-1) > 2^201/g^2 and P2^(b-1) > 2^201/g^3.
        # Both right-hand sides exceed one over the supported uint64
        # range. Using the largest permissible b gives lower bounds.
        radicand = theta_denominator * precision**(b - 1) // search_range**power
        return Fraction(floor_nth_root(radicand, b - 1), precision)

    def witness_limit(coefficient):
        # If Lambda_d*Gamma_d >= coefficient*N^(3/2), (I5) and
        # theta < 2^-201 require N^3 < (q/(2^201*coefficient))^2.
        squared_limit = (Fraction(q, theta_denominator) / coefficient)**2
        return floor_nth_root((squared_limit.numerator - 1) // squared_limit.denominator, 3)

    pi = Fraction(3_141_592, 1_000_000)
    sqrt_2 = Fraction(1_414_213, 1_000_000)
    sqrt_3 = Fraction(1_732_050, 1_000_000)
    sqrt_6 = Fraction(2_449_489, 1_000_000)
    radius_cubed = 20**3
    p1, p2 = p_lower(2), p_lower(3)
    # I2 requires g^4 * mu > xi. With mu < 2^-201 and xi > 1,
    # I4 then requires Gamma_3 >= xi*(1 + xi/(g^4*mu - xi))
    # > g^4/(g^4 - 2^201). Every rank bound inherits this factor.
    range_can_trim = search_range**4 > theta_denominator
    if range_can_trim:
        gamma_3 = Fraction(search_range**4, search_range**4 - theta_denominator)
        lambda_1_times_2 = 54 * sqrt_6 * pi * radius_cubed
        limits = {
            "rank_1_via_lambda_2": witness_limit(lambda_1_times_2 * p1 * gamma_3),
            "rank_1_via_lambda_1": witness_limit(24 * sqrt_3 * radius_cubed * p1 * p2 * gamma_3),
            "rank_2": witness_limit(lambda_1_times_2 * p2 * gamma_3),
            "rank_3": witness_limit(144 * sqrt_2 * pi * radius_cubed * gamma_3),
        }
    else:
        limits = {}
    return {
        "search_range": search_range,
        "b_upper_bound": b,
        "passes_necessary_search_range_minimum": range_can_trim,
        "witness_bits_upper_bounds": limits,
        "witness_bits_upper_bound": min(limits.values(), default=0),
    }


def ceiling_root(value, degree, scale=1):
    """Round a nonnegative rational root up to a multiple of 1/scale."""
    scaled = value * scale**degree
    root = floor_nth_root(int(scaled), degree)
    return Fraction(root + (root**degree < scaled), scale)


def bn254_inverse_candidate(q, g, witness_bits):
    """Exhibit sufficient constants for Lemma B.7 and the lifting inequality."""
    b = g.bit_length() - 1
    radius, eps = 20, Fraction(1, 2**240)
    theta = Fraction(2**20 - 1, 2**221)
    mu = theta - 100 * eps
    xi = (1 + Fraction(2, g))**254
    stable = g**3 * mu > xi / g
    if not stable:
        return {"norm_bound": None, "numeric_checks": {"I2": False}}

    scale = 2**48
    h3 = xi / (g**3 * mu - xi / g)
    a_inv = ceiling_root(mu / (mu - eps), 1, scale)
    p1_target = (Fraction(1, g**2) + 2 * eps) / mu
    p2_target = (Fraction(1, g**3) + eps) / mu
    p1 = ceiling_root(p1_target, b - 1, scale)
    p2 = ceiling_root(p2_target, b - 1, scale)
    root = ceiling_root(witness_bits, 2, scale)
    sqrt2 = ceiling_root(2, 2, scale)
    sqrt3 = ceiling_root(3, 2, scale)
    pi_upper = Fraction(3_141_593, 1_000_000)
    l1 = 2 * sqrt3 * radius * root
    l2 = 27 * sqrt2 * pi_upper * radius**2 * witness_bits
    l3 = 144 * sqrt2 * pi_upper * radius**3 * witness_bits * root
    g3_target = xi * (1 + h3 / g)
    g3 = ceiling_root(g3_target, 1, scale)
    g2 = ceiling_root(max(a_inv * l1 * g3 * p2, ceiling_root(Fraction(1, g**2) / mu, b - 1, scale)), 1, scale)
    g1 = ceiling_root(max(a_inv * max(l1 * g2, l2 * g3) * p1,
                          ceiling_root(Fraction(1, g) / mu, b - 1, scale)), 1, scale)
    h1, h2 = g1 / (g * mu), g2 / (g**2 * mu)
    t_upper = radius * g * root / 3
    beta = int(max(ceiling_root(h1, 1), ceiling_root(2 * h2 * q, 2),
                   ceiling_root(6 * int(h3) * q**2, 3)))

    return {
        "norm_bound": beta,
        "numeric_checks": {
            "I1": b >= 7 and 2**b <= g < 2**254,
            "I2": 1000 * Fraction(2, 5)**198 <= eps < mu,
            # The upward roots and the rational pi bound overestimate every coefficient.
            "I3": l1**2 >= 12 * radius**2 * witness_bits
                  and l2**2 >= 27**2 * 2 * pi_upper**2 * radius**4 * witness_bits**2
                  and l3**2 >= 144**2 * 2 * pi_upper**2 * radius**6 * witness_bits**3,
            "I4": g3 >= g3_target and a_inv >= mu / (mu - eps)
                  and p1**(b - 1) >= p1_target and p2**(b - 1) >= p2_target
                  and g2**(b - 1) >= Fraction(1, g**2) / mu and g1**(b - 1) >= Fraction(1, g) / mu
                  and g2 >= a_inv * l1 * g3 * p2 and g1 >= a_inv * max(l1 * g2, l2 * g3) * p1,
            "I5": max(l1 * g1, l2 * g2, l3 * g3) < mu * q and Fraction(1, g**4) < mu
                  and max(h1 * t_upper, 4 * h2 * t_upper**2, 54 * h3 * t_upper**3) < q,
            "I6": 2 * beta < q and h1 <= beta and 2 * h2 * q <= beta**2 and 6 * int(h3) * q**2 <= beta**3,
            "P4": 24 * beta**4 < q**3,
        },
    }


def bn254_opening_window(witness_bits, search_range):
    """Bound honest search exhaustion for the published signed search budget."""
    baby_steps, giant_steps = 1 << 28, 1 << 35
    # newSignedSearchIntervals covers [-(G-1)B, GB-1] before clamping.
    # Two units cover the sampler and center rounding in Lemma 5.5.
    radius = (giant_steps - 1) * baby_steps
    maximum_offset = ((witness_bits + 2) * (search_range - 1) + 3) // 4 + 2
    # A centered uniform integer with g possible values has moment
    # generating function bounded by exp(g^2*t^2/24), from the series
    # for sinh(x)/x. The witness coefficients are +/-1/2 and one unit.
    variance_proxy = Fraction(search_range**2 * (witness_bits + 4), 48)
    log_two_upper = Fraction(693_148, 1_000_000)
    certified_radius = int(ceiling_root(2 * variance_proxy * 101 * log_two_upper, 2)) + 2
    required_radius = min(maximum_offset, certified_radius)
    covers_all = radius >= maximum_offset
    exponent = Fraction((radius - 2)**2, 2) / (variance_proxy * log_two_upper)
    return {
        "baby_steps": baby_steps,
        "giant_step_budget": giant_steps,
        "symmetric_offset_radius": radius,
        "covers_all_honest_offsets": covers_all,
        "tail_failure_bits_lower_bound": None if covers_all else max(0, int(exponent) - 1),
        "sufficient_giant_step_budget_for_2_to_minus_100_tail": (required_radius + baby_steps - 1) // baby_steps + 1,
    }


def bn254_projected_lift_bound(beta, witness_bits):
    """Bound the projected rank-four LIFT candidate in the architecture notes."""
    q = BN254_SCALAR_MODULUS
    keeps_rank_at_most_three = 128 * beta**4 < q**3
    keeps_generators_below_modulus = 60 * beta < q
    result = {
        "rank_four_determinant_bound_passes": keeps_rank_at_most_three,
        "generator_entry_bound_passes": keeps_generators_below_modulus,
    }
    if not (keeps_rank_at_most_three and keeps_generators_below_modulus):
        return result

    # These counts include both lifts and use exact integer arithmetic.
    extensions = 2 * (witness_bits - 1)
    coordinate_rows = witness_bits * (witness_bits + 1) - 2
    initial_potential = (4 * q**2)**6
    lll_swaps = 3 * initial_potential.bit_length()
    candidates = 201**3
    integer_operations = (
        2 * (4096 + 16 * witness_bits)
        + 256 * coordinate_rows
        + (4096 + 8192 * (3 + 2 * lll_swaps)) * extensions
        + 2 * 32 * (witness_bits + 1) * (1 + candidates)
    )
    # Schoolbook signed arithmetic with intermediates smaller than 8,192 bits.
    bit_operations = integer_operations * 16 * 8192**2
    return result | {
        "max_extensions_per_reduction": extensions,
        "max_coordinate_rows_across_extensions": coordinate_rows,
        "max_swaps_per_projected_lll": lll_swaps,
        "max_final_coefficient_tuples_per_lift": candidates,
        "max_integer_operations_per_reduction": integer_operations,
        "max_bit_operations_per_reduction": bit_operations,
        "log2_max_bit_operations_per_reduction": log2(bit_operations),
    }


def check_bn254_envelope(*, witness_bits, row_points, coset=SP1_COSET_SIZE, search_range=PRAXIS_SEARCH_RANGE,
                         payload_bytes=SP1_FIXTURE_PAYLOAD_BYTES, budget=SP1_MAX_CIPHERTEXT_BYTES,
                         quotient_chunks=BN254_QUOTIENT_CHUNKS, remainder_chunks=BN254_REMAINDER_CHUNKS,
                         ring_degree=BN254_RING_DEGREE, point_bits_model=None):
    q = BN254_SCALAR_MODULUS
    g1_bits, g2_bits = (256, 512) if point_bits_model is None else point_bits_model
    if not (q.bit_length() <= g1_bits <= 256 and q.bit_length() <= g2_bits <= 512):
        raise ValueError("Expected modeled BN254 point widths of 254–256 bits for G1 and 254–512 bits for G2")
    if ring_degree < 1 or ring_degree & (ring_degree - 1) or (q - 1) % (2 * ring_degree):
        raise ValueError("Expected a power-of-two BN254 ring degree with a root of twice that order")
    if not 1 <= budget <= SP1_MAX_CIPHERTEXT_BYTES:
        raise ValueError("Expected a BN254 ciphertext budget from 1 byte through 10 GiB")
    query_budget = 1 << 100
    # Proposition B.15 counts the adversary and monitored calls separately
    # from the fixed setup and polynomial-time lifting costs.
    group_query_cap = query_budget - 1
    counted_reduction_ops = query_budget + 148 * group_query_cap + (ring_degree + 5) * query_budget
    # B.5 charges every oracle call to the adversary's running time. The
    # proof of B.15 charges 148, d_R+2 and 3 for group, seed and key calls.
    # Maximize their weighted sum with one cap on their total.
    hash_cost = max(ring_degree + 2, 3)
    joint_reduction_ops = query_budget + max(148 * group_query_cap + hash_cost, hash_cost * query_budget)
    joint_queries = {
        "total_oracle_call_cap": query_budget,
        "operations_before_setup_and_lifting": joint_reduction_ops,
        "log2_operations_before_setup_and_lifting": log2(joint_reduction_ops),
    }
    reduction_monitor = {
        "adversary_operations": query_budget,
        "group_query_cap": group_query_cap,
        "hash_query_cap_per_oracle": query_budget,
        "operations_before_setup_and_lifting": counted_reduction_ops,
        "log2_operations_before_setup_and_lifting": log2(counted_reduction_ops),
        "joint_query_budget": joint_queries,
    }
    if not 1 <= payload_bytes <= SP1_MAX_PAYOUT_BYTES:
        raise ValueError("Expected a BN254 payout size from 1 through 16384 bytes")
    # One GCM challenge under an independent uniform key. The two extra
    # AES inputs are the GHASH subkey and the tag mask.
    aes_blocks = (payload_bytes + 15) // 16 + 2
    # Union bound for switching a random permutation to a random function.
    gcm_switching_numerator = comb(aes_blocks, 2)
    framing_overhead = 504 + 16
    if (witness_bits < 1 or coset < 2 or coset & (coset - 1)
            or row_points < coset
            or row_points & (row_points - 1) or witness_bits + 2 + row_points > 1 << 28):
        raise ValueError("Expected positive BN254 witness dimensions and a supported row domain")
    points = witness_bits + 2 + row_points
    if not 1 <= quotient_chunks <= points or remainder_chunks < 1 or row_points // coset % remainder_chunks:
        raise ValueError("Expected positive BN254 chunk counts and a remainder split that divides the row cosets")
    quotient_width = (points + quotient_chunks - 1) // quotient_chunks
    remainder_width = row_points // remainder_chunks

    # For K1*K2 = n/2, (a*K1 + b*K2)^2 >= 2*a*b*n.
    # Bound the grid search from the coordinate records alone.
    left_coefficient, right_coefficient = 2 * g1_bits, 12 * g2_bits
    bit_alignment = gcd(8, g1_bits, g2_bits)
    available_per_record = max(0, 8 * budget // ((witness_bits + 1) * bit_alignment) * bit_alignment - g1_bits)
    maximum_forms = available_per_record**2 // (2 * left_coefficient * right_coefficient)
    grids = []
    point_grid_count = 0
    for forms in range(2 * ring_degree, min(maximum_forms, points, 1 << 20) + 1, max(2, ring_degree)):
        if not forms <= points <= quotient_chunks * quotient_width <= points + forms or not has_extension_order(q, forms, 5):
            continue
        half = forms // 2
        for divisor in range(1, isqrt(half) + 1):
            if half % divisor:
                continue
            paired = half // divisor
            orientations = [(divisor, paired)]
            if divisor != paired:
                orientations.append((paired, divisor))
            for left, right in orientations:
                g1 = (2 * left + 1) * (witness_bits + 1) + quotient_width + remainder_width - remainder_width // coset
                g2 = (12 * right * (witness_bits + 1)
                      + 2 * (3 * right + 3 * forms // 2 * (quotient_chunks + remainder_chunks) + 13 * forms - 8))
                encoded = (g1_bits * g1 + g2_bits * g2 + 7) // 8
                point_grid_count += encoded <= budget
                framed = encoded + framing_overhead + payload_bytes
                if framed <= budget:
                    grids.append({"forms": forms, "msis_rows": forms // ring_degree - 1,
                                  "grid_legs": [left, right], "encoded_point_bytes": encoded,
                                  "projected_ciphertext_bytes": framed,
                                  "projected_ciphertext_bytes_for_35_byte_payload":
                                      encoded + framing_overhead + SP1_FIXTURE_PAYLOAD_BYTES})

    # At lambda=100, Theorem 5.9 (P5) requires theta < 2^-201.
    # In Lemma B.7 (I3)-(I5), use R >= 20, sqrt(2) > 7/5,
    # pi > 3 and Gamma_3 > 1 to bound Lambda_3*Gamma_3 from below.
    # This necessary condition depends on N and q, for every grid.
    i5_cube_bound = (q**2 - 1) // (2**402 * 4_838_400**2)
    search_limits = bn254_inverse_limits(q, search_range)
    search_limits["witness_bits_within_bound"] = witness_bits <= search_limits["witness_bits_upper_bound"]
    # The lower bounds on P1, P2 and Gamma_3 decrease as g grows,
    # so the largest supported g gives an upper bound for the whole range.
    supported_limits = bn254_inverse_limits(q, MAX_BN254_SEARCH_RANGE)
    largest_grid = max(grids, key=lambda grid: (grid["forms"], -grid["encoded_point_bytes"]), default=None)
    candidate = bn254_inverse_candidate(q, search_range, witness_bits)
    candidate["satisfies_i1_to_i6_and_p4"] = all(candidate["numeric_checks"].values())
    if largest_grid is not None:
        forms = largest_grid["forms"]
        left, right = largest_grid["grid_legs"]
        g1_labels = 1 + (2 * left + 1) * (witness_bits + 1) + quotient_width + remainder_width - remainder_width // coset
        g2_labels = (1 + 12 * right * (witness_bits + 1)
                     + 2 * (3 * right + 3 * forms // 2 * (quotient_chunks + remainder_chunks) + 13 * forms - 8))
        # Proposition B.15's fixed terms in its field-operation model.
        # Code length and LIFT have no concrete operation bound in the paper.
        coordinates = witness_bits + 1
        msis_rows = largest_grid["msis_rows"]
        msis_columns = (witness_bits + ring_degree - 1) // ring_degree
        matrix_rank = msis_rows * ring_degree
        chunks = quotient_chunks + remainder_chunks
        message_labels = (payload_bytes * 8 + q.bit_length() - 1) // q.bit_length()
        ct2_elements = (g2_labels - 1) // 2
        initial_evaluation = (
            3 * coordinates + 19
            + 7 * forms // 2 + quotient_width + remainder_width + chunks + 3
            + 9 * matrix_rank * coordinates + 3 * forms
            + 5 * left + 3 * right + 3 * forms // 2
            + 13 * right * coordinates + 17 * right
            + (4 * coordinates + 6) * (points - 1) + 2
            + (2 * left + 24 * right + 4) * coordinates
            + quotient_width + remainder_width - remainder_width // coset
            + 3 * forms * chunks + 13 * forms + 3 * right + ct2_elements + 22
        )
        labels = g1_labels + g2_labels + 2
        post = 4 * coordinates + 2 * (18 * coordinates + 3) + 2 * (
            (9 * matrix_rank + 5) * coordinates + 21 * matrix_rank + 33
        )
        setup = 1 + 2 * msis_rows * msis_columns + msis_rows * (ring_degree + 2) + 6 + message_labels + 256
        description_data = (2 * coordinates + 4) * points + 1 + message_labels
        fixed_terms = 8 * initial_evaluation + 3 * labels + 2 * post + setup + description_data
        # In the ideal XOF model, truncating rejection sampling after this
        # many blocks changes a whole transcript only if a field draw fails.
        # Include every modeled seed query and the full seeded matrix.
        blocks_per_draw = 128
        matrix_field_draws = msis_rows * (msis_columns + 1) * ring_degree
        largest_grid["form_matrix_field_samples"] = matrix_field_draws
        seed_field_draws = query_budget * ring_degree + matrix_field_draws
        failed_draws_numerator = seed_field_draws * ((1 << q.bit_length()) - q)**blocks_per_draw
        largest_grid["ideal_xof_rejection_tail"] = {
            "blocks_per_field_draw": blocks_per_draw,
            "field_draw_budget": seed_field_draws,
            "tail_upper_bound_denominator_log2":
                blocks_per_draw * q.bit_length() - (failed_draws_numerator - 1).bit_length(),
        }
        joint_counted = joint_reduction_ops + fixed_terms
        joint_queries.update({
            "counted_operations_excluding_code_and_lifting": joint_counted,
            "log2_counted_operations_excluding_code_and_lifting": log2(joint_counted),
        })
        reduction_monitor.update({
            "fixed_operations_excluding_code_and_lifting": fixed_terms,
            "log2_counted_operations_excluding_code_and_lifting": log2(counted_reduction_ops + fixed_terms),
            # There are at most two LIFT calls per reduction and at
            # most 32 integer programs of dimension four per extension.
            "max_lift_integer_programs_per_reduction": 64 * (witness_bits - 1),
        })
        theta = Fraction(2**20 - 1, 2**221)
        early, slack = generic_extraction_bounds(q, points, forms, left, g1_labels, g2_labels, theta)
        numeric = {
            "P1": forms <= points <= quotient_chunks * quotient_width <= points + forms,
            "P2": 3 * (g1_labels + g2_labels + 2 + 6 * 2**100 + 1) <= q,
            "P3": all(candidate["numeric_checks"].get(f"I{i}", False) for i in range(1, 7)),
            "P4": candidate["numeric_checks"].get("P4", False),
            "P5": early <= Fraction(1, 2**100) <= slack,
        }
        largest_grid["extraction_numeric_checks"] = numeric
        if all(numeric.values()):
            norm_bound = candidate["norm_bound"]
            generator_bound = max(18 * norm_bound**3, q)
            reduction_monitor.update({
                "max_lift_inequalities_per_integer_program": 2 * witness_bits + 1,
                "max_lift_generator_entry_bits": generator_bound.bit_length(),
                "max_lift_solution_coefficient_bits": (24 * norm_bound * generator_bound**3).bit_length(),
            })
            reduction_monitor["projected_lifting_candidate"] = bn254_projected_lift_bound(norm_bound, witness_bits)
            largest_grid["msis_input"] = {
                "modulus": q,
                "ring_degree": ring_degree,
                "rows": msis_rows,
                "columns": msis_columns,
                "norm_bound": norm_bound,
            }
    return {
        "witness_bits": witness_bits,
        "row_points": row_points,
        "coset_size": coset,
        "ring_degree": ring_degree,
        "quotient_chunks": quotient_chunks,
        "remainder_chunks": remainder_chunks,
        "budget_bytes": budget,
        "payload_bytes": payload_bytes,
        **({"modeled_point_bits": {"g1": g1_bits, "g2": g2_bits}} if point_bits_model is not None else {}),
        "single_challenge_gcm_switching": {
            "distinct_aes_inputs": aes_blocks,
            "distance_numerator": gcm_switching_numerator,
            "distance_denominator_log2": 128,
            "log2_distance_upper_bound": log2(gcm_switching_numerator) - 128,
        },
        "forms_upper_bound_from_coordinate_records": maximum_forms,
        "grid_count_within_encoded_point_budget": point_grid_count,
        "grid_count_within_framed_budget": len(grids),
        "largest_form_grid": largest_grid,
        "opening_window": bn254_opening_window(witness_bits, search_range),
        "reduction_monitor_at_lambda_100": reduction_monitor,
        "necessary_i5_at_lambda_100": {
            "witness_bits_upper_bound": floor_nth_root(i5_cube_bound, 3),
            "witness_bits_within_bound": witness_bits**3 <= i5_cube_bound,
        },
        "refined_i5_at_lambda_100": {
            "selected_search_range": search_limits,
            "any_supported_search_range_witness_bits_upper_bound": supported_limits["witness_bits_upper_bound"],
        },
        "inverse_theorem_candidate_at_lambda_100": candidate,
    }


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--matrix-rows", type=int, choices=MATRIX_GRIDS, default=77)
    parser.add_argument("--witness-bits", type=int)
    parser.add_argument("--row-points", type=int)
    parser.add_argument("--bn254-envelope", action="store_true", help="check the SP1 layout's ciphertext envelope")
    parser.add_argument("--bn254-coset-size", type=int, default=SP1_COSET_SIZE,
                        help="quadratic row coset size for the BN254 envelope")
    parser.add_argument("--bn254-search-range", type=int, default=PRAXIS_SEARCH_RANGE,
                        help="search range for the BN254 inverse-theorem bounds")
    parser.add_argument("--bn254-payload-bytes", type=int,
                        help="bytes of signed Taproot payout in the BN254 ciphertext frame")
    parser.add_argument("--bn254-budget-bytes", type=int,
                        help="ciphertext byte cap for the BN254 envelope (default 10 GiB)")
    parser.add_argument("--bn254-quotient-chunks", type=int,
                        help="quotient chunks for the BN254 envelope (default 11)")
    parser.add_argument("--bn254-remainder-chunks", type=int,
                        help="remainder chunks for the BN254 envelope (default 8)")
    parser.add_argument("--bn254-ring-degree", type=int,
                        help="form matrix ring degree for the BN254 envelope (default 64)")
    parser.add_argument("--bn254-model-point-bits", type=int, nargs=2, metavar=("G1", "G2"),
                        help="model fixed-width point packing without changing the actual BN254 encoding")
    args = parser.parse_args()
    default_bits = SP1_WITNESS_BITS if args.bn254_envelope else COMPACT_WITNESS_BITS
    default_rows = SP1_ROW_POINTS if args.bn254_envelope else COMPACT_ROW_POINTS
    witness_bits = default_bits if args.witness_bits is None else args.witness_bits
    row_points = default_rows if args.row_points is None else args.row_points
    try:
        if args.bn254_envelope:
            payload_bytes = args.bn254_payload_bytes
            if payload_bytes is None:
                payload_bytes = SP1_FIXTURE_PAYLOAD_BYTES
            budget = SP1_MAX_CIPHERTEXT_BYTES if args.bn254_budget_bytes is None else args.bn254_budget_bytes
            quotient_chunks = BN254_QUOTIENT_CHUNKS if args.bn254_quotient_chunks is None else args.bn254_quotient_chunks
            remainder_chunks = BN254_REMAINDER_CHUNKS if args.bn254_remainder_chunks is None else args.bn254_remainder_chunks
            ring_degree = BN254_RING_DEGREE if args.bn254_ring_degree is None else args.bn254_ring_degree
            report = check_bn254_envelope(witness_bits=witness_bits, row_points=row_points,
                                          coset=args.bn254_coset_size, search_range=args.bn254_search_range,
                                          payload_bytes=payload_bytes, budget=budget,
                                          quotient_chunks=quotient_chunks, remainder_chunks=remainder_chunks,
                                          ring_degree=ring_degree, point_bits_model=args.bn254_model_point_bits)
        else:
            if any(value is not None for value in (args.bn254_payload_bytes, args.bn254_budget_bytes,
                                                    args.bn254_quotient_chunks, args.bn254_remainder_chunks,
                                                    args.bn254_ring_degree, args.bn254_model_point_bits)):
                raise ValueError("BN254 payload, budget, chunks, ring degree and point widths require --bn254-envelope")
            report = check_compact_profile(args.matrix_rows, witness_bits=witness_bits, row_points=row_points)
    except ValueError as exc:
        parser.error(str(exc))
    print(dumps(report, indent=2))
    if not args.bn254_envelope:
        raise SystemExit(0 if all(report["numeric_checks"].values()) else 1)
