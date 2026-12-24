"""The Taproot output that a vault's bitcoin is locked in.

Its key path takes the release's cooperative key. Its one leaf gives the bitcoin back to the depositor's refund key once
the output has as many confirmations as the CSV delay says. Everything here is public, so nothing has to run in constant
time.
"""

from hashlib import sha256

from regtest import CURVE_ORDER, require


FIELD = 2**256 - 2**32 - 977
GENERATOR = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
             0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
LEAF_VERSION = 0xC0
OP_CHECKSIGVERIFY, OP_CHECKSEQUENCEVERIFY = 0xAD, 0xB2


def _add(a, b):
    if a is None or b is None:
        return b if a is None else a
    if a[0] == b[0] and (a[1] + b[1]) % FIELD == 0:
        return None
    rise, run = (3 * a[0] * a[0], 2 * a[1]) if a == b else (b[1] - a[1], b[0] - a[0])
    slope = rise * pow(run, -1, FIELD) % FIELD
    x = (slope * slope - a[0] - b[0]) % FIELD
    return x, (slope * (a[0] - x) - a[1]) % FIELD


def _multiply(scalar, point):
    result = None
    while scalar:
        if scalar & 1:
            result = _add(result, point)
        point, scalar = _add(point, point), scalar >> 1
    return result


def _point(key):
    """The point with an even y coordinate that an x-only key stands for."""
    x = int.from_bytes(key, "big")
    square = (pow(x, 3, FIELD) + 7) % FIELD
    y = pow(square, (FIELD + 1) // 4, FIELD)
    require(len(key) == 32 and x < FIELD and y * y % FIELD == square, f"{key.hex()} is no x-only public key")
    return x, y if y % 2 == 0 else FIELD - y


def _tagged(tag, data):
    prefix = sha256(tag).digest()
    return sha256(prefix + prefix + data).digest()


def _number(value):
    """The shortest push of a positive number up to 65,535 in Script."""
    if value <= 16:
        return bytes([0x50 + value])
    data = value.to_bytes(3, "little").rstrip(b"\0")
    if data[-1] & 0x80:
        data += b"\0"
    return bytes([len(data)]) + data


def refund_leaf(refund_key, csv_delay):
    """`<refund_key> OP_CHECKSIGVERIFY <csv_delay> OP_CHECKSEQUENCEVERIFY`, as the vault's contract expects it."""
    require(0 < csv_delay <= 0xFFFF, "The CSV delay has to be from 1 to 65,535 blocks")
    _point(refund_key)
    return b"\x20" + refund_key + bytes([OP_CHECKSIGVERIFY]) + _number(csv_delay) + bytes([OP_CHECKSEQUENCEVERIFY])


def output_key(cooperative_key, leaf):
    """The key of an output with `cooperative_key` for its key path and one leaf."""
    root = _tagged(b"TapLeaf", bytes([LEAF_VERSION, len(leaf)]) + leaf)
    tweak = int.from_bytes(_tagged(b"TapTweak", cooperative_key + root), "big")
    point = _add(_point(cooperative_key), _multiply(tweak, GENERATOR))
    require(tweak < CURVE_ORDER and point is not None, "These keys make no output")
    return point[0].to_bytes(32, "big")
