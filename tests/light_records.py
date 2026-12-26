"""What the contract of the vault on a light client writes, for tests that make its storage up."""

from vault_evidence.light_owner import READING, REFUNDED


def record(terms, state, coinbase=b"", changed=9):
    """The record of a deposit with these terms, last changed by the input with this index."""
    kept = (terms.owner + terms.asset[-10:] + terms.amount.to_bytes(8, "big") + terms.sats.to_bytes(8, "big")
            + terms.recipient + terms.refund_key + bytes([state]) + changed.to_bytes(8, "big"))
    return kept if state == REFUNDED else kept + bytes([len(coinbase)]) + coinbase.ljust(READING, b"\0")
