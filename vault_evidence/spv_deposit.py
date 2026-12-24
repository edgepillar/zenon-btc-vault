"""Decide the next step towards a deposit in the SPV-checked vault.

The owner locks bitcoin in an output whose key path takes the release's cooperative key and whose one leaf gives the
bitcoin back to the owner's refund key. A second output of the same transaction commits to the deposit's terms, so the
vault can admit the first for these terms alone, whoever proves it.

`decide` compares the vault's proven state with the owner's Bitcoin node and returns the next step, or `wait` with the
reason. `pay` says what the owner's wallet has to pay, once the vault follows the node's chain and its checkpoint is
not so far behind that no relayer can be at work. The wallet then makes the transaction, and the program goes on with
its txid. `admit` proves the bitcoin and pays the vault's fee. An admission that takes more than one send carries no
fee, so `prepay` pays it ahead. `register` hands the deposit over once the bitcoin has as many confirmations as the
owner asks for. `registered` ends the way. `refused` ends it too: the transaction does not pay what the vault expects,
so no call can admit it, and the owner takes the bitcoin back.

The caller passes one JSON object: `terms` with the deposit's terms, `txid` of the transaction, as Bitcoin Core shows
it, or none before there is one, the `confirmations` that the owner asks for, `vault` as `spv_refund.py` takes it, and
`deposit` with what the vault holds about the output.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from hashlib import sha3_256
import json
from pathlib import Path

from regtest import BitcoinRPC, RegtestError, require
from vault_evidence import spv_owner, taproot
from vault_evidence.spv_evidence import MAX_ADVANCE, ONE_SEND, OVERHEAD, REGTEST, NotInBlocks, Parameters
from vault_evidence.spv_owner import Vault, Wait, hash_of, known


ADMIT = "admit_funding"
# The storage quota that a deposit takes: the admission's eight leaves, the registration's, and a prepaid fee's.
DEPOSIT_QUOTA = 704 + 72 + 72
# The least value of a Taproot output that Bitcoin nodes relay, and all the bitcoin there is, in satoshis.
DUST, ALL = 330, 21_000_000 * 100_000_000


@dataclass(frozen=True)
class Terms:
    """What the deposit is and where its bitcoin lies. The vault takes one unit of the asset for each satoshi."""
    # The chain ID of the vault's domain, the vault's contract ID and the owner's address.
    chain: bytes
    contract: bytes
    owner: bytes
    asset: bytes
    amount: int
    recipient: bytes
    refund_key: bytes
    cooperative_key: bytes
    # CSV_DELAY: how many blocks the bitcoin stays locked before the owner can take it back alone.
    csv_delay: int = 6

    @property
    def output_key(self):
        return taproot.output_key(self.cooperative_key, taproot.refund_leaf(self.refund_key, self.csv_delay))

    @property
    def commitment(self):
        return sha3_256(
            b"zenon-btc-vault/spv-admission/v2\0" + self.chain + self.contract + (0).to_bytes(4, "big") + self.owner
            + self.asset + self.amount.to_bytes(8, "big") + self.recipient + self.refund_key
            + self.csv_delay.to_bytes(2, "big")).digest()

    @property
    def outputs(self):
        """The transaction's first output, and one that has to follow it."""
        return (self.amount, b"\x51\x20" + self.output_key), (0, b"\x6a\x20" + self.commitment)

    def paid_by(self, transaction):
        first, second = self.outputs
        return transaction.outputs[0] == first and second in transaction.outputs


@dataclass(frozen=True)
class Deposit:
    """What the vault holds about the output: the refund key once it is admitted, and whether the deposit is there.
    `prepaid` counts the owner's admissions that are paid ahead, and `quota` is the vault's storage quota left, where
    its domain keeps one."""
    refund_key: bytes | None = None
    registered: bool = False
    prepaid: int = 0
    quota: int | None = None


@dataclass(frozen=True)
class Step:
    step: str
    reason: str
    method: str | None = None
    evidence: bytes | None = None
    wake_at: int | None = None

    def to_json(self):
        return {"step": self.step, "reason": self.reason, "method": self.method,
                "evidence": known(self.evidence, bytes.hex), "wakeAt": known(self.wake_at, str)}


def decide(view, vault, deposit, terms, confirmations, admissible=2, paid=True):
    """The owner's next step. `admissible` is the vault's FUNDING_CONFIRMATIONS, and `paid` says whether the owner's
    wallet has made its transaction."""
    if deposit.registered:
        return Step("registered", "The vault holds the deposit")
    try:
        _check_vault(view, vault)
        if not paid:
            return Step("pay", "The vault follows the node's chain, so the bitcoin can go out")
        return _decide(view, vault, deposit, terms, confirmations, admissible)
    except Wait as wait:
        return Step("wait", str(wait), wake_at=wait.wake_at)


def _check_vault(view, vault):
    """Waits for a vault that follows the node's chain, and that a relayer keeps moving."""
    spv_owner.check_view(view, vault)
    behind = view.chain.tip_height - vault.checkpoint
    if behind > vault.parameters.depth + 2 * MAX_ADVANCE:
        raise Wait(f"The vault's checkpoint lies {behind} blocks below the node's tip, so no relayer seems to move it")
    if vault.best_hash is not None and not view.holds(vault.best_hash):
        raise Wait("The node's chain does not hold the vault's best tip")


def _decide(view, vault, deposit, terms, confirmations, admissible):
    tip = view.chain.tip_height
    if view.found is None:
        raise Wait("The node's chain does not hold the transaction yet")
    txid, height = view.found
    paid = next(transaction for transaction in view.chain.block(height).transactions if transaction.txid == txid)
    if not terms.paid_by(paid):
        return Step("refused", "The transaction does not pay the deposit's output first and commit to its terms, so "
                    "the vault cannot admit it. Take the bitcoin back")
    if deposit.refund_key is None:
        return _admit(view, vault, deposit, admissible)
    if deposit.refund_key != terms.refund_key:
        return Step("refused", "The vault has admitted the output with another refund key")
    if tip - height + 1 < confirmations:
        raise Wait(f"The bitcoin has {tip - height + 1} of the {confirmations} confirmations that it needs before the "
                   "deposit")
    return Step("register", "The vault has admitted the bitcoin", "register")


def _admit(view, vault, deposit, admissible):
    if deposit.quota is not None and deposit.quota < DEPOSIT_QUOTA:
        raise Wait(f"The vault has {deposit.quota} bytes of storage quota left, and a deposit takes {DEPOSIT_QUOTA}; "
                   "anyone can buy it more")
    method, evidence = spv_owner.prove_found(view, vault, ADMIT, admissible, "bitcoin")
    if OVERHEAD[ADMIT] + len(evidence) > ONE_SEND and deposit.prepaid == 0:
        return Step("prepay", "The admission takes more than one send, and such a call carries no fee",
                    "prepay_admission")
    return Step("admit", "The vault has not admitted the bitcoin", method, evidence)


def read_view(rpc, vault, txid=None):
    """What the node shows, or None while its tip is below the checkpoint."""
    tip, found = rpc.call("getblockcount"), None
    if tip < vault.checkpoint:
        return None
    if txid is not None:
        try:
            found = txid, spv_owner.height_of(rpc, txid, 0, vault.first + 1, tip)
        except NotInBlocks:
            pass
    return spv_owner.read_chain(rpc, vault, tip, found)


def payment(rpc, terms):
    """What the owner's wallet has to pay, as Bitcoin Core's `send` takes it: the deposit's output first, and the change
    after both."""
    (amount, script), _ = terms.outputs
    address = rpc.call("decodescript", script.hex())["address"]
    outputs = [{address: f"{amount // 10**8}.{amount % 10**8:08d}"}, {"data": terms.commitment.hex()}]
    return {"outputs": outputs, "options": {"change_position": len(outputs)}}


def _terms(named, parameters):
    terms = Terms(
        *(hash_of(named[key]) for key in ("chain", "contract")), bytes.fromhex(named["owner"]), hash_of(named["asset"]),
        named["amount"], *(hash_of(named[key]) for key in ("recipient", "refundKey", "cooperativeKey")),
        *([parameters["csvDelay"]] if parameters else []))
    require(len(terms.owner) == 20 and any(terms.recipient) and DUST <= terms.amount <= ALL,
            "The vault takes no deposit with these terms")
    return terms


def main():
    parser = argparse.ArgumentParser(description="Decide the next step towards a deposit in the vault.")
    parser.add_argument("--rpc-port", type=int, required=True)
    parser.add_argument("--cookie", type=Path, required=True)
    parser.add_argument("state", help="the deposit's terms and the vault's state as JSON")
    args = parser.parse_args()
    state, rpc = json.loads(args.state), BitcoinRPC(args.rpc_port, args.cookie)
    named, held = state.get("parameters", {}), state["deposit"]
    terms, txid = _terms(state["terms"], named), known(state["txid"], hash_of)
    parameters = Parameters(most=named["maxHeaders"], depth=named["depth"]) if named else REGTEST
    vault = Vault(**spv_owner.vault_fields(state["vault"], parameters))
    deposit = Deposit(known(held["refundKey"], hash_of), held["registered"], int(held["prepaid"]), held["quota"])
    try:
        view = None if deposit.registered else read_view(rpc, vault, known(txid, lambda shown: shown[::-1]))
        step = decide(view, vault, deposit, terms, state["confirmations"], *([named["confirmations"]] if named else []),
                      paid=txid is not None)
        answer = {**step.to_json(), "outputKey": terms.output_key.hex(),
                  "payment": payment(rpc, terms) if step.step == "pay" else None}
    except OSError as error:
        raise RegtestError(f"The Bitcoin node did not answer: {error}") from error
    print(json.dumps(answer))


if __name__ == "__main__":
    main()
