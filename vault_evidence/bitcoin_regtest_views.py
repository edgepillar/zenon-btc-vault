"""Capture two bounded regtest node views for the Rust chain selector."""

from base64 import b64encode
import subprocess

from regtest import require

from .proofs import write_private


def share_regtest_prefix(source, destination, end):
    """Import a bounded branch into the other isolated fixture node."""
    shared = destination.call("getblockcount")
    require(0 <= shared <= end < 255, "Unexpected regtest branch height")
    while shared > 0 and source.call("getblockhash", shared) != destination.call("getblockhash", shared):
        shared -= 1
    for height in range(shared + 1, end + 1):
        raw = source.call("getblock", source.call("getblockhash", height), 0)
        require(0 < len(raw) <= 2 * 32 * 1024, "Unexpected regtest block size")
        status = destination.call("submitblock", raw)
        # A competing block may remain inconclusive until its branch becomes active.
        require(status in (None, "inconclusive"), f"The second node refused a common block at height {height}")
    require(destination.call("getbestblockhash") == source.call("getblockhash", end),
            "The destination must validate the shared regtest prefix")


def mine_observer_view(source, observer, fork_parent):
    """Bring the second fixture node to a common parent, then mine its own block."""
    share_regtest_prefix(source, observer, fork_parent)
    observer_block = observer.call("generateblock", "raw(51)", [])["hash"]
    require(observer_block != source.call("getblockhash", fork_parent + 1),
            "The observer must report a different regtest branch")


def capture_headers(rpc, path):
    height = rpc.call("getblockcount")
    require(0 <= height < 256, "Unexpected regtest proof height")
    tip = rpc.call("getbestblockhash")
    blocks = [rpc.call("getblockhash", index) for index in range(height + 1)]
    require(blocks[-1] == tip, "Bitcoin tip changed during header capture")
    headers = [bytes.fromhex(rpc.call("getblockheader", block, False)) for block in blocks]
    require(all(len(raw) == 80 for raw in headers), "Expected complete Bitcoin headers")
    write_private(path, b"".join(headers))
    return tip


def select_tip(verifier, primary, primary_tip, observer, observer_tip):
    checked = subprocess.run(
        [str(verifier), "--select-regtest-tip", str(primary), primary_tip, str(observer), observer_tip],
        capture_output=True, text=True, timeout=30, check=False,
    )
    require(checked.returncode == 0, f"Bitcoin chain selection failed: {checked.stderr.strip()}")
    result = checked.stdout.split()
    require(len(result) == 2 and result[0] in (primary_tip, observer_tip),
            "Expected a selected Bitcoin tip and its accumulated work")
    return result


def require_primary_tip(verifier, directory, primary_tip, observer_tip):
    tip, work = select_tip(
        verifier, directory / "chain.headers", primary_tip, directory / "observer.headers", observer_tip,
    )
    require(tip == primary_tip, "Bitcoin operation refused because the observer has a higher-work branch")
    return work


def observe_views(primary, observer, directory, verifier):
    observer_headers = directory / "observer.headers"
    tip = capture_headers(primary, directory / "chain.headers")
    observer_tip = capture_headers(observer, observer_headers)
    work = require_primary_tip(verifier, directory, tip, observer_tip)
    return tip, {
        "observerTip": observer_tip, "work": work,
        "observerHeadersBase64": b64encode(observer_headers.read_bytes()).decode("ascii"),
    }


def require_current_tips(primary, observer, tip, observer_tip):
    require(primary.call("getbestblockhash") == tip and observer.call("getbestblockhash") == observer_tip,
            "A Bitcoin tip changed during proof verification")
