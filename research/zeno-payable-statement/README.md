# Payable Settlement batch inputs

This experiment prepares the input statement for a multi-asset validity
proof. Settlement selects the next admitted domain ordinals using its
existing batch range selector. The experimental reader checks the source
send and confirming Momentum for each ordinal. It reconciles the native
deposit asset and amount with the assigned record.

The executor reads the same calls through its pinned canonical input
decoder. The experiment compares both public journals and ending input-chain
links for batches of 1, 2, 7 and 64 calls with interleaved global indices.
The vectors include ZNN and QSR deposits and calls without a deposit.
The controls check amount and asset binding, omitted ordinals and
out-of-order inputs.

This uses a separate journal domain from the archived three-call proof.
The hosted conformance check stages both readers in pinned disposable
checkouts. The current guest and node overlay keep their existing build
inputs. A later step must connect this statement to full WASM replay,
register a corresponding guest key and verify a proof-bearing batch
through Settlement on an isolated devnet.

[Zeno Phase 2 outline](https://github.com/Zeno-L2/zeno-docs/blob/d74ba1fc4b01583af0daf33a2dedfc84ea2b9419/phase-2/SPEC.md)
