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

The hosted check also rebuilds the immutable multi-asset module from
[PR #19](https://github.com/edgepillar/zenon-btc-vault/pull/19) and uses
the native executor to deploy it and buy storage. The fixture starts from
the resulting state and executes seven calls in one batch using synthetic
accounts and outpoints. Two registrations credit ZNN and QSR separately.
Both authorizations succeed, and the foreign owner, wrong asset and
repeat authorization calls revert. The replay reconstructs the pre-state
from the captured leaves and requires the same complete commitment.
It refuses a missing interior call and a changed pre-state leaf.

This uses a separate journal domain from the archived three-call proof.
The hosted run retains a bounded synthetic witness. The payable guest
workflow pins that archive to its source revision and producer run.
It runs the same replay in Ziren, compares the public journal with the
native result, and checks modified witnesses. Proof generation and a
proof-bearing `SubmitBatch` on an isolated devnet remain open.

The devnet capture funds two Bitcoin Core regtest outpoints, deploys the
same WASM into a new chain-69 domain, and pauses the executor after the
four setup inputs. It verifies that the seven subsequent calls are
admitted and unconsumed at a v3 Momentum observed on two local nodes.
The replay checks the four accepted setup batches and the assignments'
proofs before it writes the candidate commitment and journal. The cold
checkpoint includes only the disposable Zenon chain databases.

The dedicated Bitcoin capture workflow preserves the synthetic funding
blocks and the original signed Taproot packages from the same run. Before
saving the handoff, it restores the funding tip into a fresh regtest node
with wallet support disabled and checks both packages without submitting
them. The archive includes the regtest blocks, registrations, targets and
manifests. The release manifest binds the proposal and checkpoint digests
to those Bitcoin records. A later release run must use the exact artifacts
from the selected capture and verify Phase 2 acceptance and eligibility
before submitting either package.

[Zeno Phase 2 outline](https://github.com/Zeno-L2/zeno-docs/blob/d74ba1fc4b01583af0daf33a2dedfc84ea2b9419/phase-2/SPEC.md)
