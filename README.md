# Zenon Bitcoin Vault

Research into vaults and swaps that tie bitcoin to the Zenon network. Everything here is a prototype that nobody has audited, and it has only run with test coins. Keep real funds out of it.

| Part | What it does | How far it is |
| --- | --- | --- |
| [Vault with a Bitcoin light client](research/zeno-multi-asset-vault/contract-light-client/README.md) | A Zeno contract takes a deposit of ZNN or QSR for a Bitcoin output and pays it back once Bitcoin has confirmed the output's refund. It follows Bitcoin itself, with a light client in its own storage | The current work. It has programs for its relayer, its depositor and whoever signs a payout |
| [Lane A](docs/architecture-decisions.md#lane-a-operators) | Two parties swap BTC for ZNN with adaptor signatures, without a contract that knows Bitcoin | [Seven swaps](docs/lane-a-signet-pilot.md) had their Bitcoin leg on the public Signet |
| [SPV-checked vault](research/zeno-multi-asset-vault/registrar-spv.md) | The older vault. Its calls bring the Bitcoin headers that they need | Takes no new features. The first one takes its place |
| [Releases to a fixed recipient](#releases-to-a-fixed-recipient) | A Bitcoin spend that waits for a proof of a Zenon withdrawal | The first experiments, with their [archived evidence](docs/evidence-history.md) |

- **To run the vault**, follow [its page](research/zeno-multi-asset-vault/contract-light-client/README.md#your-nodes): the nodes, the build, the deployment, the relayer, a deposit and its refund.
- **To review it**, start with [what has to hold](research/zeno-multi-asset-vault/contract-light-client/README.md#what-has-to-hold), which names the code and the tests of each rule. The [design note](research/zeno-multi-asset-vault/light-vault-design.md) has the reasons, the costs and the price of a forgery.
- **To try a swap**, follow [the guide for two machines](docs/lane-a-two-machines.md).
- **To see what has run**, read the [devnet runs](research/zeno-multi-asset-vault/spv-devnet-runs.md), the [Signet pilots](docs/lane-a-signet-pilot.md) and the [evidence history](docs/evidence-history.md). The [permanent archive](docs/evidence-history.md#permanent-evidence-archive) keeps the cited logs and artifacts after GitHub deletes them.

There is also a [public research brief and roadmap](https://edgepillar.com/zenon-btc-vault-research/).

## The vault with a light client

The contract holds a [Bitcoin light client](research/zeno-multi-asset-vault/light-client/README.md) and checks each header once. Anyone can relay the headers. It ran on an isolated devnet with all its programs, and its client followed [the public Signet](research/zeno-multi-asset-vault/spv-devnet-runs.md#on-the-public-signet) and [mainnet's own blocks](research/zeno-multi-asset-vault/spv-devnet-runs.md#on-mainnets-own-blocks). Its calls fit the gas of the [proven domains](research/zeno-multi-asset-vault/registrar-spv.md#a-domain-with-validity-proofs) that Zeno plans for its mainnet. In the runtime of such a domain the same client would cost less.

The [SPV-checked vault](research/zeno-multi-asset-vault/registrar-spv.md) came before it. Its checkpoint moves in two steps, and a [standing relayer](research/zeno-multi-asset-vault/registrar-spv.md#standing-relayer) keeps it moving. Two programs for the owner [hand a deposit over](research/zeno-multi-asset-vault/registrar-spv.md#the-owners-deposit) and [get it back](research/zeno-multi-asset-vault/registrar-spv.md#the-owners-refund) after a refund. In CI it runs in random worlds with a miner that has a branch of its own, and against 22,300 mainnet blocks under mainnet's difficulty rules. Its calls fit the gas of today's Zeno domains, but not that of a proven one. It has a [guide for reviewers](research/zeno-multi-asset-vault/spv-review-guide.md) and a [page for whoever runs it](research/zeno-multi-asset-vault/spv-operating.md).

## Lane A swaps

Seven [Lane A Signet pilots](docs/lane-a-signet-pilot.md) ran the adaptor swap's Bitcoin leg on the public Signet on 21 and 22 December 2026. In six of them a zero-fee TRUC parent and its fee child confirmed together, and the scalar in the payout's witness opened the Zenon lock. In four a CSV refund confirmed at maturity. In two a fee bump replaced the child while the package waited in the public mempool. The Zenon leg ran on isolated go-zenon-v1 nodes.

Since the fourth pilot each party has had [a program of its own](docs/architecture-decisions.md#lane-a-operators) with its own Bitcoin node. In three of these runs both programs were killed on the way and finished the swap after a restart. In the fifth pilot the counterparty's was killed before it could send the payout, and both parties got back what they had put in. In the seventh each operator had a machine of its own and followed [the guide](docs/lane-a-two-machines.md).

Random swaps run both programs in memory in a [small simulated world](tests/lane_a_world.py) with a clock, mempools and a price for a place in a block. Programs and nodes fail there, prices jump, both chains drop blocks, and in some swaps one party turns hostile. CI plays 10,000 of them when the programs change, and others on request.

## Releases to a fixed recipient

The first experiments exercise the boundary between a Zenon withdrawal proof and a Bitcoin spend. The [architecture decisions](docs/architecture-decisions.md) describe the Proof B and Taproot release boundary and its test assumptions. All keys and funds in the fixtures are synthetic.

The fixture funds a P2WSH vault and registers one pre-signed release transaction. Setup checks the confirmed outpoint, the expected P2WSH commitment and funding value, the payout, and the immediate release branch and `SIGHASH_ALL` signature. Bitcoin Core checks the proposed spend without broadcasting it. The mock returns only the stored bytes for an exact synthetic withdrawal match. The run checks that registration rejects otherwise admissible spends of an unconfirmed output and another vault. It also checks the confirmed payout, rejection of an altered output and rebroadcast of the confirmed transaction, and a separate vault's `OP_CHECKLOCKTIMEVERIFY` refund.

The fee fixture checks a zero-fee parent and recipient-signed child in an unsubmitted candidate block at registration and stores only the parent. It opens that parent using an inclusion proof for the exact Bitcoin authorization under a synthetic outbox root, then submits it with a fresh fee child. The run observes standalone rejection, package acceptance, both replacement orders at or after refund maturity, and the confirmed payout after the child fee. These are single-node Bitcoin Core 32.1 regtest observations with peer networking disabled. [Authorization encoding and evidence](docs/withdrawal-authorization.md) · [Withdrawal policy](docs/withdrawal-policy.md)

The Taproot fixture uses Bitcoin Core's MuSig2 wallets, a depositor-only relative refund, and a zero-fee version 3 parent. A relayer spends the P2A anchor using its own confirmed coin, so the fixed recipient receives the full registered amount. The fixture advances Bitcoin before authorizing a release and exercises both replacement orders at refund maturity. [Taproot regtest profile](docs/withdrawal-policy.md#taproot-regtest-profile)

The [Zeno contract authorization fixture](research/zeno-contract-authorization/README.md) uses a deployed immutable WASM contract on an isolated devnet. It verifies the stored Bitcoin target commitment under a selected Momentum checkpoint before mining the exact registered release on Bitcoin regtest.

The [Zeno devnet batch experiment](research/zeno-batch-proof/README.md) captures three ordered calls in one batch and supplies the full transition to a Ziren execution-proof workflow.

The [Zeno Settlement experiment](research/zeno-settlement-proof/README.md) wraps that archived proof in Groth16 and verifies it through embedded Settlement on an isolated devnet. The recorded evidence includes transaction hashes and receipt state proofs.

The [proposed batch validity experiment](research/zeno-validity-statement/README.md) binds a recomputed batch to the L1 inputs admitted by Settlement and derives the proof journal before `SubmitBatch` can write an entry.

The [live proof-bearing SubmitBatch experiment](research/zeno-validity-devnet/README.md) proves three newly admitted calls and verifies the accepted batch, successor cursor and input-chain anchor on the restored devnet.

The [validity-backed regtest release](research/zeno-validity-devnet/README.md#verified-run) binds the accepted batch to a registered Bitcoin payout. The [offline release audit](research/zeno-release-audit/README.md) replays the archived evidence against the selected devnet checkpoints.

The [native checkpoint experiment](research/zeno-native-checkpoint/README.md) verifies the selected devnet header and 30 successors on two local nodes. The [Praxis release statement](docs/praxis-release-statement.md) describes the evidence a later decryption witness would need.

The [mainnet readiness report](research/mainnet-readiness/README.md) records
the dated v1 header sample and the production proof requirements.

The execution replay fixture adds a second check before release. It rebuilds the devnet batches from their L1 inputs and compares the computed commitments with the proven Settlement entries. [Execution replay evidence](research/zeno-execution-replay/README.md)

The Groth16 experiment proves the selected authorization call and its two state writes against a public statement derived from the recorded replay. [Authorization proof experiment](research/authorization-proof/README.md)

The mock holds an already signed transaction in cleartext and controls its release inside the test process. The registration uses trusted setup data and Bitcoin Core's local acceptance policy at the time of registration. The outbox fixture trusts its synthetic batch root. The contract fixture trusts the isolated devnet's checkpoint selection and executor attestation. Zenon mainnet consensus finality, asset-backed authorization, confidential setup, and witness encryption remain open.

The fixed-output spend covers a single known recipient. A transferable BTC peg would also need accounting, recipient selection and refund reconciliation. The test uses regtest fees and synthetic funds to exercise the transaction flow. Production proving, storage and fee costs remain unmeasured.

## Run the tests

The unit tests require Python 3.9 or later, and the devnet helper scripts that CI runs need Python 3.11 or later. The integration runner uses Bitcoin Core 32.1 with wallet support and an existing empty data directory. It starts a regtest node with loopback RPC and peer networking disabled. Hosted CI runs the integration on Linux with the same pinned [Bitcoin Core release](https://bitcoincore.org/en/releases/32.1/). A few unit tests take long, so they run in full only with `CI=1`.

```sh
python3 -B -m unittest discover -s tests -v
python3 -B regtest.py --bitcoind path/to/bitcoind --datadir path/to/empty-directory
python3 -B regtest_fee_paths.py --bitcoind path/to/bitcoind --datadir path/to/second-empty-directory
python3 -B regtest_taproot.py --bitcoind path/to/bitcoind --datadir path/to/third-empty-directory
```

The Rust tests and the random worlds of the vault run with [`check.sh`](research/zeno-multi-asset-vault/contract-light-client/README.md#running-the-tests).

## Origin

The vault is an independent experiment inspired by David Tse, Nikhil Vanjani, and Psi Vesely, *Praxis: Practical Witness Encryption for NP*, IACR ePrint 2026/2971. [Read the Praxis preprint](https://eprint.iacr.org/2026/2971)

## License

Original material in this repository is licensed under the [GNU General Public License, version 3 only](LICENSE) (`GPL-3.0-only`). Third-party material retains the terms in [Third-party sources](THIRD_PARTY_NOTICES.md).
