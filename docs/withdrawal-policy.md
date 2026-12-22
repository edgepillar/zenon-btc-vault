# Fixed-recipient vault withdrawal policy

The original fixture uses one confirmed P2WSH funding output and one predetermined Bitcoin recipient per withdrawal. Its mock release is a test interface for an exact authorized statement. Both Bitcoin fixtures run on a single Bitcoin Core 32.1 regtest node with peer networking disabled.

## Registration and publication

1. Pin the Bitcoin network, expected funding script and value, and source-chain and domain context independently of the signed transaction. Register the release against a confirmed UTXO that matches that vault. The fixture requires one funding confirmation.
2. Bind one immediate, signed release to that outpoint, the recipient script, and the gross amount. Check the selected witness branch and `SIGHASH_ALL` under the expected P2WSH commitment.
3. For a standalone release, check local admission through Bitcoin Core. For a zero-fee release, check consensus validity in a candidate regtest block containing the parent and a child that spends the payout and pays the entire fee. Leave the candidate block unsubmitted and store the parent only. Mempool package admission is evaluated at publication.
4. At publication, use the exact registered parent. Check the current funding status and admission conditions. A recipient who funds a fresh child from the payout receives the gross amount minus the child fee. The Bitcoin fee fixture exercises a different child at publication and checks this net payout after mining.

## Withdrawal window and refund

The CLTV refund becomes eligible when the tip reaches the configured height and the next block can include it. The immediate release remains eligible while the funding output is unspent. At maturity both transactions can compete for the same output. The fixture deliberately opens releases in that window to observe both replacement orders.

For a future source-chain integration, set a cutoff for taking on new withdrawal obligations before the refund becomes eligible. Budget time for source finality, proof production, retrieval and release, Bitcoin propagation and confirmation, and an operating margin. Observe the chains separately and define how the cutoff is evaluated when their views disagree or progress stalls. Block height provides an ordering point. It cannot reserve a confirmation.

The source-side rule must account for already-issued authorizations and signed Bitcoin transactions when the cutoff is reached. A previously disclosed release remains usable until its input is spent, even after an off-chain cutoff. A mempool observation records an attempt. An accepted confirmation at the chosen depth resolves which branch spent the vault. Pending, replaced, or reorganized spends require reconciliation before another attempt can alter the original obligation. Any source debit or compensation policy needs to cover a valid authorization whose Bitcoin refund wins.

## Evidence required from the source chain

Bind an authenticated source network and anchor, a domain and protocol version, the accepted batch and withdrawal identity, and the Bitcoin network, vault outpoint, funding policy, gross amount and recipient script. Verify both the batch record under the accepted state root and the withdrawal under the batch's outbox commitment. Record the finality rule and the trust inputs it uses. Test that an unexpected root, domain, withdrawal, or finality result refuses release. The mock exercises field matching only.

## Taproot regtest profile

The Taproot fixture aggregates the depositor and recipient keys with Bitcoin
Core's `musig()` descriptor and PSBT signing rounds. Both wallets contribute
one public nonce and one partial signature. Bitcoin Core refuses to finalize
either wallet's individual contribution. A separate depositor refund key
authorizes a single `older(6)` script leaf. The key-path release witness
contains one Schnorr signature.
[Bitcoin Core wallet tests](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/test/functional/wallet_musig.py)

The release parent pays the entire confirmed vault amount to the fixed
recipient and creates one zero-value P2A output at index 1. An unsubmitted
block validates the registered parent and a fee child. At submission, a
separate relayer spends both the anchor and its own confirmed fee coin in a
version 3 child. The test checks standalone refusal, the TRUC child size bound,
and the confirmed payout after the anchor is spent.
[Bitcoin Core TRUC tests](https://github.com/bitcoin/bitcoin/blob/f0de87f040621468b956f01f526a43a010310501/test/functional/mempool_truc.py)

The recipient wallet is unloaded after registration. A relayer submits the
release with a fresh fee child. A second relayer replaces that child with a
higher-fee spend of the same anchor using its own confirmed coin. The package
confirms before the first eligible refund block and pays the full amount to
the registered recipient.

Anyone can replace a relayer's child in this way, and also take the new child
away again by spending its coin elsewhere. The parent then stays in the mempool
without a fee. A relayer therefore cannot send its child once and wait: it has to
send it again until the package confirms.
[Scenario](../tests/regtest_lane_a_timing.py)

For a deposit confirmed at height `h`, a valid refund can enter the block at
`h + 6`. The synthetic release gate checks the original funding block, the
current unspent output and the current tip. It stops authorizing a new release
when the next block could include the refund. A prior release can still
compete after that cutoff, which the fixture exercises in both arrival orders.
[BIP 68](https://github.com/bitcoin/bips/blob/master/bip-0068.mediawiki) · [BIP 112](https://github.com/bitcoin/bips/blob/master/bip-0112.mediawiki)

The gate also refuses a funding output already spent in the mempool. A
reorganization control disconnects the recorded funding block and then
confirms the same transaction at the same height in a different block. The
original registration is refused in both states.

The staged Taproot release checks the funding block and CSV window
before the native checkpoint operation, before preparing the package
and again just before submission. Regtest uses a synthetic checkpoint
to exercise closure before the checkpoint operation starts, during
that operation and while the package is being checked. Each case
leaves the funding output unspent.

The regtest workflow also checks the pinned multi-asset Bitcoin caller
against the shared release helper. It uses synthetic authorizations for
the two registered payouts in this compatibility replay.

The fixture uses a synthetic outbox commitment and holds complete release
signatures in process memory. Integrating a 32-byte adaptor secret requires
review evidence for the exact Schnorr adaptor backend and its nonce handling.

The manual Zeno release workflow selects the Taproot profile. It advances
Bitcoin after checking the pending source proposal. After the native
checkpoint gate, it rechecks the original funding block and the current
cutoff, then submits the registered parent with a new fee child. Bitcoin
regtest exercises these stages with synthetic source inputs.

The separate registered Proof B workflow at `6136c3e` required a proof
bundle before submission and confirmed the original Taproot payout of
1,000,000 satoshis at height 107, before CSV refund height 111. Its receipt
binds Settlement acceptance, the isolated devnet checkpoint, the verified
Proof B bundle and the registered transaction bytes. The run predates the
staged cutoff controls above.
[Registered Proof B and Taproot receipt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46820756817/job/143257103401)

## Bitcoin checkpoint fixture

The proposed 48-byte checkpoint payload binds the source chain, genesis,
epoch, height, Momentum hash, state root, and QC digest. Bitcoin Core
regtest confirms its exact script and checks inclusion. A separate Rust
verifier checks the commitment, headers, work, and inclusion proof across
the original and replacement branches. The manual regtest input
`verify_mainnet_retarget` also checks a pinned historical prefix through
height 32,257, including the difficulty change at height 32,256.
