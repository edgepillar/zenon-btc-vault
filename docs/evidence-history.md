# Workflow consolidation and evidence history

PR #16 consolidated the baseline into [Bitcoin regtest](../.github/workflows/regtest.yml),
[Zeno evidence and Settlement checks](../.github/workflows/zeno-checks.yml), and the
[end-to-end release](../.github/workflows/zeno-release-e2e.yml). The current
research workflows also include [replays](../.github/workflows/research-replays.yml)
and the [Lane A adaptor prototype](../.github/workflows/lane-a-ptlc.yml).
The end-to-end run
builds its proving tools from pinned source into empty caches. Each proof stage
uses output from the current workflow run and checks its digest before use.
The merge checks for PR #16 are Bitcoin regtest and Zeno evidence and
Settlement checks. The [manual release experiment](../research/zeno-validity-devnet/README.md#running-the-manual-release-workflow)
has a separate evidence requirement for a fresh devnet and regtest release.

The [pre-consolidation tree](https://github.com/edgepillar/zenon-btc-vault/tree/5eb82c39991fa79568d9534e0f73bdc39fc9e469/.github/workflows)
preserves the experiment workflows with their original retention periods.
Their downloadable artifacts remain subject to the original expiration dates.
The [permanent evidence archive](#permanent-evidence-archive) keeps the cited
artifacts after those dates. The recorded outcomes and source identities below
also apply after expiration.

| Experiment | Retained evidence |
| --- | --- |
| Bitcoin registration, fees and competing spends | [PR #1](https://github.com/edgepillar/zenon-btc-vault/pull/1), [PR #2](https://github.com/edgepillar/zenon-btc-vault/pull/2), [PR #3](https://github.com/edgepillar/zenon-btc-vault/pull/3) |
| Devnet withdrawal and Bitcoin payout binding | [Captured withdrawal](../research/zeno-withdrawal/README.md), [Withdrawal authorization](withdrawal-authorization.md), [Contract authorization](../research/zeno-contract-authorization/README.md) |
| Native execution replay and Groth16 authorization | [Execution replay](../research/zeno-execution-replay/README.md), [Authorization proof](../research/authorization-proof/README.md) |
| Full batch proof, Settlement receive and input-chain journal | [Full batch](../research/zeno-batch-proof/README.md), [Settlement proof](../research/zeno-settlement-proof/README.md), [Validity statement](../research/zeno-validity-statement/README.md) |
| Fresh proof-bearing SubmitBatch and registered release | [Live validity](../research/zeno-validity-devnet/README.md), [Release evidence audit](../research/zeno-release-audit/README.md) |
| Native checkpoint and offline signature replay | [Native checkpoint](../research/zeno-native-checkpoint/README.md) |
| Mainnet header sample | [Observation and scope](../research/mainnet-readiness/README.md), [Original workflow](https://github.com/edgepillar/zenon-btc-vault/blob/066b29b30adbec3aaf62b9497869545752bfa39f/.github/workflows/mainnet-readiness.yml) |

## Permanent evidence archive

GitHub deletes Actions artifacts and run logs after the retention period.
The [`vault-evidence-archive-2026-12-09`](https://github.com/edgepillar/zenon-btc-vault/releases/tag/vault-evidence-archive-2026-12-09)
release keeps the original ZIP files of 93 artifacts. It holds every artifact
that the documentation or the current workflows cite by ID and the other
artifacts of the runs they cite. It also holds three archives that the
`paired-csv` replay reads through a retained script. Before upload, each file
matched the SHA-256 digest that GitHub recorded for the artifact.
[Manifest](manifests/evidence-archive-manifest.json) ·
[Release checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS)

The manifest records the producing run, head commit, upload time, size and
SHA-256 of each archive. The replay jobs still authenticate the producing run,
job and upload step through the Actions API. They take the artifact record from
the manifest and its bytes from the release.
[`evidence_archive.py`](../vault_evidence/evidence_archive.py) pins the
manifest digest and refuses an archive that differs from its record.

The `registered-release`, `registered-release-historical`, `reproducible-build`
and `paired-csv` replays run fetch scripts from their retained audit revisions
without changing them. While a retained script runs, the replay puts the
[archive front-end](../.github/archive-gh/gh) first on `PATH`. The front-end
answers the script's artifact requests from the manifest and the release, and
passes its run, job and step queries to the Actions API. It serves an archive
only after the replay binds that archive to the upload step that produced it.
The repository IDs in each artifact record come from the producing run, and
`expired` is false because the release holds the original bytes.

The same release keeps the log archives of 59 workflow runs. They cover the runs
that the documentation cites, the runs that produced an artifact cited by ID,
and the producer runs that the current workflows check. Each
`<run-id>-attempt-<n>-logs.zip` is the log archive that GitHub served for that
run attempt, unchanged. GitHub deletes run logs 90 days after each run.
[Log manifest](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/logs-manifest.json) ·
[Log checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/LOGS-SHA256SUMS)

Each later addition has its own manifest, described below by date, and the
repository keeps a copy of every manifest in [`manifests/`](manifests/). From
2026-12-21 a supplement covers every run cited since the one before, added at
the end of a piece of work, instead of one supplement for each run. GitHub
keeps a run's artifacts and logs for 90 days, so a supplement added within a
few weeks of its runs still finds them unchanged.

On 2026-12-10 the release gained the eight Groth16 measurement logs and the
run logs of the two dispatches that the
[epoch and checkpoint split](checkpoint-verifier.md#epoch-and-checkpoint-split)
cites. A separate manifest records them, so `manifest.json`, its pinned
digest in `evidence_archive.py` and the log manifest are unchanged. Before
upload, each artifact matched the SHA-256 digest that GitHub recorded for it.
The archive tests pin the committed copy of the new manifest and accept
documentation links to the assets it lists.
[2026-12-10 manifest](manifests/evidence-archive-manifest-2026-12-10.json) ·
[2026-12-10 checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-10)

Later on 2026-12-10 the release gained the four Groth16 measurement logs and
the run logs of the two dispatches that the
[segmented epoch proof](checkpoint-verifier.md#segmented-epoch-proof) cites.
A second supplement manifest records them in the same form, and the earlier
manifests and checksum files are unchanged. Before upload, each artifact
matched the SHA-256 digest that GitHub recorded for it. The archive tests pin
the committed copy of this manifest as well.
[2026-12-10 segment manifest](manifests/evidence-archive-manifest-2026-12-10-segments.json) ·
[2026-12-10 segment checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-10-segments)

Also on 2026-12-10 the release gained the archives and run logs of the
payable Core proof handoff that PR #51 built before it was frozen. Three of
the archives are the guest, compressor and wrapper that the frozen revision
pins by SHA-256. A third supplement manifest records them in the same form,
and the earlier manifests and checksum files are unchanged. Before upload,
each artifact matched the SHA-256 digest that GitHub recorded for it.
[2026-12-10 payable Core manifest](manifests/evidence-archive-manifest-2026-12-10-payable-core.json) ·
[2026-12-10 payable Core checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-10-payable-core)

Also on 2026-12-10 the release gained the run logs that the
[SPV-checked vault](../research/zeno-multi-asset-vault/registrar-spv.md)
cites for its gas figures, its Bitcoin Core chain and its first devnet run,
and that run's receipt artifact. It also gained the logs of three runs from
2026-11-28 and 2026-11-29 that this history cites and the first log archive
missed: a release dispatch on the consolidation branch and the final Bitcoin
regtest and Zeno checks of its pull request. A fourth supplement manifest
records them in the same form, and the earlier manifests and checksum files
are unchanged. Before upload, each artifact matched the SHA-256 digest that
GitHub recorded for it. The release notes now also list the payable Core
supplement in their Verify, Archives and Run logs sections.
[2026-12-10 SPV manifest](manifests/evidence-archive-manifest-2026-12-10-spv.json) ·
[2026-12-10 SPV checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-10-spv)

The second devnet run of the SPV-checked vault, which reads its checkpoint
from the vault's proven state, followed with its run log and receipt
artifact in a fifth supplement of the same form. The receipt matches the
copy at `2650d4b` byte for byte.
[2026-12-10 SPV devnet manifest](manifests/evidence-archive-manifest-2026-12-10-spv-devnet.json) ·
[2026-12-10 SPV devnet checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-10-spv-devnet)

The [public research brief](https://edgepillar.com/zenon-btc-vault-research/),
reviewed on 2026-12-06, links 16 workflow runs. Eight of them were not in the
archive: a Taproot regtest run on `main`, a witness-encrypted release
dispatch and its proof and payout replay, a Settlement acceptance, a
wallet-disabled two-vault confirmation, a Taproot receipt test, a confirmed
release dispatch and the two-party Lane A verification. A sixth supplement holds their log archives
in the same form; the other eight and the one artifact that the brief cites
were already archived.
[2026-12-10 brief manifest](manifests/evidence-archive-manifest-2026-12-10-brief.json) ·
[2026-12-10 brief checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-10-brief)

On 2026-12-16 a seventh supplement added the third devnet run of the
SPV-checked vault, which tests its delivery delay, with its receipt artifact,
and the Zeno checks run whose job pins the vault's gas figures. The receipt
matches the copy at `bc84a8c` byte for byte.
[2026-12-16 delay manifest](manifests/evidence-archive-manifest-2026-12-16-spv-delay.json) ·
[2026-12-16 delay checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-16-spv-delay)

An eighth supplement on the same day added the fourth devnet run, which
tests the two-step checkpoint advance, with its receipt artifact, and the
two Zeno checks runs whose jobs pin the vault's gas figures after the
refund replacement and after the two-step advance. The receipt matches the
copy at `192d9e5` byte for byte.
[2026-12-16 two-step manifest](manifests/evidence-archive-manifest-2026-12-16-spv-two-step.json) ·
[2026-12-16 two-step checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-16-spv-two-step)

A ninth supplement added the fifth devnet run, in which the public chain
replaces a checkpoint that a miner proposed on a private branch, with its
receipt artifact. The receipt matches the copy at `817a3e0` byte for byte.
[2026-12-16 private-branch manifest](manifests/evidence-archive-manifest-2026-12-16-spv-private-branch.json) ·
[2026-12-16 private-branch checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-16-spv-private-branch)

A tenth supplement added the sixth devnet run, the first with the contract
ID bound in the admission commitment, with its receipt artifact, and the
Zeno checks and Bitcoin regtest runs of the same revision. Their jobs pin
the vault's and the probe's gas figures and show Bitcoin Core on x86_64
mining the same chain as the arm64 build that produced the committed copy.
The receipt matches the copy at `b8835ab` byte for byte.
[2026-12-16 contract ID manifest](manifests/evidence-archive-manifest-2026-12-16-spv-contract-id.json) ·
[2026-12-16 contract ID checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-16-spv-contract-id)

On 2026-12-18 an eleventh supplement added the seventh and eighth devnet
runs, each with its receipt artifact. The seventh is the first with the
standing relayer. Its module's code hash, `26f840b0…`, depended on the work
directory. The eighth is the first whose build requires the code hash that
`code-hash.txt` records, `9dfa7d45…`. Its receipt matches the copy at
`7366de6` byte for byte, and the seventh's matches the copy at `2dda5ce`.
[2026-12-18 code hash manifest](manifests/evidence-archive-manifest-2026-12-18-spv-code-hash.json) ·
[2026-12-18 code hash checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-18-spv-code-hash)

On 2026-12-18 a twelfth supplement added the ninth and tenth devnet runs,
each with its receipt artifact. In the ninth the standing relayer compares
nodes, keeps a gas budget and can alert, still inside the flow. The tenth is
the first that runs it as its own process, from its own account, in three
runs with a node that is down. In both, every call used the same gas, with
the same evidence, as in the eighth. The tenth's receipt matches the
copy at `bdc115e` byte for byte, and the ninth's matches the copy at
`bcbf73f`.
[2026-12-18 relayer service manifest](manifests/evidence-archive-manifest-2026-12-18-spv-relayer-service.json) ·
[2026-12-18 relayer service checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-18-spv-relayer-service)

On 2026-12-18 a thirteenth supplement added the eleventh devnet run with its
receipt artifact. Its relayer opens its key from an encrypted key file, and
the flow kills it while a proposal waits. A second run starts with the calls
of the first and finalizes that proposal. Every call used the same gas, with
the same evidence, as in the tenth. The receipt matches the copy at
`b616ec2` byte for byte. Each receipt in this section is compared with the
copy at the commit that added it, since each later devnet run replaced the
repository's copy.
[2026-12-18 relayer key file manifest](manifests/evidence-archive-manifest-2026-12-18-spv-relayer-keyfile.json) ·
[2026-12-18 relayer key file checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-18-spv-relayer-keyfile)

On 2026-12-18 a fourteenth supplement added the twelfth devnet run with its
receipt artifact, and the logs of the two attempts before it. Its relayer
runs under systemd as `spv-relayer.service`, with its key's password in a
credential that `systemd-creds` encrypted with the host's key. Before the
relayer takes over, the flow checks the key with `--check`, and the unit
refuses another account's address with exit status 78 and no restart. The
flow kills the first run while a proposal waits, and systemd starts the
second about 30 seconds later, which finalizes that proposal. Every call
used the same gas, with the same evidence, as in the eleventh. The receipt
matches the copy at `c95da24` byte for byte. The first attempt, at
`5eb14c9`, stopped when the service refused its credential, whose group
bits show the ACL that lets the service's user read it. The second, at
`15e85ff`, stopped when the flow could not read how the stopped unit
ended, because systemd had unloaded it.
[2026-12-18 relayer systemd manifest](manifests/evidence-archive-manifest-2026-12-18-spv-relayer-systemd.json) ·
[2026-12-18 relayer systemd checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-18-spv-relayer-systemd)

On 2026-12-18 a fifteenth supplement added the thirteenth devnet run with
its receipt artifact. Its relayer delivers each alert to the operator's
webhook through `spv_alert.py`, with a token that is an encrypted
credential too, and keeps undelivered alerts in an outbox. The flow serves
the webhook on the loopback interface and answers its first request with
503. When the unit refuses another account's address with exit status 78,
`spv-relayer-failure.service` posts that the unit failed, and the webhook
takes it on the second attempt. systemd restarts the killed first run
without starting the failure unit. The webhook received five requests,
each with the token, and took that alert and the relayer's three. Every
call used the same gas, with the same evidence, as in the twelfth. The
receipt matches the copy at `e84d6de` byte for byte.
[2026-12-18 relayer alerts manifest](manifests/evidence-archive-manifest-2026-12-18-spv-relayer-alerts.json) ·
[2026-12-18 relayer alerts checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-18-spv-relayer-alerts)

On 2026-12-18 a sixteenth supplement added the fourteenth devnet run with
its receipt artifact. The relayer's units are now systemd templates, so
each vault has an instance of its own, with its own account, key file,
credential, configuration and budget. The flow deploys a second vault and
relays it from `spv-relayer@second.service` while
`spv-relayer@first.service` relays the first. The second instance proposes
and finalizes blocks 48 and 96 in four calls, ends once with exit status 0
and raises no alert, and the second vault holds the same hashes at 48 and
96 as the first. Every call to the first vault used the same gas, with the
same evidence, as in the thirteenth, and the failure unit's alert names
`spv-relayer@first.service`. The receipt matches the copy at `cb724e3`
byte for byte.
[2026-12-18 relayer instances manifest](manifests/evidence-archive-manifest-2026-12-18-spv-relayer-instances.json) ·
[2026-12-18 relayer instances checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-18-spv-relayer-instances)

On 2026-12-18 a seventeenth supplement added the fifteenth devnet run with
its receipt artifact. Each round of the relayer now reads its vault's
storage quota through the gateway's proven contract view and raises
`storage` while fewer than 8,640 bytes are left. The flow buys the second
vault 4,096 bytes, so the second instance raises `storage` in its first
round with 4,096 bytes left and keeps it while it proposes and finalizes
blocks 48 and 96. Once the flow buys 16,384 bytes more, its next round finds
19,824 bytes left and clears the alert, and the webhook takes both on the
first attempt. The first vault used at most 2,708 of its 16,384 bytes, so
the first instance raised no storage alert. Every call to both vaults used
the same gas, with the same evidence, as in the fourteenth. The receipt
matches the copy at `213c2c3` byte for byte.
[2026-12-18 relayer storage manifest](manifests/evidence-archive-manifest-2026-12-18-spv-relayer-storage.json) ·
[2026-12-18 relayer storage checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-18-spv-relayer-storage)

On 2026-12-18 an eighteenth supplement added the sixteenth devnet run with
its receipt artifact, and the Zeno checks run whose `spv-vault` job printed
the executor tests' gas at the same revision. The vault now refuses a
header above its checkpoint whose time runs more than two hours past the
Momentum's time, and the module grew by 141 bytes to code hash
`aa8cb903…`. Every call ran in the same batch and at the same input as in
the fifteenth and used 900 gas more with the same evidence. A call that
presented headers used 22 gas more for each header and 31 or 33 gas more
besides. Both relayer instances took the same action in each round, with
the same alerts and storage quota, and every proposal and checkpoint had
the same hash. Apart from the code hash, the module's size, gas and
transaction hashes, only the Momentums changed, each by at most two. The
receipt matches the copy at `38290b9` byte for byte.
[2026-12-18 header time manifest](manifests/evidence-archive-manifest-2026-12-18-spv-header-time.json) ·
[2026-12-18 header time checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-18-spv-header-time)

On 2026-12-18 a nineteenth supplement added the seventeenth devnet run with
its receipt artifact, and the Zeno checks run whose `spv-vault` job printed
the executor tests' gas at the same revision. Each admission and refund
depth must now also carry the work of its blocks at the checkpoint's
difficulty, and the verifier keeps the block work of each period instead of
dividing again. The module grew by 1,321 bytes to code hash `1ad926fc…` and
took five deployment chunks instead of four, so every call ran one batch
and one input later than in the sixteenth, and two later from the second
vault's deployment on. The contract IDs follow from those inputs, so the
funding, the refund, the Bitcoin blocks from 102 up and the proposals from
block 113 up have other hashes; every height stayed the same. Calls that
checked a depth used 162,502 to 162,510 gas less and proposals 165,114 to
165,208 less. Calls without evidence used 7,359 or 7,360 gas more, and the
finalizations, the hold and the repeated proposal 10,288 to 10,382 more.
Both relayer instances took the same action in each round, with the same
alerts and storage quota, and the Momentums came up to seven later. The
receipt matches the copy at `a4e6cbd` byte for byte.
[2026-12-18 checkpoint work manifest](manifests/evidence-archive-manifest-2026-12-18-spv-checkpoint-work.json) ·
[2026-12-18 checkpoint work checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-18-spv-checkpoint-work)

On 2026-12-19 a twentieth supplement added the eighteenth devnet run with
its receipt artifact, attempt 1 of the Zeno checks run whose `spv-vault` job
printed the executor tests' gas, and the regtest run that verified the
pinned mainnet headers with compact records. In that attempt the
`execution` job timed out while building and passed on the rerun, which
the supplement leaves out; the `spv-vault` job ran only in attempt 1. Above
the checkpoint, evidence now carries each header as a 44-byte record, which
the verifier rebuilds with the parent's hash and the bits it derives, and a
payload holds 185 headers instead of 102. The module grew by 1,182 bytes to
code hash `0250b007…` and still took five deployment chunks, so every call
ran in the same batch and at the same input as in the seventeenth, and the
contract IDs, the Bitcoin blocks and the proposals kept their hashes. The
first proposals presented each chain up to its tip, 114 and 120 headers
instead of 102, and the calls that presented as many headers as before
carried 41 to 45 percent less evidence. Every header now costs 50,494 gas
more than in the matching test on Core's blocks. Calls without evidence
used 5,865 gas more, and the finalizations and the hold 1,413 gas more for
each header and about 38,930 more besides. Both relayer instances took the
same action in each round, with the same alerts and storage quota, though
the flow killed the first run before it found its proposal waiting, so the
first instance had one round fewer. The Momentums came up to one later. The
receipt matches the copy at `c37bb52` byte for byte.
[2026-12-19 compact headers manifest](manifests/evidence-archive-manifest-2026-12-19-spv-compact-headers.json) ·
[2026-12-19 compact headers checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-19-spv-compact-headers)

On 2026-12-19 a twenty-first supplement added the nineteenth devnet run with
its receipt artifact. It is the first run in which the standing relayer
reads the vault after each interval of a delay, so that a proposal that
replaces its own during the delay starts its next round at once. The run
made the same calls in the same batches and inputs with the same gas as the
eighteenth, and every height, action, alert and storage figure was the
same, except that the second instance had one idle round more before the
flow bought its quota. Its Momentums came 11 to 31 later. The repository
keeps no copy of this receipt; `registrar-spv.md` cites the run from
`67206df` on.
[2026-12-19 relayer watch manifest](manifests/evidence-archive-manifest-2026-12-19-spv-relayer-watch.json) ·
[2026-12-19 relayer watch checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-19-spv-relayer-watch)

On 2026-12-19 a twenty-second supplement added the twentieth devnet run
with its receipt artifact. It is the first run in which the standing
relayer presents its chain as soon as that chain is heavier than a best tip
that its node's chain does not hold, such as the private tip of a forged
refund's record. No such tip came up while nothing was pending, so no
round overtook, and the run made the same calls at the same inputs with the
same gas as the nineteenth. From the first instance's finalization of
block 96 on, the calls ran one batch later, and the first instance's first
run found its proposal waiting before the flow killed it, so that instance
had one round more. GitHub served the run's log archive with the job's
combined log and no per-step files. The repository keeps no copy of this
receipt; `registrar-spv.md` cites the run from `8b21f5b` on.
[2026-12-19 relayer overtake manifest](manifests/evidence-archive-manifest-2026-12-19-spv-relayer-overtake.json) ·
[2026-12-19 relayer overtake checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-19-spv-relayer-overtake)

On 2026-12-19 a twenty-third supplement added the twenty-first devnet run
with its receipt artifact. It is the first run in which the standing
relayer reads the vault again after a reverted call and goes on without an
alert when another call changed the vault, as when several relayers serve
one vault. No relayer call reverted, and the run made the same calls at the
same inputs with the same gas as the twentieth, in the batches of the
nineteenth. The first instance's first run again found its proposal
waiting before the flow killed it, and the second instance had one idle
round fewer. The repository keeps no copy of this receipt;
`registrar-spv.md` cites the run from `abf0875` on.
[2026-12-19 relayer lost race manifest](manifests/evidence-archive-manifest-2026-12-19-spv-relayer-lost-race.json) ·
[2026-12-19 relayer lost race checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-19-spv-relayer-lost-race)

On 2026-12-19 a twenty-fourth supplement added the twenty-second devnet run
with its receipt artifact. It is the first run in which the standing
relayer and the checkpoint calls read the blocks above the checkpoint by
their 80-byte headers alone, with `getblockheader`. The run made the same
calls at the same inputs with the same evidence sizes and gas as the
twenty-first, in the same batches, and its proposals and checkpoints held
the same blocks. The flow killed the first instance's first run before
that run's next round, so that instance had one round fewer. The
repository keeps no copy of this receipt; `registrar-spv.md` cites the run
from `ee49500` on.
[2026-12-19 relayer headers manifest](manifests/evidence-archive-manifest-2026-12-19-spv-relayer-headers.json) ·
[2026-12-19 relayer headers checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-19-spv-relayer-headers)

On 2026-12-19 a twenty-fifth supplement added the twenty-third devnet run
with its receipt artifact. It is the first run in which the evidence
builder reads the blocks above the checkpoint by their headers and only the
block that holds the proven transaction whole. The run made the same calls
at the same inputs with the same evidence sizes and gas as the
twenty-second, in the same batches, and its proposals and checkpoints held
the same blocks. The first instance's first run found its proposal waiting
before the flow killed it, so that instance had one round more. The
repository keeps no copy of this receipt; `registrar-spv.md` cites the run
from `d2b5268` on.
[2026-12-19 evidence one block manifest](manifests/evidence-archive-manifest-2026-12-19-spv-evidence-one-block.json) ·
[2026-12-19 evidence one block checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-19-spv-evidence-one-block)

On 2026-12-19 a twenty-sixth supplement added the twenty-fourth devnet run
with its receipt artifact. It is the first run in which every txid proof
also proves the block's coinbase through a branch of the same depth, so a
64-byte transaction cannot pass as an inner node of the block's Merkle
tree. The run made the same calls at the same inputs as the twenty-third,
and its proposals and checkpoints held the same blocks. Each admission
carried 172 bytes more and each re-anchor and delivery 38 more, and those
calls cost about 0.11 million gas more. The repository keeps no copy of
this receipt; `registrar-spv.md` cites the run from `848cde0` on.
[2026-12-19 txid depth manifest](manifests/evidence-archive-manifest-2026-12-19-spv-txid-depth.json) ·
[2026-12-19 txid depth checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-19-spv-txid-depth)

On 2026-12-19 a twenty-seventh supplement added the twenty-fifth devnet run
with its receipt artifact. It is the first run in which a hold cancels a
refund claim instead of being refused by it, and every call that presents a
heavier chain drops a proposal that chain does not hold. The run made the
same calls at the same inputs with the same evidence sizes as the
twenty-fourth, and its proposals and checkpoints held the same blocks. The
hold cost 70,071 gas more and the two re-anchors about 46,580 less. The
repository keeps no copy of this receipt; `registrar-spv.md` cites the run
from `b2d36b5` on.
[2026-12-19 claim and proposal manifest](manifests/evidence-archive-manifest-2026-12-19-spv-claim-proposal.json) ·
[2026-12-19 claim and proposal checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-19-spv-claim-proposal)

On 2026-12-19 a twenty-eighth supplement added the twenty-sixth devnet run
with its receipt artifact. It is the first run in which the full move of 48
blocks may replace a shorter checkpoint proposal on the same chain, so no
caller can hold the checkpoint to one block per delay. The run made the
same calls at the same inputs with the same evidence sizes as the
twenty-fifth, in the same batches, and its proposals, checkpoints and
relayer rounds were as there. The devnet relayer never raised a proposal,
and every call cost 300 to 341 gas more. The repository keeps no copy of
this receipt; `registrar-spv.md` cites the run from `99d832e` on.
[2026-12-19 full move manifest](manifests/evidence-archive-manifest-2026-12-19-spv-full-move.json) ·
[2026-12-19 full move checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-19-spv-full-move)

On 2026-12-20 a twenty-ninth supplement added the twenty-seventh devnet run
with its receipt artifact. It is the first run in which a higher checkpoint
proposal on the chain that holds the pending one queues behind it and waits
out its own delay, instead of replacing it. The run made the same calls at
the same inputs with the same evidence sizes as the twenty-sixth, in the
same batches, and its proposals and checkpoints held the same blocks. No
call queued a block. Every call cost 7,546 to 34,020 gas more, and the
first instance read its node in every round while a proposal shorter than
the full move waited, so it had 50 rounds instead of 14. The repository
keeps no copy of this receipt; `registrar-spv.md` cites the run from
`6639844` on.
[2026-12-20 queued proposal manifest](manifests/evidence-archive-manifest-2026-12-20-spv-queued-proposal.json) ·
[2026-12-20 queued proposal checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-20-spv-queued-proposal)

On 2026-12-20 a thirtieth supplement added the twenty-eighth devnet run
with its receipt artifact. It is the first run in which every checkpoint
proposal on the chain that holds it waits out its own delay beside the
others until the checkpoint passes it, so no proposal on that chain removes
another. The run made the same calls at the same inputs with the same
evidence sizes as the twenty-seventh, in the same batches, and its
proposals and checkpoints held the same blocks. No call proposed a block
beside another. Every call but one cost 4,827 to 64,698 gas less, the
advance that drops the private proposal cost 3,591 more, and the first
instance had 48 rounds instead of 50. The repository keeps no copy of this
receipt; `registrar-spv.md` cites the run from `e9e88ed` on.
[2026-12-20 proposal list manifest](manifests/evidence-archive-manifest-2026-12-20-spv-proposal-list.json) ·
[2026-12-20 proposal list checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-20-spv-proposal-list)

On 2026-12-20 a thirty-first supplement added the twenty-ninth devnet run
with its receipt artifact. It is the first run in which at most eight
checkpoint proposals wait at once and an advance over a heavier chain
succeeds without proposing a block, so a caller can neither grow the list
without bound nor keep a heavier chain from the vault. The run made the
same calls at the same inputs with the same evidence sizes as the
twenty-eighth, in the same batches, and its proposals and checkpoints held
the same blocks. No call proposed a block beside another. Every call cost
at most 1 gas more or less than there, and the first instance had 51
rounds instead of 48. The repository keeps no copy of this receipt;
`registrar-spv.md` cites the run from `06b37e3` on.
[2026-12-20 proposal cap manifest](manifests/evidence-archive-manifest-2026-12-20-spv-proposal-cap.json) ·
[2026-12-20 proposal cap checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-20-spv-proposal-cap)

On 2026-12-20 a thirty-second supplement added the thirtieth devnet run
with its receipt artifact. It is the first run in which the relayer also
ends a wait when the vault's best tip changes, so a best tip that a call on
a private branch sets during a delay is answered in the next round. The run
made the same calls at the same inputs with the same evidence sizes as the
twenty-ninth, in the same batches, and its proposals and checkpoints held
the same blocks. Every call cost the same gas as there, and the first
instance had 50 rounds instead of 51. The repository keeps no copy of this
receipt; `registrar-spv.md` cites the run from `4143fd0` on.
[2026-12-20 relayer wake manifest](manifests/evidence-archive-manifest-2026-12-20-spv-relayer-wake.json) ·
[2026-12-20 relayer wake checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-20-spv-relayer-wake)

On 2026-12-20 a thirty-third supplement added the thirty-first devnet run
with its receipt artifact. It is the first run in which the relayer service
requires a plasma limit of at least 12 million, which a checkpoint call over
a full payload of headers needs, and its calls carry one. The run made the
same calls at the same inputs with the same evidence sizes and gas as the
thirtieth, and its proposals and checkpoints held the same blocks. The
calls from the first instance's finalization of block 96 on ran one batch
later, and the first instance had 49 rounds instead of 50. The repository
keeps no copy of this receipt; `registrar-spv.md` cites the run from
`e8ce66c` on.
[2026-12-20 plasma limit manifest](manifests/evidence-archive-manifest-2026-12-20-spv-plasma-limit.json) ·
[2026-12-20 plasma limit checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-20-spv-plasma-limit)

On 2026-12-20 a thirty-fourth supplement added the thirty-second devnet run
with its receipt artifact, and the Zeno checks run whose `spv-vault` job
printed the executor tests' gas at the same revision. It is the first run
in which a finalization takes the highest waiting proposal whose delay has
passed without fork choice, once the presented chain holds it, and a tip
137 blocks above the checkpoint proposes the full move from any call, so a
tie at the payload's edge does not hold the checkpoint back. The module
grew by 645 bytes to code hash `759cae6f…`. The run made the same calls at
the same inputs with the same evidence sizes as the thirty-first, in the
same batches, and its proposals and checkpoints held the same blocks. Each
call cost 2,364 to 7,057 more gas, except the refused finalization with the
private branch, which cost 42,839 more, and the first instance had 51
rounds instead of 49. The repository keeps no copy of this receipt;
`registrar-spv.md` cites both runs from `f9555f8` on.
[2026-12-20 edge tie manifest](manifests/evidence-archive-manifest-2026-12-20-spv-edge-tie.json) ·
[2026-12-20 edge tie checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-20-spv-edge-tie)

On 2026-12-20 a thirty-fifth supplement added the thirty-third devnet run
with its receipt artifact, and the Zeno checks run whose `spv-vault` job
printed the executor tests' gas at `f53d2e1`, which builds the same module.
It is the first run in which each finalization stores its Momentum and a
delivery waits 18 Momentums after a checkpoint move, so a tie at the
payload's edge cannot deliver a forged refund in the batch that moves the
checkpoint. The module grew by 125 bytes to code hash `8fa9818f…`. The run
made the same calls at the same inputs with the same evidence sizes as the
thirty-second, and its proposals and checkpoints held the same blocks. Each
call cost 753 to 852 more gas, except that each finalization that moved the
checkpoint cost 28,378 to 28,431 more and the delivery 18,769 more, and the
second instance had 18 rounds instead of 19. The repository keeps no copy
of this receipt; `registrar-spv.md` cites both runs from `891376c` on.
[2026-12-20 move delay manifest](manifests/evidence-archive-manifest-2026-12-20-spv-move-delay.json) ·
[2026-12-20 move delay checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-20-spv-move-delay)

On 2026-12-20 a thirty-sixth supplement added the thirty-fourth devnet run
with its receipt artifact, and the Zeno checks run whose `spv-vault` job
printed the executor tests' gas at the same revision, `38b6cc7`. It is the
first run in which every header above the checkpoint must be later than the
checkpoint's median time past, so a branch that stamps early times at the
end of a retarget period makes the next target at most about 10 percent
harder at a steady block rate, rather than up to four times. The module
grew by 2,100 bytes to code hash `e3ac934e…`. The run made the same calls
at the same inputs with the same evidence sizes as the thirty-third, and
its proposals and checkpoints held the same blocks. Each call cost 10,411
to 11,870 more gas, except that each finalization that moved the checkpoint
cost 26,048 to 27,955 more, the finalization with the private branch 30,835
more and the recent delivery 11,674 less, and the first instance had 50
rounds instead of 51. The repository keeps no copy of this receipt;
`registrar-spv.md` cites both runs from `3449f4b` on.
[2026-12-20 time floor manifest](manifests/evidence-archive-manifest-2026-12-20-spv-time-floor.json) ·
[2026-12-20 time floor checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-20-spv-time-floor)

On 2026-12-20 a thirty-seventh supplement added the thirty-fifth devnet run
with its receipt artifact, and the Zeno checks run whose `spv-vault` job
printed the executor tests' gas at the same revision, `4f9aaf1`. It is the
first run in which a delivery from evidence above the checkpoint must prove
the refund in the claim's anchor and waits a whole delivery delay after each
reorganization of the best tip, so a branch that a relayer overtook cannot
deliver as soon as it returns. The module grew by 354 bytes to code hash
`7ba83bbb…`. The run made the same calls at the same inputs with the same
evidence sizes as the thirty-fourth, and its proposals and checkpoints held
the same blocks. Each call cost 2,256 to 3,763 more gas, except that the
three calls that moved the best tip to a chain without the one before cost
31,982 to 60,718 more and the recent delivery 72,254 more, and the first
instance again had 50 rounds. The repository keeps no copy of this receipt;
`registrar-spv.md` cites both runs from `9f1833a` on.
[2026-12-20 reorganization and anchor manifest](manifests/evidence-archive-manifest-2026-12-20-spv-reorg-anchor.json) ·
[2026-12-20 reorganization and anchor checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-20-spv-reorg-anchor)

On 2026-12-21 a thirty-eighth supplement added the thirty-sixth devnet run
with its receipt artifact, and the Zeno checks run whose `spv-vault` job
printed the executor tests' gas at the same revision, `5620fdd`. It is the
first run in which only the owner records a refund and a chain can be
presented without new storage, so a relayer can still answer a heavier
chain once the vault's storage quota has run out. The module grew by 484
bytes to code hash `960511f5…`. The run made the same calls at the same
inputs with the same evidence sizes as the thirty-fifth, and its proposals
and checkpoints held the same blocks. Each call cost 3,001 to 3,057 more
gas, except that the recorded refund, now made by the depositor, cost 5,052
more, each vault's first proposal 30,176 more to write the reorganization's
leaf, and the hold 12,991 less, and the first instance again had 50 rounds.
The repository keeps no copy of this receipt; `registrar-spv.md` cites both
runs from `608f252` on.
[2026-12-21 quota answers manifest](manifests/evidence-archive-manifest-2026-12-21-spv-quota-answers.json) ·
[2026-12-21 quota answers checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-21-spv-quota-answers)

On 2026-12-21 a thirty-ninth supplement, the first to cover a whole piece
of work, added the thirty-seventh and thirty-eighth devnet runs with their
receipt artifacts, and the Zeno checks run whose `spv-vault` job printed
the executor tests' gas at `a822c99`, whose module the thirty-eighth run
deployed. The thirty-seventh, at `e3feebc`, is the first in which the
relayer service reads the vault's first checkpoint from its configuration;
it deployed the thirty-sixth run's module, and its calls cost the same gas.
The thirty-eighth, at `816af36`, is the first in which three reserve leaves
hold the first proposal's storage quota while no proposal waits, each
admission pays a fee for the quota it uses, and the relayer counts the
quota that each call needs. The module grew by 649 bytes to code hash
`83e20e1c…`. Both runs made the same calls at the same inputs with the same
evidence sizes as the thirty-sixth, and their proposals and checkpoints held
the same blocks. In the thirty-eighth each call cost 3,912 more gas, except
that the admissions cost 7,634 and 8,736 more again, each finalization that
passed the last proposal 72,140 to 86,540 more to write the reserve, and
each next proposal 54,261 to 59,336 more to remove it. Each vault used 240
more bytes of quota, and the first instance had 51 rounds in both runs. The
repository keeps no copy of these receipts; `spv-devnet-runs.md` cites the
thirty-seventh run from `3a870b7` on, and with `registrar-spv.md` the other
two runs from `c6e502d` on.
[2026-12-21 quota reserve manifest](manifests/evidence-archive-manifest-2026-12-21-spv-quota-reserve.json) ·
[2026-12-21 quota reserve checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-21-spv-quota-reserve)

On 2026-12-21 a fortieth supplement added the Lane A Signet pilot, the
first run of the adaptor swap with its Bitcoin leg on the public Signet,
with its `go test` output. It also added a first attempt that stopped
before it spent anything, with its output; the two syncs that filled and
restored the Signet node's cache; and the regtest rehearsal at the pilot's
revision, `91439f6`. On Signet the funding of two vaults confirmed in block
336,183, the zero-fee TRUC parent and its P2A child together in block
336,184, and the depositor's CSV refund at its maturity height, 336,189.
The Zenon leg ran on an isolated go-zenon-v1 node, which unlocked the
payout lock with the scalar from the confirmed witness and reclaimed the
refund lock. The repository keeps no copy of these logs;
`lane-a-signet-pilot.md` cites every run from its first revision.
[2026-12-21 Lane A Signet pilot manifest](manifests/evidence-archive-manifest-2026-12-21-lane-a-signet-pilot.json) ·
[2026-12-21 Lane A Signet pilot checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-21-lane-a-signet-pilot)

On 2026-12-22 a forty-first supplement added the second Lane A Signet pilot
with its `go test` output, an attempt that stopped before it spent
anything, with its output, and the regtest rehearsal at the pilot's
revision, `2e67afa`. In this pilot a fee bump replaced the payout's fee
child in the public mempool, and the parties spoke over mutual TLS. The
funding confirmed in block 336,209, the parent and the replacement child in
336,210, and the CSV refund at its maturity height, 336,215.
`lane-a-signet-pilot.md` cites the three runs.
[2026-12-22 second pilot manifest](manifests/evidence-archive-manifest-2026-12-22-lane-a-second-pilot.json) ·
[2026-12-22 second pilot checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-22-lane-a-second-pilot)

On 2026-12-22 a forty-second supplement added the Lane A run whose
`late_completion` scenario shows why the Zenon lock must outlast the
depositor's refund, at `5c36a5c`; the third Signet pilot, the first with
twelve-hour locks and with the counterparty as another system user, with
its `go test` output; and the regtest rehearsal at that pilot's revision,
`902d065`. The funding confirmed in block 336,218, the parent and the
replacement child in 336,219, and the CSV refund at its maturity height,
336,224. `architecture-decisions.md` cites the first run and
`lane-a-signet-pilot.md` the other two.
[2026-12-22 lock order manifest](manifests/evidence-archive-manifest-2026-12-22-lane-a-lock-order.json) ·
[2026-12-22 lock order checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-22-lane-a-lock-order)

On 2026-12-22 a forty-third supplement added the fourth Lane A Signet pilot,
the first between the two operators' own programs, with its `go test`
output, and the regtest run at its revision, `d65dbc7`. Each party had a
Bitcoin node of its own on the public Signet. The funding confirmed in block
336,245 and the parent and its child in 336,247. The depositor's program
opened the Zenon lock while the payout was in the mempool. Each program was
killed once and finished the swap after a restart. `lane-a-signet-pilot.md`
cites both runs.
[2026-12-22 fourth pilot manifest](manifests/evidence-archive-manifest-2026-12-22-lane-a-fourth-pilot.json) ·
[2026-12-22 fourth pilot checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-22-lane-a-fourth-pilot)

On 2026-12-22 a forty-fourth supplement added the fifth Lane A Signet pilot
with its `go test` output, and the regtest run at its revision, `1a1bade`.
Each party also had a Zenon wallet program and a Zenon node of its own. The
funding confirmed in block 336,257. The counterparty's program was killed
when both had signed, before it could send the payout. The CSV refund
confirmed at its maturity height, 336,263, and the restarted program
reclaimed the ZNN. `lane-a-signet-pilot.md` cites both runs.
[2026-12-22 fifth pilot manifest](manifests/evidence-archive-manifest-2026-12-22-lane-a-fifth-pilot.json) ·
[2026-12-22 fifth pilot checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-22-lane-a-fifth-pilot)

On 2026-12-22 a forty-fifth supplement added the sixth and the seventh Lane
A Signet pilot, each with the regtest run at its revision, `e1cd2d8` and
`e374f0c`. In the sixth the payout had no anchor any more, and each program
was killed together with its Bitcoin node. The funding confirmed in block
336,278 and the payout in 336,280. In the seventh each operator had a runner
of its own and followed the guide for two machines, and both machines were
down for a while after the signatures. The funding confirmed in block 336,292
and the payout in 336,295. The supplement has the sixth's `go test` output
and the terms, logs and outcomes of the seventh's operators.
`lane-a-signet-pilot.md` cites all four runs.
[2026-12-22 two machines manifest](manifests/evidence-archive-manifest-2026-12-22-lane-a-two-machines.json) ·
[2026-12-22 two machines checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-22-lane-a-two-machines)

On 2026-12-23 a forty-sixth supplement added mainnet's headers 687,456 to
711,600, 80 bytes each, and the log of the run that fetched them. It got them
from a public node and checked that they follow each other, carry their work and
change the difficulty as the rules say. The SPV vault's checks read them from
here and
[play them against the contract](../research/zeno-multi-asset-vault/registrar-spv.md#standing-relayer).
Any node gives the same bytes with `getblockheader`.
[2026-12-23 mainnet headers manifest](manifests/evidence-archive-manifest-2026-12-23-mainnet-headers.json) ·
[2026-12-23 mainnet headers checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-23-mainnet-headers)

On 2026-12-24 a forty-seventh supplement added the logs of seven devnet runs of
the SPV vault on the newer Zeno sources, and the receipts of the six that
passed.
[The page of the runs](../research/zeno-multi-asset-vault/spv-devnet-runs.md#on-the-newer-sources)
says what each of them added. In the one that stopped, the operator's own
executor had halted, because it carried the name of the pillar that settles the
domain.
[2026-12-24 newer devnet manifest](manifests/evidence-archive-manifest-2026-12-24-spv-newer-devnet.json) ·
[2026-12-24 newer devnet checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-24-spv-newer-devnet)

The same day a forty-eighth supplement added the log and the receipt of the
vault's next devnet run, at `a9e6f33`, in which the second depositor's own
[program](../research/zeno-multi-asset-vault/registrar-spv.md#the-owners-deposit)
handed its deposit over.
[2026-12-24 owner's deposit manifest](manifests/evidence-archive-manifest-2026-12-24-spv-owner-deposit.json) ·
[2026-12-24 owner's deposit checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-24-spv-owner-deposit)

A forty-ninth supplement that day added the log of the run that measured what
the vault's verifier costs to prove
[outside a contract](../research/zeno-multi-asset-vault/registrar-spv.md#a-domain-with-validity-proofs).
[2026-12-24 header proving manifest](manifests/evidence-archive-manifest-2026-12-24-spv-header-proving.json) ·
[2026-12-24 header proving checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-24-spv-header-proving)

A fiftieth added the log of the run that proved 624 of mainnet's headers that
way, in 259 seconds.
[2026-12-24 header proof manifest](manifests/evidence-archive-manifest-2026-12-24-spv-header-proof.json) ·
[2026-12-24 header proof checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-24-spv-header-proof)

A fifty-first added the log of the run that measured the vault's transaction
proofs there.
[2026-12-24 inclusion proving manifest](manifests/evidence-archive-manifest-2026-12-24-spv-inclusion-proving.json) ·
[2026-12-24 inclusion proving checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-24-spv-inclusion-proving)

A fifty-second added the log of the run that measured a prototype of a Bitcoin
light client.
[2026-12-24 light client manifest](manifests/evidence-archive-manifest-2026-12-24-btc-light-client.json) ·
[2026-12-24 light client checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-24-btc-light-client)

A fifty-third added the log of the run that measured the light client together
with the proofs of its state.
[2026-12-24 light client state manifest](manifests/evidence-archive-manifest-2026-12-24-light-client-state.json) ·
[2026-12-24 light client state checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-24-light-client-state)

A fifty-fourth added the log of the run that measured a refund that a vault asks
the light client for.
[2026-12-24 light client vault manifest](manifests/evidence-archive-manifest-2026-12-24-light-client-vault.json) ·
[2026-12-24 light client vault checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-24-light-client-vault)

A fifty-fifth added the log of the run that measured the light client again,
with all blocks of a height in one value.
[2026-12-24 light client levels manifest](manifests/evidence-archive-manifest-2026-12-24-light-client-levels.json) ·
[2026-12-24 light client levels checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-24-light-client-levels)

A fifty-sixth added the log of the run that measured the light client once each
input's work had a bound, with the dearest inputs.
[2026-12-24 bounded light client manifest](manifests/evidence-archive-manifest-2026-12-24-light-client-bounded.json) ·
[2026-12-24 bounded light client checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-24-light-client-bounded)

A fifty-seventh added the log of the run that measured the light client again,
once it kept the hash of every eighth final block.
[2026-12-24 light client hashes manifest](manifests/evidence-archive-manifest-2026-12-24-light-client-kept.json) ·
[2026-12-24 light client hashes checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-24-light-client-kept)

A fifty-eighth added the log of the devnet run of the vault on a light client,
whose relayer ran as a process of its own.
[2026-12-24 light vault devnet manifest](manifests/evidence-archive-manifest-2026-12-24-light-vault-devnet.json) ·
[2026-12-24 light vault devnet checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-24-light-vault-devnet)

On 2026-12-25 a fifty-ninth added the log of the devnet run in which the
depositor's own programs registered the deposit and got it back.
[2026-12-25 light vault owner manifest](manifests/evidence-archive-manifest-2026-12-25-light-vault-owner.json) ·
[2026-12-25 light vault owner checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-25-light-vault-owner)

A sixtieth added the log of the run in which both vaults followed mainnet's
blocks up to that day.
[2026-12-25 light vault mainnet manifest](manifests/evidence-archive-manifest-2026-12-25-light-vault-mainnet.json) ·
[2026-12-25 light vault mainnet checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-25-light-vault-mainnet)

A sixty-first added the log of the devnet run with the module that takes known
blocks as a `tick`.
[2026-12-25 light vault known blocks manifest](manifests/evidence-archive-manifest-2026-12-25-light-vault-known.json) ·
[2026-12-25 light vault known blocks checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-25-light-vault-known)

A sixty-second added the log of the devnet run in which one of the relayer's
Bitcoin nodes does not answer.
[2026-12-25 light vault node manifest](manifests/evidence-archive-manifest-2026-12-25-light-vault-node.json) ·
[2026-12-25 light vault node checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-25-light-vault-node)

A sixty-third added the log of the run that plays mainnet's blocks up to 25
December 2026 with the relayers' documented configurations.
[2026-12-25 relayer budgets manifest](manifests/evidence-archive-manifest-2026-12-25-relayer-budgets.json) ·
[2026-12-25 relayer budgets checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-25-relayer-budgets)

A sixty-fourth added the log of the devnet run in which Settlement pauses while
a branch waits for the relayer's answer.
[2026-12-25 light vault pause manifest](manifests/evidence-archive-manifest-2026-12-25-light-vault-pause.json) ·
[2026-12-25 light vault pause checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-25-light-vault-pause)

A sixty-fifth added the log of the first devnet run in which that vault's
bitcoin is paid out.
[2026-12-25 light vault payout manifest](manifests/evidence-archive-manifest-2026-12-25-light-vault-payout.json) ·
[2026-12-25 light vault payout checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-25-light-vault-payout)

A sixty-sixth added the log of the run in which that vault's client follows the
public Signet.
[2026-12-25 light vault Signet manifest](manifests/evidence-archive-manifest-2026-12-25-light-vault-signet.json) ·
[2026-12-25 light vault Signet checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-25-light-vault-signet)

A sixty-seventh added the log of the devnet run in which the depositor's own
program authorizes the payout.
[2026-12-25 light vault authorization manifest](manifests/evidence-archive-manifest-2026-12-25-light-vault-authorization.json) ·
[2026-12-25 light vault authorization checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-25-light-vault-authorization)

A sixty-eighth added the log of the run in which that vault's bitcoin is paid out
on the public Signet.
[2026-12-25 light vault Signet payout manifest](manifests/evidence-archive-manifest-2026-12-25-light-vault-signet-payout.json) ·
[2026-12-25 light vault Signet payout checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-25-light-vault-signet-payout)

A sixty-ninth added the log of the devnet run in which somebody outside looks at
that vault without a key.
[2026-12-25 light vault status manifest](manifests/evidence-archive-manifest-2026-12-25-light-vault-status.json) ·
[2026-12-25 light vault status checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-25-light-vault-status)

A seventieth added the log of the run that rehearses that vault's deployment on
mainnet's own blocks.
[2026-12-26 light vault mainnet rehearsal manifest](manifests/evidence-archive-manifest-2026-12-26-light-vault-mainnet-rehearsal.json) ·
[2026-12-26 light vault mainnet rehearsal checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-26-light-vault-mainnet-rehearsal)

A seventy-first added the log of the run that pays that vault's second deposit
with two wallets of Bitcoin Core.
[2026-12-26 light vault shared key manifest](manifests/evidence-archive-manifest-2026-12-26-light-vault-shared-key.json) ·
[2026-12-26 light vault shared key checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-26-light-vault-shared-key)

A seventy-second added the log of the run that takes that vault's first deposit
back with the depositor's wallet.
[2026-12-26 light vault wallet refund manifest](manifests/evidence-archive-manifest-2026-12-26-light-vault-wallet-refund.json) ·
[2026-12-26 light vault wallet refund checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-26-light-vault-wallet-refund)
A seventy-third added the logs of two runs of that vault: one that pays with the
new command of its wallet program, and one of the contract that keeps room for
the blocks to come.
[2026-12-26 light vault room manifest](manifests/evidence-archive-manifest-2026-12-26-light-vault-room.json) ·
[2026-12-26 light vault room checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-26-light-vault-room)
A seventy-fourth added the logs of two runs that measure what proving that
vault's calls costs, one of them with a proof.
[2026-12-26 light vault proof manifest](manifests/evidence-archive-manifest-2026-12-26-light-vault-proof.json) ·
[2026-12-26 light vault proof checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-26-light-vault-proof)
A seventy-fifth added the logs of three runs with that vault's code arranged for
the interpreter: what proving its calls costs then, the devnet, and 2,500 random
worlds.
[2026-12-26 light vault cheaper manifest](manifests/evidence-archive-manifest-2026-12-26-light-vault-cheaper.json) ·
[2026-12-26 light vault cheaper checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-26-light-vault-cheaper)
A seventy-sixth added the logs of three runs in which the domain's executor is
down: that vault on the devnet, 2,500 random worlds, and the SPV-checked vault
with the same shared client.
[2026-12-27 light vault outages manifest](manifests/evidence-archive-manifest-2026-12-27-light-vault-outages.json) ·
[2026-12-27 light vault outages checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-27-light-vault-outages)
A seventy-seventh added the logs of three runs with a module whose client
catches up from far behind: the vault on the devnet, on mainnet's own blocks
after a fall of the difficulty, and what proving its calls costs.
[2026-12-27 light vault far behind manifest](manifests/evidence-archive-manifest-2026-12-27-light-vault-far-behind.json) ·
[2026-12-27 light vault far behind checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-27-light-vault-far-behind)
A seventy-eighth added the logs of two runs whose programs look at more before
the bitcoin goes out, and at whether their nodes still see their networks: the
vault on the devnet and on mainnet's own blocks.
[2026-12-27 light vault looks first manifest](manifests/evidence-archive-manifest-2026-12-27-light-vault-looks-first.json) ·
[2026-12-27 light vault looks first checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-27-light-vault-looks-first)
A seventy-ninth added the log of a run on mainnet's own blocks whose vault makes
room for two weeks without Settlement.
[2026-12-27 light vault two weeks manifest](manifests/evidence-archive-manifest-2026-12-27-light-vault-two-weeks.json) ·
[2026-12-27 light vault two weeks checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-27-light-vault-two-weeks)
An eightieth added the log of a devnet run whose release asks whether its
Bitcoin node has seen a block lately.
[2026-12-27 light vault fresh nodes manifest](manifests/evidence-archive-manifest-2026-12-27-light-vault-fresh-nodes.json) ·
[2026-12-27 light vault fresh nodes checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-27-light-vault-fresh-nodes)
An eighty-first added the log of a run that proves transactions of whole mainnet
blocks as the vault on a light client takes them.
[2026-12-27 mainnet block proofs manifest](manifests/evidence-archive-manifest-2026-12-27-mainnet-block-proofs.json) ·
[2026-12-27 mainnet block proofs checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-27-mainnet-block-proofs)
An eighty-second added the logs of two runs that break the light vault's
connection to its Zenon node right after a call. The first is the failed attempt
before the other.
[2026-12-27 light vault lost connection manifest](manifests/evidence-archive-manifest-2026-12-27-light-vault-lost-connection.json) ·
[2026-12-27 light vault lost connection checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-27-light-vault-lost-connection)
An eighty-third added the logs of three devnet runs of the light vault. In the
first the programs find a call again whose answer a broken connection kept back.
In the second the relayer is a service of systemd, and in the third a program
deploys the module and buys its storage.
[2026-12-27 light vault service manifest](manifests/evidence-archive-manifest-2026-12-27-light-vault-service.json) ·
[2026-12-27 light vault service checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-27-light-vault-service)
An eighty-fourth added the logs of three more. In the first a new account
receives its ZNN and deploys the module, and in the second the program that
deploys it is killed after each of its sends. The third rehearses a deployment
on mainnet's own blocks.
[2026-12-27 light vault newcomer manifest](manifests/evidence-archive-manifest-2026-12-27-light-vault-newcomer.json) ·
[2026-12-27 light vault newcomer checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-27-light-vault-newcomer)

An eighty-fifth added the logs of two rehearsals on mainnet's own blocks. The
first got a root that was four months old, and I stopped it. The second passed
once a node that lags gave no root any more.
[2026-12-28 light vault mainnet root manifest](manifests/evidence-archive-manifest-2026-12-28-light-vault-mainnet-root.json) ·
[2026-12-28 light vault mainnet root checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-28-light-vault-mainnet-root)

An eighty-sixth added the logs of three runs of the light vault. In the first
one four programs met a node that lags. The other two ran the module that every
machine builds alike, on the devnet and on mainnet's own blocks.
[2026-12-28 light vault any machine manifest](manifests/evidence-archive-manifest-2026-12-28-light-vault-any-machine.json) ·
[2026-12-28 light vault any machine checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-28-light-vault-any-machine)

An eighty-seventh added the logs of two more. The programs read the module's
rules from the file that its build writes, on the devnet and on mainnet's own
blocks.
[2026-12-28 light vault built rules manifest](manifests/evidence-archive-manifest-2026-12-28-light-vault-built-rules.json) ·
[2026-12-28 light vault built rules checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-28-light-vault-built-rules)

An eighty-eighth added the logs of two more on the devnet. The relayer loses its
Zenon node, tells its operator, and says when that is over even if it was
started again in between.
[2026-12-28 light vault node outages manifest](manifests/evidence-archive-manifest-2026-12-28-light-vault-node-outages.json) ·
[2026-12-28 light vault node outages checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-28-light-vault-node-outages)

An eighty-ninth added the logs of five more. The programs renew their client of
the gateway, on the devnet and on mainnet's own blocks. A rehearsal before that
was stopped, since a test of the contract did not end. And both vaults follow
the newest 24,462 blocks of mainnet.
[2026-12-28 light vault renewed gateway manifest](manifests/evidence-archive-manifest-2026-12-28-light-vault-renewed-gateway.json) ·
[2026-12-28 light vault renewed gateway checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-28-light-vault-renewed-gateway)

A ninetieth added the logs of six more on the devnet. The domain gets another
runtime, which its administrator announces before. The depositor brings the
refund to Zenon while no executor runs. And at last the network goes on with a
spork that no version of the node knows.
[2026-12-29 light vault spork and runtime manifest](manifests/evidence-archive-manifest-2026-12-29-light-vault-spork-and-runtime.json) ·
[2026-12-29 light vault spork and runtime checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-29-light-vault-spork-and-runtime)

A ninety-first added the logs of three more on the devnet. The relayer says that
too little QSR is fused for its account. Its operator runs an executor of its
own, and the relayer goes by that one while the domain's executor and gateway
are down, and by Settlement while its own one is.
[2026-12-29 light vault own executor manifest](manifests/evidence-archive-manifest-2026-12-29-light-vault-own-executor.json) ·
[2026-12-29 light vault own executor checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-29-light-vault-own-executor)

A ninety-second added the log of one more on the devnet. The account that
deploys the vault and the relayer's begin without fused QSR, and do proof of
work for their first blocks.
[2026-12-29 light vault without qsr manifest](manifests/evidence-archive-manifest-2026-12-29-light-vault-without-qsr.json) ·
[2026-12-29 light vault without qsr checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-29-light-vault-without-qsr)

A ninety-third added the log of one more on the devnet, whose light vault
follows mainnet's own blocks of that day.
[2026-12-29 light vault mainnet rehearsal manifest](manifests/evidence-archive-manifest-2026-12-29-light-vault-mainnet-rehearsal.json) ·
[2026-12-29 light vault mainnet rehearsal checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-29-light-vault-mainnet-rehearsal)

A ninety-fourth added the log of one more on the devnet. The depositor's program
finds its deposit while the domain's gateway is down, and while the executor
beside it is.
[2026-12-29 light vault owner executor manifest](manifests/evidence-archive-manifest-2026-12-29-light-vault-owner-executor.json) ·
[2026-12-29 light vault owner executor checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-29-light-vault-owner-executor)

A ninety-fifth added the logs of two more on the devnet, with shorter waits for
a gateway that lags. In the first the release's program failed 13 rounds for
that, and in the second a finalized batch has its longer wait back.
[2026-12-30 light vault one retry manifest](manifests/evidence-archive-manifest-2026-12-30-light-vault-one-retry.json) ·
[2026-12-30 light vault one retry checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-30-light-vault-one-retry)

A ninety-sixth added the logs of eight devnet runs of the vault on a light
client. Three passed with nothing new in the flow, at `6267e7f`, `f845170` and
`5e0389e`. At `f6b89b6` the deposit that is paid out was in QSR for the first
time, at `7ab8a6f` the refund's block had a coinbase of 12,000 bytes, which the
depositor's program sent in two pieces, and at `a8a8240` `light-status.ts` also
showed how large a deposit may be. Two failed: at `5e0389e` a port of the devnet
was taken, and at `b582e30` the flow asked for a payment before a Momentum held
it.
[2026-12-30 light vault qsr long coinbase manifest](manifests/evidence-archive-manifest-2026-12-30-light-vault-qsr-long-coinbase.json) ·
[2026-12-30 light vault qsr long coinbase checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-30-light-vault-qsr-long-coinbase)

A ninety-seventh added nine logs. One is of the rehearsal on mainnet's own
blocks of that day, and one of 12.8 million random worlds and 4.8 million races
of the light client. Three devnet runs, at `558f7e8`, `33cdcc4` and `2161f44`,
have the fixes that random worlds of the owner's programs led to. The other four
play a deposit's bitcoin with wallets of Bitcoin Core. 1,055 worlds of the
payment alone passed, and four of six faults put into it came up. With the
payout and the refund too, two payments for one deposit could confirm in 126 of
959 worlds before the last fix, and in none of 735 with it.
[2026-12-30 light vault random worlds manifest](manifests/evidence-archive-manifest-2026-12-30-light-vault-random-worlds.json) ·
[2026-12-30 light vault random worlds checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-30-light-vault-random-worlds)

A ninety-eighth added seven logs. Two are of devnet runs with nothing new in the
flow, at `2b51232` and `d80e896`. One plays 3.6 million random worlds of a
deposit's program, 1.2 million each of an account's calls and of the reads, and
18,000 deployments. All of these passed. Of its 480,000 worlds of the withdrawal
five ran out of time, since many rounds fail where answers get lost, and with
more time 1.2 million passed in the next one. In the fifth 3,050 worlds of the
wallets passed, and one ended with an error of Bitcoin Core's that the program
now passes over. The last two put 779 and 583 small faults into the programs, of
which 163 and 101 went unnoticed.
[2026-12-30 light vault many worlds manifest](manifests/evidence-archive-manifest-2026-12-30-light-vault-many-worlds.json) ·
[2026-12-30 light vault many worlds checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-30-light-vault-many-worlds)

A ninety-ninth added twelve logs. One is of a rehearsal on mainnet's blocks at
`c9c7e58`, and one of the swap on the Zenon node in its official repository.
Four are of devnet runs, the last with every change of that day's programs. Four
play random worlds of an account's calls. The first was stopped at a call that
went out twice, which a change of the same day had brought. The next found one
more in 14 million worlds, and the third three among 1.4 million worlds with two
deposits side by side. Each of them led to a change, as did one that the latter
kind of world had shown before, when it was new. In the last one 3.6 million
worlds of an account's calls passed, 1.4 million with two deposits side by side,
1.2 million each of a deposit and of what comes back, and 24,000 deployments.
The other two play 1,504 and 1,729 worlds of the wallets, which passed too.
[2026-12-31 light vault side by side manifest](manifests/evidence-archive-manifest-2026-12-31-light-vault-side-by-side.json) ·
[2026-12-31 light vault side by side checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-31-light-vault-side-by-side)

A one-hundredth added ten logs. One is of a second rehearsal on mainnet's blocks
that day, at `e6ac10a`, and one of the swap on the Zenon node in its official
repository, at `22b0849`. Two are of devnet runs, at `4832687` and `781603f`.
Three play random worlds, in all of which the programs held: 2.16 million with
two deposits side by side and 3.6 million of the signers' chains, then 3.6
million of an account's calls, 1.44 million side by side, 1.2 million each of a
deposit and of what comes back and 24,000 deployments, and at last 120,000
deployments in which longer chains take away what has landed. The eighth put 234
small faults into the lines that had changed since 30 December. 41 of them went
unnoticed, and the tests for those that matter came after it. The last two
install the programs with parts of a processor and with little memory, of which
2,304 MiB were not enough.
[2026-12-31 light vault other machines manifest](manifests/evidence-archive-manifest-2026-12-31-light-vault-other-machines.json) ·
[2026-12-31 light vault other machines checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-31-light-vault-other-machines)

A one-hundred-and-first added three logs. Two are of virtual machines in which
the commands on the light vault's page ran from the first to the last: Fedora 45
with SELinux, and Debian 13. The third is of the devnet run at `68cf3f4`, which
has the changes that these machines and the ones before them led to.
[2026-12-31 light vault other systems manifest](manifests/evidence-archive-manifest-2026-12-31-light-vault-other-systems.json) ·
[2026-12-31 light vault other systems checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-31-light-vault-other-systems)

A one-hundred-and-second added five logs. Three are of the Lane A swap on
v1.0.0-rc1, the Zenon node's first release candidate in Zenon's own repository:
all swaps of CI, one between two machines, and the guide's commands and
rehearsal in virtual machines with Debian 13 and Fedora 45. The other two played
2,800 more random worlds of the light vault at `58a46fa`, 300 of them with
mainnet's sizes, and all of them passed.
[2026-12-31 official zenon node manifest](manifests/evidence-archive-manifest-2026-12-31-official-zenon-node.json) ·
[2026-12-31 official zenon node checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-31-official-zenon-node)

A one-hundred-and-third added four logs. One is of a third rehearsal on
mainnet's blocks that day, at `de282bf`. The other three are of the Lane A swap
on a Zenon chain where others fill every Momentum. The first compares the wallet
before and after it learned to offer its own plasma: the old one's calls waited
for up to 135 Momentums, so its test failed. The last two, at `12045ab`, are all
swaps of CI and one between two machines, with the new wallet.
[2026-12-31 crowded zenon manifest](manifests/evidence-archive-manifest-2026-12-31-crowded-zenon.json) ·
[2026-12-31 crowded zenon checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2026-12-31-crowded-zenon)

A one-hundred-and-fourth added eleven logs. Two put 1,374 small faults into the
programs of a Lane A swap and their Zenon wallet. 381 of them went unnoticed,
and the first new tests found 93 of those. Three logs are of the same trial with
the signer. Its own tests missed 71 of 215 faults at first, and 25 once it had
more of them. Whole swaps notice the ones that matter. Three repeat the wallet's
tests without a fault. One test failed in 32 of 168 rounds there, which led to
two changes of the wallet. None failed in the 180 and the 600 rounds after that.
One log is of 216 rounds of the swaps, and none failed. The last two are of all
swaps of CI and of one between two machines, at `c00ce938`.
[2027-01-01 swap trials manifest](manifests/evidence-archive-manifest-2027-01-01-swap-trials.json) ·
[2027-01-01 swap trials checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2027-01-01-swap-trials)

A one-hundred-and-fifth added the log of the light vault's devnet run at
`a3b90b6`, the first one of 2027. It passed, with 307 seconds of proof of work
for the relayer's first call.
[2027-01-01 light vault devnet manifest](manifests/evidence-archive-manifest-2027-01-01-light-vault-devnet.json) ·
[2027-01-01 light vault devnet checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2027-01-01-light-vault-devnet)

A one-hundred-and-sixth added twelve logs. The first two are of random worlds of
a swap's two Zenon wallets that showed three faults of the wallet, and the next
four of 6,000, 16,000, 5,000 and 24,000 worlds after those were mended. One of
the 16,000 failed, because the test compared what a wallet had said with the
chain in the middle of a fork. Two put 381 small faults into the wallet. 40
worlds noticed 130 of them, and 400 on each of two chains 19 of the 119 that had
gone unnoticed in the lines that decide. Another is of 2.4 million random
networks for the vault's publisher, which all passed. Another put 202 faults
into the signer, of which a test with requests in any order notices 138. The
last two are of a swap between two machines with the mended wallet, at
`9e9941c7`, and of the light vault's devnet run at `79e3e16`.
[2027-01-01 random worlds manifest](manifests/evidence-archive-manifest-2027-01-01-random-worlds.json) ·
[2027-01-01 random worlds checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2027-01-01-random-worlds)

A one-hundred-and-seventh added four logs. One is of the first rehearsal of 2027
on mainnet's blocks, at `9e9941c`. Two are of rougher worlds of the two Zenon
wallets. The first of these were so rough that a few wallets never came to an
end, with no fault of their own. Since then such a world grows tired, and all
15,000 of the second run passed. The last log is of 200,000 random swaps of the
two operators' programs at `400e806d`, 40,000 of each kind, which passed too.
[2027-01-01 new year rehearsal manifest](manifests/evidence-archive-manifest-2027-01-01-new-year-rehearsal.json) ·
[2027-01-01 new year rehearsal checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2027-01-01-new-year-rehearsal)

A one-hundred-and-eighth added seven logs. Six are of random swaps on real
Bitcoin Core nodes with the parties' real signers, 57,607 in all, and 57,499 of
them ended as the rules say. The other 108 stopped over faults of the test
itself, such as a block made again just like one that the node had refused, a
slow disk, or a wallet that nobody had restored yet when the swap was over. Two
swaps among them showed that no test had followed the guide's advice for a
longer chain that drops the block of a finished swap; the fifth and the sixth
run do so. In the sixth a node also loses its disk in every sixth swap. Five of
these six runs count as failed, and the third one also over a swap of the other
world, in which blocks came so quickly that the counterparty locked nothing. The
last log is of 4.9 million random worlds of the vault's programs on main of 1
January, which all passed.
[2027-01-01 real bitcoin nodes manifest](manifests/evidence-archive-manifest-2027-01-01-real-bitcoin-nodes.json) ·
[2027-01-01 real bitcoin nodes checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2027-01-01-real-bitcoin-nodes)

A one-hundred-and-ninth added seven logs. Three are of the Zenon node's
candidates: all of CI's swaps of Lane A on v1.0.0-rc2, and a swap between two
machines on each of the two. Two are of 380,000 random swaps in the small world
and of 17,100 on real Bitcoin nodes, where a node loses its disk in every sixth
swap. The first of them ended as the rules say, all of it. Two swaps in it had a
signer that died while it wrote its key, and could not start again. The second
one is after the fix for that. One swap in it stopped over a fault of the test,
which had forgotten a program that waited for its wallet. A tenth of that run
left no log, since GitHub lost the machine, and does not count here. The last
two logs are of 2,500 random worlds of the vault with regtest's sizes and of 300
with mainnet's. They all passed, and count how many worlds run each line of the
vault's programs.
[2027-01-01 second candidate manifest](manifests/evidence-archive-manifest-2027-01-01-second-candidate.json) ·
[2027-01-01 second candidate checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2027-01-01-second-candidate)

A one-hundred-and-tenth added ten logs. Two are of random swaps under the
guide's terms. The first was cancelled: in 320 swaps a place cost more than the
small vault's terms plan for, its programs waited as they should, and the test's
time was over. In the second all 9,000 on real Bitcoin nodes and all 200,000 in
the small world ended as the rules say. Eight are of random worlds of the vault
on a light client, in half of which the relayers have a small budget for a day's
gas. In the first two runs they forgot at each restart what they had spent, and
one world stopped over a fault of the test. In the next two, 1,084 of 5,000
worlds spent a budget. One of these stopped over the same fault, and in another
the miner's branch led for 57 Momentums, since the relayer's answer had ended
too early. With the answer that goes on, all 7,500 worlds passed, among them
those two, and all 300 with mainnet's sizes.
[2027-01-01 spent budget manifest](manifests/evidence-archive-manifest-2027-01-01-spent-budget.json) ·
[2027-01-01 spent budget checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2027-01-01-spent-budget)

A one-hundred-and-eleventh supplement holds the log of the light vault's devnet
run at `2964961`, after pull request 504.
[2027-01-02 devnet manifest](manifests/evidence-archive-manifest-2027-01-02-devnet.json) ·
[2027-01-02 devnet checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2027-01-02-devnet)

A one-hundred-and-twelfth added twelve logs. They are of random swaps, wallets
and relayers, in which a Bitcoin node's chain now also changes between two
questions of one decision. All 192,000 such swaps in the small world ended as
the rules say, and so did 9,000 on real nodes, where the chain did not change
like that yet. Of 4,998 wallets nine stopped, because the runner was too slow
for a node, and in none could a deposit be paid twice. Of the first 2,500 worlds
of the vault on a light client 41 stopped. The relayer had forgotten all that it
had sent once another branch dropped its last block, or it had mixed the blocks
of two branches. After the fix two of 2,500 worlds stopped over faults of the
test, and then none of 2,500 others, and none of 300 with mainnet's sizes. In
the next swaps, also those on real nodes, a node took up to three seconds for an
answer as well. Three of 196,000 in the small world and 9,000 on real nodes
stopped over faults of the test, and then none of 200,000 and 9,000. On slow
machines three of 2,500 worlds of the vault took longer than the test allowed
for, which had left out some of the relayer's reads, and then none of 2,500
others did. The last two logs are of the vault's devnet run at `cb5c273` and of
a swap between two machines at `520a5de`, which has Lane A's fixes for slow
nodes.
[2027-01-02 moving chains manifest](manifests/evidence-archive-manifest-2027-01-02-moving-chains.json) ·
[2027-01-02 moving chains checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2027-01-02-moving-chains)

A one-hundred-and-thirteenth added two logs. In the random swaps of the first,
the times in the blocks are as rough as real ones in half of the swaps, and the
parties' clocks are off, now and then by hours. With the programs that compare
their clock with the newest Momentum, all 200,000 swaps in the small world and
all 9,000 on real nodes ended as the rules say. The second is of a swap between
two machines at `cb34835`, whose programs do so too.
[2027-01-02 wrong clocks manifest](manifests/evidence-archive-manifest-2027-01-02-wrong-clocks.json) ·
[2027-01-02 wrong clocks checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2027-01-02-wrong-clocks)

A one-hundred-and-fourteenth added two logs, of random swaps in which a party's
node can lose its network and goes on to show an old chain: its Bitcoin node in
the first run, and its Zenon node too in the second. Of 400,000 swaps in the
small world one stopped over a fault of the test, whose operator had not started
a program again that ended just as a longer chain dropped its block. Of 18,000
on real nodes one stopped. An operator had restored a wallet while the program
was starting, and the program ended, since the wallet was open already. It goes
on since then.
[2027-01-02 cut off nodes manifest](manifests/evidence-archive-manifest-2027-01-02-cut-off-nodes.json) ·
[2027-01-02 cut off nodes checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2027-01-02-cut-off-nodes)

A one-hundred-and-fifteenth added four logs. In the first, Momentums also passed
between two questions that a program asks its node. Of 3.6 million worlds in
which two programs share an account none failed. Nine of twelve jobs with
deployments stopped at a world in which the vault was deployed twice, after
54,606 worlds in these nine together, and three ran into their time limit. The
program had taken a refusal of Settlement's as final one Momentum after it, and
a longer chain then had Settlement accept the same call. It waits for six since
then. In the second log others also paid the account of the two programs, and
4.32 million worlds passed. The third has 390,000 more deployments, and none was
made twice. The fourth is the vault's devnet run at `e8c188f`, in which the
depositor's programs end only on a record that stays.
[2027-01-02 deployed twice manifest](manifests/evidence-archive-manifest-2027-01-02-deployed-twice.json) ·
[2027-01-02 deployed twice checksums](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/SHA256SUMS-2027-01-02-deployed-twice)

## Multi-asset and payable evidence

| Scope | Revision | Verified result |
| --- | --- | --- |
| Bitcoin caller on `main` | `8c35603d40a9c233e1c0903e058d3cad26a27669` | The pinned caller matches the PR #19 fixture byte for byte. Bitcoin Core regtest checks two payouts from synthetic authorizations. [Main regtest](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47379925143) |
| PR #19 contract and Phase 1 handoff | `063eb81102b4646d49fed1cde66925f6e7123e44` | The pinned SDK executes both caller-scoped vaults. The hosted isolated devnet checks Phase 1 Settlement paths against its selected checkpoints. Bitcoin Core regtest confirms both original Taproot payouts. [Technical review](https://github.com/edgepillar/zenon-btc-vault/pull/19#issuecomment-7370888078) · [Hosted handoff](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46892305108/job/143499333897) |
| PR #20 statement and native replay | `65e8fa987716d0ae3d03ddf31229c51b11b3366d` | The node and executor derive matching journals and input-chain links for 1, 2, 7 and 64 calls. The native executor replays the PR #19 WASM in a seven-call batch. The technical review ran at `d5e769e`. The later revision expands CI path filters. [Technical review](https://github.com/edgepillar/zenon-btc-vault/pull/20#issuecomment-7370948717) · [Hosted statement check](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47142875723/job/144382871998) |
| PR #20 devnet capture | `65e8fa987716d0ae3d03ddf31229c51b11b3366d` | The isolated chain verifies admission of seven unconsumed calls after four accepted setup batches. The host derives the candidate commitment and journal. [Hosted capture](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47142876032/job/144382871241) |
| PR #20 guest execution | `65e8fa987716d0ae3d03ddf31229c51b11b3366d` | The pinned Ziren guest reproduces the host journal from the archived proposal below. [Hosted guest check](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47142876045/job/144382886567) |
| Archived paired payable acceptance | `eb6b4bd2d15517119ab80fb33145adcb13b1b38c` | Groth16 recovery and the isolated payable Settlement submission succeeded in the recovery run. The original attempt failed at its Groth16 job. [Recovery submission](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47012441839/job/143933776915) · [Original attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46978917384/job/143916315488) |
| Archived paired payout cutoff replay | `19789abac08d2c24a56d1afda0b7038d289983d7` | Replays the pinned payable acceptance and Proof B, then checks the original paired payouts at the CSV cutoff and after a funding reorg on Bitcoin regtest. [Cutoff replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47324672599/job/145012649833) |

The guest check consumes the
[14,932-byte proposal archive](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15622162656-payable-devnet-proposal.zip)
from producer revision `df417f016e275443c8680155f8166ddfeda2fa00`,
run `46907572606`, attempt 1. Its SHA-256 is
`ff41356de911d5cc658f94815a484bb3f1f2813743d9ce62fd159ecb4f0bbc7e`.
The original Actions artifact was kept until 1 January 2027.
The link points to its permanent copy.
A newer devnet capture has its own source and artifact identity.

PR #19 merged at [`7dca093`](https://github.com/edgepillar/zenon-btc-vault/commit/7dca093842a71a21d2a8f679c01a7f429249558d).
PR #20 is frozen at [`vault-payable-ziren-2026-12-05`](https://github.com/edgepillar/zenon-btc-vault/tree/vault-payable-ziren-2026-12-05) (`f22973f`).
The [fresh Settlement receipt](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15924035145-payable-devnet-acceptance-1.zip) records a 256-byte Groth16 proof and seven consumed calls at Momentum 140.
The [earlier paired regtest](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47469603898/job/145514717389) confirmed the original payouts from the archived acceptance.
The frozen run then [verified Proof B](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47475563957/job/145606294659)
and [confirmed both original payout and sponsor packages](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15928052471-payable-paired-regtest-1.zip)
on walletless Bitcoin regtest for that same Settlement acceptance.

[PR #51](https://github.com/edgepillar/zenon-btc-vault/pull/51) is frozen at [`vault-payable-core-2026-12-10`](https://github.com/edgepillar/zenon-btc-vault/tree/vault-payable-core-2026-12-10) (`1e50879`) instead of being merged.
[Run 47606261437](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47606261437) built the [qualified guest archive](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15969403373-current-payable-guest.zip).
In [run 47607344869](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47607344869/job/145948872805), the producer verified the pinned capture archive and the qualified guest.
Its Core proof step then reached the job's time limit at shard 400 after about five and a half hours.
No Core proof exists, so the dependent recursion and Groth16 jobs never ran. [Producer log](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/47607344869-attempt-1-logs.zip)
[Run 47608387683](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47608387683) rebuilt the [compressor](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15970656623-current-payable-compressor.zip)
and the [Groth16 wrapper](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15970611761-current-payable-wrapper.zip) and checked that both report the original guest key.
The last read-only Settlement and SDK submission preflight passed in [run 47610710866](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47610710866) without submitting a batch.
[Preflight archive](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15970938712-current-payable-settlement-preflight.zip)

For the multi-asset release, the remaining checks include authenticated
checkpoint selection, funding ownership, one payout per Bitcoin outpoint and
refund reconciliation. A fresh proof-bearing run against the reconciled
payable integration needs its own guest, key, input range, and acceptance
receipt bindings. The archived paired acceptance uses its frozen revisions.
The archived three-call proof uses a separate journal domain.

## Historical proving tool archives

| Artifact | Source revision | Archive SHA-256 |
| --- | --- | --- |
| Core prover (expired) | `97175d393548b23d1afbbc5e127159b7d943f362` | `da3a368f90bca1b51c8fa398937d28ba4b38217280229948ba7b7a2256814edb` |
| [Compressor](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15212891808-zeno-live-validity-compressor.zip) | `7f4591481b2c9ea6b35afccc8b895ea0e4f20942` | `7340ed78fc477a53c77be7b809e1106bb33a0427ad79bdb320b617c74cf46dea` |
| [Wrapper](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15212787070-zeno-live-validity-wrapper.zip) | `7f4591481b2c9ea6b35afccc8b895ea0e4f20942` | `9a7610bad71a333f3eba4a020438a6e8dde7184e2b68baba20bf99d013a6e25d` |

In run `45983864343`, attempt 1, the statement job built and checked the Core
prover. The later proof job lost runner communication and the attempt ended
in failure. The tool came from the successful statement job. Its artifact
expired before the permanent archive was made, so only its source revision
and archive digest remain.
In run `46026102217`, attempt 1, the tools job built and checked both binaries.
[Statement job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/45983864343/job/140454345462) ·
[Proof attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/45983864343/job/140458911997) ·
[Tools job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46026102217/job/140597785715)

## Go toolchain pins

| Go version | Workflow use | Pin |
| --- | --- | --- |
| `1.23.12` | Settlement overlay tests | Tests the pinned go-zenon module on its declared Go 1.23 series. |
| `1.25.4` | Manual Ziren tool and MIPS guest builds | Matches the guest build's Go pin. The workflow checks the reproduced guest ELF digest and guest key. |
| `1.26.0` | Archived release and signature checkers, manual devnet release, execution replay overlay | Keeps the qualified checker and replay toolchain. The execution job selects this version explicitly for its replay build. |
| `1.26.8` | Authorization proof verification | Matches the version declared by the authorization proof's `go.mod`. |
| `1.27.5` | SPV-checked vault: contract, random worlds, devnet | Matches the toolchain that the pinned executor's `go.mod` names. |

## PR #16 closeout checklist

PR #16 merged on 2026-11-29 as `e5379a3`. The first three items were checked
against GitHub on 2026-12-09. The fourth concerns a website outside this
repository and remains open.

- [x] Confirm Bitcoin regtest and all three Zeno check jobs pass on the final
  PR source and record the run links. Record the manual release status separately.
  The final head `9a0e6a9` passed [Bitcoin regtest](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46211856701)
  and the evidence, Settlement and execution jobs of the [Zeno checks](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46211856703).
  The release workflow did not run on `9a0e6a9`. Its last runs on the PR branch, [manual at `d9a60ad`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46165308101)
  and [push at `2c4e2e5`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46188054797), failed in the Groth16 job. The [validity devnet history](../research/zeno-validity-devnet/README.md#verified-run)
  records the passing release run on `ac9e3c8`, an earlier commit in the PR's history.
- [x] Confirm the consolidation is on `main`, with the pinned source, original
  run identifiers and retained archive digests linked from this history.
  `e5379a3` is in the history of `main`.
- [x] Map the tips of PRs #1–#15 and their evidence to the consolidated tree or
  preserved refs. Confirm ownership and preservation before closing the PRs or
  deleting their retired branches. All fifteen PRs belong to this repository's
  owner and are merged or closed. Each head commit is in `main`, except PR #7,
  whose head is preserved by the [`vault-research-archive-2026-12-04`](https://github.com/edgepillar/zenon-btc-vault/tree/vault-research-archive-2026-12-04) tag.
- [ ] Reconcile the [public research brief](https://edgepillar.com/zenon-btc-vault-research/)
  with the published revision and its verified results. Keep the archived
  proof results and the fresh manual release status tied to their own revisions.
