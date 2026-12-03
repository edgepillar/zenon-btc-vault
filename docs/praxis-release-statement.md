# Release statement for a Praxis experiment

The recorded batch proof becomes available to the prover before Settlement
receives it. The confirmed devnet `SubmitBatch` send contains that same proof.
In the validity-backed regtest run, Settlement accepted at Momentum 120 and
the withdrawal delay reached eligibility at Momentum 149.
[Proof-bearing receive](../research/zeno-validity-devnet/submit.ts) · [Recorded payout](../research/zeno-validity-devnet/README.md#verified-run)

Praxis's Groth16 construction fixes the instance before encryption and accepts
a proof for that instance as the decryption witness. Encoding the current
batch verifier would therefore make a decryption witness available during
batch submission. A release instance has to express the later authorization
condition inside the verified statement. [Praxis v1, Sections 1.1 and 6.1](https://arxiv.org/pdf/2611.28552v1)

## Public instance and release witness

Set the public instance before protecting the signed payout. It commits to
the source chain and genesis, Settlement instance and domain, approved
authorizer and module, and the checkpoint and refund rules. It also
commits to the Bitcoin target. The existing encoding supplies the Bitcoin
genesis, funding outpoint, payout amount and recipient script. The verifier
key and program identifier belong to the versioned release policy.
[Target encoding](../withdrawal_authorization.py)

Include the signed transaction digest in the fixed instance. After
encryption, bind the instance digest and ciphertext digest in the same
authenticated registration record. The ciphertext digest is computed after
the instance is fixed. At release, check the retrieved ciphertext and the
decrypted transaction against their registered digests.

The encryptor handles the signed transaction in plaintext. The funded fixture
also stores the signed transaction in the regtest holder's registration.
An encrypted qualification needs to document which parties saw the signed
bytes and who can publish them before the witness exists.

A release witness supplies the future batch, its validity proof and an
authenticated source checkpoint. The release verifier must bind the exact
batch and target to that checkpoint, check the stored withdrawal deadline,
and prove the selected checkpoint meets the source-chain rule. Actual
Momentum hashes and input sequences become known during execution and
belong to that witness.

The current devnet selector reads two pinned full nodes and checks elected
producers and the branch they store. A portable verifier needs evidence the
circuit can check. The version 2 capture retains the signed Momentum
preimages and Settlement paths for offline replay. An initial release
statement can use explicitly identified checkpoint
authorities with a fixed verification policy. Early release in that test
depends on those authorities withholding their authorization until the
checkpoint is eligible. An independently verified
version needs a source-chain trust anchor and proofs for authorized producers,
branch selection and eligible Settlement state. Each variant carries its
own trust assumptions. [Devnet checkpoint qualification](../research/zeno-native-checkpoint/README.md)

For independent election replay, authenticate the historical proof Momentum
that the node selects at the election cutoff. The election traverses the
active Pillar registry and the full delegation set, then reads each backer's
ZNN balance at that Momentum. A verifier needs a complete committed election
input. Individual membership proofs establish the presence of supplied
entries and leave completeness open.
[Historical election selection](https://github.com/digitalSloth/go-zenon/blob/2835c436b197fece5c76adf4ba8dc1decca2e3ea/consensus/election.go#L101-L120) ·
[Delegation snapshot](https://github.com/digitalSloth/go-zenon/blob/2835c436b197fece5c76adf4ba8dc1decca2e3ea/chain/momentum/embedded.go#L13-L109)

## Bitcoin cutoff and reconciliation

At intake, confirm the registered funding outpoint and budget time for the
source delay, proving, ciphertext retrieval and Bitcoin confirmation. A
closed refund window or spent outpoint holds a new release. The native
Taproot regtest guard checks the original funding block, current Bitcoin
height and unspent output after the source wait.

A disclosed witness can still open its ciphertext. A disclosed signed
transaction can compete for the funding output until a confirmed spend
consumes it. That spend determines whether payout or refund won under
the selected Bitcoin confirmation policy.
Reconcile an outstanding authorization with that outcome before reusing
any associated obligation. [Fixed-recipient withdrawal policy](withdrawal-policy.md)

## Setup and cost qualification

The pinned Ziren build path calls Groth16 setup when it generates a proving
and verification key. The regtest run binds the published key bytes by hash.
For encrypted release, qualify the setup provenance for the exact new
statement and key pair independently. The preprint's security argument
assumes an honest setup. [Ziren Groth16 build](https://github.com/ProjectZKM/Ziren/blob/c9988a098d92bc55a85ca9307c470d1f97be3337/crates/recursion/gnark-ffi/go/zkm/build.go#L258-L289) · [Praxis v1](https://arxiv.org/pdf/2611.28552v1)

At the preprint's stated 100-bit parameters, the authors estimate a 7.88 GiB
ciphertext, about 20 billion base-field multiplications to encrypt and
8.6 billion on average to decrypt. Those estimates use a Boolean quadratic
system for an SP1 6.1.0 verification key. Start by checking the exact release
key, public instance and proof with both a native verifier and the Boolean
encoding, including refusal against a different public instance. Record the
constraint count of that encoding before transferring the cost estimates to
this system. [Praxis v1, Sections 6.1 and 6.3](https://arxiv.org/pdf/2611.28552v1)

Build `./cmd/release-proof` from `research/authorization-proof` to run the
SP1 planning command. Use the instance and Proof B verification key digest
from the verified pre-Settlement registration.

```sh
release-proof praxis-plan-sp1 "$sp1_vk" "$instance" "$proof_b_key_sha256" "$payload_bytes"
```

The command pins the SP1 verification key and guest, derives the public
journal and reports the Boolean statement digest and projected framed
ciphertext size. It checks the 10 GiB target and the necessary witness
limit for the selected 100-bit parameters independently. The result is a
projection. The workflow checks that an available, native-verified SP1
proof yields the same statement digest before checking the witness rows.

The regtest release tool also accepts SP1 registration schema 6. The
registration commits to the native Proof B key, the SP1 Groth16 key and
the SP1 program key before sealing. The existing Praxis commands plan,
seal and check this profile under a 10 GiB ciphertext cap. The
pre-Settlement check reads the bound BN254 header and recomputes the
complete stream digest. The registered payout command still verifies
native Proof B and also requires the digest of the exact SP1 Groth16
proof. It passes the opened bytes to the Taproot confirmation only
after their digest matches the registration.

The registered SP1 prover input selector takes the registration, seal
and native Proof B digests. It replays the accepted checkpoint against
the retained input, verifies the exact native Proof B and stages the
guest input with an independently derived 64-byte journal. The combined
prover mode verifies compression before running the Groth16 wrap under
its separate resource limit. The deployment of that mode in the full
devnet and regtest workflow remains pending.

### Paired payable Proof B

The payable SP1 profile takes a separate Proof B bundle for the two
preregistered Taproot packages. Select the instance from the paired
authorization and Bitcoin registration records. Select the verification
key from the trusted setup for that circuit. Verify the exact bundle
before staging it for the pinned SP1 guest.

```sh
python3 -B -m vault_evidence.sp1_release payable "$work" \
  "$proof_b_sha256" "$proof_b_key_sha256" "$instance"
release-proof praxis-plan-payable-sp1 "$sp1_vk" "$instance" "$proof_b_key_sha256" "$payload_bytes"
release-proof verify-payable-sp1 "$sp1_vk" "$instance" "$proof_b_key_sha256" "$sp1_proof" "$sp1_proof_sha256"
```

The work directory contains `release-proof` and `payable-proof-b.json`.
Staging checks the payable bundle schema and the guest's single-commitment
format, runs native BN254 verification and binds the exact instance and
key to the SP1 journal. The adaptive-47 plan reports projected framed
ciphertext bytes against the 10 GiB budget. Qualification of paired
encryption, opening and regtest confirmation requires the original
packages and a verified wrapped payable proof.

Use the hash-pinned handoff manifest to select the digest of the original
`bitcoin/registrations.json`. The payable seal records this exact payload
and independently verifies each parent and sponsor against the public
registration. Opening checks the wrapped proof, the full ciphertext
digest and all four signed transaction digests before writing the
original payload bytes.

```sh
release-proof praxis-select-payable-sp1 "$work" "$authorizations_sha256" \
  "$bitcoin_registration_sha256" "$payload_sha256" "$proof_b_key_sha256" "$selection"
release-proof praxis-encrypt-payable-sp1 "$work" "$sp1_vk" "$selection" "$selection_sha256" \
  "$registrations" 10737418240 "$ciphertext"
release-proof praxis-decrypt-payable-sp1 "$work" "$sp1_vk" "$selection" "$selection_sha256" \
  "$sp1_proof" "$sp1_proof_sha256" "$ciphertext" "$ciphertext_sha256" \
  "$baby_steps" "$giant_steps" "$opened_registrations"
```

For one synthetic registration, record streamed ciphertext bytes, peak RAM,
encryption time, retrieval throughput and decryption latency. Transferring
7.88 GiB over a steady 100 Mbit/s link alone takes at least 11 minutes before
protocol overhead. The refund budget also needs time for a new release proof
and Bitcoin confirmation. Use a tail latency for the decryption budget
because the search cost varies across ciphertexts.
