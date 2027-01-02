from contextlib import redirect_stderr
from hashlib import sha256
import io
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

from vault_evidence import evidence_archive as archive


ROOT = Path(__file__).resolve().parent.parent
RELEASE_PREFIX = f"https://github.com/{archive.REPOSITORY}/releases/download/{archive.ARCHIVE_TAG}/"
# Later additions to the release have their own manifest, so the pinned
# manifest and the replays that read it stay unchanged.
SUPPLEMENTS = {
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-10.json":
        ("d016ef8424a635483d667ff662626ee243452dc6285e732c7a4d4fc267a251d0",
         "manifest-2026-12-10.json", "SHA256SUMS-2026-12-10"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-10-segments.json":
        ("3524620521619fb9f1df726af35b2376a72f46e63c0c349643c7e936f9fd20aa",
         "manifest-2026-12-10-segments.json", "SHA256SUMS-2026-12-10-segments"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-10-payable-core.json":
        ("bb67111632d1ea9e5e4bd0c6d4f91dbf045a6b3a55a0b12843facff519bdf289",
         "manifest-2026-12-10-payable-core.json", "SHA256SUMS-2026-12-10-payable-core"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-10-spv.json":
        ("360d910804aa0ef10784dc6b15412a76cc4a9c2a5833fc42f6af0578b62dc0d9",
         "manifest-2026-12-10-spv.json", "SHA256SUMS-2026-12-10-spv"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-10-spv-devnet.json":
        ("91820d3d946edd5a3154b0712fc381b63ed197b3f7107b093a4b4ecb6bc58c5f",
         "manifest-2026-12-10-spv-devnet.json", "SHA256SUMS-2026-12-10-spv-devnet"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-10-brief.json":
        ("e37715b721fbff7fe61ec90319e390957719219c5a55a07307b5a0f3aa184629",
         "manifest-2026-12-10-brief.json", "SHA256SUMS-2026-12-10-brief"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-16-spv-delay.json":
        ("49129d3219e881e8c4caac6cec42ec233750c8b8af533d854eb76cd9021fdac8",
         "manifest-2026-12-16-spv-delay.json", "SHA256SUMS-2026-12-16-spv-delay"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-16-spv-two-step.json":
        ("69be5d2aa11a2072740a312219efd7163cc04825373efae7cc7c8cc6646666dc",
         "manifest-2026-12-16-spv-two-step.json", "SHA256SUMS-2026-12-16-spv-two-step"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-16-spv-private-branch.json":
        ("085c9760fe285d05ea90635873560cb34168928afa080e74ee3ee11f5d1856e5",
         "manifest-2026-12-16-spv-private-branch.json", "SHA256SUMS-2026-12-16-spv-private-branch"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-16-spv-contract-id.json":
        ("817f1b7a88d49c70aa21533c69c00116d5e83b16ab062979b5b3deeca97a910b",
         "manifest-2026-12-16-spv-contract-id.json", "SHA256SUMS-2026-12-16-spv-contract-id"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-18-spv-code-hash.json":
        ("f7dd7396670c6b7a3f827a182de317aff78c9434f4953317ee136bd9e1b1f6ec",
         "manifest-2026-12-18-spv-code-hash.json", "SHA256SUMS-2026-12-18-spv-code-hash"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-18-spv-relayer-service.json":
        ("7300646cfb4aee673698b15671b70956e5f172e72d548fc117dc2494db378cdf",
         "manifest-2026-12-18-spv-relayer-service.json", "SHA256SUMS-2026-12-18-spv-relayer-service"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-18-spv-relayer-keyfile.json":
        ("8436ae9eaf633e61bafb72622c1d561498f1919f150cf29b0b8b17f1a698726d",
         "manifest-2026-12-18-spv-relayer-keyfile.json", "SHA256SUMS-2026-12-18-spv-relayer-keyfile"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-18-spv-relayer-systemd.json":
        ("16fbdfa40b8e23e2d01607b2c0bd96d49e77639bf08ed1b9a4d7c96923da93d3",
         "manifest-2026-12-18-spv-relayer-systemd.json", "SHA256SUMS-2026-12-18-spv-relayer-systemd"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-18-spv-relayer-alerts.json":
        ("4f80bd77adaaf4619868d016b82dc45dcb813cbeabc134966d3b5379f439f01f",
         "manifest-2026-12-18-spv-relayer-alerts.json", "SHA256SUMS-2026-12-18-spv-relayer-alerts"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-18-spv-relayer-instances.json":
        ("a8bab95198049899bf9cc4d46334cd2a29b4da33077e120ccd736236840d3e3f",
         "manifest-2026-12-18-spv-relayer-instances.json", "SHA256SUMS-2026-12-18-spv-relayer-instances"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-18-spv-relayer-storage.json":
        ("5118faa18bae52138748042f5a67ee1900a8fe6ef228a6601d0d44f190cb8cb1",
         "manifest-2026-12-18-spv-relayer-storage.json", "SHA256SUMS-2026-12-18-spv-relayer-storage"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-18-spv-header-time.json":
        ("5cb836705499b5ed95963ade6fd4ad9e0fc8a09fa2ac1e56d0f6245e9e12bce1",
         "manifest-2026-12-18-spv-header-time.json", "SHA256SUMS-2026-12-18-spv-header-time"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-18-spv-checkpoint-work.json":
        ("d70db9c512c6616846998cfe82fb3cf0fb406a29471f8fff05d36835f916f896",
         "manifest-2026-12-18-spv-checkpoint-work.json", "SHA256SUMS-2026-12-18-spv-checkpoint-work"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-19-spv-compact-headers.json":
        ("a7ebd4ced35d2ed26c9332ad8871f975127812003c576808981d232d7d2a4667",
         "manifest-2026-12-19-spv-compact-headers.json", "SHA256SUMS-2026-12-19-spv-compact-headers"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-19-spv-relayer-watch.json":
        ("aca4344829037ec275d713bfad369d97b07e763a1b55faac152913e6e14ed4d9",
         "manifest-2026-12-19-spv-relayer-watch.json", "SHA256SUMS-2026-12-19-spv-relayer-watch"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-19-spv-relayer-overtake.json":
        ("9cf6a38a10b5fc7252b5f051d05354fac0d81ede9c18cbfe44986da0a6cb19f7",
         "manifest-2026-12-19-spv-relayer-overtake.json", "SHA256SUMS-2026-12-19-spv-relayer-overtake"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-19-spv-relayer-lost-race.json":
        ("fbf46123223acee10ca8600c24da2035fc43b4f50dfca8dfb182c6646233e4d2",
         "manifest-2026-12-19-spv-relayer-lost-race.json", "SHA256SUMS-2026-12-19-spv-relayer-lost-race"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-19-spv-relayer-headers.json":
        ("907e9a4dd761ec674db7ae8406a806557fffe49ff8174a755d41f831cca40774",
         "manifest-2026-12-19-spv-relayer-headers.json", "SHA256SUMS-2026-12-19-spv-relayer-headers"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-19-spv-evidence-one-block.json":
        ("9c19be0bdd13cf3a9c5f704835cb9367e96f7fefd7a01850d1c0228d036a10cd",
         "manifest-2026-12-19-spv-evidence-one-block.json", "SHA256SUMS-2026-12-19-spv-evidence-one-block"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-19-spv-txid-depth.json":
        ("571de1cb416824b737c7e65b0c35a2d14d1c6fc82275989bf5c115b1a7523627",
         "manifest-2026-12-19-spv-txid-depth.json", "SHA256SUMS-2026-12-19-spv-txid-depth"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-19-spv-claim-proposal.json":
        ("3314a88f18f8e14e296830db9ede7016ca36fd7291816a3277b7a940faf9595f",
         "manifest-2026-12-19-spv-claim-proposal.json", "SHA256SUMS-2026-12-19-spv-claim-proposal"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-19-spv-full-move.json":
        ("96c316b15898c4ef98674350770148484bb4624a4e5c40dbd2ed168eb05c4b2f",
         "manifest-2026-12-19-spv-full-move.json", "SHA256SUMS-2026-12-19-spv-full-move"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-20-spv-queued-proposal.json":
        ("f1b085ef65d143b448a7cd7011c0e640802691b349dd9dca76fcbffc350c7392",
         "manifest-2026-12-20-spv-queued-proposal.json", "SHA256SUMS-2026-12-20-spv-queued-proposal"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-20-spv-proposal-list.json":
        ("088f1eaafbce9c823ec75a929656d62ee601c134ba598c34049f894d790c50e9",
         "manifest-2026-12-20-spv-proposal-list.json", "SHA256SUMS-2026-12-20-spv-proposal-list"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-20-spv-proposal-cap.json":
        ("48bdde947d6bbdb7d6cabceb9536b87ca99aa85d53b2898cc4f40f8d8b70fe01",
         "manifest-2026-12-20-spv-proposal-cap.json", "SHA256SUMS-2026-12-20-spv-proposal-cap"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-20-spv-relayer-wake.json":
        ("4559a47d52e3892a498387ec04c88f1172451046be617caa419d721b3840e4cb",
         "manifest-2026-12-20-spv-relayer-wake.json", "SHA256SUMS-2026-12-20-spv-relayer-wake"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-20-spv-plasma-limit.json":
        ("11d7bce24bd1890c52d621ea2166e6b8ec8cb78b99b74342ee66140b8d6ecefc",
         "manifest-2026-12-20-spv-plasma-limit.json", "SHA256SUMS-2026-12-20-spv-plasma-limit"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-20-spv-edge-tie.json":
        ("f29d0cd3b63e9d262222c429a6d1c822e037d96c02ff8a29c222fa578127381a",
         "manifest-2026-12-20-spv-edge-tie.json", "SHA256SUMS-2026-12-20-spv-edge-tie"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-20-spv-move-delay.json":
        ("db6a4865657febe5e4816fb8183753b435afca9cf11e4b1158ed5ba1b26de672",
         "manifest-2026-12-20-spv-move-delay.json", "SHA256SUMS-2026-12-20-spv-move-delay"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-20-spv-time-floor.json":
        ("5019ea7a146f8b8a8728a345308ea96f6f6d764b68ee30a3da070791b5979ab4",
         "manifest-2026-12-20-spv-time-floor.json", "SHA256SUMS-2026-12-20-spv-time-floor"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-20-spv-reorg-anchor.json":
        ("c86b8c40b4e7b845ed203aef5e8684e0628a5100eb3a26aadf123244c0ddf625",
         "manifest-2026-12-20-spv-reorg-anchor.json", "SHA256SUMS-2026-12-20-spv-reorg-anchor"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-21-spv-quota-answers.json":
        ("2dbad6566a684206e44be411aeee1dc150b48a5b47687967fa7c194c375dc12f",
         "manifest-2026-12-21-spv-quota-answers.json", "SHA256SUMS-2026-12-21-spv-quota-answers"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-21-spv-quota-reserve.json":
        ("e736312a6a1af4d56f4a82b55932a296a81f8549baf03f50825926993c4bf1c8",
         "manifest-2026-12-21-spv-quota-reserve.json", "SHA256SUMS-2026-12-21-spv-quota-reserve"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-21-lane-a-signet-pilot.json":
        ("029b89f97e584faa17a7e92cc45e1642f3e4dc0e4144c0d481bd7a39f24249c0",
         "manifest-2026-12-21-lane-a-signet-pilot.json", "SHA256SUMS-2026-12-21-lane-a-signet-pilot"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-22-lane-a-second-pilot.json":
        ("012bec972ca0764ef54093bf09c460362ea69dcbdc91fc5d40e2fc62ff7190d8",
         "manifest-2026-12-22-lane-a-second-pilot.json", "SHA256SUMS-2026-12-22-lane-a-second-pilot"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-22-lane-a-lock-order.json":
        ("679192edf5828df48909938c33e0c348c93294a263e3a267e35bbe0938108468",
         "manifest-2026-12-22-lane-a-lock-order.json", "SHA256SUMS-2026-12-22-lane-a-lock-order"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-22-lane-a-fourth-pilot.json":
        ("23b4036052d1ab931fe7724e04eb0946ca1138252e6a0bfad91e340bdc9a2f1d",
         "manifest-2026-12-22-lane-a-fourth-pilot.json", "SHA256SUMS-2026-12-22-lane-a-fourth-pilot"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-22-lane-a-fifth-pilot.json":
        ("85338203aae66c284b58bf5ad3cf6faf0f4ed6e625741eece9d9fa56e1aba61a",
         "manifest-2026-12-22-lane-a-fifth-pilot.json", "SHA256SUMS-2026-12-22-lane-a-fifth-pilot"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-22-lane-a-two-machines.json":
        ("2b8e300e2b8cb738db24a3263f9ce91b3d3c9f295cfd41c197791af77eb62521",
         "manifest-2026-12-22-lane-a-two-machines.json", "SHA256SUMS-2026-12-22-lane-a-two-machines"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-23-mainnet-headers.json":
        ("f8fdce06c54ac6a0444817e88af6eb7983600e60bc40b54454f122655b8e43d8",
         "manifest-2026-12-23-mainnet-headers.json", "SHA256SUMS-2026-12-23-mainnet-headers"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-24-spv-newer-devnet.json":
        ("114fe9f978aad69e6a32a2224a116f1a2952033d61e0a39d00c7bc928e9061c1",
         "manifest-2026-12-24-spv-newer-devnet.json", "SHA256SUMS-2026-12-24-spv-newer-devnet"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-24-spv-owner-deposit.json":
        ("f64c077fff4a14e62d491e4ff1a25a4298100a5a7a019d454c16e8cc5663b15a",
         "manifest-2026-12-24-spv-owner-deposit.json", "SHA256SUMS-2026-12-24-spv-owner-deposit"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-24-spv-header-proving.json":
        ("ae615e2c5b7cac3db56a2714ca6aa57710921bc1854dd7ab4ab6fd2e1ca06009",
         "manifest-2026-12-24-spv-header-proving.json", "SHA256SUMS-2026-12-24-spv-header-proving"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-24-spv-header-proof.json":
        ("b3bd1c19dc0563d90f809900acc49d1fe5f428007f03882ad9341d4d27b0486a",
         "manifest-2026-12-24-spv-header-proof.json", "SHA256SUMS-2026-12-24-spv-header-proof"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-24-spv-inclusion-proving.json":
        ("7481044c272b9543b0462421d4a721d6b3ad2971bb7681459d52c2bd173aafb7",
         "manifest-2026-12-24-spv-inclusion-proving.json", "SHA256SUMS-2026-12-24-spv-inclusion-proving"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-24-btc-light-client.json":
        ("dda318afbf25d855a3e494f52e50b4a44a865d9fb188c75fefcf35ca4a625584",
         "manifest-2026-12-24-btc-light-client.json", "SHA256SUMS-2026-12-24-btc-light-client"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-24-light-client-state.json":
        ("4fd110355f71e3ac9e8e148c58f512f381d87cd4997e9fe1d5fd3e4c7e629c9e",
         "manifest-2026-12-24-light-client-state.json", "SHA256SUMS-2026-12-24-light-client-state"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-24-light-client-vault.json":
        ("c6e06eb8183a834e0a5d9ec2edc5d2971005ba560dee768940d585ca4d7972e7",
         "manifest-2026-12-24-light-client-vault.json", "SHA256SUMS-2026-12-24-light-client-vault"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-24-light-client-levels.json":
        ("a7b94db7fb90b95a61bc6c18e4101c845a645f9195aff0913f5554522540faf2",
         "manifest-2026-12-24-light-client-levels.json", "SHA256SUMS-2026-12-24-light-client-levels"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-24-light-client-bounded.json":
        ("91571687f85c3e83eaa62f46ead5c60fb82fd962324de2c5ec692c89d948d910",
         "manifest-2026-12-24-light-client-bounded.json", "SHA256SUMS-2026-12-24-light-client-bounded"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-24-light-client-kept.json":
        ("223f532ef86f31ad3e8d0baec67d7c1871d5722b8814a0db537c830ff1e7277f",
         "manifest-2026-12-24-light-client-kept.json", "SHA256SUMS-2026-12-24-light-client-kept"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-24-light-vault-devnet.json":
        ("48e6efcea4dd885b6bf860a2649ea4f98e72cccb80e029d60545a20827490182",
         "manifest-2026-12-24-light-vault-devnet.json", "SHA256SUMS-2026-12-24-light-vault-devnet"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-25-light-vault-owner.json":
        ("31659e07bfac1d31713328dad31a26b5781a0f1ad202e71435e98b5a48e91aca",
         "manifest-2026-12-25-light-vault-owner.json", "SHA256SUMS-2026-12-25-light-vault-owner"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-25-light-vault-mainnet.json":
        ("d8b6c1ca6e4413f5702d387f66d7162ecbaed5c33d22d6144c9b65178fd0a9ac",
         "manifest-2026-12-25-light-vault-mainnet.json", "SHA256SUMS-2026-12-25-light-vault-mainnet"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-25-light-vault-known.json":
        ("1058e930937dcc44a303d55fbd96e6c1d6d00ef74d69de13abfec62ab822261a",
         "manifest-2026-12-25-light-vault-known.json", "SHA256SUMS-2026-12-25-light-vault-known"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-25-light-vault-node.json":
        ("8a5af265303280a44ebf3cef928d4ee8a257685e1b7bb8d314b764cc861f6298",
         "manifest-2026-12-25-light-vault-node.json", "SHA256SUMS-2026-12-25-light-vault-node"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-25-relayer-budgets.json":
        ("33aedc44533a0de9847d010c9eb1e6fa97989706184c653bcfd4431fde9cd466",
         "manifest-2026-12-25-relayer-budgets.json", "SHA256SUMS-2026-12-25-relayer-budgets"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-25-light-vault-pause.json":
        ("d102d742ccd518a1e212e71cbd0051a06b9d9077836ccef82c3be1f7832966f7",
         "manifest-2026-12-25-light-vault-pause.json", "SHA256SUMS-2026-12-25-light-vault-pause"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-25-light-vault-payout.json":
        ("1aa82a333e2a99739de03dd1b3ef6e6a8ea2667e2de08f337d5f100f6e8d15db",
         "manifest-2026-12-25-light-vault-payout.json", "SHA256SUMS-2026-12-25-light-vault-payout"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-25-light-vault-signet.json":
        ("f8587b0172940771a770d134b7149a021c199e44928ce9bda6bd2f3dc67f5928",
         "manifest-2026-12-25-light-vault-signet.json", "SHA256SUMS-2026-12-25-light-vault-signet"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-25-light-vault-authorization.json":
        ("d65271f65d44359bb8ef36ac211c49ddc8beb7fcce8b8fcb412a2500dd7b974a",
         "manifest-2026-12-25-light-vault-authorization.json", "SHA256SUMS-2026-12-25-light-vault-authorization"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-25-light-vault-signet-payout.json":
        ("5e4a1a15b7f8708d5fd8080ac5cfe213220eea665666672d515fe1db7a477809",
         "manifest-2026-12-25-light-vault-signet-payout.json", "SHA256SUMS-2026-12-25-light-vault-signet-payout"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-25-light-vault-status.json":
        ("4c0d36da33a53769fb1680c9783b2ae8ff7aa75d94f94e3bfd34e68fd0a1dda7",
         "manifest-2026-12-25-light-vault-status.json", "SHA256SUMS-2026-12-25-light-vault-status"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-26-light-vault-mainnet-rehearsal.json":
        ("0bf2f8e09da82469ae0e304791167e4d1df27aa4b4d36ed1abadc15c3aeb1e18",
         "manifest-2026-12-26-light-vault-mainnet-rehearsal.json",
         "SHA256SUMS-2026-12-26-light-vault-mainnet-rehearsal"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-26-light-vault-shared-key.json":
        ("665b871cd80624a8c8eb02bb796d3e812829c7cf86a36a213cc532137899aaaa",
         "manifest-2026-12-26-light-vault-shared-key.json", "SHA256SUMS-2026-12-26-light-vault-shared-key"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-26-light-vault-wallet-refund.json":
        ("33aa4e86a782dda8604f214d7f33171e4969621fabf2e9ebb0983a115a097709",
         "manifest-2026-12-26-light-vault-wallet-refund.json", "SHA256SUMS-2026-12-26-light-vault-wallet-refund"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-26-light-vault-room.json":
        ("4555f85e532f910671b43485d9d7f4f341c07dbf267473ca183cb1e809c7e1c7",
         "manifest-2026-12-26-light-vault-room.json", "SHA256SUMS-2026-12-26-light-vault-room"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-26-light-vault-proof.json":
        ("42dc0d6031cab7c55ed4c02b9f482cedca4894dac3af7a721d5f944b299b28fd",
         "manifest-2026-12-26-light-vault-proof.json", "SHA256SUMS-2026-12-26-light-vault-proof"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-26-light-vault-cheaper.json":
        ("c08ac59ff29af6e5176f3c92078b5aa0c0051bd041801ff6b15cbcafaa275212",
         "manifest-2026-12-26-light-vault-cheaper.json", "SHA256SUMS-2026-12-26-light-vault-cheaper"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-27-light-vault-outages.json":
        ("f22a01b9162b0d59ae3ddfd4197ed40378310a9ab49e170ecd2013ee2dab2c5e",
         "manifest-2026-12-27-light-vault-outages.json", "SHA256SUMS-2026-12-27-light-vault-outages"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-27-light-vault-far-behind.json":
        ("1214e86a81a6eca11bb03896c29a368341a51dc30c004c73a13cbb41112a4156",
         "manifest-2026-12-27-light-vault-far-behind.json", "SHA256SUMS-2026-12-27-light-vault-far-behind"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-27-light-vault-looks-first.json":
        ("410ffffbbe38c88e82009a5406b99fcd38cdb80096ad10bf6c0b827af3ba5f35",
         "manifest-2026-12-27-light-vault-looks-first.json", "SHA256SUMS-2026-12-27-light-vault-looks-first"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-27-light-vault-two-weeks.json":
        ("2dc80f178f86e75b1bb396cd2573a2536e0d4800f33c14df5df545cd6cb65170",
         "manifest-2026-12-27-light-vault-two-weeks.json", "SHA256SUMS-2026-12-27-light-vault-two-weeks"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-27-light-vault-fresh-nodes.json":
        ("b2fb97172bc44d4ef7cf30a6b692fdf66b6833e2bfd041cce6858b18c9e32022",
         "manifest-2026-12-27-light-vault-fresh-nodes.json", "SHA256SUMS-2026-12-27-light-vault-fresh-nodes"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-27-mainnet-block-proofs.json":
        ("6b4c6030f385f96ac127d07972db15776cc4460a5d4904f97755b599207d504a",
         "manifest-2026-12-27-mainnet-block-proofs.json", "SHA256SUMS-2026-12-27-mainnet-block-proofs"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-27-light-vault-lost-connection.json":
        ("ce2ed28ee182d69e0226e7d87b9e2a33080ebc5ed11f1f3c5bd18bbb352d32d5",
         "manifest-2026-12-27-light-vault-lost-connection.json", "SHA256SUMS-2026-12-27-light-vault-lost-connection"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-27-light-vault-service.json":
        ("b71d8b99d4852ed302cbb539ce509b79d199404d7239a642d60f5086730082ae",
         "manifest-2026-12-27-light-vault-service.json", "SHA256SUMS-2026-12-27-light-vault-service"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-27-light-vault-newcomer.json":
        ("140df6f754dbe752cb3a5c931335706ccceb60aa887559e10d90c2c413801b0d",
         "manifest-2026-12-27-light-vault-newcomer.json", "SHA256SUMS-2026-12-27-light-vault-newcomer"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-28-light-vault-mainnet-root.json":
        ("764eafc372cb0154ea438efb159106d5d873065c3705e454520322fe4e733e97",
         "manifest-2026-12-28-light-vault-mainnet-root.json", "SHA256SUMS-2026-12-28-light-vault-mainnet-root"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-28-light-vault-any-machine.json":
        ("1818bf89d4bd8c124c28b1c1decfecefdc9d88c081c9d18d86269503719d2e4a",
         "manifest-2026-12-28-light-vault-any-machine.json", "SHA256SUMS-2026-12-28-light-vault-any-machine"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-28-light-vault-built-rules.json":
        ("3685e35e921e0e5f4f832fd2e11345649f149603dd80555e95884ca745d9aacd",
         "manifest-2026-12-28-light-vault-built-rules.json", "SHA256SUMS-2026-12-28-light-vault-built-rules"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-28-light-vault-node-outages.json":
        ("a17e46460c42a5c9c92a93d8bf1b170cfcf1b89b42186b5669a855a438739a65",
         "manifest-2026-12-28-light-vault-node-outages.json", "SHA256SUMS-2026-12-28-light-vault-node-outages"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-28-light-vault-renewed-gateway.json":
        ("a61b6e26e09f886d211539ab26a4067e9ccac3584f50f49b05b06c6596deca33",
         "manifest-2026-12-28-light-vault-renewed-gateway.json", "SHA256SUMS-2026-12-28-light-vault-renewed-gateway"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-29-light-vault-spork-and-runtime.json":
        ("422208fa5558f9395b47ba92e86c867c4dd616aa3085724913d96ce5dc5302fa",
         "manifest-2026-12-29-light-vault-spork-and-runtime.json", "SHA256SUMS-2026-12-29-light-vault-spork-and-runtime"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-29-light-vault-own-executor.json":
        ("852f1e84eed8e07071155e452b23b744c41814d39022d23e7cd87bfbfcc973fa",
         "manifest-2026-12-29-light-vault-own-executor.json", "SHA256SUMS-2026-12-29-light-vault-own-executor"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-29-light-vault-without-qsr.json":
        ("9dadfe23ba9dd0937693e9cc6b2a89eddb16fb0fd50f454f602d22580399f914",
         "manifest-2026-12-29-light-vault-without-qsr.json", "SHA256SUMS-2026-12-29-light-vault-without-qsr"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-29-light-vault-mainnet-rehearsal.json":
        ("efd4917a59d142f613322bde9fe4d2645dcc221cfd373901105c8b5c2cbee0f5",
         "manifest-2026-12-29-light-vault-mainnet-rehearsal.json", "SHA256SUMS-2026-12-29-light-vault-mainnet-rehearsal"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-29-light-vault-owner-executor.json":
        ("5c871d9e32cf35495fac021c0d2d68ae66c73e1092283ac9ef61f42b64b7dbfb",
         "manifest-2026-12-29-light-vault-owner-executor.json", "SHA256SUMS-2026-12-29-light-vault-owner-executor"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-30-light-vault-one-retry.json":
        ("e9db4e1f10f7ade387c1a4519def7fce7a0f626a845fb8e6e452f4d09df56702",
         "manifest-2026-12-30-light-vault-one-retry.json", "SHA256SUMS-2026-12-30-light-vault-one-retry"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-30-light-vault-qsr-long-coinbase.json":
        ("28586f946a844e78ed79f74d5b27336cf8ebb531e28b6146863c20fd2d78a7cb",
         "manifest-2026-12-30-light-vault-qsr-long-coinbase.json", "SHA256SUMS-2026-12-30-light-vault-qsr-long-coinbase"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-30-light-vault-random-worlds.json":
        ("93637c294838455888301b7fcee301ab32c1e895f309b6110bf776a74e55711f",
         "manifest-2026-12-30-light-vault-random-worlds.json", "SHA256SUMS-2026-12-30-light-vault-random-worlds"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-30-light-vault-many-worlds.json":
        ("6956a29b612b36b22eaa14619944c74766b703437ba3581d7ccc90c3710d83a7",
         "manifest-2026-12-30-light-vault-many-worlds.json", "SHA256SUMS-2026-12-30-light-vault-many-worlds"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-31-light-vault-side-by-side.json":
        ("57c75ee56b9e1be170e45d76a347ed3123b8d58fc95997794ea7fd2a50d8f305",
         "manifest-2026-12-31-light-vault-side-by-side.json", "SHA256SUMS-2026-12-31-light-vault-side-by-side"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-31-light-vault-other-machines.json":
        ("f49a3014779cbcd9484a4c6442e4748387b0b4f11e284751ad3ce250fadb5bd2",
         "manifest-2026-12-31-light-vault-other-machines.json", "SHA256SUMS-2026-12-31-light-vault-other-machines"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-31-light-vault-other-systems.json":
        ("23534a59e519ec6464513dc917394a940bdda6718bf45fb0027a0f3748a9e7c7",
         "manifest-2026-12-31-light-vault-other-systems.json", "SHA256SUMS-2026-12-31-light-vault-other-systems"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-31-official-zenon-node.json":
        ("36b2bece52f974aa8c21ce9dd95a21a2fe5c8de90f9d01668d797deb61678bf7",
         "manifest-2026-12-31-official-zenon-node.json", "SHA256SUMS-2026-12-31-official-zenon-node"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2026-12-31-crowded-zenon.json":
        ("bf99f79af85c789773e93c798b5c4e2a91fef23a190274ef5d7f5708992f5334",
         "manifest-2026-12-31-crowded-zenon.json", "SHA256SUMS-2026-12-31-crowded-zenon"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2027-01-01-swap-trials.json":
        ("3bfeca807f509f39ea6c1eea2e2507ba76f82ba250acec4007cd9b79fded6aad",
         "manifest-2027-01-01-swap-trials.json", "SHA256SUMS-2027-01-01-swap-trials"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2027-01-01-light-vault-devnet.json":
        ("e6e199817c6e84c3556cb07c886af72f117a82730f0a337fa2c219bce14a2ab8",
         "manifest-2027-01-01-light-vault-devnet.json", "SHA256SUMS-2027-01-01-light-vault-devnet"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2027-01-01-random-worlds.json":
        ("23e0b08b8810b138c3b4219d9cfe0d306a3b40b6035dd605f3391eeff3660be3",
         "manifest-2027-01-01-random-worlds.json", "SHA256SUMS-2027-01-01-random-worlds"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2027-01-01-new-year-rehearsal.json":
        ("835bd0262b53e471dff9bc7b593f526d31810c94d77c76ec922c660132a0433c",
         "manifest-2027-01-01-new-year-rehearsal.json", "SHA256SUMS-2027-01-01-new-year-rehearsal"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2027-01-01-real-bitcoin-nodes.json":
        ("e6cdf58b290b693ac275c084e752286109ed7f82b6cbd4384ed7c23d252f28a8",
         "manifest-2027-01-01-real-bitcoin-nodes.json", "SHA256SUMS-2027-01-01-real-bitcoin-nodes"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2027-01-01-second-candidate.json":
        ("11113cb8ca1ddb44f5dfebe074aea99a3587af0859ea4f494c48eaa3d0bf09d2",
         "manifest-2027-01-01-second-candidate.json", "SHA256SUMS-2027-01-01-second-candidate"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2027-01-01-spent-budget.json":
        ("68eb34031df154ef265828c870a1acd6f3c6d11eed720e72e3d2ff2d5566e8d5",
         "manifest-2027-01-01-spent-budget.json", "SHA256SUMS-2027-01-01-spent-budget"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2027-01-02-devnet.json":
        ("c83401a7f385a9a906ac1aead793f8b121bbd8ab423f1ee71d2ae4505be6027a",
         "manifest-2027-01-02-devnet.json", "SHA256SUMS-2027-01-02-devnet"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2027-01-02-moving-chains.json":
        ("d9e57aaecf750ac0158c1d8d3bec33fb160e6af4a9b6ccb83b15b52772955f85",
         "manifest-2027-01-02-moving-chains.json", "SHA256SUMS-2027-01-02-moving-chains"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2027-01-02-wrong-clocks.json":
        ("a488150aaceaca2fe0ff3366404885ff9923e26ce8c6726120d713710bdf9378",
         "manifest-2027-01-02-wrong-clocks.json", "SHA256SUMS-2027-01-02-wrong-clocks"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2027-01-02-cut-off-nodes.json":
        ("a846bdc8cd50e68d6206c9f58cfcc4179a5cde451aadbcce7eb24c4b38ef3d6c",
         "manifest-2027-01-02-cut-off-nodes.json", "SHA256SUMS-2027-01-02-cut-off-nodes"),
    ROOT / "docs" / "manifests" / "evidence-archive-manifest-2027-01-02-deployed-twice.json":
        ("a0da96abba8d2202f4d5afcdc85ba12410edabc0821d01bf4fd955b8dbe40b87",
         "manifest-2027-01-02-deployed-twice.json", "SHA256SUMS-2027-01-02-deployed-twice"),
}


def tracked_markdown():
    return [path for path in ROOT.rglob("*.md") if ".git" not in path.parts]


class CommittedManifestTests(unittest.TestCase):
    def setUp(self):
        self.manifest = archive.load_manifest()

    def test_entries_are_unique_and_well_formed(self):
        items = self.manifest["artifacts"]
        self.assertEqual(len({item["artifact_id"] for item in items}), len(items))
        for item in items:
            self.assertEqual(archive.entry(self.manifest, item["artifact_id"]), item)

    def test_covers_every_artifact_pinned_by_the_current_workflows(self):
        sources = [*(ROOT / ".github").rglob("*.yml"), *(ROOT / ".github" / "scripts").glob("*.sh"),
                   ROOT / "research" / "zeno-multi-asset-vault" / "fetch-capture.sh"]
        pinned = {int(match) for path in sources
                  for match in re.findall(r"(?<![0-9])(15[0-9]{9})(?![0-9])", path.read_text(encoding="utf-8"))}
        archived = {item["artifact_id"] for item in self.manifest["artifacts"]}
        self.assertTrue(pinned)
        self.assertEqual(pinned - archived, set())

    def test_documentation_links_name_archived_assets(self):
        linked = {match for path in tracked_markdown()
                  for match in re.findall(re.escape(RELEASE_PREFIX) + r"([^)\s]+)", path.read_text(encoding="utf-8"))}
        assets = {item["asset"] for item in self.manifest["artifacts"]} | {
            "manifest.json", "SHA256SUMS", "logs-manifest.json", "LOGS-SHA256SUMS"}
        for path, (digest, *files) in SUPPLEMENTS.items():
            supplement = archive.load_manifest(path, digest)
            assets |= {item["asset"] for item in supplement["artifacts"] + supplement["logs"]} | set(files)
        self.assertTrue(linked)
        self.assertEqual(linked - assets, set())

    def test_supplements_add_distinct_well_formed_entries(self):
        known = {item["artifact_id"] for item in self.manifest["artifacts"]}
        for path, (digest, *_) in SUPPLEMENTS.items():
            supplement = archive.load_manifest(path, digest)
            items = supplement["artifacts"]
            ids = {item["artifact_id"] for item in items}
            self.assertEqual(len(ids), len(items))
            self.assertEqual(ids & known, set())
            known |= ids
            for item in items:
                self.assertEqual(archive.entry(supplement, item["artifact_id"]), item)
            for log in supplement["logs"]:
                self.assertEqual(log["asset"], f"{log['run']}-attempt-{log['attempt']}-logs.zip")
                self.assertRegex(log["sha256"], r"\A[0-9a-f]{64}\Z")

    def test_documentation_has_no_expiring_artifact_links(self):
        expiring = re.compile(r"/actions/runs/[0-9]+/artifacts/[0-9]+")
        self.assertEqual([str(path.relative_to(ROOT)) for path in tracked_markdown()
                          if expiring.search(path.read_text(encoding="utf-8"))], [])


class LookupTests(unittest.TestCase):
    def setUp(self):
        self.payload = b"PK\x05\x06" + bytes(18)
        self.item = {
            "artifact_id": 15000000001, "artifact_name": "synthetic-proof", "asset": "15000000001-synthetic-proof.zip",
            "bytes": len(self.payload), "sha256": sha256(self.payload).hexdigest(),
            "workflow_run_id": 46000000001, "workflow_run_head_sha": "ab" * 20, "created_at": "2026-12-01T00:00:00Z",
        }
        self.other = {**self.item, "artifact_id": 15000000002, "artifact_name": "other-run",
                      "asset": "15000000002-other-run.zip", "workflow_run_id": 46000000002}
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def run_main(self, manifest, argv, fetch=None):
        raw = json.dumps(manifest).encode("ascii")
        path = Path(self.directory.name) / "manifest.json"
        path.write_bytes(raw)
        out, err = io.BytesIO(), io.StringIO()
        fetch = fetch or (lambda name, size: self.payload)
        with mock.patch.object(archive, "MANIFEST_PATH", path), \
                mock.patch.object(archive, "MANIFEST_SHA256", sha256(raw).hexdigest()), redirect_stderr(err):
            try:
                archive.main(argv, fetch=fetch, stdout=out)
            except SystemExit as exit_:
                return None, err.getvalue(), exit_.code
        return out.getvalue(), err.getvalue(), 0

    def manifest(self, *items):
        return {"schema": 1, "repository": archive.REPOSITORY, "release_tag": archive.ARCHIVE_TAG,
                "artifacts": list(items or (self.item, self.other))}

    def test_meta_and_run_print_manifest_records(self):
        out, _, code = self.run_main(self.manifest(), ["meta", "15000000001"])
        self.assertEqual((code, json.loads(out)), (0, self.item))
        out, _, code = self.run_main(self.manifest(), ["run", "46000000002"])
        self.assertEqual((code, json.loads(out)), (0, {"artifacts": [self.other]}))

    def test_zip_returns_the_exact_archived_bytes(self):
        requested = []
        out, _, code = self.run_main(self.manifest(), ["zip", "15000000001"],
                                     fetch=lambda name, size: requested.append((name, size)) or self.payload)
        self.assertEqual((code, out, requested), (0, self.payload, [(self.item["asset"], self.item["bytes"])]))

    def test_refuses_changed_archive_bytes(self):
        for changed in (self.payload[:-1] + b"\x01", self.payload + b"\x00"):
            with self.subTest(length=len(changed)):
                _, err, code = self.run_main(self.manifest(), ["zip", "15000000001"], fetch=lambda name, size: changed)
                self.assertEqual(code, 1)
                self.assertIn("differs from the evidence manifest", err)

    def test_refuses_a_manifest_that_differs_from_its_pin(self):
        raw = json.dumps(self.manifest()).encode("ascii")
        path = Path(self.directory.name) / "manifest.json"
        path.write_bytes(raw)
        with self.assertRaisesRegex(Exception, "pinned SHA-256"):
            archive.load_manifest(path, sha256(raw + b" ").hexdigest())

    def test_refuses_unknown_and_malformed_entries(self):
        _, err, code = self.run_main(self.manifest(), ["meta", "15999999999"])
        self.assertEqual(code, 1)
        self.assertIn("is not in the evidence archive", err)
        for bad in ({**self.item, "asset": "../15000000001-synthetic-proof.zip"},
                    {**self.item, "artifact_name": "synthetic proof*", "asset": "15000000001-synthetic proof*.zip"},
                    {**self.item, "sha256": "AB" * 32}, {**self.item, "bytes": True}):
            with self.subTest(item=bad):
                _, err, code = self.run_main(self.manifest(bad), ["zip", "15000000001"])
                self.assertEqual(code, 1)
                self.assertIn("Malformed evidence manifest entry", err)

    def test_refuses_another_repository_or_release(self):
        for changed in ({"repository": "someone/else"}, {"release_tag": "another-tag"}, {"schema": 2}):
            with self.subTest(changed=changed):
                _, err, code = self.run_main({**self.manifest(), **changed}, ["meta", "15000000001"])
                self.assertEqual(code, 1)
                self.assertIn("Unexpected evidence manifest profile", err)

    def test_download_runs_the_named_cli(self):
        process = mock.MagicMock()
        process.__enter__.return_value = process
        process.stdout.read.side_effect = [b"zip", b""]
        process.wait.return_value = 0
        with mock.patch.object(archive.subprocess, "Popen", return_value=process) as popen:
            self.assertEqual(archive.release_asset("1-a.zip", 3, gh="/opt/gh/bin/gh"), b"zip")
        self.assertEqual(popen.call_args[0][0], ["/opt/gh/bin/gh", "release", "download", archive.ARCHIVE_TAG,
                                                 "--repo", archive.REPOSITORY, "--pattern", "1-a.zip", "--output", "-"])

    def test_download_refuses_unexpected_asset_names_before_running_the_cli(self):
        with mock.patch.object(archive.subprocess, "Popen") as popen:
            for name in ("manifest.json", "../1-a.zip", "1-a.zip --repo x", "1-*.zip"):
                with self.subTest(name=name), self.assertRaisesRegex(Exception, "Unexpected evidence asset name"):
                    archive.release_asset(name, 1)
            popen.assert_not_called()
