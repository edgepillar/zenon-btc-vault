"""Lane A: swap BTC in a Taproot vault for ZNN in a Zenon point lock, through an adaptor signature.

`depositor` and `counterparty` are the two operators' programs. The rest is
what they share: `swap` for the terms and the vault, `signer` for the Rust
signer, `peer` for the authenticated connection between them, and `timing`
for the checks that each party makes before it signs or reveals the secret.
"""
