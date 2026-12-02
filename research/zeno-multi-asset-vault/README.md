# Multi-asset Zeno vault authorization

The isolated WASM fixture binds a caller's deposit to their Bitcoin funding
outpoint and a predetermined Taproot output. The deposit asset, amount and
recipient must match when that caller consumes the one-time authorization.
The fixture's amount policy assigns one satoshi per deposited source unit.
The accepted input index is stored as the authorization marker. The deposit
remains in the contract's custody after authorization and cannot be assigned
to a second authorization by this contract.

The contract's scope is the Zeno execution transition. A release verifier
must independently confirm Bitcoin funding, bind the expected owner and
network to that output, check the Taproot script and exact signed transaction,
and enforce one payout for each outpoint. A full release still needs a
qualified Settlement proof, authenticated source-chain finality and a refund
reconciliation policy for the claimed deposit.

The hosted contract check uses the Zeno SDK and executor pinned by the
[existing devnet profile](https://github.com/Zeno-L2/zeno-devnet/blob/cf1c9c0e0f0ca3b257bdbd019c5589c2c27f748f/sources.txt).
It builds the WASM and invokes it through the SDK's `zeno-exec` harness. The
test uses two callers, distinct assets and two outpoints in one transaction.
It checks both successful authorizations and refusal of altered terms,
foreign callers, repeat registration and repeat authorization.
