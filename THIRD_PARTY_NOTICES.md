# Third-party sources

The research workflows use software checked out at the revisions below.
Their upstream notices and license terms apply to each dependency.

| Component | Pinned source and licensing information |
| --- | --- |
| go-zenon | [Node source](https://github.com/digitalSloth/go-zenon/tree/2835c436b197fece5c76adf4ba8dc1decca2e3ea) · [GNU GPL v3](https://github.com/digitalSloth/go-zenon/blob/2835c436b197fece5c76adf4ba8dc1decca2e3ea/LICENSE) |
| Ziren | [Workspace declaration](https://github.com/ProjectZKM/Ziren/blob/c9988a098d92bc55a85ca9307c470d1f97be3337/Cargo.toml) · [MIT](https://github.com/ProjectZKM/Ziren/blob/c9988a098d92bc55a85ca9307c470d1f97be3337/LICENSE-MIT) · [Apache 2.0](https://github.com/ProjectZKM/Ziren/blob/c9988a098d92bc55a85ca9307c470d1f97be3337/LICENSE-APACHE) |
| Zeno devnet and executor | [Devnet source](https://github.com/Zeno-L2/zeno-devnet/tree/cf1c9c0e0f0ca3b257bdbd019c5589c2c27f748f) · [Executor source](https://github.com/Zeno-L2/zeno-executor/tree/a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f) |
| Zeno devnet, executor, contract SDK and node of the SPV-checked vault | [Devnet source](https://github.com/Zeno-L2/zeno-devnet/tree/ffe87b4ec856555fd342afb264598480bea71b1b) · [Executor source](https://github.com/Zeno-L2/zeno-executor/tree/f229340d6544e69a1fd94a090ba32579f9bf1d2f) · [Contract SDK source](https://github.com/Zeno-L2/zeno-contract-sdk-rs/tree/af3ca6a3cd6e9c1fd10d7f00f9b64d12e862adff) · [Node source](https://github.com/digitalSloth/go-zenon/tree/1622f4339e3aa6729714234dab002cdc5d946d0c) · [GNU GPL v3](https://github.com/digitalSloth/go-zenon/blob/1622f4339e3aa6729714234dab002cdc5d946d0c/LICENSE) |
| Bitcoin Core | [32.1 source and notices](https://github.com/bitcoin/bitcoin/tree/v32.1) |
| Zenon SPV | [Source used for mainnet sample replay](https://github.com/edgepillar/zenon-spv/tree/f058474d5f35cfa08cdccbf153d6fb9fbf9ab649) |
| gnark | [Authorization proof dependency declaration](research/authorization-proof/go.mod) · [gnark v0.16.5](https://github.com/Consensys-Incorporated/gnark/tree/v0.16.5) |

The [evidence history](docs/evidence-history.md) identifies the original
sources and run provenance of the committed synthetic fixtures.

The Settlement and native checkpoint overlays compile into the pinned GPLv3
go-zenon node. Distributions of that combined node must preserve upstream
notices and satisfy GPLv3 corresponding-source requirements. Each separately
fetched dependency retains its own upstream terms.
