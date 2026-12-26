//! The fixture's rules, on regtest from its genesis block on.

use btc_light_client::Rules;
use vault_spv::{ANCESTOR_TIMES, Network};

use crate::Settled;

/// A root 20 blocks deep that waits for about ten minutes of Momentums. That is
/// at least as deep and as long as either call asks for, so a block that the root
/// has passed is always settled.
pub const RULES: Rules = Rules {
    network: Network::Regtest,
    depth: 20,
    delay: 60,
    patience: 10,
    steps: 4,
    kept: 8,
};
pub const FUNDING: Settled = Settled {
    depth: 2,
    delay: 30,
};
pub const REFUND: Settled = Settled {
    depth: 7,
    delay: 60,
};
/// How many blocks after the funding its depositor can take the bitcoin back.
pub const CSV_DELAY: u16 = 6;
/// For how many blocks the contract keeps room besides those that it has. The tests'
/// longest pauses and branches take fewer.
pub const ROOM: u32 = 96;
/// What a deposit in each asset pays for the storage of its record, 260 bytes, in
/// the asset's smallest unit. Without it anyone could use up the storage quota with
/// small deposits that come back. The fixture asks for one ZNN or ten
/// QSR.
pub const FEE_ZNN: u64 = 100_000_000;
pub const FEE_QSR: u64 = 1_000_000_000;
/// Regtest's genesis block, as `ChainPoint::to_bytes` writes it. A test checks it.
pub const ROOT: [u8; 80] = [
    0x06, 0x22, 0x6e, 0x46, 0x11, 0x1a, 0x0b, 0x59, 0xca, 0xaf, 0x12, 0x60, 0x43, 0xeb, 0x5b, 0xbf,
    0x28, 0xc3, 0x4f, 0x3a, 0x5e, 0x33, 0x2a, 0x1f, 0xc7, 0xb2, 0xb7, 0x3c, 0xf1, 0x88, 0x91, 0x0f,
    0x00, 0x00, 0x00, 0x00, 0x20, 0x7f, 0xff, 0xff, 0x4d, 0x49, 0xe5, 0xda, 0x4d, 0x49, 0xe5, 0xda,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
];
/// The times of its ten ancestors, oldest first. It has none, so its own time
/// stands for them.
pub const ROOT_TIMES: [u32; ANCESTOR_TIMES] = [1_296_688_602; ANCESTOR_TIMES];
