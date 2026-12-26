//! The rules for a test on the public Signet, whose blocks come as often as
//! mainnet's. So few blocks are enough only because nobody has a reason to forge
//! them.

use btc_light_client::Rules;
use vault_spv::{ANCESTOR_TIMES, Network};

use crate::Settled;

/// The root lies an hour and a half deep, where a block has been for half an hour.
/// An input every twenty minutes keeps the clock at full speed.
pub const RULES: Rules = Rules {
    network: Network::Signet,
    depth: 9,
    delay: 180,
    patience: 120,
    steps: 4,
    kept: 8,
};
pub const FUNDING: Settled = Settled {
    depth: 2,
    delay: 30,
};
pub const REFUND: Settled = Settled {
    depth: 4,
    delay: 60,
};
/// How many blocks after the funding its depositor can take the bitcoin back. The
/// deposit, its authorization and the end of the batch's delay take some six.
pub const CSV_DELAY: u16 = 12;
/// For how many blocks the contract keeps room besides those that it has. That is more
/// than come in a day.
pub const ROOM: u32 = 200;
/// What a deposit in each asset pays for the storage of its record, 260 bytes, in
/// the asset's smallest unit. Without it anyone could use up the storage quota with
/// small deposits that come back. A test asks for as much as the fixture.
pub const FEE_ZNN: u64 = 100_000_000;
pub const FEE_QSR: u64 = 1_000_000_000;
/// Block 336,700. The headers prove no work below it, so it counts from one.
pub const ROOT: [u8; 80] = [
    0xfe, 0x79, 0xe9, 0xab, 0xb4, 0x09, 0x4f, 0x37, 0x86, 0x43, 0x19, 0x17, 0xec, 0x68, 0x4e, 0xc2,
    0x88, 0x6f, 0x73, 0xb5, 0xe5, 0xf5, 0x82, 0x36, 0x46, 0x91, 0x94, 0x0f, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x05, 0x23, 0x3c, 0x1d, 0x15, 0x18, 0xe7, 0x6b, 0x2e, 0x6e, 0x45, 0x6b, 0x2e, 0x25, 0x10,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];
/// The times of its ten ancestors, oldest first.
pub const ROOT_TIMES: [u32; ANCESTOR_TIMES] = [
    1_798_198_705,
    1_798_198_887,
    1_798_199_217,
    1_798_199_219,
    1_798_199_606,
    1_798_200_801,
    1_798_201_346,
    1_798_202_092,
    1_798_202_152,
    1_798_203_369,
];
