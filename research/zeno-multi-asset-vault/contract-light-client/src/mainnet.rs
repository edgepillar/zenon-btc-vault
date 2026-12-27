//! Mainnet's rules for the measurements, with parameters that a deployment could
//! choose. `../../light-vault-design.md` prices what a miner pays to defeat them.

use btc_light_client::Rules;
use vault_spv::{ANCESTOR_TIMES, Network};

use crate::Settled;

/// The root lies four days deep, where a block has been for six hours. One input
/// an hour keeps the clock at full speed. A pause gives away as much at most.
pub const RULES: Rules = Rules {
    network: Network::Bitcoin,
    depth: 576,
    delay: 2_160,
    patience: 360,
    steps: 4,
    kept: 8,
};
/// A deposit and its refund wait for a day of blocks and six hours.
pub const FUNDING: Settled = Settled {
    depth: 144,
    delay: 2_160,
};
pub const REFUND: Settled = FUNDING;
/// The depositor can take the bitcoin back a week after its funding. The deposit
/// takes about 180 of these blocks, and the payout has to confirm in the others.
pub const CSV_DELAY: u16 = 1_008;
/// For how many blocks the contract keeps room besides those that it has. All
/// miners together find some 2,016 in the two weeks for which Settlement may be
/// closed at a stretch, and one with 45 percent of the hashrate can have kept back
/// some 470 that leave the chain above the root.
pub const ROOM: u32 = 2_500;
/// What a deposit in each asset pays for the storage of its record, 260 bytes, in
/// the asset's smallest unit. Without it anyone could use up the storage quota with
/// small deposits that come back. A deployment sets it at least at its
/// domain's price for as many bytes.
pub const FEE_ZNN: u64 = 100_000_000;
pub const FEE_QSR: u64 = 1_000_000_000;
/// Block 689,300, 172 blocks before the difficulty fell by 27.9 percent. The
/// headers prove no work below them, so it counts from one.
pub const ROOT: [u8; 80] = [
    0x99, 0x67, 0x26, 0x68, 0x9e, 0x95, 0xbd, 0x55, 0xea, 0xb1, 0xba, 0xa9, 0xce, 0x7f, 0x93, 0xbf,
    0x00, 0xa9, 0xf7, 0x79, 0xc3, 0x99, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x0a, 0x84, 0x94, 0x17, 0x0e, 0x1e, 0xf9, 0x60, 0xdd, 0x98, 0x9b, 0x60, 0xc6, 0x65, 0x74,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];
/// The times of its ten ancestors, oldest first.
pub const ROOT_TIMES: [u32; ANCESTOR_TIMES] = [
    1_625_126_857,
    1_625_128_246,
    1_625_129_038,
    1_625_129_681,
    1_625_131_230,
    1_625_131_535,
    1_625_133_183,
    1_625_134_645,
    1_625_134_781,
    1_625_135_102,
];
