//! Gas probe: what hashing a Bitcoin header costs a contract.
//!
//! The vault hashes with the `sha2` crate, which the SDK compiles for size.
//! The second method hashes the same headers with the compression function
//! written out round by round, and pads the two hashes itself. Neither
//! checks anything else of a header.
#![no_std]

use zeno_contract::prelude::*;

const HEADER_SIZE: usize = 80;
const START: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// One round. The caller turns the working variables instead of moving them.
macro_rules! round {
    ($k:expr, $w:ident, $a:ident $b:ident $c:ident $d:ident $e:ident $f:ident $g:ident $h:ident) => {
        let sum = $h
            .wrapping_add($e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25))
            .wrapping_add($g ^ ($e & ($f ^ $g)))
            .wrapping_add($k)
            .wrapping_add($w);
        $d = $d.wrapping_add(sum);
        $h = sum
            .wrapping_add($a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22))
            .wrapping_add(($a & $b) | ($c & ($a | $b)));
    };
}

/// The next word of the message schedule in the place of the one 16 before.
macro_rules! extend {
    ($word:ident, $w15:ident, $w7:ident, $w2:ident) => {
        $word = $word
            .wrapping_add($w15.rotate_right(7) ^ $w15.rotate_right(18) ^ ($w15 >> 3))
            .wrapping_add($w7)
            .wrapping_add($w2.rotate_right(17) ^ $w2.rotate_right(19) ^ ($w2 >> 10));
    };
}

#[inline(never)]
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let word =
        |at: usize| u32::from_be_bytes([block[at], block[at + 1], block[at + 2], block[at + 3]]);
    let (mut w0, mut w1, mut w2, mut w3) = (word(0), word(4), word(8), word(12));
    let (mut w4, mut w5, mut w6, mut w7) = (word(16), word(20), word(24), word(28));
    let (mut w8, mut w9, mut w10, mut w11) = (word(32), word(36), word(40), word(44));
    let (mut w12, mut w13, mut w14, mut w15) = (word(48), word(52), word(56), word(60));
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    macro_rules! rounds {
        ($at:expr) => {
            round!(K[$at], w0, a b c d e f g h);
            round!(K[$at + 1], w1, h a b c d e f g);
            round!(K[$at + 2], w2, g h a b c d e f);
            round!(K[$at + 3], w3, f g h a b c d e);
            round!(K[$at + 4], w4, e f g h a b c d);
            round!(K[$at + 5], w5, d e f g h a b c);
            round!(K[$at + 6], w6, c d e f g h a b);
            round!(K[$at + 7], w7, b c d e f g h a);
            round!(K[$at + 8], w8, a b c d e f g h);
            round!(K[$at + 9], w9, h a b c d e f g);
            round!(K[$at + 10], w10, g h a b c d e f);
            round!(K[$at + 11], w11, f g h a b c d e);
            round!(K[$at + 12], w12, e f g h a b c d);
            round!(K[$at + 13], w13, d e f g h a b c);
            round!(K[$at + 14], w14, c d e f g h a b);
            round!(K[$at + 15], w15, b c d e f g h a);
        };
    }
    macro_rules! schedule {
        () => {
            extend!(w0, w1, w9, w14);
            extend!(w1, w2, w10, w15);
            extend!(w2, w3, w11, w0);
            extend!(w3, w4, w12, w1);
            extend!(w4, w5, w13, w2);
            extend!(w5, w6, w14, w3);
            extend!(w6, w7, w15, w4);
            extend!(w7, w8, w0, w5);
            extend!(w8, w9, w1, w6);
            extend!(w9, w10, w2, w7);
            extend!(w10, w11, w3, w8);
            extend!(w11, w12, w4, w9);
            extend!(w12, w13, w5, w10);
            extend!(w13, w14, w6, w11);
            extend!(w14, w15, w7, w12);
            extend!(w15, w0, w8, w13);
        };
    }
    rounds!(0);
    schedule!();
    rounds!(16);
    schedule!();
    rounds!(32);
    schedule!();
    rounds!(48);
    for (word, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *word = word.wrapping_add(add);
    }
}

fn digest(state: &[u32; 8]) -> [u8; 32] {
    let mut out = [0; 32];
    for (part, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *part = word.to_be_bytes();
    }
    out
}

/// The last block of a hash: what is left of the message, a one, zeros and
/// the message's length in bits.
fn last_block(rest: &[u8], bits: u16) -> [u8; 64] {
    let mut block = [0; 64];
    block[..rest.len()].copy_from_slice(rest);
    block[rest.len()] = 0x80;
    block[62..].copy_from_slice(&bits.to_be_bytes());
    block
}

/// Bitcoin's double SHA-256 of a header.
fn header_hash(header: &[u8; HEADER_SIZE]) -> [u8; 32] {
    let (first, rest) = header.split_at(64);
    let mut block = [0; 64];
    block.copy_from_slice(first);
    let mut state = START;
    compress(&mut state, &block);
    compress(&mut state, &last_block(rest, 640));
    let once = digest(&state);
    state = START;
    compress(&mut state, &last_block(&once, 256));
    digest(&state)
}

#[contract]
mod hash_probe {
    use super::*;
    use sha2::{Digest, Sha256};

    /// Hashes each header with the crate and returns the last hash.
    #[method(returns(last))]
    pub fn by_crate(_ctx: &Ctx, headers: &[u8]) -> Hash32 {
        let mut last = [0; 32];
        for header in headers.as_chunks::<HEADER_SIZE>().0 {
            last = Sha256::digest(Sha256::digest(header)).into();
        }
        Hash32::new(last)
    }

    /// The same with the compression function above.
    #[method(returns(last))]
    pub fn written_out(_ctx: &Ctx, headers: &[u8]) -> Hash32 {
        let mut last = [0; 32];
        for header in headers.as_chunks::<HEADER_SIZE>().0 {
            last = header_hash(header);
        }
        Hash32::new(last)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::{println, vec::Vec};

    use sha2::{Digest, Sha256};
    use zeno_testing::TestDomain;

    use super::*;

    /// `registrar-spv.md` gives these figures.
    #[test]
    fn a_written_out_hash_saves_a_third_of_a_headers_gas() {
        let mut domain = TestDomain::new();
        let alice = domain.account(0xA1);
        let contract = domain.deploy_immutable("hash_probe", &alice);
        let headers: Vec<u8> = (0..100 * HEADER_SIZE)
            .map(|at| (at * at >> 3) as u8)
            .collect();
        // What one more header costs, whatever a call costs besides.
        let each = ["by_crate", "written_out"].map(|method| {
            let [fewer, more] = [50, 100].map(|count| {
                let sent = &headers[..count * HEADER_SIZE];
                let hash = Sha256::digest(Sha256::digest(&sent[(count - 1) * HEADER_SIZE..]));
                let receipt = domain.call(&contract, &alice, method, (sent,));
                receipt.assert_success();
                assert_eq!(receipt.decode_return::<Hash32>(), Hash32::new(hash.into()));
                receipt.gas_used
            });
            (more - fewer) / 50
        });
        println!(
            "GAS a header's hash with the crate {}, written out {}",
            each[0], each[1]
        );
        assert_eq!(each, [44_949, 28_047]);
    }
}
