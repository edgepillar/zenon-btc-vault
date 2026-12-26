//! `hash.rs` for a contract whose gas counts.
//!
//! The SDK fixes a contract's compiler settings for size, and the `sha2` crate
//! then takes about three times as much gas for a block and more code. This is
//! SHA-256 written out over words: sixteen rounds in a row, four times, with the
//! message schedule in between. The second hash starts from the first one's
//! words.
//!
//! A proof of a call costs what the interpreter does, and that is not what the gas
//! counts. The interpreter keeps the last result at hand, and one that has to wait
//! for another costs a step more. So a round begins with the constant and adds to
//! it, and each sum of rotations is one chain: `x` turned by 6, 11 and 25 bits is
//! `x` turned by 14, with `x`, turned by 5, with `x`, and turned by 6.

pub(crate) const START: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const K: [[u32; 16]; 4] = [
    [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174,
    ],
    [
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc,
        0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967,
    ],
    [
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e,
        0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624,
        0xf40e3585, 0x106aa070,
    ],
    [
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
        0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb,
        0xbef9a3f7, 0xc67178f2,
    ],
];

/// The constants with the schedule of the block that ends a message of 64 bytes,
/// which is always the same: a one, zeros and the length in bits.
const AFTER_64: [[u32; 16]; 4] = {
    let mut words = [0u32; 16];
    words[0] = 1 << 31;
    words[15] = 512;
    let mut sums = K;
    let mut at = 0;
    while at < 64 {
        let word = at % 16;
        if at >= 16 {
            let (w15, w2) = (words[(at + 1) % 16], words[(at + 14) % 16]);
            words[word] = words[word]
                .wrapping_add(w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3))
                .wrapping_add(words[(at + 9) % 16])
                .wrapping_add(w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10));
        }
        sums[at / 16][word] = sums[at / 16][word].wrapping_add(words[word]);
        at += 1;
    }
    sums
};

/// One round. The caller turns the working variables instead of moving them.
/// `$x` holds the difference of the two that the majority shares with the round
/// before, and takes this round's.
macro_rules! round {
    ($k:expr, $w:ident, $x:ident $a:ident $b:ident $c:ident $d:ident $e:ident $f:ident $g:ident $h:ident) => {
        $h = $k
            .wrapping_add($w)
            .wrapping_add($h)
            .wrapping_add($g ^ ($e & ($f ^ $g)))
            .wrapping_add((($e.rotate_right(14) ^ $e).rotate_right(5) ^ $e).rotate_right(6));
        $d = $d.wrapping_add($h);
        let both = $a ^ $b;
        $h = $h
            .wrapping_add($b ^ (both & $x))
            .wrapping_add((($a.rotate_right(9) ^ $a).rotate_right(11) ^ $a).rotate_right(2));
        $x = both;
    };
}

/// The next word of the schedule, in the place of the one 16 before.
macro_rules! extend {
    ($word:ident, $w15:ident, $w7:ident, $w2:ident) => {
        $word = $word
            .wrapping_add(($w15.rotate_right(11) ^ $w15).rotate_right(7) ^ ($w15 >> 3))
            .wrapping_add($w7)
            .wrapping_add(($w2.rotate_right(2) ^ $w2).rotate_right(17) ^ ($w2 >> 10));
    };
}

#[inline(always)]
fn compress(state: &mut [u32; 8], block: &[u32; 16]) {
    rounds(state, block, &K, true);
}

/// Takes the block that ends a message of 64 bytes.
fn end_64(state: &mut [u32; 8]) {
    rounds(state, &[0; 16], &AFTER_64, false);
}

/// The 64 rounds. Without `extends` the block's schedule is in `sums` already.
#[inline(never)]
fn rounds(state: &mut [u32; 8], block: &[u32; 16], sums: &[[u32; 16]; 4], extends: bool) {
    let [mut w0, mut w1, mut w2, mut w3, mut w4, mut w5, mut w6, mut w7, mut w8, mut w9, mut w10, mut w11, mut w12, mut w13, mut w14, mut w15] =
        *block;
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    let mut x = b ^ c;
    let mut sixteens = sums.iter();
    while let Some(k) = sixteens.next() {
        // The compiler would work out each constant's address anew. It does not
        // see through this, so a load takes its place from one address.
        let k = core::hint::black_box(k);
        round!(k[0], w0, x a b c d e f g h);
        round!(k[1], w1, x h a b c d e f g);
        round!(k[2], w2, x g h a b c d e f);
        round!(k[3], w3, x f g h a b c d e);
        round!(k[4], w4, x e f g h a b c d);
        round!(k[5], w5, x d e f g h a b c);
        round!(k[6], w6, x c d e f g h a b);
        round!(k[7], w7, x b c d e f g h a);
        round!(k[8], w8, x a b c d e f g h);
        round!(k[9], w9, x h a b c d e f g);
        round!(k[10], w10, x g h a b c d e f);
        round!(k[11], w11, x f g h a b c d e);
        round!(k[12], w12, x e f g h a b c d);
        round!(k[13], w13, x d e f g h a b c);
        round!(k[14], w14, x c d e f g h a b);
        round!(k[15], w15, x b c d e f g h a);
        if sixteens.len() == 0 {
            break;
        }
        if !extends {
            continue;
        }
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
    }
    let [s0, s1, s2, s3, s4, s5, s6, s7] = state;
    *s0 = s0.wrapping_add(a);
    *s1 = s1.wrapping_add(b);
    *s2 = s2.wrapping_add(c);
    *s3 = s3.wrapping_add(d);
    *s4 = s4.wrapping_add(e);
    *s5 = s5.wrapping_add(f);
    *s6 = s6.wrapping_add(g);
    *s7 = s7.wrapping_add(h);
}

/// Hashes the hash that these words are.
fn again(state: &mut [u32; 8]) {
    let [w0, w1, w2, w3, w4, w5, w6, w7] = *state;
    let block = [
        w0,
        w1,
        w2,
        w3,
        w4,
        w5,
        w6,
        w7,
        1 << 31,
        0,
        0,
        0,
        0,
        0,
        0,
        256,
    ];
    *state = START;
    compress(state, &block);
}

/// Reads eight words, written out since a loop costs more than its turns do.
#[inline(never)]
fn read(words: &mut [u32; 8], bytes: &[u8; 32]) {
    let bytes = bytes.as_chunks::<4>().0;
    words[0] = u32::from_be_bytes(bytes[0]);
    words[1] = u32::from_be_bytes(bytes[1]);
    words[2] = u32::from_be_bytes(bytes[2]);
    words[3] = u32::from_be_bytes(bytes[3]);
    words[4] = u32::from_be_bytes(bytes[4]);
    words[5] = u32::from_be_bytes(bytes[5]);
    words[6] = u32::from_be_bytes(bytes[6]);
    words[7] = u32::from_be_bytes(bytes[7]);
}

fn bytes(state: &[u32; 8]) -> [u8; 32] {
    let mut hash = [0; 32];
    for (part, word) in hash.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *part = word.to_be_bytes();
    }
    hash
}

/// Folds a Merkle branch from a leaf at `index` up to the root.
pub(crate) fn fold(leaf: &[u8; 32], index: u32, branch: &[[u8; 32]]) -> [u8; 32] {
    let (mut node, mut block) = ([0; 8], [0; 16]);
    read(&mut node, leaf);
    for (level, sibling) in branch.iter().enumerate() {
        let [left, right] = block.as_chunks_mut::<8>().0 else {
            unreachable!("two hashes");
        };
        let (own, other) = if index >> level & 1 == 1 {
            (right, left)
        } else {
            (left, right)
        };
        *own = node;
        read(other, sibling);
        node = START;
        compress(&mut node, &block);
        end_64(&mut node);
        again(&mut node);
    }
    bytes(&node)
}

/// Bitcoin's double SHA-256 of one buffer.
pub(crate) fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256d_parts(&[data])
}

/// Double SHA-256 of buffers that are adjacent in the hashed message only,
/// such as a transaction without its marker, flag and witnesses.
pub(crate) fn sha256d_parts(parts: &[&[u8]]) -> [u8; 32] {
    sha256d_after(START, 0, parts)
}

/// Takes whole 64-byte blocks into the words of a hash.
pub(crate) fn absorb(state: &mut [u32; 8], blocks: &[u8]) {
    let mut words = [0; 16];
    for halves in blocks.as_chunks::<32>().0.as_chunks::<2>().0 {
        let [first, second] = words.as_chunks_mut::<8>().0 else {
            unreachable!("two halves");
        };
        read(first, &halves[0]);
        read(second, &halves[1]);
        compress(state, &words);
    }
}

/// The double SHA-256 of a message whose first `length` bytes, whole 64-byte
/// blocks, have led to the words in `state`, and whose rest is in `parts`.
pub(crate) fn sha256d_after(mut state: [u32; 8], mut length: usize, parts: &[&[u8]]) -> [u8; 32] {
    let mut words = [0; 16];
    for part in parts {
        let mut part = *part;
        if length % 64 == 0 {
            let blocks;
            (blocks, part) = part.split_at(part.len() - part.len() % 64);
            absorb(&mut state, blocks);
            length += blocks.len();
        }
        // Whole words as long as the message has come to the end of one.
        let (whole, mut rest) = part.as_chunks::<4>();
        if length % 4 == 0 {
            for word in whole {
                words[length / 4 % 16] = u32::from_be_bytes(*word);
                length += 4;
                if length % 64 == 0 {
                    compress(&mut state, &words);
                }
            }
        } else {
            rest = part;
        }
        for byte in rest {
            let word = &mut words[length / 4 % 16];
            *word = *word << 8 | u32::from(*byte);
            length += 1;
            if length % 64 == 0 {
                compress(&mut state, &words);
            }
        }
    }
    // A one, zeros and the length in bits.
    let last = length / 4 % 16;
    let missing = 3 - length % 4;
    if missing == 3 {
        words[last] = 0;
    }
    words[last] = (words[last] << 8 | 0x80) << (8 * missing);
    words[last + 1..].fill(0);
    if last >= 14 {
        compress(&mut state, &words);
        words = [0; 16];
    }
    words[15] = 8 * length as u32;
    compress(&mut state, &words);
    again(&mut state);
    bytes(&state)
}

#[cfg(test)]
mod tests {
    use super::{fold, sha256d, sha256d_parts};
    use sha2::{Digest, Sha256};

    #[test]
    fn folds_as_the_crate_does() {
        let hash = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(Sha256::digest(bytes)).into() };
        let branch: [[u8; 32]; 5] = core::array::from_fn(|at| hash(&[at as u8]));
        let leaf = hash(b"leaf");
        for depth in 0..=branch.len() {
            for index in 0..1u32 << depth {
                let mut node = leaf;
                for (level, sibling) in branch[..depth].iter().enumerate() {
                    let mut both = [0; 64];
                    let own = (index >> level & 1) as usize;
                    both[32 * own..][..32].copy_from_slice(&node);
                    both[32 * (1 - own)..][..32].copy_from_slice(sibling);
                    node = hash(&both);
                }
                assert_eq!(fold(&leaf, index, &branch[..depth]), node);
            }
        }
    }

    #[test]
    fn hashes_as_the_crate_does() {
        let message: [u8; 260] = core::array::from_fn(|at| (at * at + 7 * at) as u8);
        // Every length up to four blocks, cut in three at every place.
        for length in 0..=message.len() {
            let message = &message[..length];
            let expected: [u8; 32] = Sha256::digest(Sha256::digest(message)).into();
            assert_eq!(sha256d(message), expected, "length {length}");
            for cut in 0..=length {
                let (first, rest) = message.split_at(cut);
                let (second, third) = rest.split_at(rest.len() / 2);
                let parts = [first, second, third];
                assert_eq!(sha256d_parts(&parts), expected, "length {length}, {cut}");
            }
        }
    }
}
