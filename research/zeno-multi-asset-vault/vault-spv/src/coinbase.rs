//! A coinbase that comes in pieces.
//!
//! A proof of a witness needs the coinbase of its block, and the block's miner
//! chooses how long that is, up to a million bytes. A contract that takes it in
//! the proof alone can meet a block whose proof fits no call. Here it takes the
//! coinbase before, in as many calls as that needs.
//!
//! Between two calls it keeps SHA-256's words for the whole 64-byte blocks that it
//! has read, how far behind them the next output starts, how many are left and the
//! last commitment. The next piece goes on at the end of those blocks, so it
//! repeats the few bytes behind them.

use crate::evidence::WITNESS_COMMITMENT;
use crate::hash::{absorb, sha256d_after, START};
use crate::transaction::Reader;
use crate::Error;

/// A block's transactions have at most a million bytes without their witnesses.
const MAX_SIZE: usize = 1_000_000;

/// What a proof needs of a whole coinbase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coinbase {
    pub txid: [u8; 32],
    /// BIP141's commitment to the block's witnesses, or zeros without one, which
    /// no hash matches.
    pub commitment: [u8; 32],
}

impl Coinbase {
    pub const SIZE: usize = 32 + 32;

    /// Reads one that a proof carries, without its witness.
    #[inline(never)]
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        match Reading::start(bytes)? {
            Progress::Whole(coinbase) => Ok(coinbase),
            Progress::Reading(_) => Err(Error::Malformed),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        bytes[..32].copy_from_slice(&self.txid);
        bytes[32..].copy_from_slice(&self.commitment);
        bytes
    }

    pub fn from_bytes(bytes: &[u8; Self::SIZE]) -> Self {
        let (txid, commitment) = bytes.split_at(32);
        Self {
            txid: txid.try_into().expect("32 bytes"),
            commitment: commitment.try_into().expect("32 bytes"),
        }
    }
}

/// What a piece leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    Reading(Reading),
    Whole(Coinbase),
}

/// A coinbase that has been read up to some byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    words: [u32; 8],
    /// How many bytes the words cover.
    at: u32,
    /// How many bytes behind them the next output starts, or the lock time if no
    /// output is left.
    next: u32,
    outputs: u32,
    commitment: [u8; 32],
}

impl Reading {
    pub const SIZE: usize = 44 + 32;

    /// Reads the first piece of a coinbase without its witness.
    #[inline(never)]
    pub fn start(piece: &[u8]) -> Result<Progress, Error> {
        let mut reader = Reader::new(piece);
        // The version, then one input, which spends the null outpoint.
        let start: &[u8; 41] = reader.array()?;
        if start[4] != 1 || start[5..37] != [0; 32] || start[37..] != [0xff; 4] {
            return Err(Error::NotCoinbase);
        }
        reader.var_bytes()?;
        reader.take(4)?;
        let outputs = reader.size()?;
        if outputs == 0 {
            return Err(Error::Malformed);
        }
        let reading = Self {
            words: START,
            at: 0,
            next: reader.position as u32,
            outputs,
            commitment: [0; 32],
        };
        reading.read(piece)
    }

    /// The byte at which the next piece has to start.
    pub fn at(&self) -> u32 {
        self.at
    }

    /// Reads the piece that starts at byte `at`. It is refused if it does not get
    /// any further.
    #[inline(never)]
    pub fn read(mut self, piece: &[u8]) -> Result<Progress, Error> {
        let (at, mut reader) = (self.at as usize, Reader::new(piece));
        if at + piece.len() > MAX_SIZE {
            return Err(Error::Malformed);
        }
        let mut next = self.next as usize;
        while self.outputs > 0 {
            reader.position = next;
            let Ok(end) = output(&mut reader, &mut self.commitment) else {
                // The next piece has the whole start of this output.
                break;
            };
            next = end;
            self.outputs -= 1;
        }
        let end = next + 4;
        if self.outputs == 0 && piece.len() >= end {
            if piece.len() > end {
                return Err(Error::Malformed);
            }
            if at + end == 64 {
                return Err(Error::SixtyFourByteTransaction);
            }
            return Ok(Progress::Whole(Coinbase {
                txid: sha256d_after(self.words, at, &[piece]),
                commitment: self.commitment,
            }));
        }
        let whole = next.min(piece.len()) / 64 * 64;
        if whole == 0 {
            return Err(Error::Malformed);
        }
        absorb(&mut self.words, &piece[..whole]);
        self.at += whole as u32;
        self.next = (next - whole) as u32;
        Ok(Progress::Reading(self))
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        let numbers = [self.at, self.next, self.outputs];
        let words = self.words.iter().chain(&numbers);
        for (field, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *field = word.to_be_bytes();
        }
        bytes[44..].copy_from_slice(&self.commitment);
        bytes
    }

    pub fn from_bytes(bytes: &[u8; Self::SIZE]) -> Self {
        let word = |at: usize| u32::from_be_bytes(bytes.as_chunks().0[at]);
        Self {
            words: core::array::from_fn(word),
            at: word(8),
            next: word(9),
            outputs: word(10),
            commitment: bytes[44..].try_into().expect("32 bytes"),
        }
    }
}

/// Where the script of an output ends. BIP141's commitment is the last output that
/// carries its prefix, so a later one takes the place of `commitment`.
fn output(reader: &mut Reader<'_>, commitment: &mut [u8; 32]) -> Result<usize, Error> {
    reader.take(8)?;
    let length = reader.size()? as usize;
    if length > MAX_SIZE {
        return Err(Error::Malformed);
    }
    let end = reader.position + length;
    if length >= 38 {
        let start: &[u8; 38] = reader.array()?;
        if start[..6] == WITNESS_COMMITMENT {
            commitment.copy_from_slice(&start[6..]);
        }
    }
    Ok(end)
}
