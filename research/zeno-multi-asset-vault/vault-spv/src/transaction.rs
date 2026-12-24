use crate::hash::{sha256d, sha256d_parts};
use crate::Error;

pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pub(crate) position: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    pub(crate) fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let end = self.position.checked_add(length).ok_or(Error::Malformed)?;
        let slice = self.bytes.get(self.position..end).ok_or(Error::Malformed)?;
        self.position = end;
        Ok(slice)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("exact length"))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(*self.array()?))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(*self.array()?))
    }

    /// A canonical CompactSize of up to 32 bits.
    #[cfg(feature = "pieces")]
    pub(crate) fn size(&mut self) -> Result<u32, Error> {
        let (value, minimum) = match self.take(1)?[0] {
            0xfd => (u32::from(u16::from_le_bytes(*self.array()?)), 0xfd),
            0xfe => (self.u32()?, 0x1_0000),
            0xff => return Err(Error::Malformed),
            small => return Ok(u32::from(small)),
        };
        if value < minimum {
            return Err(Error::Malformed);
        }
        Ok(value)
    }

    /// A canonical CompactSize no larger than the bytes that remain. With the
    /// feature `pieces` it shares the reading with `size`, which leaves the
    /// recorded vault's module as it was.
    #[cfg(feature = "pieces")]
    fn count(&mut self) -> Result<usize, Error> {
        let value = self.size()? as usize;
        if value > self.bytes.len() - self.position {
            return Err(Error::Malformed);
        }
        Ok(value)
    }

    /// A canonical CompactSize no larger than the bytes that remain.
    #[cfg(not(feature = "pieces"))]
    fn count(&mut self) -> Result<usize, Error> {
        let (value, minimum) = match self.take(1)?[0] {
            0xfd => (u64::from(u16::from_le_bytes(*self.array()?)), 0xfd),
            0xfe => (u64::from(u32::from_le_bytes(*self.array()?)), 0x1_0000),
            0xff => (u64::from_le_bytes(*self.array()?), 0x1_0000_0000),
            small => return Ok(usize::from(small)),
        };
        if value < minimum || value > (self.bytes.len() - self.position) as u64 {
            return Err(Error::Malformed);
        }
        Ok(value as usize)
    }

    pub(crate) fn var_bytes(&mut self) -> Result<&'a [u8], Error> {
        let length = self.count()?;
        self.take(length)
    }
}

/// One input of a parsed transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Input<'a> {
    pub prev_txid: &'a [u8; 32],
    pub prev_vout: u32,
    pub script_sig: &'a [u8],
    pub sequence: u32,
}

/// One output of a parsed transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Output<'a> {
    pub value: u64,
    pub script_pubkey: &'a [u8],
}

/// A transaction parsed in place. Parsing requires the canonical
/// encoding, at least one input and output, and no trailing bytes.
#[derive(Clone, Copy, Debug)]
pub struct Transaction<'a> {
    bytes: &'a [u8],
    version: u32,
    segwit: bool,
    input_count: usize,
    inputs: usize,
    output_count: usize,
    outputs: usize,
    witnesses: usize,
    lock_time: usize,
}

impl<'a> Transaction<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        let version = reader.u32()?;
        // BIP144 marker and flag. A zero input count cannot start a valid
        // legacy transaction, so the marker is unambiguous.
        let segwit = bytes.get(4) == Some(&0);
        if segwit && reader.take(2)?[1] != 1 {
            return Err(Error::Malformed);
        }
        let input_count = reader.count()?;
        let inputs = reader.position;
        for _ in 0..input_count {
            reader.take(36)?;
            reader.var_bytes()?;
            reader.take(4)?;
        }
        let output_count = reader.count()?;
        let outputs = reader.position;
        for _ in 0..output_count {
            reader.take(8)?;
            reader.var_bytes()?;
        }
        let witnesses = reader.position;
        if segwit {
            let mut stacked = false;
            for _ in 0..input_count {
                let items = reader.count()?;
                stacked |= items != 0;
                for _ in 0..items {
                    reader.var_bytes()?;
                }
            }
            // Bitcoin Core refuses a witness record whose stacks are all empty.
            if !stacked {
                return Err(Error::Malformed);
            }
        }
        let lock_time = reader.position;
        reader.take(4)?;
        if input_count == 0 || output_count == 0 || reader.position != bytes.len() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            bytes,
            version,
            segwit,
            input_count,
            inputs,
            output_count,
            outputs,
            witnesses,
            lock_time,
        })
    }

    /// The version as Bitcoin Core's legacy signed field, which the Phase A
    /// verifier compares.
    pub fn version(&self) -> i32 {
        self.version as i32
    }

    pub fn has_witness(&self) -> bool {
        self.segwit
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The size without the marker, flag and witnesses.
    pub fn base_size(&self) -> usize {
        if self.segwit {
            self.bytes.len() - 2 - (self.lock_time - self.witnesses)
        } else {
            self.bytes.len()
        }
    }

    pub fn lock_time(&self) -> u32 {
        u32::from_le_bytes(
            self.bytes[self.lock_time..]
                .try_into()
                .expect("4-byte field"),
        )
    }

    /// The transaction ID in internal byte order.
    pub fn txid(&self) -> [u8; 32] {
        if !self.segwit {
            return sha256d(self.bytes);
        }
        sha256d_parts(&[
            &self.bytes[..4],
            &self.bytes[6..self.witnesses],
            &self.bytes[self.lock_time..],
        ])
    }

    /// The witness transaction ID that BIP141's commitment covers.
    pub fn wtxid(&self) -> [u8; 32] {
        sha256d(self.bytes)
    }

    pub fn input_count(&self) -> usize {
        self.input_count
    }

    pub fn output_count(&self) -> usize {
        self.output_count
    }

    pub fn input(&self, index: usize) -> Option<Input<'a>> {
        let mut reader = Reader::new(self.bytes);
        reader.position = self.inputs;
        for current in 0..self.input_count {
            let prev_txid = reader.array().ok()?;
            let prev_vout = reader.u32().ok()?;
            let script_sig = reader.var_bytes().ok()?;
            let sequence = reader.u32().ok()?;
            if current == index {
                return Some(Input {
                    prev_txid,
                    prev_vout,
                    script_sig,
                    sequence,
                });
            }
        }
        None
    }

    pub fn outputs(&self) -> impl Iterator<Item = Output<'a>> + 'a {
        let mut reader = Reader::new(self.bytes);
        reader.position = self.outputs;
        (0..self.output_count).map(move |_| Output {
            value: reader.u64().expect("parsed output"),
            script_pubkey: reader.var_bytes().expect("parsed output"),
        })
    }

    pub fn output(&self, index: usize) -> Option<Output<'a>> {
        self.outputs().nth(index)
    }

    /// The witness stack of one input; empty for a legacy transaction.
    pub fn witness(&self, index: usize) -> Option<Witness<'a>> {
        if index >= self.input_count {
            return None;
        }
        if !self.segwit {
            return Some(Witness {
                bytes: &[],
                items: 0,
            });
        }
        let mut reader = Reader::new(self.bytes);
        reader.position = self.witnesses;
        for current in 0..self.input_count {
            let items = reader.count().ok()?;
            let start = reader.position;
            for _ in 0..items {
                reader.var_bytes().ok()?;
            }
            if current == index {
                return Some(Witness {
                    bytes: &self.bytes[start..reader.position],
                    items,
                });
            }
        }
        None
    }
}

/// The items of one witness stack.
#[derive(Clone, Copy, Debug)]
pub struct Witness<'a> {
    bytes: &'a [u8],
    items: usize,
}

impl<'a> Witness<'a> {
    pub fn len(&self) -> usize {
        self.items
    }

    pub fn is_empty(&self) -> bool {
        self.items == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = &'a [u8]> + 'a {
        let mut reader = Reader::new(self.bytes);
        (0..self.items).map(move |_| reader.var_bytes().expect("parsed witness"))
    }
}
