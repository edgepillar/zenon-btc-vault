//! The light client's values in the contract's storage.

use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use btc_light_client::Store;
use zeno_contract::{Ctx, read_bytes, remove_bytes, write_bytes};

/// Most values are shorter: a height with one block, or a head of few parts.
const COMMON: usize = 512;

struct Leaf {
    key: Vec<u8>,
    value: Option<Vec<u8>>,
    written: bool,
}

impl Leaf {
    /// The keys of heights differ at their end, so that comes first.
    fn is(&self, key: &[u8]) -> bool {
        self.key.last() == key.last() && self.key == key
    }
}

/// What a call has read and written. It reads each value from the storage once
/// and writes it once, at its end.
pub struct Leaves<'a> {
    ctx: &'a Ctx,
    held: RefCell<Vec<Leaf>>,
}

/// The values that a call leaves behind.
pub struct Written(Vec<Leaf>);

impl<'a> Leaves<'a> {
    pub fn new(ctx: &'a Ctx) -> Self {
        Self {
            ctx,
            held: RefCell::new(Vec::new()),
        }
    }

    pub fn take(&self) -> Written {
        Written(self.held.take())
    }
}

impl Written {
    pub fn save(self, ctx: &mut Ctx) {
        for leaf in self.0.iter().filter(|leaf| leaf.written) {
            match &leaf.value {
                Some(value) => write_bytes(ctx, &leaf.key, value),
                None => remove_bytes(ctx, &leaf.key),
            }
        }
    }
}

/// A value of any length in the storage.
pub fn load(ctx: &Ctx, key: &[u8]) -> Option<Vec<u8>> {
    let mut value = vec![0; COMMON];
    loop {
        match read_bytes(ctx, key, &mut value) {
            -1 => return None,
            // The value is longer.
            -2 => value = vec![0; 2 * value.len()],
            length => {
                value.truncate(length as usize);
                return Some(value);
            }
        }
    }
}

impl Store for Leaves<'_> {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let mut held = self.held.borrow_mut();
        if let Some(leaf) = held.iter().find(|leaf| leaf.is(key)) {
            return leaf.value.clone();
        }
        let value = load(self.ctx, key);
        held.push(Leaf {
            key: key.to_vec(),
            value: value.clone(),
            written: false,
        });
        value
    }

    fn set(&mut self, key: &[u8], value: Option<Vec<u8>>) {
        let held = self.held.get_mut();
        if let Some(leaf) = held.iter_mut().find(|leaf| leaf.is(key)) {
            leaf.value = value;
            leaf.written = true;
        } else {
            held.push(Leaf {
                key: key.to_vec(),
                value,
                written: true,
            });
        }
    }
}
