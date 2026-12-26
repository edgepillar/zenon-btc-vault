//! The light client's values in the contract's storage, and the room for more.
//!
//! A contract holds no more bytes than somebody has bought for it, and a call that
//! needs more fails as a whole. Anyone can use up what is left, with small
//! deposits for one. Then nobody could show the client the public chain any more,
//! while a miner buys just what its own calls need.
//!
//! So the contract keeps room for the client's values, in leaves of zeros. What a
//! call adds to the client comes out of the room, and what it takes away goes back
//! into it. The runtime counts the difference that a call makes, which is then
//! none. Only `fill` makes the room larger. The head says how much there is.

use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use btc_light_client::Store;
use zeno_contract::{Ctx, read_bytes, remove_bytes, write_bytes};

/// Most values are shorter: a height with one block, or a head of few parts.
const COMMON: usize = 512;

/// What the runtime counts for each leaf besides its value.
const LEAF: u32 = 64;
const HEAD: &[u8] = b"head";
/// The bytes of the head that say how much room there is.
const ROOM: usize = 4;
/// What each leaf of the room counts, but for the last one.
const CHUNK: u32 = 2_048;

/// How many leaves hold so much room. The last one has at least one byte.
fn chunks(room: u32) -> u32 {
    room.saturating_sub(LEAF).div_ceil(CHUNK)
}

/// What the leaf at this place counts.
fn chunk(room: u32, place: u32) -> u32 {
    match chunks(room) {
        count if place >= count => 0,
        count if place + 1 < count => CHUNK,
        count => room - CHUNK * (count - 1),
    }
}

/// Changes the room. Only leaves at its end change.
fn resize(ctx: &mut Ctx, from: u32, to: u32) {
    let (fewer, more) = (chunks(from.min(to)), chunks(from.max(to)));
    for place in fewer.saturating_sub(1)..more {
        let size = chunk(to, place);
        if size == chunk(from, place) {
            continue;
        }
        let mut key = *b"room/..";
        key[5..].copy_from_slice(&(place as u16).to_be_bytes());
        match size {
            0 => remove_bytes(ctx, &key),
            size => write_bytes(ctx, &key, &vec![0; (size - LEAF) as usize]),
        }
    }
}

struct Leaf {
    key: Vec<u8>,
    value: Option<Vec<u8>>,
    /// What the storage holds for it now.
    counted: u32,
    written: bool,
}

/// What the runtime counts for a value.
fn count(value: &Option<Vec<u8>>) -> u32 {
    value.as_ref().map_or(0, |value| LEAF + value.len() as u32)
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
    room: Cell<u32>,
}

/// The values that a call leaves behind.
pub struct Written {
    leaves: Vec<Leaf>,
    room: u32,
}

impl<'a> Leaves<'a> {
    pub fn new(ctx: &'a Ctx) -> Self {
        Self {
            ctx,
            held: RefCell::new(Vec::new()),
            room: Cell::new(0),
        }
    }

    /// How many bytes of storage quota the client's values can still grow by, once
    /// the head has been read.
    pub fn room(&self) -> u32 {
        self.room.get()
    }

    /// Writes the head again, which says how much room there is.
    pub fn keep_head(&self) {
        for leaf in self.held.borrow_mut().iter_mut() {
            leaf.written |= leaf.key == HEAD;
        }
    }

    pub fn take(&self) -> Written {
        Written {
            leaves: self.held.take(),
            room: self.room.get(),
        }
    }

    #[inline(never)]
    fn read(&self, key: &[u8]) -> Leaf {
        let mut value = load(self.ctx, key);
        let counted = count(&value);
        if key == HEAD
            && let Some(head) = &mut value
        {
            let room = head.split_off(head.len() - ROOM);
            let room = room.try_into().expect("the room");
            self.room.set(u32::from_be_bytes(room));
        }
        Leaf {
            key: key.to_vec(),
            value,
            counted,
            written: false,
        }
    }
}

impl Written {
    /// Writes the values and gives the room what they do not take. The head is
    /// always among them. With `more` the room also grows by as much, which takes
    /// storage quota, and it never grows beyond `most`.
    pub fn save(mut self, ctx: &mut Ctx, more: u32, most: u32) {
        let mut before = self.room + more;
        let mut after = ROOM as u32;
        for leaf in &self.leaves {
            if leaf.written {
                before += leaf.counted;
                after += count(&leaf.value);
            }
        }
        // A room that is smaller than a leaf holds nothing.
        let mut room = before.saturating_sub(after).min(most.max(self.room));
        if room <= LEAF {
            room = 0;
        }
        resize(ctx, self.room, room);
        for leaf in &mut self.leaves {
            if !leaf.written {
                continue;
            }
            match &mut leaf.value {
                Some(value) => {
                    if leaf.key == HEAD {
                        value.extend_from_slice(&room.to_be_bytes());
                    }
                    write_bytes(ctx, &leaf.key, value);
                }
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
    #[inline(never)]
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let mut held = self.held.borrow_mut();
        if let Some(leaf) = held.iter().find(|leaf| leaf.is(key)) {
            return leaf.value.clone();
        }
        let leaf = self.read(key);
        let value = leaf.value.clone();
        held.push(leaf);
        value
    }

    #[inline(never)]
    fn set(&mut self, key: &[u8], value: Option<Vec<u8>>) {
        let mut held = self.held.borrow_mut();
        let place = held.iter().position(|leaf| leaf.is(key));
        let place = place.unwrap_or_else(|| {
            held.push(self.read(key));
            held.len() - 1
        });
        let leaf = &mut held[place];
        leaf.value = value;
        leaf.written = true;
    }
}
