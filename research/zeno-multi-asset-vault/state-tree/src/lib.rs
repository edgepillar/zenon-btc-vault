//! The state tree `smt-v2` that Zeno's next phase specifies, to measure what a
//! domain's proof pays for the state that an input touches.
//!
//! One type serves both sides. A domain's executor holds the whole tree and
//! proves single keys. The proven program starts from a root alone, opens the
//! keys that the proofs show, applies the writes and gets the next root.
//!
//! The format is `artifacts/smt-v2-proof-format.md` in Zeno's documentation:
//! a branch stands only where two subtrees part, and its hash binds the bit
//! that they part on.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem;

use sha3::{Digest, Sha3_256};

pub type Hash = [u8; 32];

/// The root of a tree without leaves.
pub const EMPTY: Hash = [0; 32];

/// A proof that does not show what it claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invalid;

/// A write or a proof that needs a part of the tree which no proof opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unopened;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Leaf {
    path: Hash,
    len: u32,
    value: Hash,
}

impl Leaf {
    fn new(path: &Hash, value: &[u8]) -> Self {
        Self {
            path: *path,
            len: u32::try_from(value.len()).expect("a value of a store"),
            value: Sha3_256::digest(value).into(),
        }
    }

    fn hash(&self) -> Hash {
        let mut bytes = [0; 69];
        bytes[1..33].copy_from_slice(&self.path);
        bytes[33..37].copy_from_slice(&self.len.to_be_bytes());
        bytes[37..].copy_from_slice(&self.value);
        Sha3_256::digest(bytes).into()
    }
}

/// A subtree, with its hash where that is known already.
#[derive(Clone, Debug)]
enum Node {
    Empty,
    /// Only the hash is known, and not even whether it is a leaf's.
    Closed(Hash),
    Leaf(Leaf, Option<Hash>),
    Branch(Box<Branch>, Option<Hash>),
}

#[derive(Clone, Debug)]
struct Branch {
    /// The bit on which the two sides part.
    level: u8,
    sides: [Node; 2],
}

fn bit(path: &Hash, level: u8) -> usize {
    usize::from(path[usize::from(level / 8)] >> (7 - level % 8) & 1)
}

/// The first bit on which two paths differ.
fn parting(one: &Hash, other: &Hash) -> Option<u8> {
    let at = one.iter().zip(other).position(|(a, b)| a != b)?;
    Some(8 * at as u8 + (one[at] ^ other[at]).leading_zeros() as u8)
}

fn node_hash(level: u8, sides: [Hash; 2]) -> Hash {
    let mut bytes = [1; 66];
    bytes[1] = level;
    bytes[2..34].copy_from_slice(&sides[0]);
    bytes[34..].copy_from_slice(&sides[1]);
    Sha3_256::digest(bytes).into()
}

impl Node {
    fn hash(&mut self) -> Hash {
        match self {
            Self::Empty => EMPTY,
            Self::Closed(hash) | Self::Leaf(_, Some(hash)) | Self::Branch(_, Some(hash)) => *hash,
            Self::Leaf(leaf, hash) => *hash.insert(leaf.hash()),
            Self::Branch(branch, hash) => {
                let sides = branch.sides.each_mut().map(Self::hash);
                *hash.insert(node_hash(branch.level, sides))
            }
        }
    }

    /// Where the walk of `path` ends.
    fn end(&self, path: &Hash) -> &Self {
        let mut node = self;
        while let Self::Branch(branch, _) = node {
            node = &branch.sides[bit(path, branch.level)];
        }
        node
    }

    /// Puts a leaf below the branches that part above `level`, or in place of
    /// the leaf with its path if there is no such level.
    fn put(&mut self, new: Leaf, level: Option<u8>) {
        match self {
            Self::Branch(branch, hash) if level.is_none_or(|level| branch.level < level) => {
                *hash = None;
                branch.sides[bit(&new.path, branch.level)].put(new, level);
            }
            _ => {
                let old = mem::replace(self, Self::Empty);
                let side = level.map(|level| (level, bit(&new.path, level)));
                let new = Self::Leaf(new, None);
                *self = match side {
                    None => new,
                    Some((level, 0)) => Self::branch(level, [new, old], None),
                    Some((level, _)) => Self::branch(level, [old, new], None),
                };
            }
        }
    }

    fn branch(level: u8, sides: [Self; 2], hash: Option<Hash>) -> Self {
        Self::Branch(Box::new(Branch { level, sides }), hash)
    }

    /// Takes out the leaf with this path, which the walk ends at. What parted
    /// from it takes the branch's place, whatever it is.
    fn take(&mut self, path: &Hash) {
        let Self::Branch(branch, hash) = self else {
            *self = Self::Empty;
            return;
        };
        let side = bit(path, branch.level);
        if matches!(branch.sides[side], Self::Leaf(..)) {
            *self = mem::replace(&mut branch.sides[1 - side], Self::Empty);
        } else {
            *hash = None;
            branch.sides[side].take(path);
        }
    }
}

/// The parts of a proof: the levels that its walk passes, from the root down,
/// what parts there, and the other key's leaf that shows a key's absence.
struct Proof {
    kind: u8,
    levels: Vec<u8>,
    siblings: Vec<Hash>,
    other: Option<Leaf>,
}

impl Proof {
    fn decode(bytes: &[u8]) -> Option<Self> {
        let (&kind, rest) = bytes.split_first()?;
        let (bitmap, rest) = rest.split_first_chunk::<32>()?;
        let levels: Vec<u8> = (0..=u8::MAX).filter(|&at| bit(bitmap, at) == 1).collect();
        let (siblings, rest) = rest.split_at_checked(32 * levels.len())?;
        // The deepest comes first.
        let siblings: Vec<Hash> = siblings.as_chunks().0.iter().rev().copied().collect();
        let other = match (kind, rest.len()) {
            (0, 0) if levels.is_empty() => None,
            (1, 0) => None,
            (2, 68) => Some(Leaf {
                path: rest[..32].try_into().ok()?,
                len: u32::from_be_bytes(rest[32..36].try_into().ok()?),
                value: rest[36..].try_into().ok()?,
            }),
            _ => return None,
        };
        (!siblings.contains(&EMPTY)).then_some(Self {
            kind,
            levels,
            siblings,
            other,
        })
    }
}

/// A state tree, whole or as far as proofs have opened it.
#[derive(Clone, Debug)]
pub struct Tree(Node);

impl Default for Tree {
    fn default() -> Self {
        Self(Node::Empty)
    }
}

impl Tree {
    /// A tree of which only the root is known.
    pub fn closed(root: Hash) -> Self {
        Self(match root {
            EMPTY => Node::Empty,
            _ => Node::Closed(root),
        })
    }

    pub fn root(&mut self) -> Hash {
        self.0.hash()
    }

    /// Opens the walk of `path` if the proof shows that the tree has this value
    /// there, or none. A tree takes proofs only until its first write.
    pub fn open(&mut self, path: &Hash, value: Option<&[u8]>, proof: &[u8]) -> Result<(), Invalid> {
        let proof = Proof::decode(proof).ok_or(Invalid)?;
        let end = match (proof.kind, value) {
            (0, None) => None,
            (1, Some(value)) => Some(Leaf::new(path, value)),
            (2, None) => {
                let other = proof.other.ok_or(Invalid)?;
                // The other key's walk must be this one's.
                let shared = |at: &u8| bit(&other.path, *at) == bit(path, *at);
                if other.path == *path || !proof.levels.iter().all(shared) {
                    return Err(Invalid);
                }
                Some(other)
            }
            _ => return Err(Invalid),
        };
        let mut steps = proof.levels.iter().zip(&proof.siblings);
        let mut node = &mut self.0;
        // Down the part that is open already.
        while let Node::Branch(branch, _) = node {
            let side = bit(path, branch.level);
            let (level, sibling) = steps.next().ok_or(Invalid)?;
            if *level != branch.level || *sibling != branch.sides[1 - side].hash() {
                return Err(Invalid);
            }
            node = &mut branch.sides[side];
        }
        match (node, end) {
            (Node::Empty, None) => Ok(()),
            (Node::Leaf(leaf, _), Some(end)) if *leaf == end && steps.next().is_none() => Ok(()),
            (node @ Node::Closed(_), Some(end)) => {
                let mut opened = Node::Leaf(end, None);
                let mut hash = opened.hash();
                for (&level, &sibling) in steps.rev() {
                    let (mut sides, mut hashes) =
                        ([opened, Node::Closed(sibling)], [hash, sibling]);
                    if bit(path, level) == 1 {
                        sides.reverse();
                        hashes.reverse();
                    }
                    hash = node_hash(level, hashes);
                    opened = Node::branch(level, sides, Some(hash));
                }
                if hash != node.hash() {
                    return Err(Invalid);
                }
                *node = opened;
                Ok(())
            }
            _ => Err(Invalid),
        }
    }

    /// Applies an input's writes, `None` for a removal. Every key must be open.
    /// The root depends only on the leaves that result, so the removals come
    /// last, and all of them are found first: one may leave a part that no
    /// proof has opened where another key's walk ended.
    pub fn apply<'a>(
        &mut self,
        writes: impl IntoIterator<Item = (&'a Hash, Option<&'a [u8]>)>,
    ) -> Result<(), Unopened> {
        let mut absent = Vec::new();
        for (path, value) in writes {
            match value {
                Some(value) => self.put(Leaf::new(path, value))?,
                None => absent.push(path),
            }
        }
        let mut removals = Vec::new();
        for path in absent {
            if self.holds(path)? {
                removals.push(path);
            }
        }
        for path in removals {
            if self.holds(path) == Ok(true) {
                self.0.take(path);
            }
        }
        Ok(())
    }

    fn holds(&self, path: &Hash) -> Result<bool, Unopened> {
        match self.0.end(path) {
            Node::Leaf(leaf, _) => Ok(leaf.path == *path),
            Node::Empty => Ok(false),
            _ => Err(Unopened),
        }
    }

    fn put(&mut self, new: Leaf) -> Result<(), Unopened> {
        let level = match self.0.end(&new.path) {
            Node::Leaf(leaf, _) => parting(&leaf.path, &new.path),
            Node::Empty => None,
            _ => return Err(Unopened),
        };
        self.0.put(new, level);
        Ok(())
    }

    /// The proof of what the tree has at `path`.
    pub fn prove(&mut self, path: &Hash) -> Result<Vec<u8>, Unopened> {
        let mut bitmap = [0; 32];
        let mut siblings = Vec::new();
        let mut node = &mut self.0;
        while let Node::Branch(branch, _) = node {
            let (level, side) = (branch.level, bit(path, branch.level));
            bitmap[usize::from(level / 8)] |= 0x80 >> (level % 8);
            siblings.push(branch.sides[1 - side].hash());
            node = &mut branch.sides[side];
        }
        let (kind, other) = match node {
            Node::Empty => (0, None),
            Node::Leaf(leaf, _) if leaf.path == *path => (1, None),
            Node::Leaf(leaf, _) => (2, Some(leaf)),
            _ => return Err(Unopened),
        };
        let mut proof = [&[kind], &bitmap[..]].concat();
        proof.extend(siblings.iter().rev().flatten());
        if let Some(leaf) = other {
            proof.extend(leaf.path);
            proof.extend(leaf.len.to_be_bytes());
            proof.extend(leaf.value);
        }
        Ok(proof)
    }
}
