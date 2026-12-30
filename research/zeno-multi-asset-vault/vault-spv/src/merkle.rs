#[cfg(feature = "lean")]
use crate::hash::fold;
#[cfg(not(feature = "lean"))]
use crate::hash::sha256d_parts;
use crate::Error;

/// The deepest branch accepted. A 4 MWU block holds fewer than 2^15
/// transactions.
pub const MAX_BRANCH_DEPTH: usize = 20;

/// Folds a Merkle branch from a leaf at `index` up to the root. The branch
/// lists sibling hashes from the leaf level upwards, 32 bytes each. A node
/// without a right sibling is paired with itself, as Bitcoin's tree does.
pub(crate) fn branch_root(leaf: [u8; 32], index: u32, branch: &[u8]) -> Result<[u8; 32], Error> {
    let depth = branch.len() / 32;
    if !branch.len().is_multiple_of(32)
        || depth > MAX_BRANCH_DEPTH
        || u64::from(index) >> depth != 0
    {
        return Err(Error::Malformed);
    }
    #[cfg(feature = "lean")]
    let node = fold(&leaf, index, branch.as_chunks::<32>().0);
    // The frozen vault's module has to stay as it is.
    #[cfg(not(feature = "lean"))]
    let mut node = leaf;
    #[cfg(not(feature = "lean"))]
    for (level, sibling) in branch.as_chunks::<32>().0.iter().enumerate() {
        node = if index >> level & 1 == 1 {
            sha256d_parts(&[sibling, &node])
        } else {
            sha256d_parts(&[&node, sibling])
        };
    }
    Ok(node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn a_branch_is_no_deeper_than_the_verifier_takes() {
        assert_eq!(MAX_BRANCH_DEPTH, 20);
        let leaf = [5; 32];
        let branch = [[7; 32]; MAX_BRANCH_DEPTH + 1];
        let deepest = branch[1..].as_flattened();
        // The last leaf lies on the right at every level.
        let last = (1 << MAX_BRANCH_DEPTH) - 1;
        let root = branch[1..].iter().fold(leaf, |node, sibling| {
            Sha256::digest(Sha256::digest([*sibling, node].concat())).into()
        });
        assert_eq!(branch_root(leaf, last, deepest), Ok(root));
        for (index, branch) in [
            (last + 1, deepest),
            (0, branch.as_flattened()),
            (0, &deepest[1..]),
        ] {
            assert_eq!(branch_root(leaf, index, branch), Err(Error::Malformed));
        }
    }
}
