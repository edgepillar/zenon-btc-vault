use std::cmp::Ordering;
use std::ffi::OsString;
use std::path::Path;

use bitcoin::block::Header;
use bitcoin::{BlockHash, Network};

use super::{read_bounded, utf8, HeaderChain, Result};

fn load(headers: &Path) -> Result<HeaderChain> {
    let mut chain = HeaderChain::new(Network::Regtest);
    chain.extend(&read_bounded(headers, 256 * Header::SIZE)?)?;
    Ok(chain)
}

pub(super) fn anchored(headers: &Path, tip: BlockHash) -> Result<HeaderChain> {
    let chain = load(headers)?;
    if chain.headers.last().map(Header::block_hash) != Some(tip) {
        return Err("headers do not end at the selected Bitcoin tip".into());
    }
    Ok(chain)
}

pub(super) fn select(args: impl Iterator<Item = OsString>) -> Result<()> {
    let args: Vec<_> = args.take(5).collect();
    let [primary, primary_tip, observer, observer_tip] = args.as_slice() else {
        return Err("expected two Bitcoin regtest header views and their tips".into());
    };
    let primary = anchored(Path::new(primary), utf8(primary_tip)?.parse()?)?;
    let observer = anchored(Path::new(observer), utf8(observer_tip)?.parse()?)?;
    let winner = match primary.work.cmp(&observer.work) {
        Ordering::Greater => primary,
        Ordering::Less => observer,
        Ordering::Equal if primary.headers.last() == observer.headers.last() => primary,
        Ordering::Equal => return Err("different Bitcoin tips have equal accumulated work".into()),
    };
    let tip = winner.headers.last().ok_or("missing Bitcoin tip")?;
    println!("{} {}", tip.block_hash(), winner.work);
    Ok(())
}
