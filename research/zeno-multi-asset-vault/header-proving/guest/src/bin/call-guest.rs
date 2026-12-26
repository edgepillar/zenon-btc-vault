//! One call of a contract in a domain's proof. The program knows only the root of the domain's state, and the call
//! brings the contract's module and a proof of every value that it needs. The proof shows the root before the call, the
//! frame that the contract got, the root after the call and the gas that the interpreter counted.
#![no_main]
sp1_zkvm::entrypoint!(main);

use contract_call::{run, Call, Prices};
use sha3::{Digest, Sha3_256};
use sp1_zkvm::io;
use state_tree::Hash;

fn main() {
    let prices = Prices {
        page: io::read(),
        read: io::read(),
        read_word: io::read(),
        witness: io::read(),
    };
    let budget = io::read();
    let root: Hash = io::read_vec().try_into().expect("a root");
    let contract = io::read_vec().try_into().expect("a contract's ID");
    let (module, frame) = (io::read_vec(), io::read_vec());
    let (proofs, quota) = (io::read_vec(), io::read_vec());
    let call = Call {
        prices,
        contract,
        module: &module,
        frame: &frame,
        budget,
        proofs: &proofs,
        quota: (!quota.is_empty()).then_some(&quota),
    };
    let outcome = run(root, &call);
    io::commit_slice(&root);
    io::commit_slice(&Sha3_256::digest(&frame));
    io::commit_slice(&outcome.root);
    io::commit_slice(&outcome.gas.to_be_bytes());
}
