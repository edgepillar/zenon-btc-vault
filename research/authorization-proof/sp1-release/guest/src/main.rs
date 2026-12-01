#![no_main]
sp1_zkvm::entrypoint!(main);

pub fn main() {
    let input = sp1_zkvm::io::read_vec();
    let public = vault_release_sp1::verify(&input).expect("invalid registered Proof B");
    sp1_zkvm::io::commit_slice(&public);
}
