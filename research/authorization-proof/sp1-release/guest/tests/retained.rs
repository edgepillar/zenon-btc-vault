use vault_release_sp1::{verify, INPUT_BYTES, INSTANCE_BYTES, KEY_BYTES};

#[test]
fn verifies_retained_proof_and_refuses_changes() {
    let Ok(input_path) = std::env::var("RELEASE_SP1_INPUT") else {
        return;
    };
    let packet = std::fs::read(input_path).unwrap();
    let pin = std::fs::read(std::env::var("RELEASE_SP1_PUBLIC").unwrap()).unwrap();
    let public = verify(&packet).unwrap();
    assert_eq!(public.as_slice(), pin);
    assert!(verify(&packet[..INPUT_BYTES - 1]).is_err());

    const PROOF: usize = INSTANCE_BYTES + KEY_BYTES;
    for (offset, mask, expected) in [
        (31, 1, "Proof B Groth16 equation"),
        (INSTANCE_BYTES + 431, 1, "unexpected Proof B key profile"),
        (PROOF, 0x40, "Proof B Groth16 equation"),
        (PROOF + 128 + 3, 1, "unexpected Proof B commitment count"),
        (PROOF + 132, 0x40, "Proof B Groth16 equation"),
        (PROOF + 164, 0x40, "Proof B Pedersen equation"),
    ] {
        let mut changed = packet.clone();
        changed[offset] ^= mask;
        assert_eq!(verify(&changed), Err(expected), "byte {offset}");
    }
}
