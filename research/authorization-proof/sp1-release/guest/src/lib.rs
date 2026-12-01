//! Verifier for the registered gnark BN254 Proof B profile.

use bn::{pairing_batch, AffineG1, AffineG2, Fq, Fq2, Fr, Gt, G1, G2};
use sha2::{Digest, Sha256};

pub const INSTANCE_BYTES: usize = 32;
pub const KEY_BYTES: usize = 560;
pub const PROOF_BYTES: usize = 196;
pub const INPUT_BYTES: usize = INSTANCE_BYTES + KEY_BYTES + PROOF_BYTES;
pub const PUBLIC_BYTES: usize = 64;

pub fn verify(input: &[u8]) -> Result<[u8; PUBLIC_BYTES], &'static str> {
    if input.len() != INPUT_BYTES {
        return Err("unexpected Proof B input length");
    }
    let (instance, rest) = input.split_at(INSTANCE_BYTES);
    let (key_bytes, proof_bytes) = rest.split_at(KEY_BYTES);
    let key = ReleaseKey::decode(key_bytes)?;
    let proof = ReleaseProof::decode(proof_bytes)?;
    let challenge = commitment_challenge(&proof.commitment);

    let limb = |bytes| Fr::from_slice(bytes).map_err(|_| "invalid instance limb");
    let k: [G1; 4] = key.k.map(Into::into);
    let linear = k[0]
        + k[1] * limb(&instance[..16])?
        + k[2] * limb(&instance[16..])?
        + k[3] * challenge
        + Into::<G1>::into(proof.commitment);
    if pairing_batch(&[
        (proof.a, proof.b),
        (proof.c, -key.delta),
        (linear, -key.gamma),
        (-key.alpha, key.beta),
    ]) != Gt::one()
    {
        return Err("Proof B Groth16 equation");
    }
    // A single commitment uses coefficient one. Check this independently of
    // the Groth16 product so the two equations cannot cancel each other.
    if pairing_batch(&[
        (proof.commitment.into(), key.sigma_neg),
        (proof.opening, key.generator),
    ]) != Gt::one()
    {
        return Err("Proof B Pedersen equation");
    }

    let mut public = [0; PUBLIC_BYTES];
    public[..INSTANCE_BYTES].copy_from_slice(instance);
    public[INSTANCE_BYTES..].copy_from_slice(&Sha256::digest(key_bytes));
    Ok(public)
}

struct ReleaseKey {
    alpha: G1,
    beta: G2,
    gamma: G2,
    delta: G2,
    k: [AffineG1; 4],
    generator: G2,
    sigma_neg: G2,
}

impl ReleaseKey {
    fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        // gnark v0.16.5 WriteTo. The words select four K entries, one
        // commitment with zero public transcript inputs, and one key.
        if bytes[288..292] != [0, 0, 0, 4]
            || bytes[420..432] != [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]
        {
            return Err("unexpected Proof B key profile");
        }
        // G1 Beta and Delta are serialized but unused by native Verify.
        // The public digest covers their original bytes as well.
        Ok(Self {
            alpha: g1(&bytes[..32])?.into(),
            beta: g2(&bytes[64..128])?,
            gamma: g2(&bytes[128..192])?,
            delta: g2(&bytes[224..288])?,
            k: [
                g1(&bytes[292..324])?,
                g1(&bytes[324..356])?,
                g1(&bytes[356..388])?,
                g1(&bytes[388..420])?,
            ],
            generator: g2(&bytes[432..496])?,
            sigma_neg: g2(&bytes[496..560])?,
        })
    }
}

struct ReleaseProof {
    a: G1,
    b: G2,
    c: G1,
    commitment: AffineG1,
    opening: G1,
}

impl ReleaseProof {
    fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes[128..132] != [0, 0, 0, 1] {
            return Err("unexpected Proof B commitment count");
        }
        Ok(Self {
            a: g1(&bytes[..32])?.into(),
            b: g2(&bytes[32..96])?,
            c: g1(&bytes[96..128])?.into(),
            commitment: g1(&bytes[132..164])?,
            opening: g1(&bytes[164..])?.into(),
        })
    }
}

fn canonical_fq(bytes: &[u8]) -> Result<Fq, &'static str> {
    Fq::from_slice(bytes).map_err(|_| "noncanonical BN254 coordinate")
}

fn compressed_x(bytes: &[u8]) -> Result<(Fq, bool), &'static str> {
    let mut raw: [u8; 32] = bytes.try_into().map_err(|_| "invalid BN254 coordinate size")?;
    let large_y = match raw[0] >> 6 {
        2 => false,
        3 => true,
        _ => return Err("expected a finite compressed BN254 point"),
    };
    raw[0] &= 0x3f;
    Ok((canonical_fq(&raw)?, large_y))
}

fn field_bytes(value: Fq) -> [u8; 32] {
    let mut bytes = [0; 32];
    value.to_big_endian(&mut bytes).expect("32-byte Fq");
    bytes
}

fn lexicographically_large(value: Fq) -> bool {
    field_bytes(value) > field_bytes(-value)
}

fn g1(bytes: &[u8]) -> Result<AffineG1, &'static str> {
    let (x, large_y) = compressed_x(bytes)?;
    let (_, mut y) = AffineG1::get_ys_from_x_unchecked(x).ok_or("invalid BN254 G1 point")?;
    if lexicographically_large(y) != large_y {
        y = -y;
    }
    AffineG1::new(x, y).map_err(|_| "invalid BN254 G1 point")
}

fn g2(bytes: &[u8]) -> Result<G2, &'static str> {
    let (imaginary, large_y) = compressed_x(&bytes[..32])?;
    let x = Fq2::new(canonical_fq(&bytes[32..])?, imaginary);
    let (_, mut y) = AffineG2::get_ys_from_x_unchecked(x).ok_or("invalid BN254 G2 point")?;
    let sign_component = if y.imaginary().is_zero() {
        y.real()
    } else {
        y.imaginary()
    };
    if lexicographically_large(sign_component) != large_y {
        y = -y;
    }
    // The checked constructor verifies both the curve and subgroup.
    AffineG2::new(x, y)
        .map(G2::from)
        .map_err(|_| "invalid BN254 G2 point or subgroup")
}

fn commitment_challenge(commitment: &AffineG1) -> Fr {
    // RFC 9380 expand_message_xmd for one 48-byte field element.
    // gnark hashes the uncompressed affine X || Y in big-endian order.
    const DST: &[u8] = b"bsb22-commitment\x10";
    let mut hasher = Sha256::new();
    hasher.update([0; 64]);
    hasher.update(field_bytes(commitment.x()));
    hasher.update(field_bytes(commitment.y()));
    hasher.update([0, 48, 0]);
    hasher.update(DST);
    let b0 = hasher.finalize_reset();
    hasher.update(b0);
    hasher.update([1]);
    hasher.update(DST);
    let b1 = hasher.finalize_reset();
    let mut mixed = [0; 32];
    for i in 0..mixed.len() {
        mixed[i] = b0[i] ^ b1[i];
    }
    hasher.update(mixed);
    hasher.update([2]);
    hasher.update(DST);
    let b2 = hasher.finalize();
    let mut uniform = [0; 64];
    uniform[16..48].copy_from_slice(&b1);
    uniform[48..].copy_from_slice(&b2[..16]);
    Fr::interpret(&uniform)
}
