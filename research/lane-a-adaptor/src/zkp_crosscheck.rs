//! Test-only cross-check of the Lane A adaptor flow against libsecp256k1-zkp.
//!
//! `build.rs` compiles the pinned C source only for the `zkp-crosscheck`
//! feature. The CLI keeps `musig2` as its only signing backend.
//!
//! Both backends agree on key aggregation, the Taproot tweak, BIP327 nonce
//! generation, nonce aggregation, adaptation and secret extraction. They
//! differ in where the adaptor point `T` enters signing. `musig2` computes the
//! nonce coefficient `b` over `(R1, R2)` and signs for `R1 + b*R2 + T`.
//! libsecp256k1-zkp computes `b` over `(R1 + T, R2)` and signs for
//! `R1 + T + b*R2`. Partial and final signatures therefore differ.

use crate::{bytes, checked_presig, even_point, handle, write_witness, Request, Spend, P2A};
use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash;
use bitcoin::taproot::{TapNodeHash, TapTweakHash};
use bitcoin::transaction::Version;
use bitcoin::{absolute, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid};
use musig2::secp::{MaybePoint, MaybeScalar, Point, Scalar};
use musig2::{
    adaptor, AdaptorSignature, AggNonce, BinaryEncoding, KeyAggContext, LiftedSignature,
    PartialSignature, PubNonce, SecNonce,
};
use serde_json::json;
use std::collections::BTreeSet;
use std::os::raw::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicUsize, Ordering};

mod ffi {
    use std::os::raw::{c_char, c_int, c_uint, c_void};

    #[repr(C)]
    pub(super) struct Context {
        _opaque: [u8; 0],
    }

    macro_rules! opaque {
        ($($name:ident: $size:literal),* $(,)?) => {$(
            #[repr(C)]
            pub(super) struct $name(pub(super) [u8; $size]);

            impl $name {
                pub(super) fn new() -> Self {
                    Self([0; $size])
                }
            }
        )*};
    }

    opaque!(
        PublicKey: 64,
        XOnlyPublicKey: 64,
        Keypair: 96,
        KeyAggCache: 197,
        SecNonce: 132,
        PubNonce: 132,
        AggNonce: 132,
        Session: 133,
        PartialSig: 36,
    );

    pub(super) const CONTEXT_NONE: c_uint = 1;
    pub(super) const EC_COMPRESSED: c_uint = (1 << 1) | (1 << 8);

    pub(super) type Callback = extern "C" fn(*const c_char, *mut c_void);

    extern "C" {
        pub(super) fn secp256k1_context_create(flags: c_uint) -> *mut Context;
        pub(super) fn secp256k1_context_destroy(ctx: *mut Context);
        pub(super) fn secp256k1_context_randomize(ctx: *mut Context, seed32: *const u8) -> c_int;
        pub(super) fn secp256k1_context_set_illegal_callback(
            ctx: *mut Context,
            fun: Option<Callback>,
            data: *const c_void,
        );
        pub(super) fn secp256k1_ec_pubkey_parse(
            ctx: *const Context,
            pubkey: *mut PublicKey,
            input: *const u8,
            inputlen: usize,
        ) -> c_int;
        pub(super) fn secp256k1_ec_pubkey_serialize(
            ctx: *const Context,
            output: *mut u8,
            outputlen: *mut usize,
            pubkey: *const PublicKey,
            flags: c_uint,
        ) -> c_int;
        pub(super) fn secp256k1_ec_pubkey_create(
            ctx: *const Context,
            pubkey: *mut PublicKey,
            seckey: *const u8,
        ) -> c_int;
        pub(super) fn secp256k1_ec_pubkey_sort(
            ctx: *const Context,
            pubkeys: *mut *const PublicKey,
            n_pubkeys: usize,
        ) -> c_int;
        pub(super) fn secp256k1_keypair_create(
            ctx: *const Context,
            keypair: *mut Keypair,
            seckey: *const u8,
        ) -> c_int;
        pub(super) fn secp256k1_xonly_pubkey_parse(
            ctx: *const Context,
            pubkey: *mut XOnlyPublicKey,
            input32: *const u8,
        ) -> c_int;
        pub(super) fn secp256k1_xonly_pubkey_serialize(
            ctx: *const Context,
            output32: *mut u8,
            pubkey: *const XOnlyPublicKey,
        ) -> c_int;
        pub(super) fn secp256k1_schnorrsig_verify(
            ctx: *const Context,
            sig64: *const u8,
            msg: *const u8,
            msglen: usize,
            pubkey: *const XOnlyPublicKey,
        ) -> c_int;
        pub(super) fn secp256k1_musig_pubkey_agg(
            ctx: *const Context,
            agg_pk: *mut XOnlyPublicKey,
            keyagg_cache: *mut KeyAggCache,
            pubkeys: *const *const PublicKey,
            n_pubkeys: usize,
        ) -> c_int;
        pub(super) fn secp256k1_musig_pubkey_xonly_tweak_add(
            ctx: *const Context,
            output_pubkey: *mut PublicKey,
            keyagg_cache: *mut KeyAggCache,
            tweak32: *const u8,
        ) -> c_int;
        pub(super) fn secp256k1_musig_nonce_gen(
            ctx: *const Context,
            secnonce: *mut SecNonce,
            pubnonce: *mut PubNonce,
            session_secrand32: *mut u8,
            seckey: *const u8,
            pubkey: *const PublicKey,
            msg32: *const u8,
            keyagg_cache: *const KeyAggCache,
            extra_input32: *const u8,
        ) -> c_int;
        pub(super) fn secp256k1_musig_pubnonce_serialize(
            ctx: *const Context,
            out66: *mut u8,
            nonce: *const PubNonce,
        ) -> c_int;
        pub(super) fn secp256k1_musig_nonce_agg(
            ctx: *const Context,
            aggnonce: *mut AggNonce,
            pubnonces: *const *const PubNonce,
            n_pubnonces: usize,
        ) -> c_int;
        pub(super) fn secp256k1_musig_aggnonce_serialize(
            ctx: *const Context,
            out66: *mut u8,
            nonce: *const AggNonce,
        ) -> c_int;
        pub(super) fn secp256k1_musig_nonce_process(
            ctx: *const Context,
            session: *mut Session,
            aggnonce: *const AggNonce,
            msg32: *const u8,
            keyagg_cache: *const KeyAggCache,
            adaptor: *const PublicKey,
        ) -> c_int;
        pub(super) fn secp256k1_musig_partial_sign(
            ctx: *const Context,
            partial_sig: *mut PartialSig,
            secnonce: *mut SecNonce,
            keypair: *const Keypair,
            keyagg_cache: *const KeyAggCache,
            session: *const Session,
        ) -> c_int;
        pub(super) fn secp256k1_musig_partial_sig_serialize(
            ctx: *const Context,
            out32: *mut u8,
            sig: *const PartialSig,
        ) -> c_int;
        pub(super) fn secp256k1_musig_partial_sig_verify(
            ctx: *const Context,
            partial_sig: *const PartialSig,
            pubnonce: *const PubNonce,
            pubkey: *const PublicKey,
            keyagg_cache: *const KeyAggCache,
            session: *const Session,
        ) -> c_int;
        pub(super) fn secp256k1_musig_partial_sig_agg(
            ctx: *const Context,
            sig64: *mut u8,
            session: *const Session,
            partial_sigs: *const *const PartialSig,
            n_sigs: usize,
        ) -> c_int;
        pub(super) fn secp256k1_musig_nonce_parity(
            ctx: *const Context,
            nonce_parity: *mut c_int,
            session: *const Session,
        ) -> c_int;
        pub(super) fn secp256k1_musig_adapt(
            ctx: *const Context,
            sig64: *mut u8,
            pre_sig64: *const u8,
            sec_adaptor32: *const u8,
            nonce_parity: c_int,
        ) -> c_int;
        pub(super) fn secp256k1_musig_extract_adaptor(
            ctx: *const Context,
            sec_adaptor32: *mut u8,
            sig64: *const u8,
            pre_sig64: *const u8,
            nonce_parity: c_int,
        ) -> c_int;
    }
}

/// Fixed inputs. Index 0 is the depositor and index 1 the counterparty.
struct Vector {
    seckeys: [&'static str; 2],
    adaptor_secret: &'static str,
    merkle_root: &'static str,
    nonce_seeds: [&'static str; 2],
    /// Final signature of the CLI's `musig2` construction.
    cli_sig: &'static str,
    /// Final signature of the libsecp256k1-zkp construction.
    zkp_sig: &'static str,
}

/// Each construction meets every parity of the output key and final nonce.
const VECTORS: [Vector; 4] = [
    Vector {
        seckeys: [
            "075f519b4962b297451ed51a5f1f7c20550c00c2837924a11e8364b14229ae46",
            "867bd6c61496e6498141c6d898e6ad85fb157c90c659356ffd43f53c1236a000",
        ],
        adaptor_secret: "c61bde325ea46f7d1d36611b786fd2ce5fcd8cf895b52a963b773feec5196676",
        merkle_root: "257a1f6f55e56eb4ef74cb16b21ebc00e6704620e29a3ea65249de680ea809f5",
        nonce_seeds: [
            "92e6c40cb8127712cae03345ecfdf93dc541e585bd6a982a68b18736eb14deb1",
            "a9b3cc2b754b99d70ddd8595a2ae3439be0123715e3a6066b8255ff04c9a2864",
        ],
        cli_sig: "503b6056f7e20f891519499afdfe70e45bf6f9175951ff0dfca288abcd9f5eba\
                  4c8e5ebcd1e2f952768b174df04f29c8cd1ce12dd5f8f58b15d1be72a640db91",
        zkp_sig: "08237ec3689780c566f90c4df1e5588b1ba30eb8368d8823e61b2fa7a8dfc68a\
                  296e86e602d6e293140139d521637d5d775cb6683b8a85e89b951046ca17d00d",
    },
    Vector {
        seckeys: [
            "857ce0be273bc44b5ddbc110f4b3389d9f9bb51731a0194973cf66f3bf7c6d3b",
            "630c4aca8af519208f74ebafab415945985ec3fd2d31360759dc48d6f5f5f923",
        ],
        adaptor_secret: "5da87afff371094b22f9b1e5214457eca9ed4bf6a84c85496ab3b6c8b5d5b809",
        merkle_root: "d55e60c5fde77eb64a3a5a922401cd3c0d46bf4bf49e2ef7429d535466f4a045",
        nonce_seeds: [
            "0f8444390363da23b05847a003f83b7cd35a208fa869620bddc41676260a511a",
            "1bb7ae8ead154d3cd7373ab9a98c0a41b1f9bf4ef6930e1e2d80da370ad741b7",
        ],
        cli_sig: "6b5053c8ab033945471e2b9b812ee427e52ac59de5b10acbd17c12bab89cdcb8\
                  d5537f182a9b87886c9b66ebe9db472265fd8a9278b665127807ab7e8b024b67",
        zkp_sig: "5022f3436110872c76220981efe06e5d0e9ea1b5fabbfbb41b41000f37af2152\
                  d5865a7fb31c6899e10a11e385a92c7deadf1eb5c1899dc394af0e9302c563a3",
    },
    Vector {
        seckeys: [
            "1648676d3269364aecf2f3223d9d85e1af66e85128a71f69e82a6c1ed9206901",
            "9ee683eb016a5fb316470137c13deb986561facee20ba797764bf6a896044e8d",
        ],
        adaptor_secret: "e68c74397d0c631be6f77c01cbeb4063f9e92cd17353e8008ff514777f59f3d4",
        merkle_root: "734f1b38721d28b8b0e2843bd9c8beb2c4fe16e928e67aeeb676adba2185f4dd",
        nonce_seeds: [
            "cd1a411e2d7d9348ea5bb3bc5e3243dc8e9c27789f8ea4aeda75f505bf6f864e",
            "9b72654ea7cb7e54dfafad507a92e79255b72dab2adae46253ba012aa81e9256",
        ],
        cli_sig: "8c8c0aedbfcf5568decf258d5efe4d87c8bed19644aa1e87c47c55d47e8bd485\
                  651f0b58874efd29342bb182d0614c8fabebfe23c8adad50e044e33548df1663",
        zkp_sig: "f7cf130ab0006fd99ce54113fa29d755964698d651a7d569429f0d2fc6f520d1\
                  3a638b38085962ea276ec9f3c795ca835501eaa51b67c7c136bd59da5b5a2383",
    },
    Vector {
        seckeys: [
            "0fc800ad22dfceae1025423ef0bda1f7050de96962fb5757fc0c950ca28eeebe",
            "9a0f74051866603b5558a8ca51cf9b420abbdc4b0c1643531cb94b970e509224",
        ],
        adaptor_secret: "269a8944284af5d483a3e6735f88ceb2972dd2e14655d3ebd00d1f3682045feb",
        merkle_root: "549134d3de623c079bf35c5c3b0f818f1557480814bf13a13001347408187afe",
        nonce_seeds: [
            "8b2c309a2cf711853e80e8f2f46e26815d252a939bd72cf2338a936ffc24213a",
            "0a88a2d67df54d111da23b4537071b0a53572cb9e3581bb2693a0497f09410f8",
        ],
        cli_sig: "c7c9c8668639079c4ea8b8e7f14e720e993a53a0be0199b96acea495171f3817\
                  84a9054451182b78307ae69dc8005bf938591ee614ccb3dc21f2091f49e7e05b",
        zkp_sig: "f2552783b3764e63fbfd935ae24a651145aa03efc09ba438feb72bb72630ff24\
                  ee5e532afd9634ada6cbfd0debdc8b93e160690ae6765155aec7616f39559780",
    },
];

/// Its point has an even Y coordinate, like every point `new_secret` selects.
const WRONG_ADAPTOR_SECRET: &str =
    "60476b6a22b15a778ffaf0f6c124bbd9bdad5d9a0363afc64c63c1969cc53f5e";
const VAULT_SATS: u64 = 1_250_000;
const FUNDING_TXID: [u8; 32] = [0x42; 32];
/// BIP341 provably unspendable point, used as the registered recipient key.
const RECIPIENT_KEY: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

struct Fixture {
    seckeys: [[u8; 32]; 2],
    secret: [u8; 32],
    point: Point,
    merkle_root: [u8; 32],
    nonce_seeds: [[u8; 32]; 2],
    context: KeyAggContext,
    output_key: Point,
    unsigned_tx: String,
    vault_script: String,
    tx: Transaction,
    sighash: [u8; 32],
}

impl Fixture {
    fn from_vector(vector: &Vector) -> Self {
        Self::new(
            vector.seckeys.map(|key| bytes(key).unwrap()),
            bytes(vector.adaptor_secret).unwrap(),
            bytes(vector.merkle_root).unwrap(),
            vector.nonce_seeds.map(|seed| bytes(seed).unwrap()),
        )
    }

    fn new(
        seckeys: [[u8; 32]; 2],
        secret: [u8; 32],
        merkle_root: [u8; 32],
        nonce_seeds: [[u8; 32]; 2],
    ) -> Self {
        let point = Scalar::from_slice(&secret).unwrap().base_point_mul();
        // Key aggregation as in `Party::begin`.
        let mut keys = seckeys.map(|key| Scalar::from_slice(&key).unwrap().base_point_mul());
        keys.sort_unstable_by_key(|key| key.serialize());
        let context = KeyAggContext::new(keys)
            .unwrap()
            .with_taproot_tweak(&merkle_root)
            .unwrap();
        let output_key: Point = context.aggregated_pubkey();
        let recipient = format!("5120{RECIPIENT_KEY}");
        let unsigned = Transaction {
            version: Version(3),
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array(FUNDING_TXID),
                    vout: 0,
                },
                sequence: Sequence(0xfffffffd),
                ..TxIn::default()
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(VAULT_SATS),
                    script_pubkey: ScriptBuf::from_bytes(hex::decode(recipient).unwrap()),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::from_bytes(P2A.to_vec()),
                },
            ],
        };
        let unsigned_tx = hex::encode(serialize(&unsigned));
        let vault_script = format!("5120{}", hex::encode(output_key.serialize_xonly()));
        let spend = Spend {
            unsigned_tx: unsigned_tx.clone(),
            vault_script: vault_script.clone(),
            vault_sats: VAULT_SATS,
        }
        .check()
        .unwrap();
        assert!(spend.output_key == even_point(output_key.serialize_xonly()).unwrap());
        Self {
            seckeys,
            secret,
            point,
            merkle_root,
            nonce_seeds,
            context,
            output_key,
            unsigned_tx,
            vault_script,
            tx: spend.tx,
            sighash: spend.sighash,
        }
    }

    fn spend(&self) -> Spend {
        Spend {
            unsigned_tx: self.unsigned_tx.clone(),
            vault_script: self.vault_script.clone(),
            vault_sats: VAULT_SATS,
        }
    }

    /// The CLI's own nonce input is the 33-byte adaptor point. The zkp API
    /// accepts 32 bytes, so both backends use its x-only form here.
    fn extra_input(&self) -> [u8; 32] {
        self.point.serialize_xonly()
    }
}

/// One construction's outputs, in the CLI's encodings.
#[derive(Debug, PartialEq)]
struct Transcript {
    output_key: [u8; 32],
    pubnonces: [[u8; 66]; 2],
    aggnonce: [u8; 66],
    partials: [[u8; 32]; 2],
    /// `x(R + T) || s`, the witness of the CLI's `invalid_tx`.
    pre_sig: [u8; 64],
    odd_nonce: bool,
    final_sig: [u8; 64],
    secret: [u8; 32],
}

fn signing_keys(fixture: &Fixture) -> [Scalar; 2] {
    fixture.seckeys.map(|key| Scalar::from_slice(&key).unwrap())
}

/// BIP327 nonces, as `Party::begin` derives them but with the 32-byte input.
fn secnonces(fixture: &Fixture) -> [SecNonce; 2] {
    let keys = signing_keys(fixture);
    std::array::from_fn(|i| {
        SecNonce::generate(
            fixture.nonce_seeds[i],
            keys[i],
            fixture.output_key,
            fixture.sighash,
            fixture.extra_input(),
        )
    })
}

/// The CLI's construction with `musig2`, step by step as in `Party`.
fn current_backend(fixture: &Fixture) -> (Transcript, AdaptorSignature) {
    let keys = signing_keys(fixture);
    let secnonces = secnonces(fixture);
    let pubnonces: [PubNonce; 2] = std::array::from_fn(|i| secnonces[i].public_nonce());
    let aggregate = AggNonce::sum(&pubnonces);
    let mut partials = [MaybeScalar::Zero; 2];
    for (i, secnonce) in secnonces.into_iter().enumerate() {
        partials[i] = adaptor::sign_partial(
            &fixture.context,
            keys[i],
            secnonce,
            &aggregate,
            fixture.point,
            fixture.sighash,
        )
        .unwrap();
    }
    for i in 0..2 {
        adaptor::verify_partial(
            &fixture.context,
            partials[i],
            &aggregate,
            fixture.point,
            keys[i].base_point_mul(),
            &pubnonces[i],
            fixture.sighash,
        )
        .unwrap();
    }
    let presig: AdaptorSignature = adaptor::aggregate_partial_signatures(
        &fixture.context,
        &aggregate,
        fixture.point,
        partials,
        fixture.sighash,
    )
    .unwrap();
    let presig = checked_presig(&fixture.spend().check().unwrap(), fixture.point, presig).unwrap();
    // As in `Party::combine`.
    let (nonce, partial): (MaybePoint, [u8; 32]) = presig.unzip();
    let adjusted = (nonce + fixture.point).not_inf().unwrap();
    let mut pre_sig = [0; 64];
    pre_sig[..32].copy_from_slice(&adjusted.serialize_xonly());
    pre_sig[32..].copy_from_slice(&partial);
    // As in `Party::adapt` and the `extract` request.
    let sig: LiftedSignature = presig
        .adapt(Scalar::from_slice(&fixture.secret).unwrap())
        .unwrap();
    musig2::verify_single(fixture.output_key, sig, fixture.sighash).unwrap();
    let revealed: MaybeScalar = presig.reveal_secret(&sig).unwrap();
    let transcript = Transcript {
        output_key: fixture.output_key.serialize_xonly(),
        pubnonces: pubnonces.each_ref().map(|nonce| nonce.to_bytes()),
        aggnonce: aggregate.to_bytes(),
        partials: partials.map(|partial: PartialSignature| partial.serialize()),
        pre_sig,
        odd_nonce: adjusted.serialize()[0] == 0x03,
        final_sig: sig.to_bytes(),
        secret: revealed.serialize(),
    };
    (transcript, presig)
}

/// Converts a zkp pre-signature to the CLI's 65-byte `presig`, whose nonce
/// excludes the adaptor point.
fn cli_presig(pre_sig: &[u8; 64], odd_nonce: bool, point: Point) -> AdaptorSignature {
    let adjusted = Point::lift_x(pre_sig[..32].try_into().unwrap()).unwrap();
    let adjusted = if odd_nonce { -adjusted } else { adjusted };
    let nonce: MaybePoint = adjusted - point;
    AdaptorSignature::new(nonce, MaybeScalar::from_slice(&pre_sig[32..]).unwrap())
}

extern "C" fn count_misuse(_message: *const c_char, data: *mut c_void) {
    // SAFETY: `data` is the counter owned by the `Zkp` that set this callback.
    let counter = unsafe { &*(data as *const AtomicUsize) };
    counter.fetch_add(1, Ordering::SeqCst);
}

/// A context with a counting illegal-argument callback instead of `abort`.
struct Zkp {
    ctx: *mut ffi::Context,
    misuse: Box<AtomicUsize>,
}

/// zkp state kept after a signing run for the negative checks.
struct ZkpSigning {
    pubkeys: [ffi::PublicKey; 2],
    cache: ffi::KeyAggCache,
    pubnonces: [ffi::PubNonce; 2],
    aggnonce: ffi::AggNonce,
    partials: [ffi::PartialSig; 2],
    transcript: Transcript,
}

impl Drop for Zkp {
    fn drop(&mut self) {
        // SAFETY: `ctx` came from `secp256k1_context_create` and is destroyed once.
        unsafe { ffi::secp256k1_context_destroy(self.ctx) }
    }
}

impl Zkp {
    fn new() -> Self {
        let misuse = Box::new(AtomicUsize::new(0));
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        // SAFETY: the callback data outlives the context, which `Drop` destroys first.
        unsafe {
            let ctx = ffi::secp256k1_context_create(ffi::CONTEXT_NONE);
            assert!(!ctx.is_null());
            let data: *const AtomicUsize = &*misuse;
            ffi::secp256k1_context_set_illegal_callback(ctx, Some(count_misuse), data.cast());
            assert_eq!(ffi::secp256k1_context_randomize(ctx, seed.as_ptr()), 1);
            Self { ctx, misuse }
        }
    }

    fn misuse(&self) -> usize {
        self.misuse.load(Ordering::SeqCst)
    }

    fn pubkey(&self, seckey: &[u8; 32]) -> ffi::PublicKey {
        let mut pubkey = ffi::PublicKey::new();
        // SAFETY: valid context and buffers of the declared sizes.
        let ok = unsafe { ffi::secp256k1_ec_pubkey_create(self.ctx, &mut pubkey, seckey.as_ptr()) };
        assert_eq!(ok, 1);
        pubkey
    }

    fn parse(&self, compressed: &[u8; 33]) -> ffi::PublicKey {
        let mut pubkey = ffi::PublicKey::new();
        // SAFETY: valid context and buffers of the declared sizes.
        let ok = unsafe {
            ffi::secp256k1_ec_pubkey_parse(self.ctx, &mut pubkey, compressed.as_ptr(), 33)
        };
        assert_eq!(ok, 1);
        pubkey
    }

    fn compressed(&self, pubkey: &ffi::PublicKey) -> [u8; 33] {
        let mut out = [0; 33];
        let mut len = out.len();
        // SAFETY: valid context and buffers of the declared sizes.
        let ok = unsafe {
            ffi::secp256k1_ec_pubkey_serialize(
                self.ctx,
                out.as_mut_ptr(),
                &mut len,
                pubkey,
                ffi::EC_COMPRESSED,
            )
        };
        assert_eq!((ok, len), (1, 33));
        out
    }

    fn keypair(&self, seckey: &[u8; 32]) -> ffi::Keypair {
        let mut keypair = ffi::Keypair::new();
        // SAFETY: valid context and buffers of the declared sizes.
        let ok = unsafe { ffi::secp256k1_keypair_create(self.ctx, &mut keypair, seckey.as_ptr()) };
        assert_eq!(ok, 1);
        keypair
    }

    fn session(
        &self,
        aggnonce: &ffi::AggNonce,
        msg: &[u8; 32],
        cache: &ffi::KeyAggCache,
        adaptor: &ffi::PublicKey,
    ) -> ffi::Session {
        let mut session = ffi::Session::new();
        // SAFETY: valid context and buffers of the declared sizes.
        let ok = unsafe {
            ffi::secp256k1_musig_nonce_process(
                self.ctx,
                &mut session,
                aggnonce,
                msg.as_ptr(),
                cache,
                adaptor,
            )
        };
        assert_eq!(ok, 1);
        session
    }

    fn partial_verifies(
        &self,
        partial: &ffi::PartialSig,
        pubnonce: &ffi::PubNonce,
        pubkey: &ffi::PublicKey,
        cache: &ffi::KeyAggCache,
        session: &ffi::Session,
    ) -> bool {
        // SAFETY: valid context and buffers of the declared sizes.
        let ok = unsafe {
            ffi::secp256k1_musig_partial_sig_verify(
                self.ctx, partial, pubnonce, pubkey, cache, session,
            )
        };
        ok == 1
    }

    fn adapt(&self, pre_sig: &[u8; 64], secret: &[u8; 32], parity: c_int) -> [u8; 64] {
        let mut sig = [0; 64];
        // SAFETY: valid context and buffers of the declared sizes.
        let ok = unsafe {
            ffi::secp256k1_musig_adapt(
                self.ctx,
                sig.as_mut_ptr(),
                pre_sig.as_ptr(),
                secret.as_ptr(),
                parity,
            )
        };
        assert_eq!(ok, 1);
        sig
    }

    /// `secp256k1_musig_extract_adaptor` does not check the adaptor point, so
    /// the caller must, as the CLI's `extract` request does.
    fn extract(
        &self,
        sig: &[u8; 64],
        pre_sig: &[u8; 64],
        parity: c_int,
        point: &ffi::PublicKey,
    ) -> Option<[u8; 32]> {
        let mut secret = [0; 32];
        let mut revealed = ffi::PublicKey::new();
        // SAFETY: valid context and buffers of the declared sizes.
        let ok = unsafe {
            ffi::secp256k1_musig_extract_adaptor(
                self.ctx,
                secret.as_mut_ptr(),
                sig.as_ptr(),
                pre_sig.as_ptr(),
                parity,
            )
        };
        assert_eq!(ok, 1);
        // SAFETY: valid context and buffers of the declared sizes.
        let valid =
            unsafe { ffi::secp256k1_ec_pubkey_create(self.ctx, &mut revealed, secret.as_ptr()) };
        (valid == 1 && self.compressed(&revealed) == self.compressed(point)).then_some(secret)
    }

    fn schnorr_verifies(&self, sig: &[u8; 64], msg: &[u8; 32], key: &[u8; 32]) -> bool {
        let mut xonly = ffi::XOnlyPublicKey::new();
        // SAFETY: valid context and buffers of the declared sizes.
        unsafe {
            assert_eq!(
                ffi::secp256k1_xonly_pubkey_parse(self.ctx, &mut xonly, key.as_ptr()),
                1
            );
            ffi::secp256k1_schnorrsig_verify(self.ctx, sig.as_ptr(), msg.as_ptr(), 32, &xonly) == 1
        }
    }

    fn sign(&self, fixture: &Fixture) -> ZkpSigning {
        let ctx = self.ctx;
        let pubkeys = fixture.seckeys.map(|key| self.pubkey(&key));
        let mut sorted: [*const ffi::PublicKey; 2] = [&pubkeys[0], &pubkeys[1]];
        let mut internal = ffi::XOnlyPublicKey::new();
        let mut internal_x = [0; 32];
        let mut cache = ffi::KeyAggCache::new();
        let mut output = ffi::PublicKey::new();
        // SAFETY: valid context and buffers of the declared sizes.
        unsafe {
            assert_eq!(
                ffi::secp256k1_ec_pubkey_sort(ctx, sorted.as_mut_ptr(), 2),
                1
            );
            let ok =
                ffi::secp256k1_musig_pubkey_agg(ctx, &mut internal, &mut cache, sorted.as_ptr(), 2);
            assert_eq!(ok, 1);
            let ok = ffi::secp256k1_xonly_pubkey_serialize(ctx, internal_x.as_mut_ptr(), &internal);
            assert_eq!(ok, 1);
        }
        let tweak = TapTweakHash::from_key_and_tweak(
            bitcoin::secp256k1::XOnlyPublicKey::from_slice(&internal_x).unwrap(),
            Some(TapNodeHash::from_byte_array(fixture.merkle_root)),
        )
        .to_byte_array();
        // SAFETY: valid context and buffers of the declared sizes.
        let ok = unsafe {
            ffi::secp256k1_musig_pubkey_xonly_tweak_add(
                ctx,
                &mut output,
                &mut cache,
                tweak.as_ptr(),
            )
        };
        assert_eq!(ok, 1);
        let output_key: [u8; 32] = self.compressed(&output)[1..].try_into().unwrap();

        let extra_input = fixture.extra_input();
        let mut secnonces = [ffi::SecNonce::new(), ffi::SecNonce::new()];
        let mut pubnonces = [ffi::PubNonce::new(), ffi::PubNonce::new()];
        let mut pubnonce_bytes = [[0; 66]; 2];
        for i in 0..2 {
            let mut secrand = fixture.nonce_seeds[i];
            // SAFETY: valid context and buffers of the declared sizes.
            unsafe {
                let ok = ffi::secp256k1_musig_nonce_gen(
                    ctx,
                    &mut secnonces[i],
                    &mut pubnonces[i],
                    secrand.as_mut_ptr(),
                    fixture.seckeys[i].as_ptr(),
                    &pubkeys[i],
                    fixture.sighash.as_ptr(),
                    &cache,
                    extra_input.as_ptr(),
                );
                assert_eq!(ok, 1);
                let ok = ffi::secp256k1_musig_pubnonce_serialize(
                    ctx,
                    pubnonce_bytes[i].as_mut_ptr(),
                    &pubnonces[i],
                );
                assert_eq!(ok, 1);
            }
            // The library clears the session randomness after use.
            assert_eq!(secrand, [0; 32]);
        }
        let mut aggnonce = ffi::AggNonce::new();
        let mut aggnonce_bytes = [0; 66];
        let nonce_ptrs: [*const ffi::PubNonce; 2] = [&pubnonces[0], &pubnonces[1]];
        // SAFETY: valid context and buffers of the declared sizes.
        unsafe {
            assert_eq!(
                ffi::secp256k1_musig_nonce_agg(ctx, &mut aggnonce, nonce_ptrs.as_ptr(), 2),
                1
            );
            let ok = ffi::secp256k1_musig_aggnonce_serialize(
                ctx,
                aggnonce_bytes.as_mut_ptr(),
                &aggnonce,
            );
            assert_eq!(ok, 1);
        }

        let adaptor = self.parse(&fixture.point.serialize());
        let session = self.session(&aggnonce, &fixture.sighash, &cache, &adaptor);
        let mut partials = [ffi::PartialSig::new(), ffi::PartialSig::new()];
        let mut partial_bytes = [[0; 32]; 2];
        for i in 0..2 {
            let keypair = self.keypair(&fixture.seckeys[i]);
            let misuse = self.misuse();
            let mut repeated = ffi::PartialSig::new();
            // SAFETY: valid context and buffers of the declared sizes.
            unsafe {
                let ok = ffi::secp256k1_musig_partial_sign(
                    ctx,
                    &mut partials[i],
                    &mut secnonces[i],
                    &keypair,
                    &cache,
                    &session,
                );
                assert_eq!(ok, 1);
                // Signing clears the secret nonce, so a second use is refused.
                let ok = ffi::secp256k1_musig_partial_sign(
                    ctx,
                    &mut repeated,
                    &mut secnonces[i],
                    &keypair,
                    &cache,
                    &session,
                );
                assert_eq!(ok, 0);
                let ok = ffi::secp256k1_musig_partial_sig_serialize(
                    ctx,
                    partial_bytes[i].as_mut_ptr(),
                    &partials[i],
                );
                assert_eq!(ok, 1);
            }
            assert_eq!(self.misuse(), misuse + 1);
            assert!(self.partial_verifies(
                &partials[i],
                &pubnonces[i],
                &pubkeys[i],
                &cache,
                &session
            ));
        }

        let mut pre_sig = [0; 64];
        let mut parity: c_int = -1;
        let partial_ptrs: [*const ffi::PartialSig; 2] = [&partials[0], &partials[1]];
        // SAFETY: valid context and buffers of the declared sizes.
        unsafe {
            let ok = ffi::secp256k1_musig_partial_sig_agg(
                ctx,
                pre_sig.as_mut_ptr(),
                &session,
                partial_ptrs.as_ptr(),
                2,
            );
            assert_eq!(ok, 1);
            assert_eq!(
                ffi::secp256k1_musig_nonce_parity(ctx, &mut parity, &session),
                1
            );
        }
        let final_sig = self.adapt(&pre_sig, &fixture.secret, parity);
        assert!(self.schnorr_verifies(&final_sig, &fixture.sighash, &output_key));
        let secret = self
            .extract(&final_sig, &pre_sig, parity, &adaptor)
            .unwrap();
        ZkpSigning {
            pubkeys,
            cache,
            pubnonces,
            aggnonce,
            partials,
            transcript: Transcript {
                output_key,
                pubnonces: pubnonce_bytes,
                aggnonce: aggnonce_bytes,
                partials: partial_bytes,
                pre_sig,
                odd_nonce: parity == 1,
                final_sig,
                secret,
            },
        }
    }
}

#[test]
fn zkp_matches_key_aggregation_and_nonces() {
    let zkp = Zkp::new();
    let mut cli_parities = BTreeSet::new();
    let mut zkp_parities = BTreeSet::new();
    for vector in &VECTORS {
        let fixture = Fixture::from_vector(vector);
        let (current, _) = current_backend(&fixture);
        let zkp_result = zkp.sign(&fixture).transcript;
        assert_eq!(zkp_result.output_key, current.output_key);
        assert_eq!(zkp_result.pubnonces, current.pubnonces);
        assert_eq!(zkp_result.aggnonce, current.aggnonce);
        assert_eq!(zkp_result.secret, fixture.secret);
        assert_eq!(current.secret, fixture.secret);
        let key_parity = fixture.output_key.serialize()[0];
        cli_parities.insert((key_parity, current.odd_nonce));
        zkp_parities.insert((key_parity, zkp_result.odd_nonce));
    }
    // Both constructions meet every output key and final nonce parity.
    assert_eq!((cli_parities.len(), zkp_parities.len()), (4, 4));
    // Each run tried one second use of each secret nonce, which zkp refused.
    assert_eq!(zkp.misuse(), 2 * VECTORS.len());
}

#[test]
fn zkp_binds_the_adaptor_point_into_the_nonce_coefficient() {
    let zkp = Zkp::new();
    for vector in &VECTORS {
        let fixture = Fixture::from_vector(vector);
        let (current, _) = current_backend(&fixture);
        let zkp_result = zkp.sign(&fixture).transcript;
        assert_eq!(hex::encode(current.final_sig), vector.cli_sig);
        assert_eq!(hex::encode(zkp_result.final_sig), vector.zkp_sig);
        assert_ne!(zkp_result.partials, current.partials);
        assert_ne!(zkp_result.final_sig, current.final_sig);

        // `musig2` reproduces each zkp partial signature when `T` joins `R1`
        // before the nonce coefficient.
        let aggregate = AggNonce::from_bytes(&current.aggnonce).unwrap();
        let folded = AggNonce::new(aggregate.R1 + fixture.point, aggregate.R2);
        let keys = signing_keys(&fixture);
        for (i, secnonce) in secnonces(&fixture).into_iter().enumerate() {
            let partial: PartialSignature = musig2::sign_partial(
                &fixture.context,
                keys[i],
                secnonce,
                &folded,
                fixture.sighash,
            )
            .unwrap();
            assert_eq!(partial.serialize(), zkp_result.partials[i]);
            // A CLI peer rejects it, so both signers must switch together.
            let result = adaptor::verify_partial(
                &fixture.context,
                partial,
                &aggregate,
                fixture.point,
                keys[i].base_point_mul(),
                &PubNonce::from_bytes(&current.pubnonces[i]).unwrap(),
                fixture.sighash,
            );
            assert!(result.is_err());
        }

        // Both final signatures are valid BIP340 signatures for the payout.
        let sig = LiftedSignature::from_bytes(&zkp_result.final_sig).unwrap();
        musig2::verify_single(fixture.output_key, sig, fixture.sighash).unwrap();
        let sig = LiftedSignature::from_bytes(&current.final_sig).unwrap();
        musig2::verify_single(fixture.output_key, sig, fixture.sighash).unwrap();
    }
}

#[test]
fn zkp_adapt_and_extract_interoperate_with_the_cli() {
    let zkp = Zkp::new();
    for vector in &VECTORS {
        let fixture = Fixture::from_vector(vector);
        let (current, _) = current_backend(&fixture);
        let zkp_result = zkp.sign(&fixture).transcript;
        let adaptor = zkp.parse(&fixture.point.serialize());

        // zkp completes the CLI's pre-signature and extracts its secret.
        let parity = c_int::from(current.odd_nonce);
        let adapted = zkp.adapt(&current.pre_sig, &fixture.secret, parity);
        assert_eq!(adapted, current.final_sig);
        let extracted = zkp.extract(&current.final_sig, &current.pre_sig, parity, &adaptor);
        assert_eq!(extracted, Some(fixture.secret));

        // The CLI verifies the zkp pre-signature and extracts the same secret
        // from the zkp final signature.
        let presig = cli_presig(&zkp_result.pre_sig, zkp_result.odd_nonce, fixture.point);
        let secret = Scalar::from_slice(&fixture.secret).unwrap();
        let adapted: LiftedSignature = presig.adapt(secret).unwrap();
        assert_eq!(adapted.to_bytes(), zkp_result.final_sig);
        let point = hex::encode(fixture.point.serialize_xonly());
        let presig = hex::encode(presig.to_bytes());
        let verified = handle(
            &mut None,
            Request::Verify {
                point: point.clone(),
                presig: presig.clone(),
                spend: fixture.spend(),
            },
        );
        assert_eq!(verified, Ok(json!({"verified": true})));
        let extracted = handle(
            &mut None,
            Request::Extract {
                point,
                presig,
                spend: fixture.spend(),
                confirmed_tx: write_witness(fixture.tx.clone(), &zkp_result.final_sig),
            },
        );
        assert_eq!(
            extracted,
            Ok(json!({"secret": hex::encode(fixture.secret)}))
        );
    }
}

#[test]
fn zkp_refuses_a_wrong_adaptor_point() {
    let zkp = Zkp::new();
    let fixture = Fixture::from_vector(&VECTORS[0]);
    let (current, presig) = current_backend(&fixture);
    let signing = zkp.sign(&fixture);
    let zkp_result = &signing.transcript;
    let wrong_secret: [u8; 32] = bytes(WRONG_ADAPTOR_SECRET).unwrap();
    let wrong_point = Scalar::from_slice(&wrong_secret).unwrap().base_point_mul();
    assert_eq!(wrong_point.serialize()[0], 0x02);
    let wrong = zkp.parse(&wrong_point.serialize());

    // Partial signatures for `T` do not verify in a session for another point.
    let session = zkp.session(&signing.aggnonce, &fixture.sighash, &signing.cache, &wrong);
    for i in 0..2 {
        assert!(!zkp.partial_verifies(
            &signing.partials[i],
            &signing.pubnonces[i],
            &signing.pubkeys[i],
            &signing.cache,
            &session,
        ));
    }
    // The revealed secret does not open the wrong point, and that point's
    // secret does not complete the pre-signature.
    let parity = c_int::from(zkp_result.odd_nonce);
    let extracted = zkp.extract(&zkp_result.final_sig, &zkp_result.pre_sig, parity, &wrong);
    assert_eq!(extracted, None);
    let forged = zkp.adapt(&zkp_result.pre_sig, &wrong_secret, parity);
    assert!(!zkp.schnorr_verifies(&forged, &fixture.sighash, &zkp_result.output_key));

    // The current backend and the CLI refuse the same point.
    let aggregate = AggNonce::from_bytes(&current.aggnonce).unwrap();
    let keys = signing_keys(&fixture);
    for i in 0..2 {
        let partial = MaybeScalar::from_slice(&current.partials[i]).unwrap();
        let pubnonce = PubNonce::from_bytes(&current.pubnonces[i]).unwrap();
        let result = adaptor::verify_partial(
            &fixture.context,
            partial,
            &aggregate,
            wrong_point,
            keys[i].base_point_mul(),
            &pubnonce,
            fixture.sighash,
        );
        assert!(result.is_err());
    }
    assert!(checked_presig(&fixture.spend().check().unwrap(), wrong_point, presig).is_err());
    let point = hex::encode(wrong_point.serialize_xonly());
    let presig = hex::encode(presig.to_bytes());
    let verified = handle(
        &mut None,
        Request::Verify {
            point: point.clone(),
            presig: presig.clone(),
            spend: fixture.spend(),
        },
    );
    assert_eq!(verified, Err("invalid_presignature"));
    let extracted = handle(
        &mut None,
        Request::Extract {
            point,
            presig,
            spend: fixture.spend(),
            confirmed_tx: write_witness(fixture.tx.clone(), &current.final_sig),
        },
    );
    assert_eq!(extracted, Err("invalid_presignature"));
}
