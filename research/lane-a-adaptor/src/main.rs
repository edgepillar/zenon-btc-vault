use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::{Amount, NetworkKind, PrivateKey, ScriptBuf, Transaction, TxOut, Witness};
use musig2::secp::{MaybePoint, MaybeScalar, Point, Scalar};
use musig2::{
    adaptor, AdaptorSignature, BinaryEncoding, FirstRound, KeyAggContext, LiftedSignature,
    PartialSignature, SecNonceSpices,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};

type Result<T> = std::result::Result<T, &'static str>;

const MAX_LINE: u64 = 8192;
const P2A: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spend {
    unsigned_tx: String,
    vault_script: String,
    vault_sats: u64,
}

struct CheckedSpend {
    tx: Transaction,
    output_key: Point,
    sighash: [u8; 32],
}

fn bytes<const N: usize>(text: &str) -> Result<[u8; N]> {
    if text.len() != N * 2 {
        return Err("wrong_hex_length");
    }
    let mut buf = [0; N];
    hex::decode_to_slice(text, &mut buf).map_err(|_| "invalid_hex")?;
    Ok(buf)
}

fn even_point(xonly: [u8; 32]) -> Result<Point> {
    let mut compressed = [0x02; 33];
    compressed[1..].copy_from_slice(&xonly);
    Point::from_slice(&compressed).map_err(|_| "invalid_point")
}

fn tx_from_hex(raw: &str) -> Result<Transaction> {
    if raw.len() > 2048 {
        return Err("oversize_transaction");
    }
    deserialize(&hex::decode(raw).map_err(|_| "invalid_tx_hex")?).map_err(|_| "invalid_transaction")
}

impl Spend {
    fn check(self) -> Result<CheckedSpend> {
        let script = bytes::<34>(&self.vault_script)?;
        if script[..2] != [0x51, 0x20] {
            return Err("invalid_vault_script");
        }
        let output_key = even_point(script[2..].try_into().map_err(|_| "invalid_vault_script")?)?;
        let tx = tx_from_hex(&self.unsigned_tx)?;
        if tx.version.0 != 3
            || tx.lock_time.to_consensus_u32() != 0
            || tx.input.len() != 1
            || tx.output.len() != 2
            || !tx.input[0].script_sig.is_empty()
            || !tx.input[0].witness.is_empty()
            || tx.input[0].sequence.0 != 0xfffffffd
            || self.vault_sats == 0
            || self.vault_sats > 100_000_000
            || !tx.output[0].script_pubkey.is_p2tr()
            || tx.output[0].value.to_sat() != self.vault_sats
            || tx.output[1].value != Amount::ZERO
            || tx.output[1].script_pubkey.as_bytes() != P2A
        {
            return Err("unexpected_release_profile");
        }
        let prevout = TxOut {
            value: Amount::from_sat(self.vault_sats),
            script_pubkey: ScriptBuf::from_bytes(script.to_vec()),
        };
        let sighash = SighashCache::new(&tx)
            .taproot_key_spend_signature_hash(
                0,
                &Prevouts::All(&[prevout]),
                TapSighashType::Default,
            )
            .map_err(|_| "invalid_sighash")?
            .to_byte_array();
        Ok(CheckedSpend {
            tx,
            output_key,
            sighash,
        })
    }
}

fn entropy() -> Result<[u8; 32]> {
    let mut random = [0; 32];
    getrandom::fill(&mut random).map_err(|_| "entropy_unavailable")?;
    Ok(random)
}

fn signer_key(wif: &str) -> Result<Scalar> {
    let key = PrivateKey::from_wif(wif).map_err(|_| "invalid_wif")?;
    if key.network != NetworkKind::Test || !key.compressed {
        return Err("expected_compressed_test_key");
    }
    Scalar::from_slice(&key.inner.secret_bytes()).map_err(|_| "invalid_scalar")
}

fn checked_presig(
    spend: &CheckedSpend,
    point: Point,
    presig: AdaptorSignature,
) -> Result<AdaptorSignature> {
    adaptor::verify_single(spend.output_key, &presig, spend.sighash, point)
        .map_err(|_| "invalid_presignature")?;
    Ok(presig)
}

fn read_presig(s: &str) -> Result<AdaptorSignature> {
    AdaptorSignature::from_bytes(&bytes::<65>(s)?).map_err(|_| "invalid_presignature_encoding")
}

fn write_witness(mut tx: Transaction, sig: &[u8; 64]) -> String {
    tx.input[0].witness = Witness::from_slice(&[sig]);
    hex::encode(serialize(&tx))
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    NewSecret,
    Abort,
    Begin {
        signers: [String; 2],
        merkle_root: String,
        point: String,
        spend: Spend,
    },
    Presign {
        ticket: String,
    },
    Verify {
        point: String,
        presig: String,
        spend: Spend,
    },
    Adapt {
        ticket: String,
    },
    Extract {
        point: String,
        presig: String,
        spend: Spend,
        confirmed_tx: String,
    },
    Discard {
        ticket: String,
    },
}

struct Pending {
    rounds: [FirstRound; 2],
    keys: [Scalar; 2],
    point: Point,
    spend: CheckedSpend,
    ticket: String,
}

struct Prepared {
    signature: AdaptorSignature,
    point: Point,
    spend: CheckedSpend,
    ticket: String,
}

#[derive(Default)]
struct Session {
    secret: Option<Scalar>,
    pending: Option<Pending>,
    prepared: Option<Prepared>,
}

impl Session {
    fn handle(&mut self, request: Request) -> Result<Value> {
        match request {
            Request::Abort => {
                *self = Session::default();
                Ok(json!({"aborted":true}))
            }
            Request::NewSecret => {
                if self.secret.is_some() || self.pending.is_some() || self.prepared.is_some() {
                    return Err("session_already_initialized");
                }
                for _ in 0..64 {
                    if let Ok(secret) = Scalar::from_slice(&entropy()?) {
                        let point = secret.base_point_mul();
                        if point.serialize()[0] == 0x02 {
                            self.secret = Some(secret);
                            return Ok(json!({"point":hex::encode(point.serialize_xonly())}));
                        }
                    }
                }
                Err("could_not_select_even_point")
            }
            Request::Begin {
                signers,
                merkle_root,
                point,
                spend,
            } => {
                if self.pending.is_some() || self.prepared.is_some() {
                    return Err("session_already_active");
                }
                let spend = spend.check()?;
                let point = even_point(bytes(&point)?)?;
                let mut keys = [signer_key(&signers[0])?, signer_key(&signers[1])?];
                // Bitcoin Core's musig() descriptor sorts the compressed participant keys.
                keys.sort_unstable_by_key(|key| key.base_point_mul().serialize());
                let public_keys = keys.map(|key| key.base_point_mul());
                if public_keys[0] == public_keys[1] {
                    return Err("duplicate_signer");
                }
                let context = KeyAggContext::new(public_keys)
                    .map_err(|_| "key_aggregation_failed")?
                    .with_taproot_tweak(&bytes(&merkle_root)?)
                    .map_err(|_| "invalid_taptweak")?;
                let output_key: Point = context.aggregated_pubkey();
                if output_key.serialize_xonly() != spend.output_key.serialize_xonly() {
                    return Err("wrong_spend_key");
                }
                let binding = point.serialize();
                let round = |i| -> Result<FirstRound> {
                    let spices = SecNonceSpices::new()
                        .with_seckey(keys[i])
                        .with_message(&spend.sighash)
                        .with_extra_input(&binding);
                    FirstRound::new(context.clone(), entropy()?, i, spices)
                        .map_err(|_| "nonce_generation_failed")
                };
                let rounds = [round(0)?, round(1)?];
                let ticket = hex::encode(entropy()?);
                let nonces = rounds
                    .each_ref()
                    .map(|round| hex::encode(round.our_public_nonce().to_bytes()));
                self.pending = Some(Pending {
                    rounds,
                    keys,
                    point,
                    spend,
                    ticket: ticket.clone(),
                });
                Ok(json!({"ticket":ticket,"pubnonces":nonces}))
            }
            Request::Presign { ticket } => {
                if self.pending.as_ref().map(|p| p.ticket.as_str()) != Some(ticket.as_str()) {
                    return Err("stale_nonce_session");
                }
                let Pending {
                    rounds: [mut a, mut b],
                    keys,
                    point,
                    spend,
                    ticket,
                } = self.pending.take().ok_or("stale_nonce_session")?;
                a.receive_nonce(1, b.our_public_nonce())
                    .map_err(|_| "invalid_nonce_contribution")?;
                b.receive_nonce(0, a.our_public_nonce())
                    .map_err(|_| "invalid_nonce_contribution")?;
                let mut a = a
                    .finalize_adaptor(keys[0], point, spend.sighash)
                    .map_err(|_| "partial_signature_failed")?;
                let mut b = b
                    .finalize_adaptor(keys[1], point, spend.sighash)
                    .map_err(|_| "partial_signature_failed")?;
                let a_partial: PartialSignature = a.our_signature();
                let b_partial: PartialSignature = b.our_signature();
                a.receive_signature(1, b_partial)
                    .map_err(|_| "invalid_partial_signature")?;
                b.receive_signature(0, a_partial)
                    .map_err(|_| "invalid_partial_signature")?;
                let signature = checked_presig(
                    &spend,
                    point,
                    a.finalize_adaptor::<AdaptorSignature>()
                        .map_err(|_| "aggregation_failed")?,
                )?;
                let peer = b
                    .finalize_adaptor::<AdaptorSignature>()
                    .map_err(|_| "aggregation_failed")?;
                if signature != peer {
                    return Err("different_adaptor_signatures");
                }
                let (nonce, partial): (MaybePoint, [u8; 32]) = signature.unzip();
                let adjusted = (nonce + point)
                    .not_inf()
                    .map_err(|_| "adaptor_nonce_infinity")?;
                let mut invalid = [0; 64];
                invalid[..32].copy_from_slice(&adjusted.serialize_xonly());
                invalid[32..].copy_from_slice(&partial);
                let invalid_tx = write_witness(spend.tx.clone(), &invalid);
                let presig = hex::encode(signature.to_bytes());
                self.prepared = Some(Prepared {
                    signature,
                    point,
                    spend,
                    ticket,
                });
                Ok(
                    json!({"presig":presig,"odd_nonce":adjusted.serialize()[0]==0x03,"invalid_tx":invalid_tx}),
                )
            }
            Request::Verify {
                point,
                presig,
                spend,
            } => {
                checked_presig(
                    &spend.check()?,
                    even_point(bytes(&point)?)?,
                    read_presig(&presig)?,
                )?;
                Ok(json!({"verified":true}))
            }
            Request::Adapt { ticket } => {
                if self.prepared.as_ref().map(|p| p.ticket.as_str()) != Some(ticket.as_str()) {
                    return Err("unavailable_presignature");
                }
                let p = self.prepared.take().ok_or("unavailable_presignature")?;
                let secret = self.secret.take().ok_or("unavailable_secret")?;
                if secret.base_point_mul() != p.point {
                    return Err("wrong_adaptor_point");
                }
                let sig: LiftedSignature = p.signature.adapt(secret).ok_or("adaptation_failed")?;
                musig2::verify_single(p.spend.output_key, sig, p.spend.sighash)
                    .map_err(|_| "invalid_final_signature")?;
                Ok(json!({"tx":write_witness(p.spend.tx, &sig.to_bytes())}))
            }
            Request::Extract {
                point,
                presig,
                spend,
                confirmed_tx,
            } => {
                let spend = spend.check()?;
                let point = even_point(bytes(&point)?)?;
                let presig = checked_presig(&spend, point, read_presig(&presig)?)?;
                let mut confirmed = tx_from_hex(&confirmed_tx)?;
                if confirmed.input.len() != 1 || confirmed.input[0].witness.len() != 1 {
                    return Err("unexpected_confirmed_witness");
                }
                let witness = std::mem::take(&mut confirmed.input[0].witness);
                if confirmed != spend.tx {
                    return Err("confirmed_transaction_changed");
                }
                let sig =
                    LiftedSignature::from_bytes(witness.iter().next().ok_or("missing_witness")?)
                        .map_err(|_| "invalid_final_signature")?;
                musig2::verify_single(spend.output_key, sig, spend.sighash)
                    .map_err(|_| "invalid_final_signature")?;
                let revealed: MaybeScalar = presig
                    .reveal_secret(&sig)
                    .ok_or("unrelated_final_signature")?;
                let revealed = revealed.not_zero().map_err(|_| "zero_adaptor_secret")?;
                if revealed.base_point_mul() != point {
                    return Err("wrong_adaptor_point");
                }
                Ok(json!({"secret":hex::encode(revealed.serialize())}))
            }
            Request::Discard { ticket } => {
                if self.prepared.as_ref().map(|p| p.ticket.as_str()) != Some(ticket.as_str()) {
                    return Err("unavailable_presignature");
                }
                self.prepared = None;
                Ok(json!({"discarded":true}))
            }
        }
    }
}

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut session = Session::default();
    loop {
        let mut line = String::new();
        if (&mut input).take(MAX_LINE + 1).read_line(&mut line)? == 0 {
            return Ok(());
        }
        if line.len() as u64 > MAX_LINE || !line.ends_with('\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversize or incomplete request",
            ));
        }
        let response = serde_json::from_str(&line)
            .map_err(|_| "invalid_request")
            .and_then(|request| session.handle(request));
        let response = match response {
            Ok(result) => json!({"result":result}),
            Err(reason) => json!({"error":reason}),
        };
        writeln!(output, "{response}")?;
        output.flush()?;
    }
}
