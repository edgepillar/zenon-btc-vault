mod party;
#[cfg(all(test, feature = "zkp-crosscheck"))]
mod zkp_crosscheck;

use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, Witness};
use musig2::secp::{MaybeScalar, Point};
use musig2::{adaptor, AdaptorSignature, LiftedSignature};
use party::{Party, Role};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;

const MAX_LINE: u64 = 8192;
/// The most that a signer spends from one vault, 1 BTC. It is a limit of the
/// prototype and not a setting: no operator's policy can raise it, and the
/// code that would has to come with a reviewed adaptor backend.
const MAX_VAULT_SATS: u64 = 100_000_000;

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
    /// The payout has one output, the counterparty's. An anchor that anyone
    /// may spend would let the depositor take the payout's fee away again.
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
            || tx.output.len() != 1
            || !tx.input[0].script_sig.is_empty()
            || !tx.input[0].witness.is_empty()
            || tx.input[0].sequence.0 != 0xfffffffd
            || !(1..=MAX_VAULT_SATS).contains(&self.vault_sats)
            || !tx.output[0].script_pubkey.is_p2tr()
            || tx.output[0].value.to_sat() != self.vault_sats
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
    PublicKey,
    NewSecret {
        peer_pubkey: String,
    },
    SwapPoint {
        base_point: String,
    },
    Abort,
    Begin {
        peer_pubkey: String,
        refund_key: String,
        base_point: String,
        spend: Spend,
    },
    Sign {
        pubnonce: String,
        peer_pubnonce: String,
    },
    Combine {
        pubnonce: String,
        peer_partial_adaptor_sig: String,
    },
    Verify {
        point: String,
        presig: String,
        spend: Spend,
    },
    Adapt {
        pubnonce: String,
    },
    Extract {
        point: String,
        presig: String,
        spend: Spend,
        confirmed_tx: String,
    },
    Discard {
        pubnonce: String,
    },
}

fn handle(party: &mut Option<Party>, request: Request) -> Result<Value> {
    match request {
        Request::PublicKey => Ok(party.as_ref().ok_or("party_required")?.public_key()),
        Request::NewSecret { peer_pubkey } => party
            .as_mut()
            .ok_or("party_required")?
            .new_secret(&peer_pubkey),
        Request::SwapPoint { base_point } => party
            .as_ref()
            .ok_or("party_required")?
            .swap_point(&base_point),
        Request::Abort => Ok(party.as_mut().ok_or("party_required")?.abort()),
        Request::Begin {
            peer_pubkey,
            refund_key,
            base_point,
            spend,
        } => party.as_mut().ok_or("party_required")?.begin(
            &peer_pubkey,
            &refund_key,
            &base_point,
            spend,
        ),
        Request::Sign {
            pubnonce,
            peer_pubnonce,
        } => party
            .as_mut()
            .ok_or("party_required")?
            .sign(&pubnonce, &peer_pubnonce),
        Request::Combine {
            pubnonce,
            peer_partial_adaptor_sig,
        } => party
            .as_mut()
            .ok_or("party_required")?
            .combine(&pubnonce, &peer_partial_adaptor_sig),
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
        Request::Adapt { pubnonce } => party.as_mut().ok_or("party_required")?.adapt(&pubnonce),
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
            let sig = LiftedSignature::from_bytes(witness.iter().next().ok_or("missing_witness")?)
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
        Request::Discard { pubnonce } => party.as_mut().ok_or("party_required")?.discard(&pubnonce),
    }
}

fn selected_party() -> io::Result<Option<Party>> {
    let mut args = std::env::args_os().skip(1);
    let role = args.next();
    let directory = args.next();
    match (
        role.as_deref().and_then(|r| r.to_str()),
        directory,
        args.next(),
    ) {
        (None, None, None) if role.is_none() => Ok(None),
        (Some("depositor" | "counterparty"), Some(directory), None) => {
            let role = if role.as_deref().and_then(|r| r.to_str()) == Some("depositor") {
                Role::Depositor
            } else {
                Role::Counterparty
            };
            Party::open(role, directory.into())
                .map(Some)
                .map_err(|reason| io::Error::new(io::ErrorKind::InvalidData, reason))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an observer or a party role and its private state directory",
        )),
    }
}

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut party = selected_party()?;
    loop {
        let mut line = Zeroizing::new(String::new());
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
            .and_then(|request| handle(&mut party, request));
        let response = match response {
            Ok(result) => json!({"result":result}),
            Err(reason) => json!({"error":reason}),
        };
        writeln!(output, "{response}")?;
        output.flush()?;
    }
}
