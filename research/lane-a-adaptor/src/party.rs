use crate::{
    bytes, checked_presig, even_point, write_witness, CheckedSpend, Result, Spend, MAX_VAULT_SATS,
};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::OutPoint;
use musig2::secp::{MaybePoint, MaybeScalar, Point, Scalar};
use musig2::{
    adaptor, AdaptorSignature, AggNonce, BinaryEncoding, KeyAggContext, LiftedSignature,
    PartialSignature, PubNonce, SecNonce, SEC_NONCE_SIZE,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

type SecretBytes = Zeroizing<[u8; 32]>;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Role {
    Depositor,
    Counterparty,
}

pub(crate) struct Party {
    role: Role,
    private_dir: PathBuf,
    key: SecretBytes,
    point: Point,
    secret: Option<SecretBytes>,
    phase: Option<Phase>,
}

struct Round {
    spend: CheckedSpend,
    adaptor_point: Point,
    context: KeyAggContext,
    peer_key: Point,
    public_nonce: PubNonce,
}

enum Phase {
    Nonce(Round, Zeroizing<[u8; SEC_NONCE_SIZE]>),
    Signed(Round, PubNonce, AggNonce, PartialSignature),
    Prepared(Round, AdaptorSignature),
}

impl Phase {
    fn round(&self) -> &Round {
        match self {
            Self::Nonce(round, _) | Self::Signed(round, ..) | Self::Prepared(round, _) => round,
        }
    }
}

fn entropy() -> Result<SecretBytes> {
    let mut random = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *random).map_err(|_| "entropy_unavailable")?;
    Ok(random)
}

fn scalar(key: &SecretBytes) -> Result<Scalar> {
    Scalar::from_slice(&key[..]).map_err(|_| "invalid_scalar")
}

fn new_key() -> Result<SecretBytes> {
    for _ in 0..64 {
        let key = entropy()?;
        if scalar(&key).is_ok() {
            return Ok(key);
        }
    }
    Err("could_not_generate_key")
}

fn open_new(directory: &Path, name: &str) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(name))
}

fn commit_file(mut file: File, directory: &Path, data: &[u8]) -> io::Result<()> {
    file.write_all(data)?;
    file.sync_all()?;
    File::open(directory)?.sync_all()
}

fn load_key(directory: &Path) -> Result<SecretBytes> {
    const NAME: &str = "signing-key";
    let path = directory.join(NAME);
    match open_new(directory, NAME) {
        Ok(file) => {
            let key = new_key()?;
            commit_file(file, directory, &key[..]).map_err(|_| "key_write_failed")?;
            Ok(key)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let info = fs::symlink_metadata(&path).map_err(|_| "key_read_failed")?;
            if !info.is_file() || info.len() != 32 || info.permissions().mode() & 0o077 != 0 {
                return Err("unsafe_signing_key");
            }
            let mut key = Zeroizing::new([0; 32]);
            File::open(path)
                .and_then(|mut f| f.read_exact(&mut *key))
                .map_err(|_| "key_read_failed")?;
            Ok(key)
        }
        Err(_) => Err("key_write_failed"),
    }
}

/// The payout that the operator allows, from `payout-policy` in the private
/// state directory: one JSON object with the vault's `outpoint` as
/// `txid:vout`, in Bitcoin Core's byte order, the vault's value in `sats`,
/// and the agreed recipient's scriptPubKey in hex as `script`. It is read at
/// every `begin`, so an operator can write it once the swap's terms are
/// known. Without it the signer refuses to begin, so a missing file cannot
/// let the coordinator choose the payout.
#[derive(Debug, PartialEq)]
struct PayoutPolicy {
    outpoint: OutPoint,
    sats: u64,
    script: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    outpoint: String,
    sats: u64,
    script: String,
}

fn payout_policy(directory: &Path) -> Result<PayoutPolicy> {
    let path = directory.join("payout-policy");
    let info = match fs::symlink_metadata(&path) {
        Ok(info) => info,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err("missing_payout_policy")
        }
        Err(_) => return Err("payout_policy_unavailable"),
    };
    if !info.is_file() || info.len() > 512 || info.permissions().mode() & 0o022 != 0 {
        return Err("unsafe_payout_policy");
    }
    let text = fs::read_to_string(path).map_err(|_| "payout_policy_unavailable")?;
    let file: PolicyFile = serde_json::from_str(&text).map_err(|_| "invalid_payout_policy")?;
    let outpoint = file
        .outpoint
        .parse::<OutPoint>()
        .map_err(|_| "invalid_payout_policy")?;
    let script = hex::decode(&file.script).map_err(|_| "invalid_payout_policy")?;
    if script.is_empty() || script.len() > 42 || !(1..=MAX_VAULT_SATS).contains(&file.sats) {
        return Err("invalid_payout_policy");
    }
    Ok(PayoutPolicy {
        outpoint,
        sats: file.sats,
        script,
    })
}

/// Refuses a spend of another vault output, of another value or to another
/// recipient than the policy allows.
fn check_payout(spend: &CheckedSpend, policy: &PayoutPolicy) -> Result<()> {
    if spend.tx.input[0].previous_output != policy.outpoint {
        return Err("vault_not_allowed");
    }
    if spend.tx.output[0].value.to_sat() != policy.sats {
        return Err("amount_not_allowed");
    }
    if spend.tx.output[0].script_pubkey.as_bytes() != policy.script {
        return Err("payout_not_allowed");
    }
    Ok(())
}

fn reserve_nonce(directory: &Path, prefix: &str, public_nonce: &PubNonce) -> Result<()> {
    let marker = format!("{prefix}-{}", sha256::Hash::hash(&public_nonce.to_bytes()));
    let file = open_new(directory, &marker).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            "nonce_already_used"
        } else {
            "nonce_journal_unavailable"
        }
    })?;
    commit_file(file, directory, b"reserved\n").map_err(|_| "nonce_journal_unavailable")
}

impl Party {
    pub(crate) fn open(role: Role, private_dir: PathBuf) -> Result<Self> {
        let info = fs::symlink_metadata(&private_dir).map_err(|_| "private_state_unavailable")?;
        if !info.is_dir() || info.permissions().mode() & 0o077 != 0 {
            return Err("unsafe_private_state");
        }
        let key = load_key(&private_dir)?;
        let point = scalar(&key)?.base_point_mul();
        Ok(Self {
            role,
            private_dir,
            key,
            point,
            secret: None,
            phase: None,
        })
    }

    pub(crate) fn public_key(&self) -> Value {
        json!({"pubkey": hex::encode(self.point.serialize())})
    }

    pub(crate) fn new_secret(&mut self) -> Result<Value> {
        if self.role != Role::Counterparty {
            return Err("wrong_party");
        }
        if self.secret.is_some() || self.phase.is_some() {
            return Err("session_already_initialized");
        }
        for _ in 0..64 {
            let secret = new_key()?;
            let point = scalar(&secret)?.base_point_mul();
            if point.serialize()[0] == 0x02 {
                self.secret = Some(secret);
                return Ok(json!({"point": hex::encode(point.serialize_xonly())}));
            }
        }
        Err("could_not_select_even_point")
    }

    pub(crate) fn abort(&mut self) -> Value {
        self.phase = None;
        self.secret = None;
        json!({"aborted": true})
    }

    pub(crate) fn begin(
        &mut self,
        peer_pubkey: &str,
        merkle_root: &str,
        point: &str,
        spend: Spend,
    ) -> Result<Value> {
        if self.phase.is_some() {
            return Err("session_already_active");
        }
        let spend = spend.check()?;
        check_payout(&spend, &payout_policy(&self.private_dir)?)?;
        let adaptor_point = even_point(bytes(point)?)?;
        if self.role == Role::Counterparty
            && scalar(self.secret.as_ref().ok_or("unavailable_secret")?)?.base_point_mul()
                != adaptor_point
        {
            return Err("wrong_adaptor_point");
        }
        let peer_key =
            Point::from_slice(&bytes::<33>(peer_pubkey)?).map_err(|_| "invalid_peer_key")?;
        if peer_key == self.point {
            return Err("duplicate_signer");
        }
        // Bitcoin Core's musig() descriptor sorts the compressed keys.
        let mut keys = [self.point, peer_key];
        keys.sort_unstable_by_key(|key| key.serialize());
        let context = KeyAggContext::new(keys)
            .map_err(|_| "key_aggregation_failed")?
            .with_taproot_tweak(&bytes(merkle_root)?)
            .map_err(|_| "invalid_taptweak")?;
        let output_key: Point = context.aggregated_pubkey();
        if output_key.serialize_xonly() != spend.output_key.serialize_xonly() {
            return Err("wrong_spend_key");
        }

        let seed = entropy()?;
        let nonce = SecNonce::generate(
            *seed,
            scalar(&self.key)?,
            output_key,
            spend.sighash,
            adaptor_point.serialize(),
        );
        let public_nonce = nonce.public_nonce();
        let public_bytes = public_nonce.to_bytes();
        // The marker is durable before publication. Secret nonce bytes stay in memory.
        reserve_nonce(&self.private_dir, "nonce", &public_nonce)?;
        let round = Round {
            spend,
            adaptor_point,
            context,
            peer_key,
            public_nonce,
        };
        self.phase = Some(Phase::Nonce(round, Zeroizing::new(nonce.to_bytes())));
        Ok(json!({"pubnonce": hex::encode(public_bytes)}))
    }

    fn require_nonce(&self, nonce: &str) -> Result<()> {
        let selected = bytes::<66>(nonce)?;
        match &self.phase {
            Some(phase) if phase.round().public_nonce.to_bytes() == selected => Ok(()),
            _ => Err("stale_nonce_session"),
        }
    }

    pub(crate) fn sign(&mut self, nonce: &str, peer_nonce: &str) -> Result<Value> {
        self.require_nonce(nonce)?;
        if !matches!(self.phase, Some(Phase::Nonce(..))) {
            return Err("stale_nonce_session");
        }
        let peer_nonce = PubNonce::from_bytes(&bytes::<66>(peer_nonce)?)
            .map_err(|_| "invalid_nonce_contribution")?;
        let Some(Phase::Nonce(round, local_nonce)) = self.phase.take() else {
            return Err("stale_nonce_session");
        };
        if peer_nonce == round.public_nonce {
            return Err("invalid_nonce_contribution");
        }
        reserve_nonce(&self.private_dir, "peer-nonce", &peer_nonce)?;
        let aggregate = AggNonce::sum([&round.public_nonce, &peer_nonce]);
        let private_nonce =
            SecNonce::from_bytes(&local_nonce[..]).map_err(|_| "invalid_private_nonce")?;
        drop(local_nonce);
        let partial: PartialSignature = adaptor::sign_partial(
            &round.context,
            scalar(&self.key)?,
            private_nonce,
            &aggregate,
            round.adaptor_point,
            round.spend.sighash,
        )
        .map_err(|_| "partial_signature_failed")?;
        let response = json!({"partial_adaptor_sig": hex::encode(partial.serialize())});
        self.phase = Some(Phase::Signed(round, peer_nonce, aggregate, partial));
        Ok(response)
    }

    pub(crate) fn combine(&mut self, nonce: &str, peer_partial: &str) -> Result<Value> {
        self.require_nonce(nonce)?;
        let peer = MaybeScalar::from_slice(&bytes::<32>(peer_partial)?)
            .map_err(|_| "invalid_partial_signature")?;
        let Some(Phase::Signed(round, peer_nonce, aggregate, local)) = self.phase.as_ref() else {
            return Err("partial_signature_unavailable");
        };
        adaptor::verify_partial(
            &round.context,
            peer,
            aggregate,
            round.adaptor_point,
            round.peer_key,
            peer_nonce,
            round.spend.sighash,
        )
        .map_err(|_| "invalid_partial_signature")?;
        let signature = adaptor::aggregate_partial_signatures(
            &round.context,
            aggregate,
            round.adaptor_point,
            [*local, peer],
            round.spend.sighash,
        )
        .map_err(|_| "aggregation_failed")?;
        let signature = checked_presig(&round.spend, round.adaptor_point, signature)?;
        let (nonce, partial): (MaybePoint, [u8; 32]) = signature.unzip();
        let adjusted = (nonce + round.adaptor_point)
            .not_inf()
            .map_err(|_| "adaptor_nonce_infinity")?;
        let mut unfinished = [0; 64];
        unfinished[..32].copy_from_slice(&adjusted.serialize_xonly());
        unfinished[32..].copy_from_slice(&partial);
        let response = json!({
            "presig": hex::encode(signature.to_bytes()),
            "odd_nonce": adjusted.serialize()[0] == 0x03,
            "invalid_tx": write_witness(round.spend.tx.clone(), &unfinished),
        });
        let Some(Phase::Signed(round, ..)) = self.phase.take() else {
            return Err("partial_signature_unavailable");
        };
        self.phase = Some(Phase::Prepared(round, signature));
        Ok(response)
    }

    pub(crate) fn adapt(&mut self, nonce: &str) -> Result<Value> {
        if self.role != Role::Counterparty {
            return Err("wrong_party");
        }
        self.require_nonce(nonce)
            .map_err(|_| "unavailable_presignature")?;
        if !matches!(self.phase, Some(Phase::Prepared(..))) {
            return Err("unavailable_presignature");
        }
        let Some(Phase::Prepared(round, signature)) = self.phase.take() else {
            return Err("unavailable_presignature");
        };
        let secret = self.secret.take().ok_or("unavailable_secret")?;
        let secret_scalar = scalar(&secret)?;
        if secret_scalar.base_point_mul() != round.adaptor_point {
            return Err("wrong_adaptor_point");
        }
        let sig: LiftedSignature = signature.adapt(secret_scalar).ok_or("adaptation_failed")?;
        musig2::verify_single(round.spend.output_key, sig, round.spend.sighash)
            .map_err(|_| "invalid_final_signature")?;
        Ok(json!({"tx": write_witness(round.spend.tx, &sig.to_bytes())}))
    }

    pub(crate) fn discard(&mut self, nonce: &str) -> Result<Value> {
        self.require_nonce(nonce)?;
        self.phase = None;
        Ok(json!({"discarded": true}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

    fn private_dir(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("lane-a-payout-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    const VAULT: &str = "1111111111111111111111111111111111111111111111111111111111111111:1";

    fn spend(outpoint: &str, sats: u64, script: &[u8]) -> CheckedSpend {
        let tx = Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint.parse().unwrap(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xfffffffd),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: ScriptBuf::from_bytes(script.to_vec()),
            }],
        };
        CheckedSpend {
            tx,
            output_key: Point::generator(),
            sighash: [0; 32],
        }
    }

    fn write_policy(dir: &Path, text: &str) {
        let path = dir.join("payout-policy");
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn the_payout_policy_refuses_another_vault_amount_or_recipient() {
        let recipient = [&[0x51, 0x20][..], &[0x11; 32]].concat();
        let other = [&[0x51, 0x20][..], &[0x22; 32]].concat();
        let dir = private_dir("policy");
        // Without a policy the signer refuses to begin.
        assert_eq!(payout_policy(&dir), Err("missing_payout_policy"));

        let policy = format!(
            r#"{{"outpoint": "{VAULT}", "sats": 1000000, "script": "{}"}}"#,
            hex::encode(&recipient)
        );
        write_policy(&dir, &policy);
        let allowed = payout_policy(&dir).unwrap();
        assert_eq!(
            allowed,
            PayoutPolicy {
                outpoint: VAULT.parse::<OutPoint>().unwrap(),
                sats: 1_000_000,
                script: recipient.clone(),
            }
        );
        assert_eq!(
            check_payout(&spend(VAULT, 1_000_000, &recipient), &allowed),
            Ok(())
        );
        assert_eq!(
            check_payout(&spend(VAULT, 1_000_000, &other), &allowed),
            Err("payout_not_allowed")
        );
        assert_eq!(
            check_payout(&spend(VAULT, 999_999, &recipient), &allowed),
            Err("amount_not_allowed")
        );
        let another = VAULT.replace(":1", ":0");
        assert_eq!(
            check_payout(&spend(&another, 1_000_000, &recipient), &allowed),
            Err("vault_not_allowed")
        );

        let script = hex::encode(&recipient);
        write_policy(
            &dir,
            &format!(
                r#"{{"outpoint": "{VAULT}", "sats": {MAX_VAULT_SATS}, "script": "{script}"}}"#
            ),
        );
        assert_eq!(payout_policy(&dir).unwrap().sats, MAX_VAULT_SATS);
        for invalid in [
            "not json".to_string(),
            format!(r#"{{"outpoint": "{VAULT}", "sats": 1000000}}"#),
            format!(
                r#"{{"outpoint": "{VAULT}", "sats": 1000000, "script": "{script}", "fee": 1}}"#
            ),
            format!(
                r#"{{"outpoint": "{VAULT}", "sats": 1000000, "script": "{script}", "sats": 1}}"#
            ),
            format!(r#"{{"outpoint": "{VAULT}", "sats": 0, "script": "{script}"}}"#),
            format!(
                r#"{{"outpoint": "{VAULT}", "sats": {}, "script": "{script}"}}"#,
                MAX_VAULT_SATS + 1
            ),
            format!(r#"{{"outpoint": "{VAULT}", "sats": 1000000, "script": "not hex"}}"#),
            format!(
                r#"{{"outpoint": "{VAULT}", "sats": 1000000, "script": "{}"}}"#,
                hex::encode([0x51; 43])
            ),
            format!(r#"{{"outpoint": "11:1", "sats": 1000000, "script": "{script}"}}"#),
        ] {
            write_policy(&dir, &invalid);
            assert_eq!(
                payout_policy(&dir),
                Err("invalid_payout_policy"),
                "{invalid}"
            );
        }
        fs::set_permissions(dir.join("payout-policy"), fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(payout_policy(&dir), Err("unsafe_payout_policy"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
