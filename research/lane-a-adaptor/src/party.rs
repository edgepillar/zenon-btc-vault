use crate::{bytes, checked_presig, write_witness, CheckedSpend, Result, Spend, MAX_VAULT_SATS};
use bitcoin::consensus::serialize;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::key::XOnlyPublicKey;
use bitcoin::opcodes::all::{OP_CHECKSIGVERIFY, OP_CSV};
use bitcoin::script::Builder;
use bitcoin::taproot::LeafVersion;
use bitcoin::{OutPoint, TapNodeHash};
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

/// The party's signing key, which the first start makes. It gets its name only
/// once it is whole on disk, so a signer that dies before that leaves nothing
/// but a draft that nobody has heard of.
fn load_key(directory: &Path) -> Result<SecretBytes> {
    const NAME: &str = "signing-key";
    let path = directory.join(NAME);
    match fs::symlink_metadata(&path) {
        Ok(info) => {
            if !info.is_file() || info.len() != 32 || info.permissions().mode() & 0o077 != 0 {
                return Err("unsafe_signing_key");
            }
            let mut key = Zeroizing::new([0; 32]);
            File::open(path)
                .and_then(|mut f| f.read_exact(&mut *key))
                .map_err(|_| "key_read_failed")?;
            Ok(key)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let key = new_key()?;
            keep_key(directory, &path, &key).map_err(|_| "key_write_failed")?;
            Ok(key)
        }
        Err(_) => Err("key_read_failed"),
    }
}

fn keep_key(directory: &Path, path: &Path, key: &SecretBytes) -> io::Result<()> {
    const DRAFT: &str = "signing-key.new";
    let draft = directory.join(DRAFT);
    match fs::remove_file(&draft) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => (),
    }
    commit_file(open_new(directory, DRAFT)?, directory, &key[..])?;
    // Unlike a rename this never takes the place of a key that is there.
    fs::hard_link(&draft, path)?;
    fs::remove_file(&draft)?;
    File::open(directory)?.sync_all()
}

/// The payout that the operator allows, from `payout-policy` in the private
/// state directory: one JSON object with the vault's `outpoint` as
/// `txid:vout`, in Bitcoin Core's byte order, the vault's value in `sats`,
/// the agreed recipient's scriptPubKey in hex as `script`, and the depositor's
/// relative refund delay in blocks as `refund_delay`. It is read at every
/// `begin`, so an operator can write it once the swap's terms are
/// known. Without it the signer refuses to begin, so a missing file cannot
/// let the coordinator choose the payout.
#[derive(Debug, PartialEq)]
struct PayoutPolicy {
    outpoint: OutPoint,
    sats: u64,
    script: Vec<u8>,
    refund_delay: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    outpoint: String,
    sats: u64,
    script: String,
    refund_delay: u16,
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
    if script.is_empty()
        || script.len() > 42
        || !(1..=MAX_VAULT_SATS).contains(&file.sats)
        || file.refund_delay == 0
    {
        return Err("invalid_payout_policy");
    }
    Ok(PayoutPolicy {
        outpoint,
        sats: file.sats,
        script,
        refund_delay: file.refund_delay,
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

/// The Merkle root of the only script tree that a vault may have: one leaf,
/// the depositor's refund `delay` blocks after the funding. The signer builds
/// it itself. A root taken from the peer could hide another leaf, such as one
/// that the depositor can spend at once, and the depositor could then take the
/// BTC back as soon as the payout reveals the scalar.
fn refund_root(refund_key: &str, delay: u16) -> Result<[u8; 32]> {
    let key =
        XOnlyPublicKey::from_slice(&bytes::<32>(refund_key)?).map_err(|_| "invalid_refund_key")?;
    let script = Builder::new()
        .push_x_only_key(&key)
        .push_opcode(OP_CHECKSIGVERIFY)
        .push_int(delay.into())
        .push_opcode(OP_CSV)
        .into_script();
    Ok(TapNodeHash::from_script(&script, LeafVersion::TapScript).to_byte_array())
}

fn compressed_point(text: &str, invalid: &'static str) -> Result<Point> {
    Point::from_slice(&bytes::<33>(text)?).map_err(|_| invalid)
}

/// The adaptor point of the swap in which the depositor signs with the key
/// `depositor`, and the scalar that it adds to the counterparty's `base`.
///
/// A Zenon lock names an address, an amount and a point, but no vault. If the
/// counterparty could choose the point, one lock could pay for two vaults of a
/// depositor that has two swaps at once. The depositor has another key in each
/// swap, so a lock on this point fits this swap alone.
fn bound_point(base: Point, depositor: Point) -> Result<(Point, MaybeScalar)> {
    let mut bound = b"zenon-btc-vault lane-a swap point".to_vec();
    bound.extend(base.serialize());
    bound.extend(depositor.serialize());
    let added = MaybeScalar::reduce_from(&sha256::Hash::hash(&bound).to_byte_array());
    let point = (base + added.base_point_mul())
        .not_inf()
        .map_err(|_| "invalid_base_point")?;
    Ok((point, added))
}

fn is_even(point: &Point) -> bool {
    point.serialize()[0] == 0x02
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

/// Keeps what the depositor needs to extract the scalar from the completed
/// payout: the fields of the observer's `verify` and `extract` requests. The
/// file stays when the round is discarded, since the counterparty may still
/// complete a round whose partial signature it holds.
fn journal_presignature(
    directory: &Path,
    round: &Round,
    signature: &AdaptorSignature,
) -> Result<()> {
    let mut script = vec![0x51, 0x20];
    script.extend(round.spend.output_key.serialize_xonly());
    let record = json!({
        "point": hex::encode(round.adaptor_point.serialize_xonly()),
        "presig": hex::encode(signature.to_bytes()),
        "spend": {
            "unsigned_tx": hex::encode(serialize(&round.spend.tx)),
            "vault_script": hex::encode(script),
            "vault_sats": round.spend.tx.output[0].value.to_sat(),
        },
    });
    let name = format!(
        "presignature-{}",
        sha256::Hash::hash(&round.public_nonce.to_bytes())
    );
    open_new(directory, &name)
        .and_then(|file| commit_file(file, directory, format!("{record}\n").as_bytes()))
        .map_err(|_| "presignature_journal_unavailable")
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

    /// Creates the secret that opens the lock of a swap with the depositor
    /// whose signing key is `peer_pubkey`.
    pub(crate) fn new_secret(&mut self, peer_pubkey: &str) -> Result<Value> {
        if self.role != Role::Counterparty {
            return Err("wrong_party");
        }
        if self.secret.is_some() || self.phase.is_some() {
            return Err("session_already_initialized");
        }
        let depositor = compressed_point(peer_pubkey, "invalid_peer_key")?;
        for _ in 0..64 {
            let own = new_key()?;
            let base = scalar(&own)?.base_point_mul();
            let (point, added) = bound_point(base, depositor)?;
            // The lock names the point by its X coordinate alone.
            if is_even(&point) {
                let secret = (scalar(&own)? + added)
                    .not_zero()
                    .map_err(|_| "zero_adaptor_secret")?;
                self.secret = Some(Zeroizing::new(secret.serialize()));
                return Ok(json!({
                    "base_point": hex::encode(base.serialize()),
                    "point": hex::encode(point.serialize_xonly()),
                }));
            }
        }
        Err("could_not_select_even_point")
    }

    /// The point that the lock for this depositor has to name.
    pub(crate) fn swap_point(&self, base_point: &str) -> Result<Value> {
        if self.role != Role::Depositor {
            return Err("wrong_party");
        }
        let point = self.adaptor_point(base_point, self.point)?;
        Ok(json!({"point": hex::encode(point.serialize_xonly())}))
    }

    fn adaptor_point(&self, base_point: &str, depositor: Point) -> Result<Point> {
        let base = compressed_point(base_point, "invalid_base_point")?;
        let (point, _) = bound_point(base, depositor)?;
        if !is_even(&point) {
            return Err("odd_adaptor_point");
        }
        Ok(point)
    }

    pub(crate) fn abort(&mut self) -> Value {
        self.phase = None;
        self.secret = None;
        json!({"aborted": true})
    }

    pub(crate) fn begin(
        &mut self,
        peer_pubkey: &str,
        refund_key: &str,
        base_point: &str,
        spend: Spend,
    ) -> Result<Value> {
        if self.phase.is_some() {
            return Err("session_already_active");
        }
        let spend = spend.check()?;
        let policy = payout_policy(&self.private_dir)?;
        check_payout(&spend, &policy)?;
        let peer_key = compressed_point(peer_pubkey, "invalid_peer_key")?;
        if peer_key == self.point {
            return Err("duplicate_signer");
        }
        let adaptor_point = match self.role {
            Role::Depositor => self.adaptor_point(base_point, self.point)?,
            Role::Counterparty => self.adaptor_point(base_point, peer_key)?,
        };
        if self.role == Role::Counterparty
            && scalar(self.secret.as_ref().ok_or("unavailable_secret")?)?.base_point_mul()
                != adaptor_point
        {
            return Err("wrong_adaptor_point");
        }
        // Bitcoin Core's musig() descriptor sorts the compressed keys.
        let mut keys = [self.point, peer_key];
        keys.sort_unstable_by_key(|key| key.serialize());
        let context = KeyAggContext::new(keys)
            .map_err(|_| "key_aggregation_failed")?
            .with_taproot_tweak(&refund_root(refund_key, policy.refund_delay)?)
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
        // Whoever holds both partial signatures can derive the adaptor
        // signature, and the depositor needs it to extract the scalar. So the
        // depositor's partial leaves only from `combine`, once the
        // counterparty's has verified. The counterparty cannot lose by giving
        // its own first: nobody else can complete the signature.
        let response = match self.role {
            Role::Counterparty => json!({"partial_adaptor_sig": hex::encode(partial.serialize())}),
            Role::Depositor => json!({"partial_withheld": true}),
        };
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
        let mut response = json!({
            "presig": hex::encode(signature.to_bytes()),
            "odd_nonce": adjusted.serialize()[0] == 0x03,
            "invalid_tx": write_witness(round.spend.tx.clone(), &unfinished),
        });
        if self.role == Role::Depositor {
            // From here on the counterparty may complete the payout at any
            // time, also after this process has stopped.
            journal_presignature(&self.private_dir, round, &signature)?;
            response["partial_adaptor_sig"] = json!(hex::encode(local.serialize()));
        }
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
    use std::collections::{HashMap, HashSet};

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
            r#"{{"outpoint": "{VAULT}", "sats": 1000000, "script": "{}", "refund_delay": 6}}"#,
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
                refund_delay: 6,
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
                r#"{{"outpoint": "{VAULT}", "sats": {MAX_VAULT_SATS}, "script": "{script}", "refund_delay": 65535}}"#
            ),
        );
        assert_eq!(payout_policy(&dir).unwrap().sats, MAX_VAULT_SATS);
        // Each differs from an accepted policy in one respect.
        let accepted =
            json!({"outpoint": VAULT, "sats": 1_000_000, "script": script, "refund_delay": 6});
        write_policy(&dir, &accepted.to_string());
        assert!(payout_policy(&dir).is_ok());
        let changed = |name: &str, value: Value| {
            let mut policy = accepted.clone();
            policy[name] = value;
            policy.to_string()
        };
        let without = |name: &str| {
            let mut policy = accepted.clone();
            policy.as_object_mut().unwrap().remove(name);
            policy.to_string()
        };
        for invalid in [
            "not json".to_string(),
            without("script"),
            without("refund_delay"),
            changed("fee", json!(1)),
            accepted.to_string().replacen('{', r#"{"sats":1,"#, 1),
            changed("sats", json!(0)),
            changed("sats", json!(MAX_VAULT_SATS + 1)),
            changed("script", json!("not hex")),
            changed("script", json!(hex::encode([0x51; 43]))),
            changed("outpoint", json!("11:1")),
            changed("refund_delay", json!(0)),
            changed("refund_delay", json!(65_536)),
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

    const REFUND: [u8; 32] = [0x33; 32];
    const DELAY: u16 = 6;

    fn refund_key() -> String {
        let point = Scalar::from_slice(&REFUND).unwrap().base_point_mul();
        hex::encode(point.serialize_xonly())
    }

    /// Both parties of one swap, over a vault with the script tree `root`.
    struct Swap {
        depositor: Party,
        counterparty: Party,
        directories: [PathBuf; 2],
        base_point: String,
        point: String,
        output_key: Point,
        unsigned_tx: String,
    }

    impl Swap {
        fn new(name: &str, root: [u8; 32]) -> Self {
            let directories = [
                private_dir(&format!("{name}-depositor")),
                private_dir(&format!("{name}-counterparty")),
            ];
            let depositor = Party::open(Role::Depositor, directories[0].clone()).unwrap();
            let mut counterparty = Party::open(Role::Counterparty, directories[1].clone()).unwrap();
            let secret = counterparty
                .new_secret(&hex::encode(depositor.point.serialize()))
                .unwrap();
            let [base_point, point] =
                ["base_point", "point"].map(|name| secret[name].as_str().unwrap().to_string());
            let mut keys = [depositor.point, counterparty.point];
            keys.sort_unstable_by_key(|key| key.serialize());
            let output_key: Point = KeyAggContext::new(keys)
                .unwrap()
                .with_taproot_tweak(&root)
                .unwrap()
                .aggregated_pubkey();
            let recipient = [&[0x51, 0x20][..], &[0x11; 32]].concat();
            let tx = spend(VAULT, 1_000_000, &recipient).tx;
            let policy = json!({"outpoint": VAULT, "sats": 1_000_000, "script": hex::encode(&recipient), "refund_delay": DELAY});
            for directory in &directories {
                write_policy(directory, &policy.to_string());
            }
            Self {
                depositor,
                counterparty,
                directories,
                base_point,
                point,
                output_key,
                unsigned_tx: hex::encode(serialize(&tx)),
            }
        }

        fn spend(&self) -> Spend {
            Spend {
                unsigned_tx: self.unsigned_tx.clone(),
                vault_script: format!("5120{}", hex::encode(self.output_key.serialize_xonly())),
                vault_sats: 1_000_000,
            }
        }

        fn begin(&mut self, refund_key: &str) -> [Result<String>; 2] {
            let keys = [&self.depositor, &self.counterparty]
                .map(|party| hex::encode(party.point.serialize()));
            let (first, second) = (self.spend(), self.spend());
            let nonce =
                |begun: Result<Value>| begun.map(|r| r["pubnonce"].as_str().unwrap().to_string());
            [
                nonce(
                    self.depositor
                        .begin(&keys[1], refund_key, &self.base_point, first),
                ),
                nonce(
                    self.counterparty
                        .begin(&keys[0], refund_key, &self.base_point, second),
                ),
            ]
        }

        fn journal(&self) -> Vec<Value> {
            fs::read_dir(&self.directories[0])
                .unwrap()
                .map(|entry| entry.unwrap())
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("presignature-")
                })
                .map(|entry| {
                    assert_eq!(
                        entry.metadata().unwrap().permissions().mode() & 0o777,
                        0o600
                    );
                    serde_json::from_str(&fs::read_to_string(entry.path()).unwrap()).unwrap()
                })
                .collect()
        }
    }

    impl Drop for Swap {
        fn drop(&mut self) {
            for directory in &self.directories {
                fs::remove_dir_all(directory).unwrap();
            }
        }
    }

    #[test]
    fn the_depositors_partial_leaves_only_with_a_durable_presignature() {
        let mut swap = Swap::new("order", refund_root(&refund_key(), DELAY).unwrap());
        let [local, peer] = swap.begin(&refund_key()).map(|nonce| nonce.unwrap());
        // The depositor's signature exists now, but the counterparty's has not been checked.
        assert_eq!(
            swap.depositor.sign(&local, &peer).unwrap(),
            json!({"partial_withheld": true})
        );
        let theirs = swap.counterparty.sign(&peer, &local).unwrap();
        let theirs = theirs["partial_adaptor_sig"].as_str().unwrap();
        let forged = format!("{}01", "00".repeat(31));
        assert_eq!(
            swap.depositor.combine(&local, &forged),
            Err("invalid_partial_signature")
        );
        assert!(swap.journal().is_empty());

        let mut combined = swap.depositor.combine(&local, theirs).unwrap();
        let ours = combined
            .as_object_mut()
            .unwrap()
            .remove("partial_adaptor_sig")
            .unwrap();
        assert_eq!(
            swap.counterparty
                .combine(&peer, ours.as_str().unwrap())
                .unwrap(),
            combined
        );
        let completed = swap.counterparty.adapt(&peer).unwrap()["tx"]
            .as_str()
            .unwrap()
            .to_string();

        // The depositor's process may be gone by now. Its file alone extracts the scalar, also after a discard.
        swap.depositor.discard(&local).unwrap();
        let [mut record] = <[Value; 1]>::try_from(swap.journal()).unwrap();
        record["op"] = json!("verify");
        let verify = serde_json::from_value(record.clone()).unwrap();
        assert_eq!(
            crate::handle(&mut None, verify).unwrap(),
            json!({"verified": true})
        );
        record["op"] = json!("extract");
        let confirmed = crate::tx_from_hex(&completed).unwrap();
        let changes: [fn(&mut Transaction); 3] = [
            |tx| tx.input[0].witness.push([1]),
            |tx| tx.input[0].witness.clear(),
            |tx| tx.input.push(tx.input[0].clone()),
        ];
        for change in changes {
            let mut other = confirmed.clone();
            change(&mut other);
            record["confirmed_tx"] = json!(hex::encode(serialize(&other)));
            assert_eq!(
                crate::handle(&mut None, serde_json::from_value(record.clone()).unwrap()),
                Err("unexpected_confirmed_witness")
            );
        }
        record["confirmed_tx"] = json!(completed);
        let extract = serde_json::from_value(record).unwrap();
        let secret = crate::handle(&mut None, extract).unwrap()["secret"]
            .as_str()
            .unwrap()
            .to_string();
        let revealed = Scalar::from_slice(&hex::decode(secret).unwrap())
            .unwrap()
            .base_point_mul();
        assert_eq!(hex::encode(revealed.serialize_xonly()), swap.point);
    }

    #[test]
    fn a_round_answers_to_its_own_nonce_alone() {
        const STALE: Result<Value> = Err("stale_nonce_session");
        let mut swap = Swap::new("stale", refund_root(&refund_key(), DELAY).unwrap());
        let [local, peer] = swap.begin(&refund_key()).map(|nonce| nonce.unwrap());
        assert_eq!(swap.depositor.sign(&peer, &peer), STALE);
        assert_eq!(swap.depositor.discard(&peer), STALE);
        swap.depositor.sign(&local, &peer).unwrap();
        // A second signature with the same nonce would give the key away.
        assert_eq!(swap.depositor.sign(&local, &peer), STALE);
        let theirs = swap.counterparty.sign(&peer, &local).unwrap();
        let theirs = theirs["partial_adaptor_sig"].as_str().unwrap();
        assert_eq!(swap.depositor.combine(&peer, theirs), STALE);
        assert!(swap.journal().is_empty());
        assert_eq!(swap.depositor.discard(&peer), STALE);
        assert_eq!(
            swap.depositor.discard(&local),
            Ok(json!({"discarded": true}))
        );
        assert_eq!(swap.depositor.combine(&local, theirs), STALE);
    }

    /// Two signatures for one nonce give the key away, and a copy of the process could make the second one.
    #[test]
    fn a_nonce_serves_once_also_after_a_restart() {
        let mut swap = Swap::new("nonce", refund_root(&refund_key(), DELAY).unwrap());
        let [local, peer] = swap.begin(&refund_key()).map(|nonce| nonce.unwrap());
        swap.depositor.sign(&local, &peer).unwrap();
        swap.depositor = Party::open(Role::Depositor, swap.directories[0].clone()).unwrap();
        swap.counterparty.discard(&peer).unwrap();
        let [again, fresh] = swap.begin(&refund_key()).map(|nonce| nonce.unwrap());
        assert_ne!(again, local);
        assert_eq!(
            swap.depositor.sign(&again, &peer),
            Err("nonce_already_used")
        );
        // The refused round is over, and a new one goes through.
        assert_eq!(
            swap.depositor.sign(&again, &fresh),
            Err("stale_nonce_session")
        );
        swap.counterparty.discard(&fresh).unwrap();
        let [local, peer] = swap.begin(&refund_key()).map(|nonce| nonce.unwrap());
        assert!(swap.depositor.sign(&local, &peer).is_ok());
        // Each nonce of its own and each one of the other party has a file.
        let names = |prefix: &str| {
            fs::read_dir(&swap.directories[0])
                .unwrap()
                .filter(|entry| {
                    let name = entry.as_ref().unwrap().file_name();
                    name.to_string_lossy().starts_with(prefix)
                })
                .count()
        };
        assert_eq!((names("nonce-"), names("peer-nonce-")), (3, 2));
    }

    #[test]
    fn a_round_begins_only_for_the_payout_that_the_operator_allows() {
        let mut swap = Swap::new("allowed", refund_root(&refund_key(), DELAY).unwrap());
        let allowed = fs::read_to_string(swap.directories[0].join("payout-policy")).unwrap();
        for directory in &swap.directories {
            write_policy(directory, &allowed.replace("1000000", "1000001"));
        }
        for begun in swap.begin(&refund_key()) {
            assert_eq!(begun, Err("amount_not_allowed"));
        }
        for directory in &swap.directories {
            write_policy(directory, &allowed);
        }
        for begun in swap.begin(&refund_key()) {
            assert!(begun.is_ok());
        }
    }

    /// The counterparty's program aborts before it takes its ZNN back. From then on nothing may complete the payout.
    #[test]
    fn an_abort_forgets_the_secret_and_the_signatures() {
        let mut swap = Swap::new("abort", refund_root(&refund_key(), DELAY).unwrap());
        let [local, peer] = swap.begin(&refund_key()).map(|nonce| nonce.unwrap());
        swap.depositor.sign(&local, &peer).unwrap();
        let theirs = swap.counterparty.sign(&peer, &local).unwrap();
        let theirs = theirs["partial_adaptor_sig"].as_str().unwrap();
        let combined = swap.depositor.combine(&local, theirs).unwrap();
        let ours = combined["partial_adaptor_sig"].as_str().unwrap();
        swap.counterparty.combine(&peer, ours).unwrap();
        let depositor = hex::encode(swap.depositor.point.serialize());
        assert_eq!(
            swap.counterparty.new_secret(&depositor),
            Err("session_already_initialized")
        );

        assert_eq!(swap.counterparty.abort(), json!({"aborted": true}));
        assert_eq!(
            swap.counterparty.adapt(&peer),
            Err("unavailable_presignature")
        );
        let spend = swap.spend();
        assert_eq!(
            swap.counterparty
                .begin(&depositor, &refund_key(), &swap.base_point, spend),
            Err("unavailable_secret")
        );
        let secret = swap.counterparty.new_secret(&depositor).unwrap();
        assert_ne!(secret["point"], json!(swap.point));
        // Also before a round.
        assert_eq!(
            swap.counterparty.new_secret(&depositor),
            Err("session_already_initialized")
        );
    }

    #[test]
    fn a_first_start_that_was_cut_short_leaves_no_half_of_a_key() {
        let directory = private_dir("draft");
        let (path, draft) = (
            directory.join("signing-key"),
            directory.join("signing-key.new"),
        );
        let open = || {
            Party::open(Role::Depositor, directory.clone())
                .unwrap()
                .public_key()
        };
        for length in [0, 5, 32] {
            fs::write(&draft, vec![1; length]).unwrap();
            let key = open();
            assert_ne!(fs::read(&path).unwrap(), vec![1; 32]);
            assert_eq!((open(), draft.exists()), (key, false), "{length} bytes");
            fs::remove_file(&path).unwrap();
        }
        // A key that is there stays, whatever another signer has made meanwhile.
        let key = open();
        assert!(keep_key(&directory, &path, &new_key().unwrap()).is_err());
        assert_eq!(open(), key);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_private_state_that_others_can_reach_is_refused() {
        let directory = private_dir("state");
        let open =
            || Party::open(Role::Depositor, directory.clone()).map(|party| party.public_key());
        let allow = |path: &Path, mode: u32| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap()
        };
        let key = open();
        assert!(key.is_ok());
        assert_eq!(open(), key);
        let (file, elsewhere) = (directory.join("signing-key"), directory.join("elsewhere"));
        for mode in [0o640, 0o604, 0o601] {
            allow(&file, mode);
            assert_eq!(open(), Err("unsafe_signing_key"), "{mode:o}");
        }
        allow(&file, 0o600);
        fs::rename(&file, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
        assert_eq!(open(), Err("unsafe_signing_key"));
        fs::remove_file(&file).unwrap();
        for length in [31, 33] {
            fs::write(&file, vec![1; length]).unwrap();
            allow(&file, 0o600);
            assert_eq!(open(), Err("unsafe_signing_key"), "{length} bytes");
        }
        fs::rename(&elsewhere, &file).unwrap();
        for mode in [0o750, 0o705] {
            allow(&directory, mode);
            assert_eq!(open(), Err("unsafe_private_state"), "{mode:o}");
        }
        allow(&directory, 0o700);
        assert_eq!(open(), key);
        assert_eq!(
            Party::open(Role::Depositor, file).err(),
            Some("unsafe_private_state")
        );
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_failed_journal_keeps_the_depositors_partial_back() {
        let mut swap = Swap::new("journal", refund_root(&refund_key(), DELAY).unwrap());
        let [local, peer] = swap.begin(&refund_key()).map(|nonce| nonce.unwrap());
        swap.depositor.sign(&local, &peer).unwrap();
        let theirs = swap.counterparty.sign(&peer, &local).unwrap();
        let nonce = sha256::Hash::hash(&hex::decode(&local).unwrap());
        fs::write(
            swap.directories[0].join(format!("presignature-{nonce}")),
            "taken",
        )
        .unwrap();
        assert_eq!(
            swap.depositor
                .combine(&local, theirs["partial_adaptor_sig"].as_str().unwrap()),
            Err("presignature_journal_unavailable")
        );
    }

    #[test]
    fn a_lock_fits_the_swap_of_one_depositor_key() {
        let mut swap = Swap::new("bound", refund_root(&refund_key(), DELAY).unwrap());
        let of = |party: &Party, base: &str| {
            party.swap_point(base).map(|answer| answer["point"].clone())
        };
        assert_eq!(
            of(&swap.depositor, &swap.base_point),
            Ok(json!(swap.point.clone()))
        );
        // Another swap has another key of the depositor, and so another point for the same base.
        let directory = private_dir("bound-second-depositor");
        let second = Party::open(Role::Depositor, directory.clone()).unwrap();
        assert_ne!(of(&second, &swap.base_point), Ok(json!(swap.point.clone())));
        fs::remove_dir_all(directory).unwrap();
        // A counterparty could try to make up for the other key in the base, but the base changes the scalar too.
        let base = compressed_point(&swap.base_point, "").unwrap();
        let (point, added) = bound_point(base, swap.depositor.point).unwrap();
        let (_, others) = bound_point(base, second.point).unwrap();
        let shifted = (base + (added - others).base_point_mul()).unwrap();
        assert_ne!(bound_point(shifted, second.point).unwrap().0, point);
        assert_eq!(of(&swap.counterparty, &swap.base_point), Err("wrong_party"));

        // Another base makes a point that this secret does not open, or an odd one, which a lock cannot name.
        let peer = hex::encode(swap.depositor.point.serialize());
        let (even, odd): (Vec<Point>, Vec<Point>) = (1..=64)
            .map(|byte| Scalar::from_slice(&[byte; 32]).unwrap().base_point_mul())
            .partition(|base| is_even(&bound_point(*base, swap.depositor.point).unwrap().0));
        for (base, refused) in [
            (even[0], "wrong_adaptor_point"),
            (odd[0], "odd_adaptor_point"),
        ] {
            let (base, spend) = (hex::encode(base.serialize()), swap.spend());
            assert_eq!(
                swap.counterparty.begin(&peer, &refund_key(), &base, spend),
                Err(refused)
            );
        }
        let odd = hex::encode(odd[0].serialize());
        assert_eq!(of(&swap.depositor, &odd), Err("odd_adaptor_point"));
    }

    #[test]
    fn a_payout_of_any_other_form_is_refused() {
        let swap = Swap::new("form", refund_root(&refund_key(), DELAY).unwrap());
        let refused = |change: fn(&mut Transaction), vault_sats: u64| {
            let mut tx = crate::tx_from_hex(&swap.unsigned_tx).unwrap();
            change(&mut tx);
            let spend = Spend {
                unsigned_tx: hex::encode(serialize(&tx)),
                vault_sats,
                ..swap.spend()
            };
            spend.check().err()
        };
        let accepted: [(fn(&mut Transaction), u64); 3] = [
            (|_| (), 1_000_000),
            (|tx| tx.output[0].value = Amount::from_sat(1), 1),
            (
                |tx| tx.output[0].value = Amount::from_sat(MAX_VAULT_SATS),
                MAX_VAULT_SATS,
            ),
        ];
        for (change, sats) in accepted {
            assert_eq!(refused(change, sats), None, "{sats}");
        }
        let others: [(fn(&mut Transaction), u64); 13] = [
            (|tx| tx.version = Version(2), 1_000_000),
            (|tx| tx.lock_time = LockTime::from_consensus(1), 1_000_000),
            (|tx| tx.input.push(tx.input[0].clone()), 1_000_000),
            (|tx| tx.output.push(tx.output[0].clone()), 1_000_000),
            (|tx| tx.output.clear(), 1_000_000),
            (
                |tx| tx.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]),
                1_000_000,
            ),
            (|tx| tx.input[0].witness.push([1; 64]), 1_000_000),
            (|tx| tx.input[0].sequence = Sequence(0xfffffffe), 1_000_000),
            (
                |tx| {
                    tx.output[0].script_pubkey =
                        ScriptBuf::from_bytes([&[0x00, 0x20][..], &[0x11; 32]].concat())
                },
                1_000_000,
            ),
            (
                |tx| tx.output[0].value = Amount::from_sat(999_999),
                1_000_000,
            ),
            (|_| (), 999_999),
            (|tx| tx.output[0].value = Amount::ZERO, 0),
            (
                |tx| tx.output[0].value = Amount::from_sat(MAX_VAULT_SATS + 1),
                MAX_VAULT_SATS + 1,
            ),
        ];
        for (index, (change, sats)) in others.into_iter().enumerate() {
            assert_eq!(
                refused(change, sats),
                Some("unexpected_release_profile"),
                "{index}"
            );
        }
        let vault_script = swap.spend().vault_script.replacen("5120", "0020", 1);
        let spend = Spend {
            vault_script,
            ..swap.spend()
        };
        assert_eq!(spend.check().err(), Some("invalid_vault_script"));
    }

    #[test]
    fn both_parties_refuse_a_payout_with_an_output_that_anyone_can_spend() {
        let mut swap = Swap::new("anchor", refund_root(&refund_key(), DELAY).unwrap());
        let mut tx = crate::tx_from_hex(&swap.unsigned_tx).unwrap();
        tx.output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0x02, 0x4e, 0x73]),
        });
        swap.unsigned_tx = hex::encode(serialize(&tx));
        for begun in swap.begin(&refund_key()) {
            assert_eq!(begun, Err("unexpected_release_profile"));
        }
    }

    #[test]
    fn both_parties_refuse_a_vault_with_another_script_path() {
        let refund = refund_root(&refund_key(), DELAY).unwrap();
        // The leaf that Bitcoin Core compiles from and_v(v:pk(KEY),older(6)).
        let leaf = [
            &[0x20][..],
            &hex::decode(refund_key()).unwrap(),
            &[0xad, 0x56, 0xb2],
        ]
        .concat();
        let leaf = TapNodeHash::from_script(&ScriptBuf::from_bytes(leaf), LeafVersion::TapScript);
        assert_eq!(leaf.to_byte_array(), refund);
        // The same refund beside a leaf that the depositor can spend at once.
        let at_once = [&[0x20][..], &hex::decode(refund_key()).unwrap(), &[0xac]].concat();
        let at_once =
            TapNodeHash::from_script(&ScriptBuf::from_bytes(at_once), LeafVersion::TapScript);
        let hidden = TapNodeHash::from_node_hashes(leaf, at_once).to_byte_array();
        for (name, root, accepted) in [
            ("agreed", refund, true),
            ("hidden", hidden, false),
            (
                "shorter",
                refund_root(&refund_key(), DELAY - 1).unwrap(),
                false,
            ),
            ("longer", refund_root(&refund_key(), 300).unwrap(), false),
        ] {
            let mut swap = Swap::new(name, root);
            for begun in swap.begin(&refund_key()) {
                assert_eq!(
                    begun.err(),
                    (!accepted).then_some("wrong_spend_key"),
                    "{name}"
                );
            }
        }
        let mut swap = Swap::new("another-key", refund);
        let another = hex::encode(Point::generator().serialize_xonly());
        for begun in swap.begin(&another) {
            assert_eq!(begun, Err("wrong_spend_key"));
        }
        for begun in swap.begin(&"ff".repeat(32)) {
            assert_eq!(begun, Err("invalid_refund_key"));
        }
    }

    /// A source of numbers that gives the same ones again for the same seed.
    struct Draw(u64);

    impl Draw {
        fn below(&mut self, limit: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut mixed = self.0;
            mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            ((mixed ^ (mixed >> 31)) % limit as u64) as usize
        }

        fn one_of(&mut self, texts: &[String]) -> String {
            texts[self.below(texts.len())].clone()
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Step {
        Begun,
        Signed,
        Combined,
    }

    /// A round as the rules see it: the two nonces, and the base point of the secret that it is for.
    #[derive(Clone, Debug)]
    struct KnownRound {
        step: Step,
        own: String,
        peer: String,
        base: String,
    }

    /// What the rules say of one party.
    #[derive(Default)]
    struct Known {
        round: Option<KnownRound>,
        /// The base point of its secret.
        secret: Option<String>,
        /// The nonces of the other party that it has signed for, which a restart does not change.
        served: HashSet<String>,
    }

    impl Known {
        /// Whether the party has a round with this nonce.
        fn has(&self, nonce: &str) -> bool {
            self.round.as_ref().is_some_and(|round| round.own == nonce)
        }

        fn at(&self, step: Step) -> bool {
            self.round.as_ref().is_some_and(|round| round.step == step)
        }
    }

    /// Two signers get requests in any order, many of them stale, for the other party or with somebody else's values,
    /// and start again now and then. A few rules tell what each request has to lead to. The most important follow from
    /// them: no nonce signs twice, the depositor's signature leaves only after its file is there, and after an abort or
    /// a payout the secret is gone. `LANE_A_ROUNDS` gives the first seed and the number of worlds, such as `1000:500`.
    #[test]
    fn in_any_order_each_request_gets_what_the_rules_say() {
        const STALE: Result<Value> = Err("stale_nonce_session");
        let worlds = std::env::var("LANE_A_ROUNDS").unwrap_or("1:12".to_string());
        let (first, count) = worlds.split_once(':').unwrap();
        let (first, count): (u64, u64) = (first.parse().unwrap(), count.parse().unwrap());
        let root = refund_root(&refund_key(), DELAY).unwrap();
        let mut payouts = 0u64;
        for seed in first..first + count {
            let mut draw = Draw(seed);
            let mut swap = Swap::new("random", root);
            let keys = [&swap.depositor, &swap.counterparty]
                .map(|party| hex::encode(party.point.serialize()));
            let mut points = HashMap::from([(swap.base_point.clone(), swap.point.clone())]);
            let mut bases = vec![swap.base_point.clone()];
            let mut known = [Known::default(), Known::default()];
            known[1].secret = Some(swap.base_point.clone());
            let mut nonces: Vec<String> = Vec::new();
            // Each partial signature that has left a signer, with the signer and its round.
            let mut partials: HashMap<(usize, String, String, String), String> = HashMap::new();
            let forged = format!("{}01", "00".repeat(31));
            for turn in 0..160 {
                let (side, sensible) = (draw.below(2), draw.below(4) > 0);
                let peer = known[1 - side].round.clone();
                let spend = swap.spend();
                let party = [&mut swap.depositor, &mut swap.counterparty]
                    .into_iter()
                    .nth(side)
                    .unwrap();
                let rules = &mut known[side];
                let own = match &rules.round {
                    Some(round) if sensible => round.own.clone(),
                    _ if nonces.is_empty() => "02".repeat(66),
                    _ => draw.one_of(&nonces),
                };
                // What comes next in a round, or anything.
                let request = match &rules.round {
                    None if sensible && side == 1 && rules.secret.is_none() => 7,
                    None if sensible => 0,
                    Some(round) if sensible => 1 + round.step as usize,
                    _ => draw.below(9),
                };
                let about = format!("world {seed}, turn {turn}, party {side}, request {request}");
                match request {
                    0 => {
                        let base = if sensible {
                            bases[bases.len() - 1].clone()
                        } else {
                            draw.one_of(&bases)
                        };
                        let begun = party.begin(&keys[1 - side], &refund_key(), &base, spend);
                        let refused = match &rules.secret {
                            _ if rules.round.is_some() => Some("session_already_active"),
                            None if side == 1 => Some("unavailable_secret"),
                            Some(secret) if *secret != base => Some("wrong_adaptor_point"),
                            _ => None,
                        };
                        if let Some(reason) = refused {
                            assert_eq!(begun, Err(reason), "{about}");
                            continue;
                        }
                        let nonce = begun.expect(&about)["pubnonce"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        assert!(!nonces.contains(&nonce), "{about}");
                        nonces.push(nonce.clone());
                        rules.round = Some(KnownRound {
                            step: Step::Begun,
                            own: nonce,
                            peer: String::new(),
                            base,
                        });
                    }
                    1 => {
                        let theirs = match peer {
                            Some(round) if sensible => round.own,
                            _ if nonces.is_empty() => continue,
                            _ => draw.one_of(&nonces),
                        };
                        let signed = party.sign(&own, &theirs);
                        if !rules.has(&own) || !rules.at(Step::Begun) {
                            assert_eq!(signed, STALE, "{about}");
                            continue;
                        }
                        // Whatever comes of it, the nonce has served.
                        let mut round = rules.round.take().unwrap();
                        if theirs == own {
                            assert_eq!(signed, Err("invalid_nonce_contribution"), "{about}");
                            continue;
                        }
                        if !rules.served.insert(theirs.clone()) {
                            assert_eq!(signed, Err("nonce_already_used"), "{about}");
                            continue;
                        }
                        let signed = signed.expect(&about);
                        (round.step, round.peer) = (Step::Signed, theirs);
                        if side == 0 {
                            assert_eq!(signed, json!({"partial_withheld": true}), "{about}");
                        } else {
                            let of = (side, own, round.peer.clone(), round.base.clone());
                            let partial = signed["partial_adaptor_sig"].as_str().unwrap();
                            assert_eq!(partials.insert(of, partial.to_string()), None, "{about}");
                        }
                        rules.round = Some(round);
                    }
                    2 => {
                        let wanted = rules.round.as_ref().and_then(|round| {
                            let (own, peer) = (round.own.clone(), round.peer.clone());
                            partials
                                .get(&(1 - side, peer, own, round.base.clone()))
                                .cloned()
                        });
                        let given = match (&wanted, partials.values().nth(draw.below(8))) {
                            (Some(partial), _) if sensible => partial.clone(),
                            (_, Some(partial)) => partial.clone(),
                            _ => forged.clone(),
                        };
                        let combined = party.combine(&own, &given);
                        if !rules.has(&own) {
                            assert_eq!(combined, STALE, "{about}");
                        } else if !rules.at(Step::Signed) {
                            assert_eq!(combined, Err("partial_signature_unavailable"), "{about}");
                        } else if wanted != Some(given) {
                            // The round waits for the right one.
                            assert_eq!(combined, Err("invalid_partial_signature"), "{about}");
                        } else {
                            let combined = combined.expect(&about);
                            let round = rules.round.as_mut().unwrap();
                            round.step = Step::Combined;
                            let partial = combined.get("partial_adaptor_sig");
                            assert_eq!(partial.is_some(), side == 0, "{about}");
                            if let Some(partial) = partial {
                                let of = (side, own, round.peer.clone(), round.base.clone());
                                let partial = partial.as_str().unwrap().to_string();
                                assert_eq!(partials.insert(of, partial), None, "{about}");
                            }
                        }
                    }
                    3 if side == 0 && sensible => {
                        // The depositor's part is done. It waits for the payout, and now and then for a new round.
                        if draw.below(4) == 0 {
                            assert_eq!(party.discard(&own), Ok(json!({"discarded": true})));
                            rules.round = None;
                        }
                    }
                    3 => {
                        let adapted = party.adapt(&own);
                        if side == 0 {
                            assert_eq!(adapted, Err("wrong_party"), "{about}");
                            continue;
                        }
                        if !rules.has(&own) || !rules.at(Step::Combined) {
                            assert_eq!(adapted, Err("unavailable_presignature"), "{about}");
                            continue;
                        }
                        let round = rules.round.take().unwrap();
                        assert_eq!(rules.secret.take(), Some(round.base.clone()), "{about}");
                        // The depositor has what it needs to extract the secret.
                        let nonce = sha256::Hash::hash(&hex::decode(&round.peer).unwrap());
                        let file = swap.directories[0].join(format!("presignature-{nonce}"));
                        let mut record: Value =
                            serde_json::from_str(&fs::read_to_string(file).expect(&about)).unwrap();
                        record["op"] = json!("extract");
                        record["confirmed_tx"] = adapted.expect(&about)["tx"].clone();
                        let extract = serde_json::from_value(record).unwrap();
                        let secret = crate::handle(&mut None, extract).expect(&about);
                        let secret = hex::decode(secret["secret"].as_str().unwrap()).unwrap();
                        let point = Scalar::from_slice(&secret).unwrap().base_point_mul();
                        let named = hex::encode(point.serialize_xonly());
                        assert_eq!(named, points[&round.base], "{about}");
                        payouts += 1;
                    }
                    4 => {
                        let discarded = party.discard(&own);
                        if rules.has(&own) {
                            assert_eq!(discarded, Ok(json!({"discarded": true})), "{about}");
                            rules.round = None;
                        } else {
                            assert_eq!(discarded, STALE, "{about}");
                        }
                    }
                    5 if draw.below(6) == 0 => {
                        assert_eq!(party.abort(), json!({"aborted": true}), "{about}");
                        (rules.round, rules.secret) = (None, None);
                    }
                    6 if draw.below(6) == 0 => {
                        let role = [Role::Depositor, Role::Counterparty][side];
                        *party = Party::open(role, swap.directories[side].clone()).expect(&about);
                        assert_eq!(party.public_key(), json!({"pubkey": keys[side]}), "{about}");
                        (rules.round, rules.secret) = (None, None);
                    }
                    5..=7 => {
                        let made = party.new_secret(&keys[0]);
                        let refused = match side {
                            0 => Some("wrong_party"),
                            _ if rules.round.is_some() || rules.secret.is_some() => {
                                Some("session_already_initialized")
                            }
                            _ => None,
                        };
                        if let Some(reason) = refused {
                            assert_eq!(made, Err(reason), "{about}");
                            continue;
                        }
                        let made = made.expect(&about);
                        let [base, point] = ["base_point", "point"]
                            .map(|name| made[name].as_str().unwrap().to_string());
                        assert_eq!(points.insert(base.clone(), point), None, "{about}");
                        rules.secret = Some(base.clone());
                        bases.push(base);
                    }
                    _ => {
                        let base = draw.one_of(&bases);
                        let expected = match side {
                            0 => Ok(json!({"point": points[&base]})),
                            _ => Err("wrong_party"),
                        };
                        assert_eq!(party.swap_point(&base), expected, "{about}");
                    }
                }
            }
        }
        // Two worlds come to three payouts on average. Without any the test would say little.
        assert!(4 * payouts >= count, "{payouts} payouts in {count} worlds");
    }
}
