//! Regtest scenario builder shared by the integration tests.
//!
//! It mines a real regtest chain with rust-bitcoin 0.32.11, the version the
//! Phase A verifier uses. The vault is a Taproot output with a cooperative
//! key path and the depositor's CSV leaf, and the refund is a signed
//! script-path spend, so the Phase A binary accepts the same evidence.
#![allow(dead_code)]

use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::{OP_CHECKSIGVERIFY, OP_CSV};
use bitcoin::script::Builder;
use bitcoin::secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash, TaprootBuilder, TaprootSpendInfo};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Block, CompactTarget, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxMerkleNode, TxOut, Witness,
};
use sha3::{Digest, Sha3_256};

pub const CSV_DELAY: u16 = 6;
pub const VAULT_SATS: u64 = 1_250_000;
pub const REFUND_FEE: u64 = 1_000;
pub const REGTEST_BITS: u32 = 0x207f_ffff;
/// The admission commitment the funding transaction carries in the plain
/// tests. The probe fixture derives its own from the call arguments.
pub const COMMITMENT: [u8; 32] = [0xc5; 32];

/// The SDK harness's chain ID, which the contracts' admission commitment
/// binds. The probe and contract tests check it.
pub const CHAIN_ID: &str = "2ec4956003e8ee66d5b7776357eedc548c1410231e64cf072db91a46aa667ab9";
/// The input at which the probe and contract tests deploy. Calls to a
/// missing contract fill the inputs before it.
pub const DEPLOY_INPUT: u64 = 20;
pub const RECIPIENT: [u8; 32] = [0x42; 32];

pub fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Account 0xA1 of the harness: a zero byte, then 19 bytes of 0xA1.
pub fn depositor() -> [u8; 20] {
    let mut address = [0xa1; 20];
    address[0] = 0;
    address
}

/// L1 ZNN in the SDK's 32-byte asset layout.
pub fn znn() -> [u8; 32] {
    let mut asset = [0; 32];
    asset[22..].copy_from_slice(&[0x14, 0xe6, 0x63, 0x18, 0xc6, 0x31, 0x8c, 0x63, 0x18, 0xc6]);
    asset
}

/// The ID that the harness gives a contract which account 0xA1 deploys at
/// `DEPLOY_INPUT`: the executor hashes the deployer, the deployment's input
/// index and the chain ID.
pub fn contract_id() -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(depositor());
    hash.update(DEPLOY_INPUT.to_be_bytes());
    hash.update(unhex(CHAIN_ID));
    hash.finalize().into()
}

/// The contracts' `admission_commitment` for vout 0, with account 0xA1 as
/// the depositor, ZNN, the vault amount and `RECIPIENT`.
pub fn admission_commitment(refund_key: [u8; 32]) -> [u8; 32] {
    let mut hash = Sha3_256::new_with_prefix(b"zenon-btc-vault/spv-admission/v2\0");
    hash.update(unhex(CHAIN_ID));
    hash.update(contract_id());
    hash.update(0u32.to_be_bytes());
    hash.update(depositor());
    hash.update(znn());
    hash.update(VAULT_SATS.to_be_bytes());
    hash.update(RECIPIENT);
    hash.update(refund_key);
    hash.update(CSV_DELAY.to_be_bytes());
    hash.finalize().into()
}

/// The deposit that the vault on a light client takes for the output, in ZNN's
/// smallest unit. It names the bitcoin apart from the deposit.
pub const LIGHT_DEPOSIT: u64 = 700_000_000;

/// The commitment of the vault on a light client, for the same terms and this
/// deposit.
pub fn light_commitment(refund_key: [u8; 32]) -> [u8; 32] {
    let mut hash = Sha3_256::new_with_prefix(b"zenon-btc-vault/light-admission/v1\0");
    hash.update(unhex(CHAIN_ID));
    hash.update(contract_id());
    hash.update(0u32.to_be_bytes());
    hash.update(depositor());
    hash.update(znn());
    hash.update(LIGHT_DEPOSIT.to_be_bytes());
    hash.update(VAULT_SATS.to_be_bytes());
    hash.update(RECIPIENT);
    hash.update(refund_key);
    hash.update(CSV_DELAY.to_be_bytes());
    hash.finalize().into()
}

/// Room for the hashes of 370 headers, as many as the fixture's contract
/// takes, that lives as long as the test.
pub fn hashes() -> &'static mut [[u8; 32]] {
    Box::leak(vec![[0; 32]; 370].into_boxed_slice())
}

/// The compact records of whole 80-byte headers, as a chain above the
/// checkpoint takes them.
pub fn compact(headers: &[u8]) -> Vec<u8> {
    assert!(headers.len().is_multiple_of(80), "whole headers");
    headers
        .chunks(80)
        .flat_map(|header| vault_spv::compact_header(header.try_into().unwrap()))
        .collect()
}

/// One call argument above the checkpoint: header count, the compact
/// records of whole 80-byte headers, then the proof.
pub fn evidence(headers: &[u8], proof: &[u8]) -> Vec<u8> {
    let mut bytes = ((headers.len() / 80) as u16).to_be_bytes().to_vec();
    bytes.extend(compact(headers));
    bytes.extend(proof);
    bytes
}

/// One final link's headers and proof: header count, whole headers, then
/// the proof. A final proof's argument puts the stored height first.
pub fn linked_evidence(headers: &[u8], proof: &[u8]) -> Vec<u8> {
    let mut bytes = ((headers.len() / 80) as u16).to_be_bytes().to_vec();
    bytes.extend(headers);
    bytes.extend(proof);
    bytes
}

pub struct Vault {
    pub refund: Keypair,
    pub spend_info: TaprootSpendInfo,
    pub leaf: ScriptBuf,
    pub script_pubkey: ScriptBuf,
}

impl Vault {
    pub fn new() -> Self {
        let secp = Secp256k1::new();
        let refund = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x11; 32]).unwrap());
        // Stands in for the cooperative MuSig2 key of the release path.
        let cooperative =
            Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x22; 32]).unwrap());
        let leaf = Builder::new()
            .push_x_only_key(&refund.x_only_public_key().0)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_int(i64::from(CSV_DELAY))
            .push_opcode(OP_CSV)
            .into_script();
        let spend_info = TaprootBuilder::new()
            .add_leaf(0, leaf.clone())
            .unwrap()
            .finalize(&secp, cooperative.x_only_public_key().0)
            .unwrap();
        let script_pubkey = ScriptBuf::new_p2tr_tweaked(spend_info.output_key());
        Self {
            refund,
            spend_info,
            leaf,
            script_pubkey,
        }
    }

    pub fn output_key(&self) -> [u8; 32] {
        self.spend_info
            .output_key()
            .to_x_only_public_key()
            .serialize()
    }

    pub fn refund_key(&self) -> [u8; 32] {
        self.refund.x_only_public_key().0.serialize()
    }

    pub fn refund_public_key(&self) -> PublicKey {
        self.refund.public_key()
    }

    /// A funding transaction with the vault output at `vout` 0, the
    /// admission commitment and a change output.
    pub fn funding(&self, commitment: [u8; 32]) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([0xaa; 32]), 1),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::from_slice(&[[0x5a; 64]]),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(VAULT_SATS),
                    script_pubkey: self.script_pubkey.clone(),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(commitment),
                },
                TxOut {
                    value: Amount::from_sat(48_000),
                    script_pubkey: ScriptBuf::new_p2tr_tweaked(self.spend_info.output_key()),
                },
            ],
        }
    }

    /// The depositor's signed CSV script-path refund of the funding output.
    pub fn refund(&self, funding: &Transaction) -> Transaction {
        self.refund_with_fee(funding, REFUND_FEE)
    }

    /// The same refund paying `fee`, as a fee bump replaces it.
    pub fn refund_with_fee(&self, funding: &Transaction, fee: u64) -> Transaction {
        let secp = Secp256k1::new();
        let funded = funding.output[0].clone();
        let mut refund = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(funding.compute_txid(), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_height(CSV_DELAY),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(VAULT_SATS - fee),
                script_pubkey: ScriptBuf::new_p2tr(&secp, self.refund.x_only_public_key().0, None),
            }],
        };
        let sighash = SighashCache::new(&refund)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&[funded]),
                TapLeafHash::from_script(&self.leaf, LeafVersion::TapScript),
                TapSighashType::Default,
            )
            .unwrap();
        let signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &self.refund);
        let control = self
            .spend_info
            .control_block(&(self.leaf.clone(), LeafVersion::TapScript))
            .unwrap();
        refund.input[0].witness = Witness::from_slice(&[
            signature.serialize().to_vec(),
            self.leaf.to_bytes(),
            control.serialize(),
        ]);
        refund
    }
}

/// A transaction that serializes to exactly 64 bytes, as in Phase A's test.
pub fn sixty_four_byte_transaction() -> Transaction {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([0x64; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(vec![0x51; 4]),
        }],
    };
    assert_eq!(tx.base_size(), 64);
    tx
}

/// Filler that makes the trees deeper than one level.
pub fn filler(tag: u8) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([tag; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[[tag; 72]]),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(10_000 + u64::from(tag)),
            script_pubkey: ScriptBuf::from_bytes([&[0x00, 0x14][..], &[tag; 20]].concat()),
        }],
    }
}

/// Many distinct fillers, so a block's tree is as deep as a mainnet block's.
pub fn fillers(seed: u32, count: u32) -> Vec<Transaction> {
    (seed..seed + count)
        .map(|index| {
            let tag = index.to_le_bytes();
            let mut tx = filler(tag[0]);
            let mut txid = [0; 32];
            txid[..4].copy_from_slice(&tag);
            tx.input[0].previous_output =
                OutPoint::new(bitcoin::Txid::from_byte_array(txid), index);
            tx
        })
        .collect()
}

pub fn coinbase(
    height: u32,
    witness_commitment: Option<[u8; 32]>,
    payouts: &[TxOut],
) -> Transaction {
    let mut output = vec![TxOut {
        value: Amount::from_sat(50 * 100_000_000),
        script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
    }];
    output.extend_from_slice(payouts);
    let mut witness = Witness::new();
    if let Some(commitment) = witness_commitment {
        output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(
                [&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed][..], &commitment].concat(),
            ),
        });
        witness = Witness::from_slice(&[[0u8; 32]]);
    }
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new()
                .push_int(i64::from(height))
                .push_slice(b"vault-spv")
                .into_script(),
            sequence: Sequence::MAX,
            witness,
        }],
        output,
    }
}

/// A regtest chain from genesis. `blocks[h]` is the block at height `h`.
#[derive(Clone)]
pub struct Chain {
    pub blocks: Vec<Block>,
}

impl Chain {
    pub fn new() -> Self {
        Self {
            blocks: vec![genesis_block(Network::Regtest)],
        }
    }

    pub fn tip(&self) -> &Block {
        self.blocks.last().unwrap()
    }

    pub fn height(&self) -> u32 {
        self.blocks.len() as u32 - 1
    }

    /// The chain up to and including `height`, for a competing branch.
    pub fn truncated(&self, height: u32) -> Self {
        Self {
            blocks: self.blocks[..=height as usize].to_vec(),
        }
    }

    /// Mines a block with the given transactions after the coinbase.
    /// `salt` separates blocks with equal contents on competing branches.
    pub fn mine(&mut self, transactions: Vec<Transaction>, salt: u32) -> &Block {
        self.mine_with_payouts(transactions, salt, &[])
    }

    /// Mines a block whose coinbase also pays `payouts`, before its witness
    /// commitment, as a pool that pays its miners from the coinbase does.
    pub fn mine_with_payouts(
        &mut self,
        transactions: Vec<Transaction>,
        salt: u32,
        payouts: &[TxOut],
    ) -> &Block {
        let height = self.height() + 1;
        let mut txdata = vec![coinbase(height, None, payouts)];
        txdata.extend(transactions);
        if txdata
            .iter()
            .skip(1)
            .any(|tx| tx.input.iter().any(|input| !input.witness.is_empty()))
        {
            let block = Block {
                header: self.tip().header,
                txdata: txdata.clone(),
            };
            let root = block.witness_root().unwrap();
            let commitment = Block::compute_witness_commitment(&root, &[0; 32]);
            txdata[0] = coinbase(height, Some(commitment.to_byte_array()), payouts);
        }
        let mut block = Block {
            header: Header {
                version: BlockVersion::from_consensus(0x2000_0000),
                prev_blockhash: self.tip().block_hash(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: self.tip().header.time + 600 + salt,
                bits: CompactTarget::from_consensus(REGTEST_BITS),
                nonce: 0,
            },
            txdata,
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        while block.header.validate_pow(block.header.target()).is_err() {
            block.header.nonce += 1;
        }
        assert!(block.check_merkle_root() && block.check_witness_commitment());
        self.blocks.push(block);
        self.tip()
    }

    /// Mines a block whose header commits to `merkle_root` rather than to
    /// its transactions, for leaves that are not transactions.
    pub fn mine_with_root(&mut self, txdata: Vec<Transaction>, merkle_root: [u8; 32]) -> &Block {
        let mut header = Header {
            version: BlockVersion::from_consensus(0x2000_0000),
            prev_blockhash: self.tip().block_hash(),
            merkle_root: TxMerkleNode::from_byte_array(merkle_root),
            time: self.tip().header.time + 600,
            bits: CompactTarget::from_consensus(REGTEST_BITS),
            nonce: 0,
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        self.blocks.push(Block { header, txdata });
        self.tip()
    }

    pub fn mine_empty(&mut self, count: u32, salt: u32) {
        for _ in 0..count {
            self.mine(Vec::new(), salt);
        }
    }

    /// Headers above `height`, as a contract call presents them.
    pub fn headers_after(&self, height: u32) -> Vec<u8> {
        self.blocks[height as usize + 1..]
            .iter()
            .flat_map(|block| serialize(&block.header))
            .collect()
    }

    /// Headers from genesis, as the Phase A verifier reads them.
    pub fn all_headers(&self) -> Vec<u8> {
        self.blocks
            .iter()
            .flat_map(|block| serialize(&block.header))
            .collect()
    }

    /// The height and position of a transaction in this chain.
    pub fn locate(&self, txid: bitcoin::Txid) -> (u32, u32) {
        for (height, block) in self.blocks.iter().enumerate() {
            if let Some(index) = block.txdata.iter().position(|tx| tx.compute_txid() == txid) {
                return (height as u32, index as u32);
            }
        }
        panic!("transaction is not in the chain");
    }
}

/// The sibling hashes from a leaf to the root, leaf level first.
pub fn branch(leaves: &[[u8; 32]], mut index: usize) -> Vec<[u8; 32]> {
    let mut level = leaves.to_vec();
    let mut siblings = Vec::new();
    while level.len() > 1 {
        let sibling = if index ^ 1 < level.len() {
            index ^ 1
        } else {
            index
        };
        siblings.push(level[sibling]);
        level = level
            .chunks(2)
            .map(|pair| {
                let right = pair.get(1).unwrap_or(&pair[0]);
                bitcoin::hashes::sha256d::Hash::hash(&[pair[0], *right].concat()).to_byte_array()
            })
            .collect();
        index /= 2;
    }
    siblings
}

pub fn txid_branch(block: &Block, index: u32) -> Vec<u8> {
    let leaves: Vec<_> = block
        .txdata
        .iter()
        .map(|tx| tx.compute_txid().to_byte_array())
        .collect();
    branch(&leaves, index as usize).concat()
}

pub fn wtxid_branch(block: &Block, index: u32) -> Vec<u8> {
    let leaves: Vec<_> = block
        .txdata
        .iter()
        .enumerate()
        .map(|(position, tx)| {
            if position == 0 {
                [0; 32]
            } else {
                tx.compute_wtxid().to_byte_array()
            }
        })
        .collect();
    branch(&leaves, index as usize).concat()
}

/// Encodes a txid proof in the contract argument layout, with the coinbase
/// of `block` and its txid branch.
pub fn encode_tx_proof(
    block: &Block,
    height: u32,
    index: u32,
    branch: &[u8],
    tx: &[u8],
) -> Vec<u8> {
    let coinbase = serialize(&strip(&block.txdata[0]));
    encode_tx_proof_parts(height, index, &txid_branch(block, 0), branch, &coinbase, tx)
}

/// Encodes a txid proof from its parts.
pub fn encode_tx_proof_parts(
    height: u32,
    index: u32,
    coinbase_branch: &[u8],
    branch: &[u8],
    coinbase: &[u8],
    tx: &[u8],
) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(height.to_be_bytes());
    bytes.extend(index.to_be_bytes());
    bytes.push((branch.len() / 32) as u8);
    bytes.extend(coinbase_branch);
    bytes.extend(branch);
    bytes.extend((coinbase.len() as u16).to_be_bytes());
    bytes.extend(coinbase);
    bytes.extend((tx.len() as u16).to_be_bytes());
    bytes.extend(tx);
    bytes
}

/// Encodes a witness proof in the contract argument layout.
pub fn encode_witness_proof(chain: &Chain, txid: bitcoin::Txid) -> Vec<u8> {
    let (height, index) = chain.locate(txid);
    let block = &chain.blocks[height as usize];
    let coinbase_branch = txid_branch(block, 0);
    let branch = wtxid_branch(block, index);
    let coinbase = serialize(&strip(&block.txdata[0]));
    let tx = serialize(&block.txdata[index as usize]);
    let mut bytes = Vec::new();
    bytes.extend(height.to_be_bytes());
    bytes.extend(index.to_be_bytes());
    bytes.push((branch.len() / 32) as u8);
    bytes.extend(&coinbase_branch);
    bytes.extend(&branch);
    bytes.extend([0u8; 32]);
    bytes.extend((coinbase.len() as u16).to_be_bytes());
    bytes.extend(&coinbase);
    bytes.extend((tx.len() as u16).to_be_bytes());
    bytes.extend(&tx);
    bytes
}

/// Encodes the txid proof of a transaction in this chain, without its
/// witnesses, which no txid proof needs.
pub fn tx_proof(chain: &Chain, txid: bitcoin::Txid) -> Vec<u8> {
    let (height, index) = chain.locate(txid);
    let block = &chain.blocks[height as usize];
    let tx = serialize(&strip(&block.txdata[index as usize]));
    encode_tx_proof(block, height, index, &txid_branch(block, index), &tx)
}

/// The transaction without witnesses.
pub fn strip(tx: &Transaction) -> Transaction {
    let mut stripped = tx.clone();
    for input in &mut stripped.input {
        input.witness = Witness::new();
    }
    stripped
}

pub fn xonly(bytes: [u8; 32]) -> XOnlyPublicKey {
    XOnlyPublicKey::from_slice(&bytes).unwrap()
}

/// The main scenario: funding at height 4, the refund at height 10 and six
/// refund descendants, so the tip is at height 16.
pub struct Scenario {
    pub vault: Vault,
    pub chain: Chain,
    pub funding: Transaction,
    pub refund: Transaction,
}

impl Scenario {
    pub fn new(commitment: [u8; 32]) -> Self {
        let vault = Vault::new();
        let funding = vault.funding(commitment);
        let refund = vault.refund(&funding);
        let mut chain = Chain::new();
        chain.mine_empty(3, 0);
        chain.mine(vec![filler(1), filler(2), funding.clone(), filler(3)], 0);
        chain.mine_empty(5, 0);
        chain.mine(vec![filler(4), refund.clone(), filler(5)], 0);
        chain.mine_empty(6, 0);
        assert_eq!(chain.locate(funding.compute_txid()), (4, 3));
        assert_eq!(chain.locate(refund.compute_txid()), (10, 2));
        assert_eq!(chain.height(), 16);
        Self {
            vault,
            chain,
            funding,
            refund,
        }
    }

    /// A heavier branch from height 9 that leaves the refund out of block 10
    /// and reconfirms the same signed bytes at height 11, ending at 17.
    pub fn reorganized(&self) -> Chain {
        let mut branch = self.chain.truncated(9);
        branch.mine(vec![filler(6)], 1);
        branch.mine(vec![self.refund.clone(), filler(7)], 1);
        branch.mine_empty(6, 1);
        assert_eq!(branch.locate(self.refund.compute_txid()), (11, 1));
        branch
    }
}
