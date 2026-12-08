//! Coin-split / replay-protection service (design: `_internal/designs/xbt-btc-replay-split-*`).
//!
//! Bitcoin and Bitcoin Blake2b share byte-identical history up to mainnet block 961,631 and first differ
//! at 961,632 (the BIP-110 split; BLAKE2b PoW follows at 961,640), so a coin that existed before the
//! split exists on BOTH chains under the same key and is **replayable**:
//! a spend on one chain can be copied to the other. To separate the twins the coin must be moved once on
//! the Blake2b chain in a transaction that cannot exist on the SHA256 chain, by spending it **together
//! with** a "Blake2b-Coin" (a coin mined after the fork, which exists on Blake2b only). This module:
//!   - **classifies** a UTXO as a SHA-Coin (pre-fork, replayable, needs splitting) or a Blake2b-Coin
//!     (post-fork, chain-specific) - P1;
//!   - **builds** the separating transaction - P2 (see `split::psbt`).
//!
//! Safety invariant (from the proven runbook): a separating transaction MUST have at least one
//! Blake2b-Coin input, or it is replayable. The builder enforces that; the classifier is how we check.

use std::collections::{HashMap, HashSet};

use std::path::Path;

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::transaction::Version;
use bitcoin::{
    absolute, Address, Amount, EcdsaSighashType, OutPoint, Psbt, ScriptBuf, Sequence,
    TapSighashType, Transaction, TxIn, TxOut, Txid, Witness,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::rpc::{Client, RpcError};
use crate::store::write_atomic;

/// Mainnet fork height: the FIRST block that differs between the SHA256 and Blake2b chains, so a
/// coinbase at or above it on the Blake2b chain is a Blake2b-only coin. This is the BIP-110 split at
/// **961,632**, NOT the BLAKE2b-PoW activation at 961,640: the chains already mine different blocks from
/// 961,632 (both still SHA256-difficulty until 961,640). Using 961,640 would misclassify a coin mined at
/// 961,632-639 on the Blake2b chain as a replayable SHA-Coin. Verified live 2026-11-12 (btc-core vs
/// btc-blake `getblockhash`): 961,631 identical on both, 961,632 diverges. Regtest passes its own
/// activation height (`-testactivationheight=blake2b@N`) explicitly.
pub const MAINNET_FORK_HEIGHT: u32 = 961_632;

/// Default bound on the number of ancestry lookups one classification may do, so a pathological input
/// cannot make it trace the whole chain. Real coins are a few hops from a coinbase or from the fork.
pub const DEFAULT_MAX_LOOKUPS: u32 = 200;

/// What a UTXO is, with respect to the fork.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoinKind {
    /// Pre-fork: exists on both chains under the same key, **replayable**. This is what needs splitting.
    ShaCoin,
    /// Post-fork, Blake2b-only: already chain-specific. The ingredient used to split a SHA-Coin.
    Blake2bCoin,
}

impl CoinKind {
    /// A SHA-Coin is replayable across both chains and so needs a separating move.
    pub fn needs_split(self) -> bool {
        self == CoinKind::ShaCoin
    }
}

#[derive(Debug)]
pub enum SplitError {
    Rpc(RpcError),
    /// A transaction the node returned did not parse as expected.
    Malformed(String),
    /// The ancestry trace exceeded its lookup budget; the coin's kind could not be decided cheaply.
    TooDeep,
    /// The transaction exists but has no output with this index: usually a txid pasted without its
    /// `:vout`, or with the wrong one.
    NoSuchOutput {
        txid: String,
        vout: u32,
        outputs: usize,
    },
    /// The output exists but is spent on the Blake2b chain (in a block or the mempool), so there is no
    /// Blake2b copy left to separate: typically a coin that was already split.
    AlreadySpent {
        txid: String,
        vout: u32,
    },
    /// An output of the separating transaction would be under the dust limit for its address type, so
    /// the node would refuse to relay it. `min_coin_sat` is the smallest coin value that clears every
    /// user-side output, or `None` when the output at fault is the lent marker (an operator matter).
    BelowDust {
        output: &'static str,
        value_sat: u64,
        dust_sat: u64,
        min_coin_sat: Option<u64>,
    },
    /// In a job with several destinations (design 0034), the separated output to `destination` would be
    /// under the dust limit after its share of the fees: too little value is paired with it.
    DestinationBelowDust {
        destination: String,
        value_sat: u64,
        dust_sat: u64,
    },
    /// More user coins in one job than [`MAX_SPLIT_COINS`] (design 0034).
    TooManyCoins {
        count: usize,
        max: usize,
    },
}

impl std::fmt::Display for SplitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SplitError::Rpc(e) => write!(f, "node RPC error: {e:?}"),
            SplitError::Malformed(m) => write!(f, "malformed: {m}"),
            SplitError::TooDeep => write!(f, "ancestry trace exceeded its lookup budget"),
            SplitError::NoSuchOutput {
                txid,
                vout,
                outputs,
            } => write!(
                f,
                "transaction {txid} has no output {vout} (it has {outputs}, numbered from 0); a coin is \
                 txid:vout, copy it from your wallet's coin list"
            ),
            SplitError::AlreadySpent { txid, vout } => write!(
                f,
                "coin {txid}:{vout} is already spent on the Blake2b chain, so there is nothing left to \
                 separate (it may have been separated already)"
            ),
            SplitError::BelowDust {
                output,
                value_sat,
                dust_sat,
                min_coin_sat: Some(min),
            } => write!(
                f,
                "this coin is too small for the service: the smallest coin it can separate is {min} \
                 sats ({output} would be {value_sat} sats, under the {dust_sat} sats the network \
                 relays to that address type)"
            ),
            SplitError::BelowDust {
                output,
                value_sat,
                dust_sat,
                min_coin_sat: None,
            } => write!(
                f,
                "{output} would be {value_sat} sats, under the {dust_sat}-sat dust limit; the \
                 operator must refill the markers"
            ),
            SplitError::DestinationBelowDust {
                destination,
                value_sat,
                dust_sat,
            } => write!(
                f,
                "the separated output to {destination} would be {value_sat} sats after its share of \
                 the fees, under the {dust_sat} sats the network relays to that address type; pair \
                 more coins with it, or send these coins to another of your destinations"
            ),
            SplitError::TooManyCoins { count, max } => write!(
                f,
                "a split job takes at most {max} coins, this one has {count}; split the rest in \
                 another job"
            ),
        }
    }
}

impl std::error::Error for SplitError {}

/// The facts the classifier needs about one transaction: whether it is a coinbase, the block height it
/// confirmed at (`None` if still unconfirmed), and its inputs' funding outpoints. A trait so the
/// classifier is unit-testable without a live node.
#[derive(Debug, Clone)]
pub struct TxInfo {
    pub is_coinbase: bool,
    pub height: Option<u32>,
    pub inputs: Vec<(String, u32)>,
}

pub trait TxSource {
    fn tx(&self, txid: &str) -> Result<TxInfo, SplitError>;
}

/// Classify the UTXO funded by `txid` on the Blake2b chain. A coin is a **Blake2b-Coin** iff its funding
/// ancestry includes a post-fork coinbase; otherwise it is a **SHA-Coin**. A transaction confirmed
/// before the fork short-circuits to SHA-Coin (it can have no post-fork ancestry), which keeps the trace
/// shallow for the common case. `fork_height` is the activation height (mainnet `MAINNET_FORK_HEIGHT`,
/// or the regtest value). The kind is a property of the funding transaction, so the UTXO's vout does not
/// affect it.
pub fn classify<S: TxSource>(
    src: &S,
    fork_height: u32,
    txid: &str,
    max_lookups: u32,
) -> Result<CoinKind, SplitError> {
    let mut budget = max_lookups;
    classify_tx(src, fork_height, txid, &mut budget)
}

fn classify_tx<S: TxSource>(
    src: &S,
    fork: u32,
    txid: &str,
    budget: &mut u32,
) -> Result<CoinKind, SplitError> {
    if *budget == 0 {
        return Err(SplitError::TooDeep);
    }
    *budget -= 1;
    let info = src.tx(txid)?;
    // A transaction confirmed before the fork cannot have post-fork ancestry.
    if info.height.is_some_and(|h| h < fork) {
        return Ok(CoinKind::ShaCoin);
    }
    if info.is_coinbase {
        // A coinbase at/after the fork mints a Blake2b-only coin; a pre-fork coinbase was handled above.
        return Ok(match info.height {
            Some(h) if h >= fork => CoinKind::Blake2bCoin,
            _ => CoinKind::ShaCoin,
        });
    }
    // Non-coinbase at/after the fork (or unconfirmed): Blake2b-Coin iff ANY input is a Blake2b-Coin.
    for (in_txid, _vout) in &info.inputs {
        if classify_tx(src, fork, in_txid, budget)? == CoinKind::Blake2bCoin {
            return Ok(CoinKind::Blake2bCoin);
        }
    }
    Ok(CoinKind::ShaCoin)
}

/// A [`TxSource`] backed by a bitcoind JSON-RPC client (the Blake2b node), using `getrawtransaction`
/// with verbosity (needs `txindex=1`, which our btc-blake node has). `tip` is the current block height,
/// used to turn confirmations into an absolute height.
pub struct NodeTxSource<'a> {
    rpc: &'a Client,
    tip: u32,
}

impl<'a> NodeTxSource<'a> {
    /// Build a source, reading the tip height once up front.
    pub fn new(rpc: &'a Client) -> Result<NodeTxSource<'a>, SplitError> {
        let tip = rpc
            .call("getblockcount", json!([]))
            .map_err(SplitError::Rpc)?
            .as_u64()
            .ok_or_else(|| SplitError::Malformed("getblockcount".to_owned()))?
            as u32;
        Ok(NodeTxSource { rpc, tip })
    }
}

impl TxSource for NodeTxSource<'_> {
    fn tx(&self, txid: &str) -> Result<TxInfo, SplitError> {
        let v = self
            .rpc
            .call("getrawtransaction", json!([txid, true]))
            .map_err(SplitError::Rpc)?;
        let vin = v["vin"]
            .as_array()
            .ok_or_else(|| SplitError::Malformed(format!("{txid}: no vin")))?;
        // A coinbase transaction's single input carries a "coinbase" field instead of a prevout.
        let is_coinbase = vin.first().is_some_and(|i| i.get("coinbase").is_some());
        // Absolute height from confirmations against the tip (None while unconfirmed).
        let height = v["confirmations"]
            .as_u64()
            .filter(|&c| c > 0)
            .map(|c| self.tip + 1 - c as u32);
        let inputs = if is_coinbase {
            Vec::new()
        } else {
            vin.iter()
                .filter_map(|i| {
                    let t = i["txid"].as_str()?.to_owned();
                    let n = i["vout"].as_u64()? as u32;
                    Some((t, n))
                })
                .collect()
        };
        Ok(TxInfo {
            is_coinbase,
            height,
            inputs,
        })
    }
}

// ---- P2: the separating transaction -------------------------------------------------------------

/// Basis points of the separated value taken as the project fee (0.5%).
pub const FEE_BPS: u64 = 50;

/// Highest network fee rate a split pays, in sat/vB, whatever the node estimates: a fee spike must not
/// eat a small coin. A split at this rate still confirms; one that needs more waits for the spike to pass.
pub const MAX_SPLIT_FEE_RATE: f64 = 50.0;

/// The network fee rate for a split, in sat/vB: the node's estimate, never below the node's own relay
/// minimum (`mempoolminfee`, which is 1 sat/vB on an idle chain), and never above
/// [`MAX_SPLIT_FEE_RATE`]. Either input may be missing (a chain too quiet to estimate, or regtest); with
/// neither, 1 sat/vB, the standard relay minimum. There is no flat minimum fee: a 1,000-sat floor made
/// a 250 vB split pay 4 sat/vB into blocks that took 1 (2026-12-04).
pub fn split_fee_rate(estimate_sat_vb: Option<f64>, mempool_min_sat_vb: Option<f64>) -> f64 {
    let floor = mempool_min_sat_vb.filter(|r| *r > 0.0).unwrap_or(1.0);
    estimate_sat_vb
        .filter(|r| *r > 0.0)
        .unwrap_or(floor)
        .max(floor)
        .min(MAX_SPLIT_FEE_RATE.max(floor))
}

/// Virtual size of a separating transaction, from its actual input and output scripts. Each input is
/// counted at the upper bound of its signature size, so the fee never falls under the chosen rate and a
/// rate at the relay minimum still relays. An input type we do not recognise (a script hash) counts as
/// a 110 vB legacy-style input, which is generous for the multisig it usually hides.
pub fn split_vsize(inputs: &[ScriptBuf], outputs: &[ScriptBuf]) -> u64 {
    let input_vb: f64 = inputs
        .iter()
        .map(|spk| {
            if spk.is_p2tr() {
                57.5
            } else if spk.is_p2wpkh() {
                68.5
            } else if spk.is_p2pkh() {
                148.0
            } else if spk.is_p2wsh() {
                105.0
            } else {
                110.0
            }
        })
        .sum();
    // Each output: 8 value + 1 length + script. Overhead: version, locktime, counts, segwit marker.
    let output_vb: f64 = outputs.iter().map(|o| 9.0 + o.len() as f64).sum();
    (10.5 + input_vb + output_vb).ceil() as u64
}

/// The network fee in sats for `vsize` at `rate_sat_vb`, rounded up.
pub fn split_network_fee(rate_sat_vb: f64, vsize: u64) -> u64 {
    (rate_sat_vb * vsize as f64).ceil() as u64
}

/// The smallest amount an output to `spk` may carry and still be relayed, by Bitcoin Core's standard
/// dust rule (3,000 sat/kvB): 330 sats to a taproot or P2WSH address, 294 to native segwit, 540 to
/// P2SH and 546 to legacy. A node with a higher `dustrelayfee` would refuse more; `/split/submit` turns
/// that refusal into words.
pub fn dust_limit_sat(spk: &bitcoin::Script) -> u64 {
    spk.minimal_non_dust().to_sat()
}

/// The smallest separated value whose service fee output (to `fee_spk`, at [`FEE_BPS`]) and separated
/// output (to `dest_spk`, after `network_fee_sat`) both clear dust. With a taproot fee address the fee
/// output decides it: 0.5% reaches 330 sats at 65,801 sats (the fee rounds up).
pub fn min_split_value_sat(
    fee_spk: &bitcoin::Script,
    dest_spk: &bitcoin::Script,
    network_fee_sat: u64,
) -> u64 {
    let fee_dust = dust_limit_sat(fee_spk);
    let by_fee = if fee_dust == 0 {
        0
    } else {
        (fee_dust - 1) * 10_000 / FEE_BPS + 1
    };
    let dest_floor = dust_limit_sat(dest_spk) + network_fee_sat;
    let mut v = by_fee.max(dest_floor);
    while v.saturating_sub(project_fee_sat(v, FEE_BPS)) < dest_floor {
        v += 1;
    }
    v
}

/// A UTXO offered as an input to a separating transaction, with its classified kind and value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitInput {
    pub txid: String,
    pub vout: u32,
    pub kind: CoinKind,
    pub value_sat: u64,
}

/// A validated separating plan: the chosen inputs are safe to build into one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitPlan {
    /// Total input value across all inputs.
    pub total_sat: u64,
    /// Value in SHA-Coins being separated; the project fee is charged on this.
    pub sha_value_sat: u64,
    /// The project fee at [`FEE_BPS`] of `sha_value_sat`.
    pub fee_sat: u64,
}

/// The project fee on a separated amount: `bps` basis points of `sha_value_sat`, rounded up so a tiny
/// amount still pays at least one sat.
pub fn project_fee_sat(sha_value_sat: u64, bps: u64) -> u64 {
    if sha_value_sat == 0 || bps == 0 {
        0
    } else {
        sha_value_sat.saturating_mul(bps).div_ceil(10_000).max(1)
    }
}

/// Validate a proposed input set for a **separating** transaction and compute its plan. Two invariants,
/// proven in the runbook, are safety-critical: (1) at least one input is a **Blake2b-Coin**, or the
/// transaction is valid on the SHA256 chain too and is **replayable** (the whole point is a
/// non-replayable move); and (2) at least one input is a **SHA-Coin**, or there is nothing to separate.
/// Each input's kind comes from `classify`. Returns the plan (totals + fee).
pub fn validate_split_inputs(inputs: &[SplitInput]) -> Result<SplitPlan, SplitError> {
    if inputs.is_empty() {
        return Err(SplitError::Malformed("no inputs".to_owned()));
    }
    let has_blake2b = inputs.iter().any(|i| i.kind == CoinKind::Blake2bCoin);
    if !has_blake2b {
        return Err(SplitError::Malformed(
            "a separating transaction must include at least one Blake2b-Coin, or it is replayable"
                .to_owned(),
        ));
    }
    let sha_value_sat: u64 = inputs
        .iter()
        .filter(|i| i.kind == CoinKind::ShaCoin)
        .map(|i| i.value_sat)
        .sum();
    if sha_value_sat == 0 {
        return Err(SplitError::Malformed(
            "no SHA-Coin among the inputs: nothing to separate".to_owned(),
        ));
    }
    let total_sat: u64 = inputs.iter().map(|i| i.value_sat).sum();
    Ok(SplitPlan {
        total_sat,
        sha_value_sat,
        fee_sat: project_fee_sat(sha_value_sat, FEE_BPS),
    })
}

/// An input prepared for the PSBT: its classified kind + value, its prevout scriptPubKey, and the full
/// previous transaction. The builder sets `witness_utxo` (segwit/taproot) and `non_witness_utxo` (BIP174
/// requires it for non-witness inputs, and many hardware signers want it for segwit v0), so an out-of-
/// band signer can sign from the PSBT alone. The kind is DERIVED from the chain by [`prepare_input`],
/// never supplied by the caller, so a mislabelled coin cannot slip a replayable input into a build.
#[derive(Debug, Clone)]
pub struct PreparedInput {
    pub input: SplitInput,
    pub script_pubkey: ScriptBuf,
    pub prev_tx: Transaction,
}

/// Prepare an input of the move from the Blake2b node: fetch its full funding transaction, read the
/// prevout's value + scriptPubKey from it, and CLASSIFY its kind on-chain (never trusting a caller tag).
/// `fork_height` is the classifier boundary (mainnet [`MAINNET_FORK_HEIGHT`], or the regtest value).
/// Needs `txindex` on the node (`getrawtransaction` of an arbitrary funding tx).
pub fn prepare_input(
    rpc: &Client,
    fork_height: u32,
    txid: &str,
    vout: u32,
) -> Result<PreparedInput, SplitError> {
    let hex = rpc
        .call("getrawtransaction", json!([txid, false]))
        .map_err(SplitError::Rpc)?;
    let hex = hex
        .as_str()
        .ok_or_else(|| SplitError::Malformed(format!("{txid}: no raw tx")))?;
    let prev_tx: Transaction = deserialize_hex(hex)
        .map_err(|e| SplitError::Malformed(format!("{txid}: prev tx decode: {e}")))?;
    let out = prev_tx
        .output
        .get(vout as usize)
        .ok_or_else(|| SplitError::NoSuchOutput {
            txid: txid.to_owned(),
            vout,
            outputs: prev_tx.output.len(),
        })?;
    // The funding transaction says what the coin was; only the UTXO set says it is still there. Without
    // this, an already separated coin classifies as a SHA-Coin again and the job fails only at submit.
    // `include_mempool` so a spend still waiting for a block counts as spent.
    let utxo = rpc
        .call("gettxout", json!([txid, vout, true]))
        .map_err(SplitError::Rpc)?;
    if utxo.is_null() {
        return Err(SplitError::AlreadySpent {
            txid: txid.to_owned(),
            vout,
        });
    }
    let value_sat = out.value.to_sat();
    let script_pubkey = out.script_pubkey.clone();
    let src = NodeTxSource::new(rpc)?;
    let kind = classify(&src, fork_height, txid, DEFAULT_MAX_LOOKUPS)?;
    Ok(PreparedInput {
        input: SplitInput {
            txid: txid.to_owned(),
            vout,
            kind,
            value_sat,
        },
        script_pubkey,
        prev_tx,
    })
}

/// Directly verify a coin is a valid marker: it must NOT exist on the SHA256 chain, so a transaction
/// spending it can never be replayed there. This is the same -5 existence test [`verify_separation`]
/// uses (so it needs a synced txindex on the SHA256 node) and is independent of the fork-height constant.
/// Call it before lending a coin as the marker.
pub fn verify_marker(btc_rpc: &Client, marker_txid: &str) -> Result<(), SplitError> {
    require_txindex(btc_rpc)?;
    if exists_on_node(btc_rpc, marker_txid)? {
        return Err(SplitError::Malformed(format!(
            "{marker_txid} exists on the SHA256 chain; not a Blake2b-only marker, it would not make the \
             move non-replayable"
        )));
    }
    Ok(())
}

/// The SECURITY gate of `/split/submit`: validate a user-signed PSBT before we co-sign our marker. All
/// three must hold or we refuse. (a) The submitted transaction is byte-for-byte the one we built
/// (`expected_unsigned_tx_hex`), so the user cannot have changed an output after we picked the marker and
/// fee. (b) Every input EXCEPT our `marker` is signed with an ALL-family sighash (0x01 or the fork's
/// 0x21, both parse to `All`), NEVER ANYONECANPAY/NONE/SINGLE - an ANYONECANPAY input could be lifted
/// into a SHA256-funded transaction and replayed. (c) Our marker input is left unsigned (we add the only
/// signature on it). It parses the PSBT read-only; the caller co-signs and broadcasts the ORIGINAL
/// base64, so a 0x21 sighash byte is never rewritten (which would invalidate the user's signature).
pub fn validate_user_signed(
    expected_unsigned_tx_hex: &str,
    submitted_psbt_b64: &str,
    daemon_inputs: &[OutPoint],
) -> Result<(), SplitError> {
    use std::str::FromStr;
    let psbt = Psbt::from_str(submitted_psbt_b64)
        .map_err(|e| SplitError::Malformed(format!("psbt: {e}")))?;
    if serialize_hex(&psbt.unsigned_tx) != expected_unsigned_tx_hex {
        return Err(SplitError::Malformed(
            "submitted transaction does not match the one we built".to_owned(),
        ));
    }
    for (i, txin) in psbt.unsigned_tx.input.iter().enumerate() {
        let input = &psbt.inputs[i];
        if daemon_inputs.contains(&txin.previous_output) {
            // Our inputs: the lent marker, and (since #314) any SHA-Coin that sits in our own hot funding
            // wallet, which the user cannot sign because its key is on the engine host. Both must be left
            // UNSIGNED here - the daemon adds the only signatures on them at co-sign (extended invariant
            // (c), which before #314 was the marker alone). We re-check them for an ALL-family sighash
            // AFTER co-signing (`verify_cosigned_all_family`), so they are held to the same bar as a user
            // input despite not being signed yet.
            if input_all_family(input).is_some() {
                return Err(SplitError::Malformed(
                    "a daemon-signed input (the marker, or a hot funding-wallet coin) must be left unsigned for us to co-sign".to_owned(),
                ));
            }
            continue;
        }
        // A user input must be signed with an ALL-family sighash. NONE here means the user has not signed
        // an input that is theirs to sign.
        match input_all_family(input) {
            Some(true) => {}
            Some(false) => {
                return Err(SplitError::Malformed(format!(
                    "user input {i} is not signed with SIGHASH_ALL (ANYONECANPAY/NONE/SINGLE would be replayable)"
                )))
            }
            None => {
                return Err(SplitError::Malformed(format!(
                    "user input {i} is not signed"
                )))
            }
        }
    }
    Ok(())
}

/// After the daemon co-signs, EVERY input of the resulting PSBT must carry an ALL-family signature
/// before we broadcast (#314). The byte-for-byte unsigned-tx check (a) does not cover per-input PSBT
/// fields such as the sighash flag, and whoever submitted the PSBT controls those, so an input the
/// daemon just signed is re-verified here exactly like a user input: a non-ALL or still-unsigned input
/// fails closed. This is the backstop that lets `validate_user_signed` accept a daemon-owned input as
/// unsigned without ever broadcasting one that is not finally ALL-signed.
pub fn verify_cosigned_all_family(cosigned_psbt_b64: &str) -> Result<(), SplitError> {
    use std::str::FromStr;
    let psbt = Psbt::from_str(cosigned_psbt_b64)
        .map_err(|e| SplitError::Malformed(format!("co-signed psbt: {e}")))?;
    for (i, input) in psbt.inputs.iter().enumerate() {
        match input_all_family(input) {
            Some(true) => {}
            Some(false) => {
                return Err(SplitError::Malformed(format!(
                    "input {i} is not signed with SIGHASH_ALL after co-sign"
                )))
            }
            None => {
                return Err(SplitError::Malformed(format!(
                    "input {i} is unsigned after co-sign"
                )))
            }
        }
    }
    Ok(())
}

/// Whether a PSBT input is signed, and if so whether with an ALL-family sighash. `None` = no signature
/// in any form (partial or finalized). `Some(true)` = signed ALL-family (0x01, or the fork's 0x21, or
/// taproot DEFAULT/ALL). `Some(false)` = signed with a non-ALL sighash (ANYONECANPAY/NONE/SINGLE), which
/// would be replayable. A signer may leave the signature as a PSBT partial_sig/tap_key_sig OR already
/// FINALIZE the input (Bitcoin Core does the latter when it can fully satisfy one), so both forms are read.
fn input_all_family(input: &bitcoin::psbt::Input) -> Option<bool> {
    if !input.partial_sigs.is_empty() {
        Some(
            input
                .partial_sigs
                .values()
                .all(|s| s.sighash_type == EcdsaSighashType::All),
        )
    } else if let Some(s) = input.tap_key_sig.as_ref() {
        Some(matches!(
            s.sighash_type,
            TapSighashType::Default | TapSighashType::All
        ))
    } else if let Some(w) = input.final_script_witness.as_ref() {
        Some(w.iter().next().map(sig_is_all_family).unwrap_or(false))
    } else {
        input.final_script_sig.as_ref().map(|ss| {
            first_push(ss)
                .map(|s| sig_is_all_family(&s))
                .unwrap_or(false)
        })
    }
}

/// Is a raw signature's sighash flag an ALL-family one (never ANYONECANPAY/NONE/SINGLE)? A 64-byte
/// Schnorr signature is taproot SIGHASH_DEFAULT (= ALL); otherwise the last byte is the sighash flag
/// (ECDSA DER+flag or a 65-byte Schnorr+flag), ALL being `(flag & 0x1f) == 1` with the ANYONECANPAY bit
/// `0x80` clear (so the fork's `0x21` also passes). Too-short bytes fail closed.
fn sig_is_all_family(sig: &[u8]) -> bool {
    match sig.len() {
        0..=63 => false,
        64 => true,
        n => {
            let flag = sig[n - 1];
            (flag & 0x1f) == 0x01 && (flag & 0x80) == 0
        }
    }
}

/// The first pushed data in a scriptSig (the signature, for a finalized legacy P2PKH input).
fn first_push(script: &bitcoin::Script) -> Option<Vec<u8>> {
    use bitcoin::script::Instruction;
    script.instructions().flatten().find_map(|ins| match ins {
        Instruction::PushBytes(b) => Some(b.as_bytes().to_vec()),
        _ => None,
    })
}

/// The most user coins one split job takes (design 0034, owner 2026-12-05): it keeps the transaction,
/// the signing on a hardware wallet and a fee bump manageable.
pub const MAX_SPLIT_COINS: usize = 20;

/// One destination of a split job and the SHA-Coin value paired to it (design 0034).
#[derive(Debug, Clone)]
pub struct SplitDest {
    pub address: Address,
    pub sha_value_sat: u64,
}

/// What one destination of a split receives, and the fee shares taken from its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitOutput {
    pub value_sat: u64,
    pub fee_share_sat: u64,
    pub network_fee_share_sat: u64,
}

/// `total` shared in proportion to `weights`, each share rounded down, the remainder added to the share
/// of the largest weight (the first, on a tie), so the shares add up to `total` exactly. Empty weights,
/// or weights that sum to 0, get nothing.
pub fn proportional_shares(total: u64, weights: &[u64]) -> Vec<u64> {
    let sum: u128 = weights.iter().map(|&w| u128::from(w)).sum();
    if sum == 0 {
        return vec![0; weights.len()];
    }
    let mut shares: Vec<u64> = weights
        .iter()
        .map(|&w| (u128::from(total) * u128::from(w) / sum) as u64)
        .collect();
    let rest = total - shares.iter().sum::<u64>();
    let largest = (0..weights.len())
        .max_by(|&a, &b| weights[a].cmp(&weights[b]).then(b.cmp(&a)))
        .unwrap_or(0);
    shares[largest] += rest;
    shares
}

/// The separated outputs of a job with several destinations (design 0034): each destination receives
/// its SHA-Coin value minus its share of the service fee `fee_sat` and of the user's network fee
/// `user_network_fee_sat`, both shared in proportion to value ([`proportional_shares`]). Refused, naming
/// the destination, when an output would be under its dust limit.
pub fn split_outputs(
    dests: &[(String, ScriptBuf, u64)],
    fee_sat: u64,
    user_network_fee_sat: u64,
) -> Result<Vec<SplitOutput>, SplitError> {
    let weights: Vec<u64> = dests.iter().map(|d| d.2).collect();
    let fee_shares = proportional_shares(fee_sat, &weights);
    let net_shares = proportional_shares(user_network_fee_sat, &weights);
    dests
        .iter()
        .zip(fee_shares.into_iter().zip(net_shares))
        .map(|((name, spk, value), (fee_share, net_share))| {
            let value_sat = value.saturating_sub(fee_share).saturating_sub(net_share);
            let dust_sat = dust_limit_sat(spk);
            if value_sat < dust_sat {
                return Err(SplitError::DestinationBelowDust {
                    destination: name.clone(),
                    value_sat,
                    dust_sat,
                });
            }
            Ok(SplitOutput {
                value_sat,
                fee_share_sat: fee_share,
                network_fee_share_sat: net_share,
            })
        })
        .collect()
}

/// The part of a split's network fee the user pays: what the transaction needs at the chosen rate
/// (`needed_sat`) beyond what the consumed marker (`marker_sat`) already pays. Usually nothing: a
/// 300-sat marker pays a two-output split in full up to about 1.35 sat/vB (design 0035).
pub fn user_network_fee_sat(needed_sat: u64, marker_sat: u64) -> u64 {
    needed_sat.saturating_sub(marker_sat)
}

/// Build the UNSIGNED separating PSBT with a consumed marker (design 0035). Constructed directly (NOT via
/// a funding wallet), so it can mix inputs from two owners - the user's SHA-Coin(s) and our Blake2b-Coin
/// marker - which `walletcreatefundedpsbt` on one wallet cannot. Every input carries `witness_utxo`.
/// Two outputs, in order: (a) the user's separated value to `dest`, the SHA value minus the project fee
/// and the user's part of the network fee; (b) the project fee (0.5% of the SHA value, charged in XBT
/// on the Blake2b side) to `fee_addr`, ours. There is no marker change: the marker's whole value goes to
/// the network fee, so no output of ours links one user's split to the next.
/// `needed_fee_sat` is the network fee the transaction needs at the chosen rate; the user pays only
/// [`user_network_fee_sat`] of it. The invariant (>=1 Blake2b-Coin, >=1 SHA-Coin) is re-checked, so a
/// bad call cannot produce a replayable transaction. The user signs their input first; we co-sign only
/// the marker last (daemon `/split/submit`). Returns the base64 PSBT.
pub fn build_split_psbt(
    inputs: &[PreparedInput],
    dest: &Address,
    fee_addr: &Address,
    needed_fee_sat: u64,
) -> Result<String, SplitError> {
    let sha_value_sat = inputs
        .iter()
        .filter(|i| i.input.kind == CoinKind::ShaCoin)
        .map(|i| i.input.value_sat)
        .sum();
    build_split_psbt_to(
        inputs,
        &[SplitDest {
            address: dest.clone(),
            sha_value_sat,
        }],
        fee_addr,
        needed_fee_sat,
    )
}

/// [`build_split_psbt`] for a job with several destinations (design 0034): one separated output per
/// entry of `dests`, in order, then the service fee output. `dests` carries each destination's paired
/// SHA-Coin value; together they must be exactly the SHA-Coin inputs. The service fee (0.5% of the
/// total) and the user's part of the network fee are shared in proportion to value ([`split_outputs`]).
/// At most [`MAX_SPLIT_COINS`] user coins.
pub fn build_split_psbt_to(
    inputs: &[PreparedInput],
    dests: &[SplitDest],
    fee_addr: &Address,
    needed_fee_sat: u64,
) -> Result<String, SplitError> {
    let plan = validate_split_inputs(&inputs.iter().map(|i| i.input.clone()).collect::<Vec<_>>())?;
    let coins = inputs
        .iter()
        .filter(|i| i.input.kind == CoinKind::ShaCoin)
        .count();
    if coins > MAX_SPLIT_COINS {
        return Err(SplitError::TooManyCoins {
            count: coins,
            max: MAX_SPLIT_COINS,
        });
    }
    if dests.is_empty() || dests.iter().map(|d| d.sha_value_sat).sum::<u64>() != plan.sha_value_sat
    {
        return Err(SplitError::Malformed(
            "the destinations' values do not add up to the coins being separated".into(),
        ));
    }
    let marker_sum: u64 = inputs
        .iter()
        .filter(|i| i.input.kind == CoinKind::Blake2bCoin)
        .map(|i| i.input.value_sat)
        .sum();
    let network_fee_sat = user_network_fee_sat(needed_fee_sat, marker_sum);
    // Every output must clear dust, or the node refuses the transaction only after the user has
    // signed it on their device (2026-12-04, `dust-nonanchor`). Refuse here, before anything is signed.
    let min_coin_sat = min_split_value_sat(
        &fee_addr.script_pubkey(),
        &dests[0].address.script_pubkey(),
        network_fee_sat,
    );
    let mut checks = Vec::new();
    if let [only] = dests {
        // One destination: the error names the smallest coin that would do.
        checks.push((
            "your separated output",
            plan.sha_value_sat
                .saturating_sub(plan.fee_sat)
                .saturating_sub(network_fee_sat),
            only.address.script_pubkey(),
        ));
    }
    checks.push((
        "the service fee output",
        plan.fee_sat,
        fee_addr.script_pubkey(),
    ));
    for (output, value_sat, spk) in checks {
        let dust_sat = dust_limit_sat(&spk);
        if value_sat < dust_sat {
            return Err(SplitError::BelowDust {
                output,
                value_sat,
                dust_sat,
                min_coin_sat: Some(min_coin_sat),
            });
        }
    }
    let shares = split_outputs(
        &dests
            .iter()
            .map(|d| {
                (
                    d.address.to_string(),
                    d.address.script_pubkey(),
                    d.sha_value_sat,
                )
            })
            .collect::<Vec<_>>(),
        plan.fee_sat,
        network_fee_sat,
    )?;
    let input = inputs
        .iter()
        .map(|i| {
            let txid =
                i.input.txid.parse::<Txid>().map_err(|e| {
                    SplitError::Malformed(format!("bad txid {}: {e}", i.input.txid))
                })?;
            Ok(TxIn {
                previous_output: OutPoint {
                    txid,
                    vout: i.input.vout,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
        })
        .collect::<Result<Vec<_>, SplitError>>()?;
    let tx = Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input,
        output: dests
            .iter()
            .zip(&shares)
            .map(|(d, o)| TxOut {
                value: Amount::from_sat(o.value_sat),
                script_pubkey: d.address.script_pubkey(),
            })
            .chain(std::iter::once(TxOut {
                value: Amount::from_sat(plan.fee_sat),
                script_pubkey: fee_addr.script_pubkey(),
            }))
            .collect(),
    };
    let mut psbt =
        Psbt::from_unsigned_tx(tx).map_err(|e| SplitError::Malformed(format!("psbt: {e}")))?;
    for (slot, inp) in psbt.inputs.iter_mut().zip(inputs) {
        let txout = TxOut {
            value: Amount::from_sat(inp.input.value_sat),
            script_pubkey: inp.script_pubkey.clone(),
        };
        // Taproot: witness_utxo only. Segwit v0: both. Legacy (P2PKH/P2SH): non_witness_utxo (BIP174
        // requires it for non-witness inputs; stock/hardware signers reject a PSBT that lacks it).
        if inp.script_pubkey.is_p2tr() {
            slot.witness_utxo = Some(txout);
        } else {
            slot.non_witness_utxo = Some(inp.prev_tx.clone());
            if inp.script_pubkey.is_witness_program() {
                slot.witness_utxo = Some(txout);
            }
        }
    }
    Ok(psbt.to_string())
}

// ---- P5c: verify a separation --------------------------------------------------------------------

/// Confirmations a separating transaction must have on the Blake2b chain before it is trusted. The
/// low-hashrate Blake2b chain has frequent short reorgs, so the runbook waits this many (not 1 or 2).
pub const MIN_SEPARATION_CONFIRMATIONS: u32 = 12;

/// Refuse to verify unless the SHA256 node has a fully synced `txindex`. This is safety-critical:
/// `getrawtransaction` returns the "not found" code (-5) for ANY confirmed transaction that is not in
/// the mempool when txindex is off, so without this guard a replayable SHA-Coin's own funding
/// transaction would be read as **absent** and the move declared `separated` - telling the operator the
/// SHA256 side is safe to spend when it is not. `getindexinfo "txindex"` returns `{}` when no index is
/// configured, or `{"txindex":{"synced":bool,...}}`.
pub fn require_txindex(rpc: &Client) -> Result<(), SplitError> {
    let info = rpc
        .call("getindexinfo", json!(["txindex"]))
        .map_err(SplitError::Rpc)?;
    if info["txindex"]["synced"].as_bool().unwrap_or(false) {
        Ok(())
    } else {
        Err(SplitError::Malformed(
            "the SHA256 node has no synced txindex; it cannot tell an absent input from an unindexed \
             one (getrawtransaction returns -5 for both), so a separation cannot be verified safely"
                .to_owned(),
        ))
    }
}

/// Does `funding_txid` exist on the given node? Only a genuine "not found" (RPC code -5) counts as
/// absent; any other RPC error is surfaced, never silently read as absence (a false "absent" on the
/// SHA256 node would wrongly declare a move non-replayable). Call [`require_txindex`] on the node first,
/// or a confirmed-but-unindexed transaction will look absent. Shared by the daemon handler and the
/// regtest test so there is one existence check, not two.
pub fn exists_on_node(rpc: &Client, funding_txid: &str) -> Result<bool, SplitError> {
    match rpc.call("getrawtransaction", json!([funding_txid, false])) {
        Ok(_) => Ok(true),
        Err(RpcError::Rpc { code: -5, .. }) => Ok(false),
        Err(e) => Err(SplitError::Rpc(e)),
    }
}

/// The result of verifying a separating transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Separation {
    /// At least one input does not exist on the SHA256 chain, so the transaction can never be replayed
    /// there - the coin is separated.
    pub separated: bool,
    /// The input (funding txid) that exists only on the Blake2b chain, if any.
    pub sha256_only_input: Option<String>,
    /// Confirmations on the Blake2b chain.
    pub confirmations: u32,
    /// Whether it is confirmed deep enough to be safe from a reorg.
    pub deep_enough: bool,
}

impl Separation {
    /// Fully done: separated AND confirmed deep enough. This is the gate before an operator declares a
    /// coin split and before it is safe to spend the SHA256 side.
    pub fn is_final(&self) -> bool {
        self.separated && self.deep_enough
    }
}

/// Verify that a Blake2b separating transaction has actually separated the coin. It is separated iff at
/// least one of its `inputs` does **not** exist on the SHA256 chain (so the whole transaction is invalid
/// there and can never be replayed). `exists_on_sha256(funding_txid)` checks whether an input's funding
/// transaction exists on the SHA256 node; the first input that does not is the proof. `confirmations` is
/// the transaction's depth on the Blake2b chain. Pure (the chain lookups are passed in) so it is
/// unit-testable without a node.
pub fn verify_separation<F, E>(
    inputs: &[(String, u32)],
    confirmations: u32,
    mut exists_on_sha256: F,
) -> Result<Separation, E>
where
    F: FnMut(&str) -> Result<bool, E>,
{
    let mut sha256_only_input = None;
    for (funding_txid, _vout) in inputs {
        if !exists_on_sha256(funding_txid)? {
            sha256_only_input = Some(funding_txid.clone());
            break;
        }
    }
    Ok(Separation {
        separated: sha256_only_input.is_some(),
        sha256_only_input,
        confirmations,
        deep_enough: confirmations >= MIN_SEPARATION_CONFIRMATIONS,
    })
}

// ---- P3: survey a wallet (what needs splitting, what can split it) -------------------------------

/// One wallet UTXO to be surveyed.
#[derive(Debug, Clone)]
pub struct WalletUtxo {
    pub txid: String,
    pub vout: u32,
    pub value_sat: u64,
}

/// The result of surveying a wallet: the SHA-Coins that still need separating, and the Blake2b-Coins
/// available to separate them with (the "ingredients", e.g. our mining rewards). A SHA-Coin can be
/// separated when at least one ingredient exists.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Survey {
    pub to_split: Vec<SplitInput>,
    pub ingredients: Vec<SplitInput>,
}

impl Survey {
    /// Whether every SHA-Coin found can be separated with the ingredients on hand (one per move, but an
    /// ingredient's change is itself an ingredient, so one is enough to start).
    pub fn can_split(&self) -> bool {
        self.to_split.is_empty() || !self.ingredients.is_empty()
    }
}

/// Classify every wallet UTXO and partition it into SHA-Coins (replayable, need separating) and
/// Blake2b-Coins (chain-specific, usable as the separating ingredient). This is what the service shows a
/// user: "these coins need splitting; here is what can split them." Each classification is bounded by
/// `max_lookups`.
pub fn survey_wallet<S: TxSource>(
    src: &S,
    fork_height: u32,
    utxos: &[WalletUtxo],
    max_lookups: u32,
) -> Result<Survey, SplitError> {
    let mut survey = Survey::default();
    for u in utxos {
        let kind = classify(src, fork_height, &u.txid, max_lookups)?;
        let input = SplitInput {
            txid: u.txid.clone(),
            vout: u.vout,
            kind,
            value_sat: u.value_sat,
        };
        match kind {
            CoinKind::ShaCoin => survey.to_split.push(input),
            CoinKind::Blake2bCoin => survey.ingredients.push(input),
        }
    }
    Ok(survey)
}

// ---- P3: the lent-marker pool (reservation + privacy) -------------------------------------------

/// How long a reserved marker is held for a job before it auto-releases (the user never broadcast), so
/// an abandoned job cannot hold or drain the pool. An hour is ample for signing a PSBT out of band.
pub const MARKER_RESERVATION_SECS: u64 = 3600;

/// How long a Build under the split token holds its marker (design 0037 Decision 4): public Builds cost
/// the caller nothing, so a short window keeps an abandoned or hostile one from holding the pool.
/// Fifteen minutes is enough to sign one PSBT and paste it back; a failed Submit keeps it.
pub const SPLIT_PUBLIC_RESERVATION_SECS: u64 = 15 * 60;

/// The smallest coin the pool uses as a marker: 294 sats, the smallest output a refill can create to a
/// native segwit address. The marker is consumed into the network fee (design 0035), so an input has no
/// dust limit of its own; a marker smaller than the fee a split needs only means the user pays the rest.
pub const MIN_MARKER_SAT: u64 = 294;

/// The largest coin the pool uses as a marker. A consumed marker goes whole to the network fee, so a
/// big coin of the funding wallet, if ever chosen, would be burned. This bounds what one split can cost
/// the service to 1,000 sats (the size of the markers made before design 0035; refills are about 300).
/// A larger coin is never a marker: it stays in the wallet for refills.
pub const MAX_MARKER_SAT: u64 = 1_000;

/// Whether a coin's value is in the marker range, [`MIN_MARKER_SAT`] to [`MAX_MARKER_SAT`].
pub fn marker_sized(value_sat: u64) -> bool {
    (MIN_MARKER_SAT..=MAX_MARKER_SAT).contains(&value_sat)
}

/// A Blake2b-Coin from our own mining, spent as the separating marker. Its whole value goes to the
/// split's network fee (design 0035), so each split uses up one marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marker {
    pub txid: String,
    pub vout: u32,
    pub value_sat: u64,
}

/// The coin offered as a marker is the change of a previous split; using it would chain users'
/// transactions together through our change (a privacy leak), so the pool refuses it.
#[derive(Debug, PartialEq, Eq)]
pub struct TaintedChange;

/// A pool of lent Blake2b-Coin markers. Pure in-memory state (the daemon persists it) enforcing the two
/// rules the marker scheme needs:
/// (1) a marker is reserved to at most ONE job at a time and a reservation EXPIRES after
/// [`MARKER_RESERVATION_SECS`], so a user who never broadcasts cannot hold or drain the pool; and
/// (2) no output of a split is ever reused as a future marker - otherwise every user's split would
/// spend a coin of the previous one, chaining all users into one common-input cluster. Splits made
/// before design 0035 returned the marker as change, and those txids stay tainted; since then a split
/// returns none, and the daemon's scan skips the fee address. Markers come only from our mining.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct MarkerPool {
    available: Vec<Marker>,
    reserved: HashMap<String, (Marker, u64)>, // job_id -> (marker, reserved_at unix)
    tainted: HashSet<String>, // txids of our own split change, never usable as markers
}

impl MarkerPool {
    /// Add a marker from our mining. Refused if the coin is the change of a previous split. Returns
    /// whether it was newly added (idempotent for a coin already held or reserved).
    /// A coin outside the marker range ([`marker_sized`]) is not added (`Ok(false)`).
    pub fn add_marker(&mut self, m: Marker) -> Result<bool, TaintedChange> {
        if self.is_tainted(&m.txid) {
            return Err(TaintedChange);
        }
        if !marker_sized(m.value_sat) || self.holds(&m.txid, m.vout) {
            return Ok(false);
        }
        self.available.push(m);
        Ok(true)
    }

    /// Whether `txid` is the change of one of our splits (never lendable).
    pub fn is_tainted(&self, txid: &str) -> bool {
        self.tainted.contains(txid)
    }

    /// Whether the pool already holds this coin, available or reserved.
    pub fn holds(&self, txid: &str, vout: u32) -> bool {
        let held = |v: &Marker| v.txid == txid && v.vout == vout;
        self.available.iter().any(held) || self.reserved.values().any(|(r, _)| held(r))
    }

    /// Reserve a marker for `job_id` (idempotent: the same job keeps its marker). `None` if the pool is
    /// empty. Call [`MarkerPool::expire`] first to reclaim stale reservations. Uses the SMALLEST
    /// marker in the marker range ([`marker_sized`]): the marker is consumed into the fee, so the
    /// smallest costs the service least. A coin outside the range (one held from before the range
    /// existed) is never chosen.
    pub fn reserve(&mut self, job_id: &str, now: u64) -> Option<Marker> {
        if let Some((m, _)) = self.reserved.get(job_id) {
            return Some(m.clone());
        }
        let i = self
            .available
            .iter()
            .enumerate()
            .filter(|(_, m)| marker_sized(m.value_sat))
            .min_by_key(|(_, m)| m.value_sat)
            .map(|(i, _)| i)?;
        let m = self.available.remove(i);
        self.reserved.insert(job_id.to_owned(), (m.clone(), now));
        Some(m)
    }

    /// Drop a job's reserved marker WITHOUT returning it to the pool: the coin turned out spent or gone
    /// at build, so lending it again would fail every later build.
    pub fn discard(&mut self, job_id: &str) -> Option<Marker> {
        self.reserved.remove(job_id).map(|(m, _)| m)
    }

    /// The marker currently reserved for `job_id`, if any (so `/split/submit` can learn which input is
    /// ours without trusting the caller).
    pub fn reserved_marker(&self, job_id: &str) -> Option<Marker> {
        self.reserved.get(job_id).map(|(m, _)| m.clone())
    }

    /// Release reservations older than `timeout` back to the pool; returns the freed job ids (so a
    /// caller tracking per-job state can drop them too).
    pub fn expire(&mut self, now: u64, timeout: u64) -> Vec<String> {
        self.expire_with(now, |_| timeout)
    }

    /// [`Self::expire`] with a timeout per job, so public and operator reservations can differ.
    pub fn expire_with(&mut self, now: u64, timeout_of: impl Fn(&str) -> u64) -> Vec<String> {
        let stale: Vec<String> = self
            .reserved
            .iter()
            .filter(|(j, (_, at))| now.saturating_sub(*at) > timeout_of(j))
            .map(|(j, _)| j.clone())
            .collect();
        for j in &stale {
            if let Some((m, _)) = self.reserved.remove(j) {
                self.available.push(m);
            }
        }
        stale
    }

    /// Explicitly release a job's reservation (aborted before broadcast); the marker returns to the pool.
    pub fn release(&mut self, job_id: &str) {
        if let Some((m, _)) = self.reserved.remove(job_id) {
            self.available.push(m);
        }
    }

    /// The job broadcast its split: the marker is spent on-chain, so drop the reservation WITHOUT
    /// returning it to the pool. Returns the consumed marker. Since design 0035 a split returns no
    /// marker change, so nothing is tainted: the tainted set only keeps the change of earlier splits.
    /// The service fee output is kept out of the pool by address instead (the daemon's marker scan
    /// skips every coin paid to a configured fee address).
    pub fn consume(&mut self, job_id: &str) -> Option<Marker> {
        self.reserved.remove(job_id).map(|(m, _)| m)
    }

    /// Drop every lendable marker that is no longer among the wallet's unspent coins (`unspent`, the
    /// whole `listunspent`), so a marker spent outside a split (swept, or spent by swap funding) stops
    /// being counted and lent. Reserved markers are left to their job. Returns how many were dropped.
    pub fn retain_unspent(&mut self, unspent: &HashSet<(String, u32)>) -> usize {
        let before = self.available.len();
        self.available
            .retain(|m| unspent.contains(&(m.txid.clone(), m.vout)));
        before - self.available.len()
    }

    pub fn available_count(&self) -> usize {
        self.available
            .iter()
            .filter(|m| marker_sized(m.value_sat))
            .count()
    }
    pub fn tainted_count(&self) -> usize {
        self.tainted.len()
    }
    pub fn reserved_count(&self) -> usize {
        self.reserved.len()
    }
}

/// Display metadata for a pending split job (#218): the amounts, inputs and destination known at build
/// time, parked so a successful `/split/submit` can turn them into a persisted history entry with the
/// broadcast txid. Not the unsigned tx (that is `jobs`); this is only for the History ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitMeta {
    /// Total value of the SHA-Coins being separated (the value the dest receives, minus fees).
    pub protected_sat: u64,
    /// The project fee charged on the separated value.
    pub fee_sat: u64,
    /// The SHA-Coins being split, as `"txid:vout"`.
    pub inputs: Vec<String>,
    /// The destination address the protected coin is sent to.
    pub dest: String,
}

/// A completed split operation, persisted so it shows in the History ledger alongside swaps (#218).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitRecord {
    pub txid: String,
    /// Unix seconds when the split was broadcast.
    pub time: u64,
    pub protected_sat: u64,
    pub fee_sat: u64,
    pub inputs: Vec<String>,
    pub dest: String,
}

/// The persisted split-service state: the lent-marker [`MarkerPool`] plus the pending jobs (the exact
/// unsigned transaction we built per job, so `/split/submit` can require the submitted PSBT to be the
/// very transaction we built and reserved a marker for). Persisted to `split.json` in the data dir, so a
/// reserved marker or a pending job survives a daemon restart (else a restart could double-lend a marker).
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct SplitState {
    pub pool: MarkerPool,
    /// job_id -> the exact unsigned transaction we built (hex), matched byte-for-byte at submit.
    jobs: HashMap<String, String>,
    /// job_id -> build-time display metadata (#218), moved into `history` on a successful submit.
    /// `#[serde(default)]` so an existing split.json without it still loads.
    #[serde(default)]
    meta: HashMap<String, SplitMeta>,
    /// job_id -> the job's SHA-Coin inputs that the daemon's own hot funding wallet holds and will sign
    /// at submit (#314), as `"txid:vout"`. Empty/absent for the ordinary user-held-coin job (the user
    /// signs those out of band). The marker is always daemon-signed and is tracked by the pool, not here.
    #[serde(default)]
    daemon_inputs: HashMap<String, Vec<String>>,
    /// job_ids whose MARKER is signed by the user, not the daemon (#310): cold / descriptor-backed
    /// Blake2b funding is watch-only, so the user signs every input, including the lent marker, out of
    /// band. Absent/not-present means the daemon signs the marker (hot, #314) - `#[serde(default)]` so a
    /// job persisted before #310 keeps the hot behaviour.
    #[serde(default)]
    user_signed_markers: std::collections::HashSet<String>,
    /// Completed splits, newest appended last (#218). `#[serde(default)]` for backward-compatible load.
    #[serde(default)]
    history: Vec<SplitRecord>,
    /// Jobs built under the split token (design 0037 Decision 3), so a public caller can act only on
    /// its own jobs. `#[serde(default)]`: a split.json written before this field loads unchanged.
    #[serde(default)]
    public_jobs: HashSet<String>,
    /// Jobs whose `/split/submit` is running right now. In memory only: a cancel must not return a
    /// marker that may be broadcast this very moment.
    #[serde(skip)]
    submitting: HashSet<String>,
    /// Funding-wallet coins found not to be markers (a pre-fork coin, or one that also exists on
    /// SHA256), as `"txid:vout"`, so the marker scan does not look them up again. In memory only.
    #[serde(skip)]
    not_markers: HashSet<String>,
}

/// Why a job could not be cancelled.
#[derive(Debug, PartialEq, Eq)]
pub enum CancelRefused {
    /// No such job, or it already expired, was cancelled or was broadcast.
    Unknown,
    /// Its submit is running now; the marker may be on its way to the network.
    Submitting,
}

impl SplitState {
    /// Load from `path`, or a fresh empty state if it is absent or unreadable.
    pub fn load(path: &Path) -> SplitState {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Persist atomically (same `write_atomic` the engine uses).
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        write_atomic(
            path,
            &serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?,
        )
    }

    /// Record the exact unsigned tx built for `job_id` (its marker is already reserved in the pool).
    pub fn set_job(&mut self, job_id: &str, unsigned_tx_hex: String) {
        self.jobs.insert(job_id.to_owned(), unsigned_tx_hex);
    }

    /// Park the build-time display metadata for `job_id` (#218), consumed by [`record_submit`].
    pub fn set_meta(&mut self, job_id: &str, meta: SplitMeta) {
        self.meta.insert(job_id.to_owned(), meta);
    }

    /// Record the job's SHA-Coin inputs that the daemon's hot funding wallet holds and will sign at
    /// submit (#314). `"txid:vout"` strings, matching how a coin is named elsewhere.
    pub fn set_daemon_inputs(&mut self, job_id: &str, inputs: Vec<String>) {
        self.daemon_inputs.insert(job_id.to_owned(), inputs);
    }

    /// The daemon-signed SHA-Coin inputs recorded for `job_id` (#314), or empty for a user-held job.
    pub fn daemon_inputs(&self, job_id: &str) -> &[String] {
        self.daemon_inputs
            .get(job_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Record that `job_id`'s marker is signed by the USER, not the daemon (#310, cold/descriptor-backed
    /// watch-only funding). A hot job never calls this, so the default (absent) means daemon-signed.
    pub fn set_user_signed_marker(&mut self, job_id: &str) {
        self.user_signed_markers.insert(job_id.to_owned());
    }

    /// Whether `job_id`'s marker is signed by the user (#310), i.e. the daemon must NOT co-sign it.
    pub fn is_user_signed_marker(&self, job_id: &str) -> bool {
        self.user_signed_markers.contains(job_id)
    }

    /// On a successful broadcast, append a completed-split history entry (#218) from the job's parked
    /// metadata plus the broadcast `txid` and `time`, and drop the metadata. If the metadata is absent
    /// (a job built before this field existed), a minimal entry is still recorded so the split shows.
    pub fn record_submit(&mut self, job_id: &str, txid: String, time: u64) {
        let m = self.meta.remove(job_id);
        self.history.push(SplitRecord {
            txid,
            time,
            protected_sat: m.as_ref().map(|m| m.protected_sat).unwrap_or(0),
            fee_sat: m.as_ref().map(|m| m.fee_sat).unwrap_or(0),
            inputs: m.as_ref().map(|m| m.inputs.clone()).unwrap_or_default(),
            dest: m.map(|m| m.dest).unwrap_or_default(),
        });
    }

    /// The completed-split history, oldest first (the GUI sorts for display) (#218).
    pub fn history(&self) -> &[SplitRecord] {
        &self.history
    }

    /// The exact unsigned tx we built for `job_id`, to match a submitted PSBT against.
    pub fn job(&self, job_id: &str) -> Option<&str> {
        self.jobs.get(job_id).map(String::as_str)
    }

    /// Release every job whose marker reservation has expired (user never submitted): the marker returns
    /// to the pool and the stale job is dropped. A job built under the split token expires after
    /// `public_timeout`, any other after `operator_timeout` (design 0037 Decision 4). A job whose
    /// Submit is running never expires: its marker may be on its way to the network. Call before
    /// reserving.
    pub fn expire(&mut self, now: u64, operator_timeout: u64, public_timeout: u64) {
        let (public, submitting) = (&self.public_jobs, &self.submitting);
        let stale = self.pool.expire_with(now, |j| {
            if submitting.contains(j) {
                u64::MAX
            } else if public.contains(j) {
                public_timeout
            } else {
                operator_timeout
            }
        });
        for job_id in stale {
            self.drop_job(&job_id);
        }
    }

    /// The most reservations the split token may hold at once (design 0037 Decision 4): half of the
    /// lendable pool (available plus reserved), rounded down, at least one. The rest stays for the
    /// operator, so a flood of public Builds cannot lock the operator out.
    pub fn public_cap(&self) -> usize {
        ((self.pool.available_count() + self.pool.reserved_count()) / 2).max(1)
    }

    /// Reservations held by jobs built under the split token.
    pub fn public_reserved_count(&self) -> usize {
        self.public_jobs
            .iter()
            .filter(|j| self.pool.reserved_marker(j).is_some())
            .count()
    }

    /// How many markers a public Build could reserve now: what is available, within the public cap.
    pub fn public_room(&self) -> usize {
        self.pool.available_count().min(
            self.public_cap()
                .saturating_sub(self.public_reserved_count()),
        )
    }

    /// Record that `job_id` was made under the split token (design 0037 Decision 3).
    pub fn mark_public(&mut self, job_id: &str) {
        self.public_jobs.insert(job_id.to_owned());
    }

    /// Whether `job_id` was made under the split token.
    pub fn is_public(&self, job_id: &str) -> bool {
        self.public_jobs.contains(job_id)
    }

    /// Release a reservation whose build failed: the marker returns to the pool and the job is gone.
    pub fn release_job(&mut self, job_id: &str) {
        self.pool.release(job_id);
        self.public_jobs.remove(job_id);
    }

    fn drop_job(&mut self, job_id: &str) {
        self.public_jobs.remove(job_id);
        self.jobs.remove(job_id);
        self.meta.remove(job_id);
        self.daemon_inputs.remove(job_id);
        self.user_signed_markers.remove(job_id);
    }

    /// Whether the marker scan should look at this funding-wallet coin: not split change, not already
    /// in the pool, not known to be no marker, and in the marker range ([`marker_sized`]).
    pub fn marker_candidate(&self, txid: &str, vout: u32, value_sat: u64) -> bool {
        marker_sized(value_sat)
            && !self.pool.is_tainted(txid)
            && !self.pool.holds(txid, vout)
            && !self.not_markers.contains(&format!("{txid}:{vout}"))
    }

    /// Remember that a funding-wallet coin is not a marker.
    pub fn note_not_marker(&mut self, txid: &str, vout: u32) {
        self.not_markers.insert(format!("{txid}:{vout}"));
    }

    /// Mark a job's submit as running; `false` if it already is (a second submit of the same job).
    pub fn begin_submit(&mut self, job_id: &str) -> bool {
        self.submitting.insert(job_id.to_owned())
    }

    /// The job's submit ended, whatever the outcome.
    pub fn end_submit(&mut self, job_id: &str) {
        self.submitting.remove(job_id);
    }

    /// The marker a cancellable job holds: the job exists, holds a marker and is not being submitted.
    /// The caller checks the marker is still unspent on the node before calling [`Self::cancel_job`].
    pub fn cancellable(&self, job_id: &str) -> Result<Marker, CancelRefused> {
        if self.submitting.contains(job_id) {
            return Err(CancelRefused::Submitting);
        }
        match (
            self.jobs.contains_key(job_id),
            self.pool.reserved_marker(job_id),
        ) {
            (true, Some(m)) => Ok(m),
            _ => Err(CancelRefused::Unknown),
        }
    }

    /// End a job before broadcast and return its marker to the pool at once (the user pressed Cancel,
    /// or started a new build). Re-checks [`Self::cancellable`] under the same lock.
    pub fn cancel_job(&mut self, job_id: &str) -> Result<Marker, CancelRefused> {
        let m = self.cancellable(job_id)?;
        self.pool.release(job_id);
        self.drop_job(job_id);
        Ok(m)
    }

    /// End a job whose marker turned out spent or gone: the marker leaves the pool for good.
    pub fn discard_job(&mut self, job_id: &str) {
        self.pool.discard(job_id);
        self.drop_job(job_id);
    }

    /// The job's marker was spent on-chain: drop the job and its reservation. Returns the consumed
    /// marker. No taint entry (design 0035): the split has no marker change.
    pub fn finish_job(&mut self, job_id: &str) -> Option<Marker> {
        self.jobs.remove(job_id);
        self.daemon_inputs.remove(job_id);
        self.user_signed_markers.remove(job_id);
        self.public_jobs.remove(job_id);
        self.pool.consume(job_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr_spk(addr: &str) -> ScriptBuf {
        addr.parse::<Address<_>>()
            .unwrap()
            .assume_checked()
            .script_pubkey()
    }

    /// Regression (2026-12-04): a two-input P2WPKH split with three outputs at the node's 1 sat/vB
    /// estimate paid a flat 1,000 sats (about 4 sat/vB). It must pay about its size in sats.
    #[test]
    fn split_fee_follows_the_estimate_without_a_flat_floor() {
        let wpkh = addr_spk("bc1qrm2pk0kmgfacft7tf2prevzs95d0g9lyrz3h0k");
        let tr = addr_spk("bc1pe62v4m0p6njpxn2ej9hx307tm0xlccnxe652vxk9r76g2qync7sqkfly4t");
        let vsize = split_vsize(&[wpkh.clone(), wpkh.clone()], &[wpkh.clone(), tr, wpkh]);
        // Measured on mainnet: such a split is 251 vB; the estimate may round up, never down.
        assert!((251..=260).contains(&vsize), "vsize {vsize}");
        let fee = split_network_fee(split_fee_rate(Some(1.0), Some(1.0)), vsize);
        assert_eq!(fee, vsize, "1 sat/vB pays its size, not a flat 1,000");
        assert!(fee < 1000);
    }

    #[test]
    fn split_fee_rate_is_floored_at_the_node_minimum_and_capped() {
        assert_eq!(split_fee_rate(None, None), 1.0);
        assert_eq!(split_fee_rate(Some(0.5), Some(1.0)), 1.0);
        assert_eq!(split_fee_rate(None, Some(2.0)), 2.0);
        assert_eq!(split_fee_rate(Some(6.0), Some(1.0)), 6.0);
        assert_eq!(split_fee_rate(Some(500.0), Some(1.0)), MAX_SPLIT_FEE_RATE);
        // A node minimum above the cap wins: below it the split would not relay at all.
        assert_eq!(split_fee_rate(Some(80.0), Some(70.0)), 70.0);
    }

    #[test]
    fn split_vsize_counts_each_input_type() {
        let tr = addr_spk("bc1pe62v4m0p6njpxn2ej9hx307tm0xlccnxe652vxk9r76g2qync7sqkfly4t");
        let pkh = addr_spk("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2");
        let one_tr = split_vsize(std::slice::from_ref(&tr), std::slice::from_ref(&tr));
        let one_pkh = split_vsize(&[pkh], &[tr]);
        assert_eq!(
            one_pkh - one_tr,
            91,
            "legacy input 148 vB against taproot 57.5"
        );
    }

    /// A mock chain: txid -> TxInfo, for unit-testing the classifier without a node.
    struct Mock(HashMap<&'static str, TxInfo>);
    impl TxSource for Mock {
        fn tx(&self, txid: &str) -> Result<TxInfo, SplitError> {
            self.0
                .get(txid)
                .cloned()
                .ok_or_else(|| SplitError::Malformed(format!("unknown {txid}")))
        }
    }
    fn cb(height: u32) -> TxInfo {
        TxInfo {
            is_coinbase: true,
            height: Some(height),
            inputs: vec![],
        }
    }
    fn tx(height: u32, inputs: &[(&'static str, u32)]) -> TxInfo {
        TxInfo {
            is_coinbase: false,
            height: Some(height),
            inputs: inputs.iter().map(|(t, n)| ((*t).to_owned(), *n)).collect(),
        }
    }

    /// A source that reports the node's "no such transaction" (-5), exactly as a real Blake2b node
    /// does for a txid that is not on its chain. Used to pin the error shape the daemon maps to the
    /// plain-language #200 message.
    struct NotFound;
    impl TxSource for NotFound {
        fn tx(&self, _txid: &str) -> Result<TxInfo, SplitError> {
            Err(SplitError::Rpc(RpcError::Rpc {
                code: -5,
                message: "No such mempool or blockchain transaction".to_owned(),
            }))
        }
    }

    const FORK: u32 = 100;

    #[test]
    fn a_coin_absent_from_the_chain_surfaces_as_rpc_minus5() {
        // classify of a txid not on the Blake2b chain propagates the node's -5 as SplitError::Rpc, the
        // shape split_classify matches to return a plain "not on the Blake2b chain" 422 (#200) instead
        // of leaking the raw node error.
        let err = classify(&NotFound, FORK, "ghost", 50).unwrap_err();
        assert!(matches!(
            err,
            SplitError::Rpc(RpcError::Rpc { code: -5, .. })
        ));
    }

    #[test]
    fn a_prefork_coinbase_is_a_sha_coin() {
        let m = Mock(HashMap::from([("cbpre", cb(50))]));
        assert_eq!(classify(&m, FORK, "cbpre", 50).unwrap(), CoinKind::ShaCoin);
    }

    #[test]
    fn a_postfork_coinbase_is_a_blake2b_coin() {
        let m = Mock(HashMap::from([("cbpost", cb(120))]));
        assert_eq!(
            classify(&m, FORK, "cbpost", 50).unwrap(),
            CoinKind::Blake2bCoin
        );
    }

    #[test]
    fn a_prefork_funded_coin_is_a_sha_coin_without_tracing_past_the_fork() {
        // A tx confirmed before the fork short-circuits: its ancestry is never consulted.
        let m = Mock(HashMap::from([("pre", tx(60, &[("whatever", 0)]))]));
        // Budget of 1 proves no ancestry lookup happens for a pre-fork tx.
        assert_eq!(classify(&m, FORK, "pre", 1).unwrap(), CoinKind::ShaCoin);
    }

    #[test]
    fn a_coin_spending_a_blake2b_coin_is_a_blake2b_coin() {
        // post-fork tx whose input traces to a post-fork coinbase.
        let m = Mock(HashMap::from([
            ("spend", tx(130, &[("cbpost", 0), ("other", 1)])),
            ("cbpost", cb(125)),
            ("other", cb(80)), // a pre-fork coinbase input
        ]));
        assert_eq!(
            classify(&m, FORK, "spend", 50).unwrap(),
            CoinKind::Blake2bCoin
        );
    }

    #[test]
    fn a_postfork_tx_spending_only_prefork_coins_is_a_sha_coin() {
        // Replayable in practice (this is exactly what the split must avoid creating), but by
        // classification it is a SHA-Coin: no post-fork ancestry.
        let m = Mock(HashMap::from([
            ("spend", tx(130, &[("p1", 0), ("p2", 0)])),
            ("p1", tx(40, &[("x", 0)])), // pre-fork, short-circuits
            ("p2", cb(30)),              // pre-fork coinbase
        ]));
        assert_eq!(classify(&m, FORK, "spend", 50).unwrap(), CoinKind::ShaCoin);
    }

    #[test]
    fn the_lookup_budget_bounds_the_trace() {
        // A chain of post-fork non-coinbase txs longer than the budget returns TooDeep rather than
        // tracing forever.
        let mut h = HashMap::new();
        h.insert("t0", tx(130, &[("t1", 0)]));
        h.insert("t1", tx(129, &[("t2", 0)]));
        h.insert("t2", tx(128, &[("t3", 0)]));
        let m = Mock(h);
        assert!(matches!(
            classify(&m, FORK, "t0", 2),
            Err(SplitError::TooDeep)
        ));
    }

    // ---- P2: separating-transaction invariants ----

    fn si(kind: CoinKind, value_sat: u64) -> SplitInput {
        SplitInput {
            txid: "t".to_owned(),
            vout: 0,
            kind,
            value_sat,
        }
    }

    #[test]
    fn project_fee_is_half_a_percent_rounded_up_and_at_least_one() {
        assert_eq!(project_fee_sat(1_000_000, FEE_BPS), 5_000); // 0.5% of 1,000,000
        assert_eq!(project_fee_sat(10_001, FEE_BPS), 51); // 50.005 -> ceil 51
        assert_eq!(project_fee_sat(1, FEE_BPS), 1); // tiny amount still pays 1
        assert_eq!(project_fee_sat(0, FEE_BPS), 0);
        assert_eq!(project_fee_sat(1_000_000, 0), 0);
    }

    #[test]
    fn a_split_without_a_blake2b_coin_is_refused_as_replayable() {
        let inputs = [si(CoinKind::ShaCoin, 1_000_000), si(CoinKind::ShaCoin, 500)];
        let err = validate_split_inputs(&inputs).unwrap_err();
        assert!(matches!(err, SplitError::Malformed(m) if m.contains("replayable")));
    }

    #[test]
    fn a_split_without_a_sha_coin_has_nothing_to_separate() {
        let inputs = [si(CoinKind::Blake2bCoin, 10_000)];
        let err = validate_split_inputs(&inputs).unwrap_err();
        assert!(matches!(err, SplitError::Malformed(m) if m.contains("nothing to separate")));
    }

    #[test]
    fn empty_inputs_are_refused() {
        assert!(matches!(
            validate_split_inputs(&[]),
            Err(SplitError::Malformed(_))
        ));
    }

    #[test]
    fn a_valid_split_charges_the_fee_on_the_sha_value_only() {
        // One SHA-Coin (separated) + one Blake2b-Coin (the ingredient).
        let inputs = [
            si(CoinKind::ShaCoin, 1_010_115),
            si(CoinKind::Blake2bCoin, 10_238),
        ];
        let plan = validate_split_inputs(&inputs).unwrap();
        assert_eq!(plan.total_sat, 1_020_353);
        assert_eq!(plan.sha_value_sat, 1_010_115); // fee is on the separated value, not the ingredient
        assert_eq!(plan.fee_sat, project_fee_sat(1_010_115, FEE_BPS)); // 0.5%
    }

    // ---- P2: the unsigned builder (pure, no node) ----

    fn spk(n: u8) -> ScriptBuf {
        use bitcoin::hashes::Hash as _;
        ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([n; 20]))
    }
    fn addr(n: u8) -> Address {
        Address::from_script(&spk(n), bitcoin::Network::Regtest).unwrap()
    }
    fn prev_tx_for(spk: &ScriptBuf, value_sat: u64) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(value_sat),
                script_pubkey: spk.clone(),
            }],
        }
    }
    fn prepared_spk(
        txid_byte: u8,
        spk: ScriptBuf,
        kind: CoinKind,
        value_sat: u64,
    ) -> PreparedInput {
        PreparedInput {
            input: SplitInput {
                txid: format!("{txid_byte:064x}"),
                vout: 0,
                kind,
                value_sat,
            },
            prev_tx: prev_tx_for(&spk, value_sat),
            script_pubkey: spk,
        }
    }
    fn prepared(n: u8, kind: CoinKind, value_sat: u64) -> PreparedInput {
        prepared_spk(n, spk(n), kind, value_sat)
    }

    #[test]
    fn build_lays_out_dest_and_fee_and_consumes_the_marker() {
        use std::str::FromStr;
        // A 300-sat marker, a split that needs 500: the marker pays 300, the user the other 200.
        let inputs = [
            prepared(1, CoinKind::ShaCoin, 1_000_000),
            prepared(2, CoinKind::Blake2bCoin, 300),
        ];
        let needed = 500;
        let b64 = build_split_psbt(&inputs, &addr(3), &addr(4), needed).unwrap();
        let psbt = Psbt::from_str(&b64).unwrap();
        // Every input carries witness_utxo (so an out-of-band signer can sign).
        assert_eq!(psbt.inputs.len(), 2);
        assert_eq!(
            psbt.inputs[0].witness_utxo.as_ref().unwrap().value,
            Amount::from_sat(1_000_000)
        );
        assert_eq!(
            psbt.inputs[1].witness_utxo.as_ref().unwrap().value,
            Amount::from_sat(300)
        );
        // Two outputs: dest = sha - fee - the user's share; the fee to us; no marker change.
        let fee = project_fee_sat(1_000_000, FEE_BPS);
        let out = &psbt.unsigned_tx.output;
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].value, Amount::from_sat(1_000_000 - fee - 200));
        assert_eq!(out[0].script_pubkey, spk(3));
        assert_eq!(out[1].value, Amount::from_sat(fee));
        assert_eq!(out[1].script_pubkey, spk(4));
        // The whole marker and the user's share are the network fee, exactly what was needed.
        let outputs: u64 = out.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(1_000_000 + 300 - outputs, needed);
        // Segwit v0 inputs also carry non_witness_utxo (BIP174 / hardware-signer compatibility).
        assert!(psbt.inputs[0].non_witness_utxo.is_some());
        assert!(psbt.inputs[1].non_witness_utxo.is_some());
        // Unsigned: no witness or script_sig on any input.
        assert!(psbt
            .unsigned_tx
            .input
            .iter()
            .all(|i| i.witness.is_empty() && i.script_sig.is_empty()));
    }

    #[test]
    fn build_sets_utxo_fields_per_input_type() {
        use bitcoin::hashes::Hash as _;
        use std::str::FromStr;
        let p2pkh = ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::from_byte_array([9u8; 20]));
        let p2tr = {
            let mut v = vec![0x51u8, 0x20];
            v.extend_from_slice(&[0xabu8; 32]);
            ScriptBuf::from(v)
        };
        assert!(p2tr.is_p2tr() && !p2pkh.is_witness_program());
        let inputs = [
            prepared_spk(0x14, p2pkh, CoinKind::ShaCoin, 1_000_000), // legacy user coin
            prepared_spk(0x20, p2tr, CoinKind::Blake2bCoin, 10_000), // taproot marker
        ];
        let b64 = build_split_psbt(&inputs, &addr(3), &addr(4), 500).unwrap();
        let psbt = Psbt::from_str(&b64).unwrap();
        // Legacy input: non_witness_utxo only.
        assert!(psbt.inputs[0].non_witness_utxo.is_some());
        assert!(psbt.inputs[0].witness_utxo.is_none());
        // Taproot input: witness_utxo only.
        assert!(psbt.inputs[1].witness_utxo.is_some());
        assert!(psbt.inputs[1].non_witness_utxo.is_none());
    }

    #[test]
    fn build_refuses_without_a_marker() {
        let inputs = [prepared(1, CoinKind::ShaCoin, 1_000_000)];
        assert!(build_split_psbt(&inputs, &addr(3), &addr(4), 500).is_err());
    }

    fn marker_of(n: u8, value_sat: u64) -> Marker {
        Marker {
            txid: format!("{n:064x}"),
            vout: 0,
            value_sat,
        }
    }

    #[test]
    fn the_pool_uses_the_smallest_marker_in_the_marker_range() {
        let mut p = MarkerPool::default();
        p.add_marker(marker_of(1, 1_000)).unwrap();
        p.add_marker(marker_of(2, 300)).unwrap();
        p.add_marker(marker_of(3, 600)).unwrap();
        // Under the minimum, or over the maximum: not added, so never consumed. A big coin of the
        // funding wallet must never be burned as a split's network fee.
        assert_eq!(p.add_marker(marker_of(4, 293)), Ok(false));
        assert_eq!(p.add_marker(marker_of(5, 1_001)), Ok(false));
        assert_eq!(p.add_marker(marker_of(6, 50_000)), Ok(false));
        assert_eq!(p.available_count(), 3);
        assert_eq!(p.reserve("a", 0).unwrap().value_sat, 300);
        assert_eq!(p.reserve("b", 0).unwrap().value_sat, 600);
        assert_eq!(p.reserve("c", 0).unwrap().value_sat, 1_000);
        assert!(p.reserve("d", 0).is_none());
    }

    #[test]
    fn a_discarded_marker_does_not_come_back() {
        let mut p = MarkerPool::default();
        p.add_marker(marker_of(1, 500)).unwrap();
        p.add_marker(marker_of(2, 1_000)).unwrap();
        assert_eq!(p.reserve("a", 0).unwrap().value_sat, 500);
        p.discard("a");
        assert_eq!(p.reserve("b", 0).unwrap().value_sat, 1_000);
        assert_eq!(p.available_count(), 0);
    }

    #[test]
    fn cancel_returns_the_marker_at_once_and_ends_the_job() {
        let mut st = SplitState::default();
        st.pool.add_marker(marker_of(1, 1_000)).unwrap();
        st.pool.reserve("a", 0).unwrap();
        st.set_job("a", "00".to_owned());
        assert_eq!(st.pool.available_count(), 0);
        assert_eq!(st.cancel_job("a").unwrap().value_sat, 1_000);
        assert_eq!(st.pool.available_count(), 1);
        assert!(st.job("a").is_none());
        assert_eq!(st.cancel_job("a"), Err(CancelRefused::Unknown));
    }

    #[test]
    fn a_job_being_submitted_cannot_be_cancelled() {
        let mut st = SplitState::default();
        st.pool.add_marker(marker_of(1, 1_000)).unwrap();
        st.pool.reserve("a", 0).unwrap();
        st.set_job("a", "00".to_owned());
        assert!(st.begin_submit("a"));
        assert!(
            !st.begin_submit("a"),
            "a second submit of the same job is refused"
        );
        assert_eq!(st.cancel_job("a"), Err(CancelRefused::Submitting));
        assert_eq!(st.pool.reserved_count(), 1);
        st.end_submit("a");
        st.cancel_job("a").unwrap();
    }

    #[test]
    fn finishing_after_a_cancel_adds_no_taint_entry() {
        // Design 0035: a split has no marker change, so finishing a job taints nothing, also when the
        // reservation was already gone (cancelled or expired while the broadcast was in flight).
        let mut st = SplitState::default();
        st.pool.add_marker(marker_of(1, 1_000)).unwrap();
        st.pool.reserve("a", 0).unwrap();
        st.set_job("a", "00".to_owned());
        st.cancel_job("a").unwrap();
        assert!(st.finish_job("a").is_none());
        assert_eq!(st.pool.tainted_count(), 0);
    }

    #[test]
    fn dust_limits_follow_the_standard_relay_rule() {
        use bitcoin::hashes::Hash as _;
        let p2tr = {
            let mut v = vec![0x51u8, 0x20];
            v.extend_from_slice(&[0xabu8; 32]);
            ScriptBuf::from(v)
        };
        let p2pkh = ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::from_byte_array([9u8; 20]));
        assert_eq!(dust_limit_sat(&p2tr), 330);
        assert_eq!(dust_limit_sat(&spk(1)), 294); // P2WPKH
        assert_eq!(dust_limit_sat(&p2pkh), 546);
    }

    #[test]
    fn min_split_value_is_where_the_fee_output_clears_dust() {
        let p2tr = {
            let mut v = vec![0x51u8, 0x20];
            v.extend_from_slice(&[0xabu8; 32]);
            ScriptBuf::from(v)
        };
        // Taproot fee address: 0.5% rounds up to 330 at 65,801 sats and is 329 at 65,800.
        let min = min_split_value_sat(&p2tr, &spk(3), 500);
        assert_eq!(min, 65_801);
        assert_eq!(project_fee_sat(min, FEE_BPS), 330);
        assert_eq!(project_fee_sat(min - 1, FEE_BPS), 329);
        // Native segwit fee address: 294 sats at 58,601.
        assert_eq!(min_split_value_sat(&spk(4), &spk(3), 500), 58_601);
        // A network fee larger than that moves the floor to the separated output instead.
        let min = min_split_value_sat(&spk(4), &spk(3), 100_000);
        assert!(min - project_fee_sat(min, FEE_BPS) - 100_000 >= 294);
        assert!((min - 1) - project_fee_sat(min - 1, FEE_BPS) - 100_000 < 294);
    }

    #[test]
    fn build_refuses_a_coin_whose_fee_output_is_dust() {
        // The test day's case: a 39,000-sat coin pays a 195-sat fee, under 294. Refused at Build, with
        // the minimum coin in the error, before the user signs anything.
        let inputs = [
            prepared(1, CoinKind::ShaCoin, 39_000),
            prepared(2, CoinKind::Blake2bCoin, 10_000),
        ];
        let err = build_split_psbt(&inputs, &addr(3), &addr(4), 500).unwrap_err();
        assert!(matches!(
            err,
            SplitError::BelowDust {
                value_sat: 195,
                dust_sat: 294,
                min_coin_sat: Some(58_601),
                ..
            }
        ));
        assert!(err
            .to_string()
            .contains("smallest coin it can separate is 58601 sats"));
        // At the minimum it builds.
        let inputs = [
            prepared(1, CoinKind::ShaCoin, 58_601),
            prepared(2, CoinKind::Blake2bCoin, 10_000),
        ];
        build_split_psbt(&inputs, &addr(3), &addr(4), 500).unwrap();
    }

    #[test]
    fn proportional_shares_add_up_exactly() {
        assert_eq!(proportional_shares(100, &[1, 1, 1]), vec![34, 33, 33]);
        assert_eq!(proportional_shares(10, &[1, 3]), vec![2, 8]);
        // The remainder goes to the largest weight, wherever it is.
        assert_eq!(proportional_shares(10, &[1, 2, 4]), vec![1, 2, 7]);
        assert_eq!(proportional_shares(0, &[5, 5]), vec![0, 0]);
        assert_eq!(proportional_shares(7, &[0, 0]), vec![0, 0]);
        for (total, w) in [
            (5_001u64, vec![1_000_000u64, 3, 77_777]),
            (u64::MAX / 4, vec![u64::MAX / 3, 1, 2]),
        ] {
            assert_eq!(proportional_shares(total, &w).iter().sum::<u64>(), total);
        }
    }

    #[test]
    fn split_outputs_name_the_destination_that_would_be_dust() {
        let dests = vec![
            ("big".to_owned(), spk(3), 10_000_000),
            ("tiny".to_owned(), spk(4), 280),
        ];
        let err = split_outputs(&dests, 50_000, 0).unwrap_err();
        assert!(matches!(
            err,
            SplitError::DestinationBelowDust { ref destination, .. } if destination == "tiny"
        ));
        assert!(err.to_string().contains("to tiny would be"));
        // Each destination pays its share; the outputs and the fees add up to the coins exactly.
        let dests = vec![
            ("a".to_owned(), spk(3), 600_000),
            ("b".to_owned(), spk(4), 400_000),
        ];
        let out = split_outputs(&dests, 5_000, 301).unwrap();
        assert_eq!(out[0].fee_share_sat, 3_000);
        assert_eq!(out[1].fee_share_sat, 2_000);
        assert_eq!(
            out[0].network_fee_share_sat + out[1].network_fee_share_sat,
            301
        );
        let total: u64 = out
            .iter()
            .map(|o| o.value_sat + o.fee_share_sat + o.network_fee_share_sat)
            .sum();
        assert_eq!(total, 1_000_000);
    }

    #[test]
    fn several_coins_to_several_destinations_in_order() {
        use std::str::FromStr;
        // N:N: coins 1+2 to destination 3, coin 5 to destination 4.
        let inputs = [
            prepared(1, CoinKind::ShaCoin, 300_000),
            prepared(2, CoinKind::ShaCoin, 300_000),
            prepared(5, CoinKind::ShaCoin, 400_000),
            prepared(9, CoinKind::Blake2bCoin, 300),
        ];
        let dests = [
            SplitDest {
                address: addr(3),
                sha_value_sat: 600_000,
            },
            SplitDest {
                address: addr(4),
                sha_value_sat: 400_000,
            },
        ];
        let b64 = build_split_psbt_to(&inputs, &dests, &addr(6), 800).unwrap();
        let tx = Psbt::from_str(&b64).unwrap().unsigned_tx;
        assert_eq!(tx.input.len(), 4);
        assert_eq!(tx.output.len(), 3);
        let fee = project_fee_sat(1_000_000, FEE_BPS);
        // The user pays 500 of the 800 needed (the marker pays 300), shared 60/40.
        assert_eq!(tx.output[0].script_pubkey, spk(3));
        assert_eq!(tx.output[0].value.to_sat(), 600_000 - 3_000 - 300);
        assert_eq!(tx.output[1].script_pubkey, spk(4));
        assert_eq!(tx.output[1].value.to_sat(), 400_000 - 2_000 - 200);
        assert_eq!(tx.output[2].script_pubkey, spk(6));
        assert_eq!(tx.output[2].value.to_sat(), fee);
        let out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(1_000_000 + 300 - out, 800);
    }

    #[test]
    fn several_coins_to_one_destination() {
        use std::str::FromStr;
        // N:1, and a coin far below the single-coin minimum rides along with a large one.
        let inputs = [
            prepared(1, CoinKind::ShaCoin, 1_000_000),
            prepared(2, CoinKind::ShaCoin, 5_000),
            prepared(5, CoinKind::ShaCoin, 20_000),
            prepared(9, CoinKind::Blake2bCoin, 300),
        ];
        let b64 = build_split_psbt(&inputs, &addr(3), &addr(4), 250).unwrap();
        let tx = Psbt::from_str(&b64).unwrap().unsigned_tx;
        assert_eq!(tx.output.len(), 2);
        assert_eq!(
            tx.output[0].value.to_sat(),
            1_025_000 - project_fee_sat(1_025_000, FEE_BPS)
        );
    }

    #[test]
    fn destination_values_must_match_the_coins() {
        let inputs = [
            prepared(1, CoinKind::ShaCoin, 300_000),
            prepared(9, CoinKind::Blake2bCoin, 300),
        ];
        let dests = [SplitDest {
            address: addr(3),
            sha_value_sat: 299_999,
        }];
        assert!(matches!(
            build_split_psbt_to(&inputs, &dests, &addr(4), 200),
            Err(SplitError::Malformed(_))
        ));
        assert!(matches!(
            build_split_psbt_to(&inputs, &[], &addr(4), 200),
            Err(SplitError::Malformed(_))
        ));
    }

    #[test]
    fn a_job_takes_at_most_twenty_coins() {
        let with = |n: u8| {
            let mut v: Vec<_> = (0..n)
                .map(|i| prepared(10 + i, CoinKind::ShaCoin, 100_000))
                .collect();
            v.push(prepared(9, CoinKind::Blake2bCoin, 300));
            v
        };
        assert_eq!(MAX_SPLIT_COINS, 20);
        build_split_psbt(&with(20), &addr(3), &addr(4), 2_000).unwrap();
        assert!(matches!(
            build_split_psbt(&with(21), &addr(3), &addr(4), 2_000),
            Err(SplitError::TooManyCoins { count: 21, max: 20 })
        ));
    }

    #[test]
    fn the_user_pays_only_the_fee_the_marker_does_not_cover() {
        assert_eq!(user_network_fee_sat(220, 300), 0);
        assert_eq!(user_network_fee_sat(300, 300), 0);
        assert_eq!(user_network_fee_sat(500, 300), 200);
        assert_eq!(user_network_fee_sat(500, 0), 500);
    }

    #[test]
    fn a_marker_that_covers_the_fee_costs_the_user_nothing() {
        use std::str::FromStr;
        let inputs = [
            prepared(1, CoinKind::ShaCoin, 1_000_000),
            prepared(2, CoinKind::Blake2bCoin, 300),
        ];
        let psbt =
            Psbt::from_str(&build_split_psbt(&inputs, &addr(3), &addr(4), 222).unwrap()).unwrap();
        let fee = project_fee_sat(1_000_000, FEE_BPS);
        assert_eq!(
            psbt.unsigned_tx.output[0].value,
            Amount::from_sat(1_000_000 - fee)
        );
        // The marker overpays the 222 needed by 78 sats; that is the service's cost, not the user's.
        let outputs: u64 = psbt
            .unsigned_tx
            .output
            .iter()
            .map(|o| o.value.to_sat())
            .sum();
        assert_eq!(1_000_000 + 300 - outputs, 300);
    }

    #[test]
    fn a_marker_below_output_dust_is_still_a_valid_input() {
        // Since the marker is consumed there is no change output for it to be dust in.
        let inputs = [
            prepared(1, CoinKind::ShaCoin, 1_000_000),
            prepared(2, CoinKind::Blake2bCoin, 200),
        ];
        build_split_psbt(&inputs, &addr(3), &addr(4), 500).unwrap();
    }

    #[test]
    fn build_refuses_when_fees_exceed_the_separated_value() {
        let inputs = [
            prepared(1, CoinKind::ShaCoin, 1_000),
            prepared(2, CoinKind::Blake2bCoin, 10_000),
        ];
        assert!(build_split_psbt(&inputs, &addr(3), &addr(4), 10_000).is_err());
    }

    // ---- P5: submit validation ----

    fn dummy_ecdsa(sighash: EcdsaSighashType) -> (bitcoin::PublicKey, bitcoin::ecdsa::Signature) {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&[0x11u8; 32]).unwrap();
        let pk = bitcoin::PublicKey::new(sk.public_key(&secp));
        let sig = bitcoin::secp256k1::ecdsa::Signature::from_compact(&[0x22u8; 64]).unwrap();
        (
            pk,
            bitcoin::ecdsa::Signature {
                signature: sig,
                sighash_type: sighash,
            },
        )
    }

    /// (expected unsigned-tx hex, the unsigned PSBT, the marker outpoint) for a user+marker build.
    fn unsigned_job() -> (String, Psbt, OutPoint) {
        let inputs = [
            prepared(1, CoinKind::ShaCoin, 1_000_000), // user input (prev txid 00..01)
            prepared(2, CoinKind::Blake2bCoin, 10_000), // marker (prev txid 00..02)
        ];
        let b64 = build_split_psbt(&inputs, &addr(3), &addr(4), 500).unwrap();
        let psbt: Psbt = b64.parse().unwrap();
        let expected = serialize_hex(&psbt.unsigned_tx);
        let marker = psbt.unsigned_tx.input[1].previous_output;
        (expected, psbt, marker)
    }

    #[test]
    fn submit_refuses_an_unsigned_user_input() {
        let (expected, psbt, marker) = unsigned_job();
        assert!(validate_user_signed(&expected, &psbt.to_string(), &[marker]).is_err());
    }

    #[test]
    fn submit_accepts_a_sighash_all_user_signature() {
        let (expected, mut psbt, marker) = unsigned_job();
        let (pk, sig) = dummy_ecdsa(EcdsaSighashType::All);
        psbt.inputs[0].partial_sigs.insert(pk, sig);
        validate_user_signed(&expected, &psbt.to_string(), &[marker]).unwrap();
    }

    #[test]
    fn submit_refuses_a_non_all_sighash() {
        for bad in [
            EcdsaSighashType::None,
            EcdsaSighashType::Single,
            EcdsaSighashType::AllPlusAnyoneCanPay,
        ] {
            let (expected, mut psbt, marker) = unsigned_job();
            let (pk, sig) = dummy_ecdsa(bad);
            psbt.inputs[0].partial_sigs.insert(pk, sig);
            assert!(
                validate_user_signed(&expected, &psbt.to_string(), &[marker]).is_err(),
                "sighash {bad:?} must be refused"
            );
        }
    }

    #[test]
    fn submit_refuses_a_tampered_transaction() {
        let (_expected, mut psbt, marker) = unsigned_job();
        let (pk, sig) = dummy_ecdsa(EcdsaSighashType::All);
        psbt.inputs[0].partial_sigs.insert(pk, sig);
        // A build to a DIFFERENT destination has a different unsigned tx, so its hex must not match.
        let other = build_split_psbt(
            &[
                prepared(1, CoinKind::ShaCoin, 1_000_000),
                prepared(2, CoinKind::Blake2bCoin, 10_000),
            ],
            &addr(6),
            &addr(4),
            500,
        )
        .unwrap();
        let other_hex = serialize_hex(&other.parse::<Psbt>().unwrap().unsigned_tx);
        assert!(validate_user_signed(&other_hex, &psbt.to_string(), &[marker]).is_err());
    }

    #[test]
    fn submit_accepts_a_finalized_all_input_and_rejects_finalized_acp_or_none() {
        use bitcoin::Witness;
        for (flag, ok) in [(0x01u8, true), (0x21, true), (0x81, false), (0x03, false)] {
            let (expected, mut psbt, marker) = unsigned_job();
            let mut sig = vec![0x30u8; 70];
            sig.push(flag); // a finalized P2WPKH witness: [sig(DER)+flag, pubkey]
            psbt.inputs[0].final_script_witness =
                Some(Witness::from_slice(&[sig, vec![0x02u8; 33]]));
            assert_eq!(
                validate_user_signed(&expected, &psbt.to_string(), &[marker]).is_ok(),
                ok,
                "finalized sighash flag {flag:#x} should be ok={ok}"
            );
        }
    }

    #[test]
    fn submit_refuses_a_pre_signed_marker() {
        let (expected, mut psbt, marker) = unsigned_job();
        let (pk, sig) = dummy_ecdsa(EcdsaSighashType::All);
        psbt.inputs[0].partial_sigs.insert(pk, sig); // user signed (ok)
        let (pk2, sig2) = dummy_ecdsa(EcdsaSighashType::All);
        psbt.inputs[1].partial_sigs.insert(pk2, sig2); // marker pre-signed (NOT ok)
        assert!(validate_user_signed(&expected, &psbt.to_string(), &[marker]).is_err());
    }

    #[test]
    fn submit_accepts_a_daemon_owned_coin_left_unsigned() {
        // #314: a SHA-Coin held in our own hot funding wallet is listed in daemon_inputs (alongside the
        // marker) and left unsigned - the daemon signs it at co-sign - so the gate accepts it unsigned,
        // with no user input left to require a signature on.
        let (expected, psbt, marker) = unsigned_job();
        let coin = psbt.unsigned_tx.input[0].previous_output;
        validate_user_signed(&expected, &psbt.to_string(), &[marker, coin]).unwrap();
    }

    #[test]
    fn submit_refuses_a_pre_signed_daemon_owned_coin() {
        // A daemon-signed input must be left unsigned for us, exactly like the marker (#314).
        let (expected, mut psbt, marker) = unsigned_job();
        let coin = psbt.unsigned_tx.input[0].previous_output;
        let (pk, sig) = dummy_ecdsa(EcdsaSighashType::All);
        psbt.inputs[0].partial_sigs.insert(pk, sig);
        assert!(validate_user_signed(&expected, &psbt.to_string(), &[marker, coin]).is_err());
    }

    #[test]
    fn cosigned_check_requires_every_input_all_signed() {
        // #314 backstop: after the daemon co-signs, every input must carry an ALL-family signature.
        let (_expected, mut psbt, _marker) = unsigned_job();
        // An unsigned input (nothing co-signed yet) is refused.
        assert!(verify_cosigned_all_family(&psbt.to_string()).is_err());
        // Both inputs ALL-signed: accepted.
        let (pk, sig) = dummy_ecdsa(EcdsaSighashType::All);
        psbt.inputs[0].partial_sigs.insert(pk, sig);
        let (pk2, sig2) = dummy_ecdsa(EcdsaSighashType::All);
        psbt.inputs[1].partial_sigs.insert(pk2, sig2);
        verify_cosigned_all_family(&psbt.to_string()).unwrap();
        // Flip one input to ANYONECANPAY: refused.
        psbt.inputs[1].partial_sigs.clear();
        let (pk3, sig3) = dummy_ecdsa(EcdsaSighashType::AllPlusAnyoneCanPay);
        psbt.inputs[1].partial_sigs.insert(pk3, sig3);
        assert!(verify_cosigned_all_family(&psbt.to_string()).is_err());
    }

    // ---- P3: wallet survey ----

    #[test]
    fn survey_partitions_sha_coins_from_ingredients_and_reports_splittability() {
        // Wallet: a pre-fork SHA-Coin, a post-fork Blake2b-Coin (ingredient), and another SHA-Coin.
        let m = Mock(HashMap::from([
            ("sha1", cb(50)),              // pre-fork coinbase -> SHA-Coin
            ("ing", cb(130)),              // post-fork coinbase -> Blake2b-Coin
            ("sha2", tx(40, &[("x", 0)])), // pre-fork -> SHA-Coin
        ]));
        let utxos = [
            WalletUtxo {
                txid: "sha1".to_owned(),
                vout: 0,
                value_sat: 1_000_000,
            },
            WalletUtxo {
                txid: "ing".to_owned(),
                vout: 0,
                value_sat: 50_000,
            },
            WalletUtxo {
                txid: "sha2".to_owned(),
                vout: 1,
                value_sat: 500_000,
            },
        ];
        let s = survey_wallet(&m, FORK, &utxos, 50).unwrap();
        assert_eq!(s.to_split.len(), 2);
        assert_eq!(s.ingredients.len(), 1);
        assert!(s.can_split());
    }

    #[test]
    fn survey_reports_not_splittable_without_an_ingredient() {
        let m = Mock(HashMap::from([("sha1", cb(50))]));
        let utxos = [WalletUtxo {
            txid: "sha1".to_owned(),
            vout: 0,
            value_sat: 1_000_000,
        }];
        let s = survey_wallet(&m, FORK, &utxos, 50).unwrap();
        assert_eq!(s.to_split.len(), 1);
        assert!(s.ingredients.is_empty());
        assert!(!s.can_split()); // has a SHA-Coin but no Blake2b-Coin to separate it with
    }

    // ---- P5c: verify_separation ----

    #[test]
    fn separation_holds_when_an_input_is_absent_on_sha256() {
        // Two inputs: the SHA-Coin (exists on SHA256) and the Blake2b-Coin (does NOT).
        let inputs = [("shacoin".to_owned(), 0), ("blake2bcoin".to_owned(), 3)];
        let sep = verify_separation::<_, ()>(&inputs, 14, |t| Ok(t != "blake2bcoin")).unwrap();
        assert!(sep.separated);
        assert_eq!(sep.sha256_only_input.as_deref(), Some("blake2bcoin"));
        assert!(sep.deep_enough); // 14 >= 12
        assert!(sep.is_final());
    }

    #[test]
    fn separation_fails_when_every_input_exists_on_sha256() {
        // A would-be "split" with no Blake2b-Coin: all inputs exist on SHA256 -> replayable.
        let inputs = [("a".to_owned(), 0), ("b".to_owned(), 1)];
        let sep = verify_separation::<_, ()>(&inputs, 20, |_| Ok(true)).unwrap();
        assert!(!sep.separated);
        assert!(sep.sha256_only_input.is_none());
        assert!(!sep.is_final());
    }

    #[test]
    fn separation_is_not_final_until_confirmed_deep_enough() {
        let inputs = [("blake2bcoin".to_owned(), 0)];
        let sep = verify_separation::<_, ()>(&inputs, 3, |_| Ok(false)).unwrap();
        assert!(sep.separated); // the input is Blake2b-only
        assert!(!sep.deep_enough); // only 3 confirmations, needs 12
        assert!(!sep.is_final()); // separated but not yet safe from a reorg
    }

    // ---- P3: the lent-marker pool ----

    fn marker(n: u8) -> Marker {
        Marker {
            txid: format!("{n:064x}"),
            vout: 0,
            value_sat: 1_000,
        }
    }

    #[test]
    fn a_marker_is_reserved_to_one_job_and_the_same_job_is_idempotent() {
        let mut pool = MarkerPool::default();
        pool.add_marker(marker(1)).unwrap();
        pool.add_marker(marker(2)).unwrap();
        let a = pool.reserve("job-a", 100).unwrap();
        let a_again = pool.reserve("job-a", 200).unwrap();
        assert_eq!(a, a_again, "same job keeps its marker");
        let b = pool.reserve("job-b", 100).unwrap();
        assert_ne!(a, b, "a different job gets a different marker");
        assert_eq!(pool.available_count(), 0);
        assert_eq!(pool.reserved_count(), 2);
    }

    #[test]
    fn reserve_is_none_when_the_pool_is_empty() {
        let mut pool = MarkerPool::default();
        assert!(pool.reserve("job", 0).is_none());
    }

    #[test]
    fn a_stale_reservation_expires_back_to_the_pool() {
        let mut pool = MarkerPool::default();
        pool.add_marker(marker(1)).unwrap();
        pool.reserve("abandoned", 1_000);
        assert_eq!(pool.available_count(), 0);
        // Not yet stale.
        assert!(pool
            .expire(1_000 + MARKER_RESERVATION_SECS, MARKER_RESERVATION_SECS)
            .is_empty());
        // Past the timeout: freed (the job id comes back).
        assert_eq!(
            pool.expire(1_001 + MARKER_RESERVATION_SECS, MARKER_RESERVATION_SECS),
            vec!["abandoned".to_owned()]
        );
        assert_eq!(pool.available_count(), 1);
        assert!(pool.reserve("fresh", 0).is_some());
    }

    #[test]
    fn the_change_of_an_earlier_split_stays_refused() {
        // Splits made before design 0035 returned the marker as change; a saved pool keeps those txids
        // tainted, and they are still refused as markers.
        let change = format!("{:064x}", 0x0f);
        let mut pool: MarkerPool = serde_json::from_value(serde_json::json!({
            "available": [], "reserved": {}, "tainted": [change.clone()]
        }))
        .unwrap();
        assert_eq!(pool.tainted_count(), 1);
        let recycled = Marker {
            txid: change,
            vout: 2,
            value_sat: 1_000,
        };
        assert_eq!(pool.add_marker(recycled), Err(TaintedChange));
    }

    #[test]
    fn an_aborted_job_releases_its_marker() {
        let mut pool = MarkerPool::default();
        pool.add_marker(marker(1)).unwrap();
        pool.reserve("job", 0).unwrap();
        pool.release("job");
        assert_eq!(pool.available_count(), 1);
        assert_eq!(pool.reserved_count(), 0);
    }

    #[test]
    fn a_submitted_split_is_recorded_in_history() {
        // #218: a successful submit turns the job's parked metadata into a persisted history entry.
        let mut st = SplitState::default();
        st.set_meta(
            "job-h",
            SplitMeta {
                protected_sat: 50_000,
                fee_sat: 250,
                inputs: vec!["aaaa:0".to_owned(), "bbbb:1".to_owned()],
                dest: "bc1qdest".to_owned(),
            },
        );
        assert!(st.history().is_empty());
        st.record_submit("job-h", "ffff".to_owned(), 1_700_000_000);
        let h = st.history();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].txid, "ffff");
        assert_eq!(h[0].time, 1_700_000_000);
        assert_eq!(h[0].protected_sat, 50_000);
        assert_eq!(h[0].fee_sat, 250);
        assert_eq!(h[0].inputs, vec!["aaaa:0", "bbbb:1"]);
        assert_eq!(h[0].dest, "bc1qdest");
        // A submit with no parked metadata still records a minimal entry, so the split still shows.
        st.record_submit("job-missing", "eeee".to_owned(), 1_700_000_100);
        assert_eq!(st.history().len(), 2);
        assert_eq!(st.history()[1].txid, "eeee");
        assert_eq!(st.history()[1].protected_sat, 0);
    }

    #[test]
    fn split_state_round_trips_through_disk() {
        let mut st = SplitState::default();
        st.pool.add_marker(marker(1)).unwrap();
        st.pool.add_marker(marker(2)).unwrap();
        let m = st.pool.reserve("job-a", 1_000).unwrap();
        st.set_job("job-a", "deadbeef".to_owned());
        let path =
            std::env::temp_dir().join(format!("split-state-test-{}.json", std::process::id()));
        st.save(&path).unwrap();
        let mut loaded = SplitState::load(&path);
        std::fs::remove_file(&path).ok();
        assert_eq!(loaded.job("job-a"), Some("deadbeef"));
        assert_eq!(loaded.pool.reserved_count(), 1);
        assert_eq!(loaded.pool.available_count(), 1);
        // the reserved marker survived the round trip
        assert_eq!(loaded.pool.reserve("job-a", 2_000).unwrap(), m);
    }

    #[test]
    fn split_state_expiry_drops_the_job_and_frees_the_marker() {
        let mut st = SplitState::default();
        st.pool.add_marker(marker(1)).unwrap();
        st.pool.reserve("stale", 1_000).unwrap();
        st.set_job("stale", "aa".to_owned());
        st.expire(
            1_001 + MARKER_RESERVATION_SECS,
            MARKER_RESERVATION_SECS,
            SPLIT_PUBLIC_RESERVATION_SECS,
        );
        assert_eq!(st.job("stale"), None, "stale job dropped");
        assert_eq!(st.pool.available_count(), 1, "marker back in the pool");
    }

    #[test]
    fn finishing_a_job_consumes_the_marker_and_taints_nothing() {
        let mut st = SplitState::default();
        st.pool.add_marker(marker(1)).unwrap();
        st.pool.reserve("job", 0).unwrap();
        st.set_job("job", "bb".to_owned());
        assert_eq!(st.finish_job("job").unwrap(), marker(1));
        assert_eq!(st.job("job"), None);
        assert_eq!(st.pool.reserved_count(), 0);
        assert_eq!(
            st.pool.available_count(),
            0,
            "consumed marker does not return"
        );
        assert_eq!(st.pool.tainted_count(), 0);
    }

    /// A split.json written before `public_jobs` existed loads with its pool and jobs intact (a parse
    /// failure would silently empty the pool).
    #[test]
    fn a_state_file_from_before_public_jobs_loads() {
        let dir = std::env::temp_dir().join(format!("sovswap-oldstate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("split.json");
        let t = "cd".repeat(32);
        std::fs::write(
            &path,
            serde_json::json!({
                "pool": {
                    "available": [{"txid": t, "vout": 1, "value_sat": 1000}],
                    "reserved": {"job1": [{"txid": t, "vout": 2, "value_sat": 1000}, 5]},
                    "tainted": []
                },
                "jobs": {"job1": "00"},
                "meta": {}
            })
            .to_string(),
        )
        .unwrap();
        let mut st = SplitState::load(&path);
        assert_eq!(st.pool.available_count(), 1);
        assert_eq!(st.pool.reserved_count(), 1);
        assert_eq!(st.job("job1"), Some("00"));
        assert!(!st.is_public("job1"));
        st.mark_public("job1");
        st.save(&path).unwrap();
        let mut back = SplitState::load(&path);
        assert!(back.is_public("job1"));
        back.release_job("job1");
        assert!(!back.is_public("job1"));
        assert_eq!(back.pool.available_count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Design 0037 Decision 4: a public reservation expires after its short window while an operator
    /// one made at the same time is kept for the hour.
    #[test]
    fn a_public_reservation_expires_first() {
        let mut st = SplitState::default();
        for i in 1..=3 {
            st.pool.add_marker(marker(i)).unwrap();
        }
        st.pool.reserve("pub", 1_000).unwrap();
        st.mark_public("pub");
        st.set_job("pub", "aa".into());
        st.pool.reserve("op", 1_000).unwrap();
        st.set_job("op", "bb".into());
        let (op_t, pub_t) = (MARKER_RESERVATION_SECS, SPLIT_PUBLIC_RESERVATION_SECS);
        st.expire(1_000 + pub_t, op_t, pub_t);
        assert!(st.job("pub").is_some(), "still inside its window");
        st.expire(1_001 + pub_t, op_t, pub_t);
        assert_eq!(st.job("pub"), None, "public job gone after 15 minutes");
        assert!(!st.is_public("pub"));
        assert!(st.job("op").is_some(), "operator job kept");
        assert_eq!(st.pool.available_count(), 2);
        // A job being submitted is never expired under it.
        assert!(st.begin_submit("op"));
        st.expire(1_001 + op_t, op_t, pub_t);
        assert!(st.job("op").is_some(), "kept while its submit runs");
        st.end_submit("op");
        st.expire(1_001 + op_t, op_t, pub_t);
        assert_eq!(st.job("op"), None);
        assert_eq!(st.pool.available_count(), 3);
    }

    /// The public cap is half the lendable pool, at least one, and public_room never exceeds what is
    /// available.
    #[test]
    fn the_public_cap_holds_half_the_pool() {
        let mut st = SplitState::default();
        assert_eq!(
            (st.public_cap(), st.public_room()),
            (1, 0),
            "empty pool: no room"
        );
        st.pool.add_marker(marker(1)).unwrap();
        assert_eq!(
            (st.public_cap(), st.public_room()),
            (1, 1),
            "one marker: at least one"
        );
        for i in 2..=10 {
            st.pool.add_marker(marker(i)).unwrap();
        }
        assert_eq!(st.public_cap(), 5);
        let mut n = 0;
        while st.public_room() > 0 {
            let id = format!("p{n}");
            st.pool.reserve(&id, 1).unwrap();
            st.mark_public(&id);
            n += 1;
        }
        assert_eq!(n, 5, "public reservations stop at half");
        assert_eq!(
            st.pool.available_count(),
            5,
            "the rest stays for the operator"
        );
        st.pool.reserve("op", 1).unwrap();
        assert_eq!(st.public_reserved_count(), 5);
        assert_eq!(st.public_room(), 0);
        st.release_job("p0");
        assert_eq!(st.public_room(), 1, "a released public job frees its slot");
    }

    #[test]
    fn a_marker_spent_outside_a_split_leaves_the_pool() {
        let mut pool = MarkerPool::default();
        pool.add_marker(marker_of(1, 1_000)).unwrap();
        pool.add_marker(marker_of(2, 1_000)).unwrap();
        pool.add_marker(marker_of(3, 500)).unwrap();
        pool.reserve("job", 0).unwrap(); // the smallest, marker 3
                                         // Marker 2 was swept out of the wallet; marker 3 is held by a job and not listed as free.
        let unspent: HashSet<(String, u32)> = [(format!("{:064x}", 1), 0)].into_iter().collect();
        assert_eq!(pool.retain_unspent(&unspent), 1);
        assert_eq!(pool.available_count(), 1);
        assert!(pool.holds(&format!("{:064x}", 1), 0));
        assert!(!pool.holds(&format!("{:064x}", 2), 0));
        assert!(
            pool.holds(&format!("{:064x}", 3), 0),
            "a reserved marker stays with its job"
        );
    }
}
