//! The daemon's data types: the user-facing settings, the offer forms, and amount parsing.
use bitcoin::Amount;
use serde::{Deserialize, Serialize};

use crate::swap::{Chain as SwapChain, FeeTerms, Offer as SwapOffer};

use super::engine::{engine_config, MAKER_LOCK_BLOCKS, TAKER_LOCK_BLOCKS};
use super::wire::random16;

/// The default smallest swap leg; an offer under it is refused. The runtime value is the configurable
/// `min_swap_sat` setting, which defaults to this.
pub(crate) const DUST_SAT: u64 = 10_000;

/// The hard safety floor a configured `min_swap_sat` may be lowered to. The claim and refund each
/// subtract a spend fee from the leg (now fee-rate-based with a small floor, see the engine config,
/// F6), and the remainder must stay above Bitcoin's dust limit (~330 sat). 3_000 clears any spend fee
/// at a sane rate (at ~14 sat/vB a ~142 vB claim is ~2_000, leaving ~1_000, safely above dust); in an
/// extreme fee spike a leg this small may not be claimable until the rate falls, which is inherent to
/// dust-sized swaps. A setting below this is rejected at config load.
pub(crate) const MIN_SWAP_FLOOR_SAT: u64 = 3_000;

/// Default for `price_band_pct` (design 0025): how far, in whole percent, an offer's price may sit from
/// the nonkyc reference. Replaces the old absolute `MIN_PRICE`/`MAX_PRICE` band, which was meaningless
/// for a lopsided pair. Operator-configurable; this is only the default.
pub(crate) const DEFAULT_PRICE_BAND_PCT: u32 = 10;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Signer {
    /// Spending keys stay offline; the daemon proposes, an external signer approves. The norm.
    Cold,
    /// The node wallet signs. Regtest and testing only.
    Hot,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Chain {
    Btc,
    Xbtc,
}

/// Per-chain funding mode (design 0012). `Hot`: the node wallet holds the funding keys and signs,
/// the regtest and dust default, unchanged for existing installs. `Cold`: the funding wallet is
/// watch-only and an external signer signs, so no key to the user's balance lives on the engine
/// host. Per chain because BTC and xBTC can run different signers.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum FundingMode {
    #[default]
    Hot,
    Cold,
    /// The user signs funding in their own wallet out of band (E2, design 0017): no external signer.
    /// The account descriptors are OPTIONAL (design 0032): with both set, the daemon opens a
    /// watch-only funding wallet from them (as cold) and parks a fully-funded unsigned PSBT the user
    /// signs; with both empty ("output-only"), the daemon holds no funding wallet and parks an
    /// output-only PSBT (just the HTLC + fee output, no inputs) the user's own wallet funds and signs.
    /// Either way the user submits the signed PSBT via `POST /swaps/{id}/signed-psbt`. Output-only
    /// requires the per-chain payout address, since there is no funding wallet to draw a claim/refund
    /// destination from.
    Interactive,
}

/// A chain's funding configuration (design 0012): the mode, and for cold mode the external signer
/// endpoint (same shape and transport as a node endpoint, design 0011), its RPC auth and optional
/// Root CA, and the account output descriptors (receive external + change internal) for the
/// watch-only funding wallet. The auth and the descriptors are operator secrets: kept in the data
/// dir, never served to the web layer, and redacted from `Debug` (see below) so a settings dump does
/// not leak them. (A malformed descriptor can still surface in a node RPC error in the operator's own
/// daemon log; that path never reaches the web layer.)
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct FundingConfig {
    #[serde(default)]
    pub mode: FundingMode,
    #[serde(default)]
    pub signer_endpoint: String,
    #[serde(default)]
    pub signer_user: String,
    #[serde(default)]
    pub signer_pass: String,
    #[serde(default)]
    pub signer_ca: String,
    #[serde(default)]
    pub descriptor_receive: String,
    #[serde(default)]
    pub descriptor_change: String,
    /// Funding birthday (#294): a unix timestamp (0 = genesis) the daemon imports the account
    /// descriptors from, so a freshly (re)configured descriptor-backed wallet rescans and sees coins
    /// received before the import. `None` keeps the no-rescan behaviour (the operator funds the wallet
    /// after configuring). Only meaningful for descriptor-backed interactive and cold funding.
    #[serde(default)]
    pub funding_birthday: Option<i64>,
}

impl FundingConfig {
    /// Output-only funding (design 0032): interactive with no account descriptor. The daemon holds no
    /// funding wallet and builds an inputless PSBT the user funds entirely from their own wallet. That
    /// PSBT cannot be opened/signed by Sparrow or Shrike, so the GUI warns before a leg commits to it
    /// (#292) and surfaces a pay-to instruction instead of "open this in your wallet" (#291).
    pub fn is_output_only(&self) -> bool {
        self.mode == FundingMode::Interactive
            && self.descriptor_receive.trim().is_empty()
            && self.descriptor_change.trim().is_empty()
    }
}

impl std::fmt::Debug for FundingConfig {
    /// Redacts the signer password and the account descriptors so they never reach a log line; the
    /// mode, endpoint, user and CA are not secret (an endpoint carries the same exposure as a node).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |s: &str| {
            if s.trim().is_empty() {
                "<empty>"
            } else {
                "<set>"
            }
        };
        f.debug_struct("FundingConfig")
            .field("mode", &self.mode)
            .field("signer_endpoint", &self.signer_endpoint)
            .field("signer_user", &self.signer_user)
            .field("signer_pass", &redact(&self.signer_pass))
            .field("signer_ca", &redact(&self.signer_ca))
            .field("descriptor_receive", &redact(&self.descriptor_receive))
            .field("descriptor_change", &redact(&self.descriptor_change))
            .finish()
    }
}

/// A secret string kept out of logs and Debug output (design 0013: a scan key is never logged). It
/// serializes transparently, since it is persisted to the data dir with the rest of the settings, but
/// its Debug shows only whether it is set, so a `{:?}` of `Settings` can never leak it.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.is_empty() {
            "Secret(unset)"
        } else {
            "Secret(<redacted>)"
        })
    }
}

/// The user-facing settings, saved in the data dir and reloaded on start. Separate from the engine's
/// internal `Config`/`Policy`: this is what a person edits, not the safety-critical invariants the
/// engine enforces regardless.
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Settings {
    pub btc_node: String,
    pub xbtc_node: String,
    pub relays: Vec<String>,
    pub signer: Signer,
    pub btc_conf: u32,
    pub xbtc_conf: u32,
    pub margin_blocks: u16,
    /// Extra maker-chain blocks added to an offer's sized timelocks beyond the policy minimum, so an
    /// interactive (human) signer has a wider window to sign and submit the funding PSBT before the
    /// swap would time out (#273). Larger means more time to sign, at the cost of the coins being
    /// locked longer on a refund. The maker writes the offer's timelocks, so only the maker's value
    /// widens the window the counterparty signs in. Floored at 2 (the old fixed value) so an offer is
    /// never sized too tight for the engine's own `depths` check. Absent in older config, hence
    /// `serde(default)`.
    #[serde(default = "default_signing_headroom")]
    pub signing_headroom_blocks: u16,
    /// Extra confirmations added on top of this engine's security-depth table, per chain (#271).
    /// Always additive: the effective depth is the table floor plus this, so an operator can only be
    /// more conservative, never less. Keyed by chain, so it protects whichever side waits on that
    /// chain's lock. Raising it lengthens the timelocks of offers this node makes (so its own offers
    /// still satisfy the deeper check) and makes it refuse to take an offer whose timelocks leave no
    /// room for the deeper wait, rather than take it and stall. Absent in older config, so
    /// `serde(default)` (0 = the table floor, today's behaviour).
    #[serde(default)]
    pub btc_depth_add: u32,
    #[serde(default)]
    pub xbtc_depth_add: u32,
    /// Funding (lock) miner fee rate in sat/vB, per chain (#269). `0` lets the node estimate the fee
    /// (omit a fixed rate, so Core uses its own fee estimation); a non-zero value is a fixed rate,
    /// floored at 1 (min-relay). Defaults to 2 to preserve the previous fixed behaviour; a too-low
    /// fixed rate can strand a lock past its signing window, so prefer `0` (estimate) on a busy chain.
    /// Absent in older config, hence `serde(default)`.
    #[serde(default = "default_funding_fee_rate")]
    pub btc_funding_fee_rate: u64,
    #[serde(default = "default_funding_fee_rate")]
    pub xbtc_funding_fee_rate: u64,
    /// Smallest swap leg this deployment will offer, bid or accept, in sats. Defaults to `DUST_SAT`
    /// (10_000), so existing configs are unchanged. Lower it only on a deployment that wants to offer
    /// a small real-rate leg (xBTC is far cheaper than BTC, so a realistic swap's BTC side is tiny).
    /// Validated `>= MIN_SWAP_FLOOR_SAT` so the leg stays spendable after the claim/refund spend fee.
    /// Enforced in two places from this one value: the offer form (`NewOffer::validate`) and the
    /// engine's bid validation.
    #[serde(default = "default_min_swap_sat")]
    pub min_swap_sat: u64,
    /// The coin-split classifier's fork height: the first block that differs between the SHA256 and
    /// Blake2b chains. Defaults to mainnet (`split::MAINNET_FORK_HEIGHT` = 961,632); a regtest/test
    /// deployment sets its `-testactivationheight=blake2b@N` value here so classify works there. It is a
    /// consensus fact, not a preference; verify uses the -5 existence check regardless, so a wrong value
    /// can only misclassify, never declare a replayable coin safe.
    #[serde(default = "default_split_fork_height")]
    pub split_fork_height: u32,
    /// Smallest trade the voluntary-fee path acts on, in sats. Defaults to the production
    /// `MIN_TRADE_SAT` (100_000), so existing configs are unchanged. Lower it only on a test
    /// deployment that wants the fee to apply to a small (real-rate dust) leg, where xBTC being far
    /// cheaper than BTC makes a realistic swap's BTC side tiny. Both counterparties must set the same
    /// value: `FeeTerms` does not carry it, so a mismatch fails safely (the verifier marks the fee
    /// `Failed`, or funding errors loudly, before anything commits) and never loses funds. The fee
    /// floor is not configurable; it guards Bitcoin's dust limit.
    #[serde(default = "default_min_trade_sat")]
    pub min_trade_sat: u64,
    /// Beta safety cap on the real-value (BTC) leg of a swap, in sats (#103). The BTC side carries the
    /// value (xBTC is far cheaper), so capping it bounds what a tester can put at risk; the xBTC leg is
    /// uncapped since the swap rate keeps the two sides roughly equal in value. Enforced locally at
    /// offer creation (`NewOffer::validate`) and at bid time, so it never becomes part of counterparty
    /// verification. Defaults to a conservative dust-beta ceiling; raise it for larger swaps. Absent in
    /// older config, hence `serde(default)`.
    #[serde(default = "default_max_swap_sat")]
    pub max_swap_sat: u64,
    /// Node RPC credentials. Local to the daemon (data dir, mode 600); not a key to funds (the
    /// funding wallet is watch-only, 0008). Absent in older config, hence `serde(default)`.
    #[serde(default)]
    pub btc_rpc_user: String,
    #[serde(default)]
    pub btc_rpc_pass: String,
    #[serde(default)]
    pub xbtc_rpc_user: String,
    #[serde(default)]
    pub xbtc_rpc_pass: String,
    /// Opt-in external price reference (nonkyc BTCB2/BTC, fetched over Tor). A hint only; off by default.
    #[serde(default)]
    pub price_reference: bool,
    /// Market-anchored pricing band (design 0025): how far, in whole percent, an offer's price may sit
    /// from the nonkyc reference before publish rejects it. Operator-configurable; `.catch` keeps an
    /// existing config on the default when the key is absent.
    #[serde(default = "default_price_band_pct")]
    pub price_band_pct: u32,
    /// Voluntary fee (design 0010). On by default for a fresh install, paying the project's per-chain
    /// addresses; an operator can turn it off in the Fee config action. `serde(default)` is `false`, so
    /// an existing config that never had the key stays off (no silent migration); only a truly fresh
    /// `Settings::default()` is on, and it ships with the project addresses so it validates.
    #[serde(default)]
    pub fee_enabled: bool,
    /// The operator's published fee address for the side locking BTC (design 0013). A silent payment
    /// (`sp1...`) address today; each swap pays a fresh, unlinkable output derived from it. Used only
    /// when `fee_enabled`; at least one of the two chain addresses is then required.
    #[serde(default)]
    pub fee_btc_address: String,
    /// The operator's published fee address for the side locking xBTC. Kept separate from the BTC
    /// address because the two chains share Bitcoin's address format (design 0013).
    #[serde(default)]
    pub fee_xbtc_address: String,
    /// Optional pre-baked rotating set of BTC fee addresses (design 0018). When non-empty, the offer
    /// uses the set member for the current time window (`fee::rotating_fee_address`, a deterministic
    /// offline 25 to 40 day schedule), cycling through the set; when empty, `fee_btc_address` is used
    /// unchanged. Every member must be a normal address the operator watches. Absent in older records.
    #[serde(default)]
    pub fee_btc_addresses: Vec<String>,
    /// The same optional rotating set for the xBTC fee address.
    #[serde(default)]
    pub fee_xbtc_addresses: Vec<String>,
    /// Optional operator-owned address where this node's claimed proceeds and its own refunds on the
    /// BTC chain are sent (finding F5, design 0014). Empty (the default) keeps today's behaviour: a
    /// fresh address from the node's own funding wallet, so proceeds sit in the hot wallet. Set it to
    /// move claimed proceeds and refunds to an operator-held (e.g. cold) address off the engine host.
    /// Must be a normal address (not a silent payment); network-checked where the spend is built.
    #[serde(default)]
    pub btc_payout_address: String,
    /// The same for the xBTC chain. Kept separate from the BTC address because the two chains share
    /// Bitcoin's address format.
    #[serde(default)]
    pub xbtc_payout_address: String,
    /// Optional per-chain block-explorer base URL the web UI links txids against, as
    /// `<base>/tx/<txid>` (#67). Empty (default) renders txids as plain text. Defaults in practice to
    /// the operator's own local mempool; accepts a clearnet https URL or a Tor `.onion` URL, the
    /// operator's choice and their privacy trade-off.
    #[serde(default)]
    pub btc_explorer_url: String,
    #[serde(default)]
    pub xbtc_explorer_url: String,
    /// User-held claim/refund signing (0027, the 2b non-custodial hosted core). When true, the engine
    /// does NOT sign claim/refund spends: it parks them for the user to sign in their own browser and
    /// `submit_signed_spend` broadcasts. Default false keeps today's local-signing behaviour, so a
    /// standalone node and the current product are unchanged. Enable it only on a hosted deployment
    /// whose browser holds the keys and verifies the swap's contracts against its own commitment bundle
    /// before signing the funding PSBT (the 2b custody chain, see issue #226); flipping it on without
    /// that browser-side check leaves the funding contract trusted to the operator. Absent in older
    /// config, hence `serde(default)`.
    #[serde(default)]
    pub user_held_spends: bool,
    /// Public-relay profile (design 0030): set this on a node that serves OTHER people (a public,
    /// non-custodial deployment), as opposed to a private/standalone node. When true it turns on the
    /// non-custodial safety bundle so the operator cannot accidentally run a public service with keys on
    /// the infra: `user_held_spends` is forced on (claim/refund are the user's, signed in their browser),
    /// and the daemon REFUSES to start with hot funding on either chain (funding must be cold or
    /// interactive, so no spendable funding key lives on the host). Default false = a private node, which
    /// keeps today's behaviour. Absent in older config, hence `serde(default)`.
    #[serde(default)]
    pub public_relay: bool,
    /// Maker fee, basis points (default 20 = 0.20 %). See design 0010 / spec 7.5.
    #[serde(default = "default_fee_maker_bps")]
    pub fee_maker_bps: u16,
    /// Taker fee, basis points (default 30 = 0.30 %).
    #[serde(default = "default_fee_taker_bps")]
    pub fee_taker_bps: u16,
    /// PEM Root CA to verify an HTTPS node against (the node's StartOS Root CA). Required for an
    /// https:// LAN address; ignored for plain http and accepted-but-unused for an onion, where Tor
    /// authenticates the endpoint (design 0011). Empty by default.
    #[serde(default)]
    pub btc_rpc_ca: String,
    #[serde(default)]
    pub xbtc_rpc_ca: String,
    /// Optional Electrum endpoint `host:port` (Fulcrum for BTC, Shulcrum for xBTC) for this chain's
    /// chain-data reads and broadcasts (E1, design 0016); empty uses the funding node's RPC. An
    /// `.onion` endpoint is dialled through `tor_socks`. Funding and signing still use the node.
    #[serde(default)]
    pub btc_electrum: String,
    #[serde(default)]
    pub xbtc_electrum: String,
    /// Optional BTC (Blake2b) Electrum endpoint `host:port` used only by the split address lookup
    /// (design 0033). It does not move the swap engine's reads, so an operator can speed up the lookup
    /// and keep swaps on the node. Empty falls back to `xbtc_electrum`, then to the slow node scan.
    #[serde(default)]
    pub split_electrum: String,
    /// Tor SOCKS5 proxy used to dial an `.onion` node RPC and an `.onion` relay. One setting for both,
    /// replacing the former hardcoded default (design 0011). The StartOS Tor proxy on a node install.
    #[serde(default = "default_tor_socks")]
    pub tor_socks: String,
    /// Per-chain funding mode and cold signer config (design 0012). Absent (the default) is hot on
    /// both chains, so existing installs and regtest are unchanged. The legacy global `signer` field
    /// above is not consulted by the connect wiring; these per-chain values are authoritative.
    #[serde(default)]
    pub btc_funding: FundingConfig,
    #[serde(default)]
    pub xbtc_funding: FundingConfig,
    /// The operator's scan SECRET key (hex, 32 bytes) for the BTC fee silent-payment address. When
    /// set together with a silent payment `fee_btc_address`, the daemon collects the operator's own
    /// fees by scanning the chain (design 0013, stage 2). A secret: stored in the data dir like the
    /// RPC credentials, never served to the web layer and never logged (the `Secret` newtype redacts
    /// it). Empty means no scanning for this chain. Independent of `fee_enabled`: an operator may
    /// collect fees from third-party installs without charging on its own swaps.
    #[serde(default)]
    pub fee_btc_scan_key: Secret,
    /// The operator's scan secret key for the xBTC fee address. Kept separate from the BTC scan key
    /// because the two chains share Bitcoin's address and key format (design 0013).
    #[serde(default)]
    pub fee_xbtc_scan_key: Secret,
    /// The height the BTC fee scan starts from on a first run (the fee wallet's birthday). 0 means
    /// unset: the scanner then starts at the current tip rather than sweeping from genesis.
    #[serde(default)]
    pub fee_btc_birthday_height: u32,
    /// The height the xBTC fee scan starts from on a first run.
    #[serde(default)]
    pub fee_xbtc_birthday_height: u32,
}

/// The largest fee a setting may ask for: a guard against a fat-finger, not a policy (spec 7.5 sets
/// the real defaults far below this). One percent is already well above any sane swap fee.
pub(crate) const MAX_FEE_BPS: u16 = 100;

fn default_min_swap_sat() -> u64 {
    DUST_SAT
}
/// Default interactive-signing headroom: 6 maker-chain blocks (~1 hour on BTC, ~1.3 h on xBTC),
/// generous enough for a human to sign a funding PSBT in their own wallet. The old hardcoded value
/// was 2; #273 widens the default and makes it configurable.
fn default_signing_headroom() -> u16 {
    6
}
/// Default funding fee rate (sat/vB): 2, the previous fixed value, so an existing install is
/// unchanged. `0` would mean "let the node estimate", which is safer on a busy BTC mempool but can
/// fail on a chain whose fee estimation is unavailable (a quiet xBTC), so the default stays fixed.
fn default_funding_fee_rate() -> u64 {
    2
}
fn default_split_fork_height() -> u32 {
    crate::split::MAINNET_FORK_HEIGHT
}
fn default_min_trade_sat() -> u64 {
    crate::fee::MIN_TRADE_SAT
}
/// The default beta cap on the BTC leg: 100_000 sat (0.001 BTC). Small enough that a swap is a test
/// amount you can lose, large enough that the real-rate dust swaps we run (a few thousand sat on the
/// BTC side) are well within it. An operator raises `max_swap_sat` to allow larger swaps.
pub(crate) const DEFAULT_MAX_SWAP_SAT: u64 = 100_000;
fn default_price_band_pct() -> u32 {
    DEFAULT_PRICE_BAND_PCT
}

fn default_max_swap_sat() -> u64 {
    DEFAULT_MAX_SWAP_SAT
}
fn default_fee_maker_bps() -> u16 {
    20
}
fn default_fee_taker_bps() -> u16 {
    30
}
fn default_tor_socks() -> String {
    "127.0.0.1:9050".to_owned()
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            btc_node: "http://127.0.0.1:8332".to_owned(),
            xbtc_node: "http://127.0.0.1:8442".to_owned(),
            relays: Vec::new(),
            signer: Signer::Cold,
            btc_conf: 1,
            xbtc_conf: 2,
            margin_blocks: 2,
            signing_headroom_blocks: default_signing_headroom(),
            btc_depth_add: 0,
            xbtc_depth_add: 0,
            btc_funding_fee_rate: default_funding_fee_rate(),
            xbtc_funding_fee_rate: default_funding_fee_rate(),
            min_swap_sat: default_min_swap_sat(),
            split_fork_height: default_split_fork_height(),
            min_trade_sat: default_min_trade_sat(),
            max_swap_sat: default_max_swap_sat(),
            btc_rpc_user: String::new(),
            btc_rpc_pass: String::new(),
            xbtc_rpc_user: String::new(),
            xbtc_rpc_pass: String::new(),
            price_reference: false,
            price_band_pct: default_price_band_pct(),
            // On by default for a fresh install (design 0010, revised): this reverses the earlier
            // "off until a legal opinion". Shipped WITH the project fee addresses so the default still
            // validates (an enabled fee requires an address). An existing config that lacks the key
            // still deserializes to `false` via serde(default), so no existing install is migrated on.
            fee_enabled: true,
            fee_btc_address: "bc1p37x3ehmhdy6s40fuy0haw9sv9pmyjdqz5wulvm93jry4fy63ttksxja9sh"
                .to_owned(),
            fee_xbtc_address: "bc1pe62v4m0p6njpxn2ej9hx307tm0xlccnxe652vxk9r76g2qync7sqkfly4t"
                .to_owned(),
            fee_btc_addresses: Vec::new(),
            fee_xbtc_addresses: Vec::new(),
            btc_payout_address: String::new(),
            xbtc_payout_address: String::new(),
            btc_explorer_url: String::new(),
            xbtc_explorer_url: String::new(),
            user_held_spends: false,
            public_relay: false,
            fee_maker_bps: default_fee_maker_bps(),
            fee_taker_bps: default_fee_taker_bps(),
            btc_rpc_ca: String::new(),
            xbtc_rpc_ca: String::new(),
            btc_electrum: String::new(),
            xbtc_electrum: String::new(),
            split_electrum: String::new(),
            tor_socks: default_tor_socks(),
            btc_funding: FundingConfig::default(),
            xbtc_funding: FundingConfig::default(),
            fee_btc_scan_key: Secret::default(),
            fee_xbtc_scan_key: Secret::default(),
            fee_btc_birthday_height: 0,
            fee_xbtc_birthday_height: 0,
        }
    }
}

impl Settings {
    /// The fee address to publish for the side locking `chain` right now (design 0018): the current
    /// member of the pre-baked rotating set if one is configured, otherwise the single configured
    /// address, otherwise `None` (no fee output for that chain). Rotation is time-based and offline.
    pub(crate) fn current_fee_address(&self, chain: Chain) -> Option<String> {
        let (set, single) = match chain {
            Chain::Btc => (&self.fee_btc_addresses, &self.fee_btc_address),
            Chain::Xbtc => (&self.fee_xbtc_addresses, &self.fee_xbtc_address),
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        crate::fee::rotating_fee_address(set, now)
            .map(str::to_owned)
            .or_else(|| (!single.trim().is_empty()).then(|| single.trim().to_owned()))
    }

    /// Authoritative validation (design 0009 layer 2). Returns one message per bad field; empty means
    /// valid. The engine enforces the safety-critical invariants regardless, but we refuse nonsense
    /// here so it never reaches the engine and so the GUI can show the reasons.
    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        for (name, addr, ca) in [
            ("btc_node", &self.btc_node, &self.btc_rpc_ca),
            ("xbtc_node", &self.xbtc_node, &self.xbtc_rpc_ca),
        ] {
            if let Err(msg) = validate_node(addr, ca, &self.tor_socks) {
                e.push(format!("{name}: {msg}"));
            }
        }
        for relay in &self.relays {
            if !(relay.starts_with("ws://") || relay.starts_with("wss://")) {
                e.push(format!("relay {relay}: must be a ws:// or wss:// URL"));
            }
        }
        for (name, cfg) in [
            ("btc_funding", &self.btc_funding),
            ("xbtc_funding", &self.xbtc_funding),
        ] {
            e.extend(validate_funding(name, cfg, &self.tor_socks));
        }
        // Output-only interactive funding (design 0032) has no funding wallet, so a claim/refund on
        // that chain cannot draw a fresh address from it: `Engine::destination` would reach
        // `new_destination()` and fail. The per-chain payout address is then mandatory.
        for (fname, cfg, pname, payout) in [
            (
                "btc_funding",
                &self.btc_funding,
                "btc_payout_address",
                &self.btc_payout_address,
            ),
            (
                "xbtc_funding",
                &self.xbtc_funding,
                "xbtc_payout_address",
                &self.xbtc_payout_address,
            ),
        ] {
            let output_only = cfg.is_output_only();
            if output_only && payout.trim().is_empty() {
                e.push(format!(
                    "{fname} is output-only (interactive, no descriptors) but {pname} is unset: a claim/refund on this chain has no destination without a funding wallet (design 0032)"
                ));
            }
        }
        if self.btc_conf < 1 || self.btc_conf > 100 {
            e.push("btc_conf: 1..=100".to_owned());
        }
        if self.xbtc_conf < 1 || self.xbtc_conf > 100 {
            e.push("xbtc_conf: 1..=100".to_owned());
        }
        if self.margin_blocks < 1 || self.margin_blocks > 1000 {
            e.push("margin_blocks: 1..=1000".to_owned());
        }
        if self.signing_headroom_blocks < 2 || self.signing_headroom_blocks > 144 {
            e.push(
                "signing_headroom_blocks: 2..=144 (2 is the old minimum; 144 is ~1 day)".to_owned(),
            );
        }
        if self.btc_depth_add > 100 {
            e.push("btc_depth_add: 0..=100 (extra confirmations added to the floor)".to_owned());
        }
        if self.xbtc_depth_add > 100 {
            e.push("xbtc_depth_add: 0..=100 (extra confirmations added to the floor)".to_owned());
        }
        if self.btc_funding_fee_rate > 1000 {
            e.push("btc_funding_fee_rate: 0..=1000 sat/vB (0 = estimate)".to_owned());
        }
        if self.xbtc_funding_fee_rate > 1000 {
            e.push("xbtc_funding_fee_rate: 0..=1000 sat/vB (0 = estimate)".to_owned());
        }
        if self.min_swap_sat < MIN_SWAP_FLOOR_SAT {
            e.push(format!(
                "min_swap_sat: at least {MIN_SWAP_FLOOR_SAT} (claim/refund subtract a spend fee; the remainder must clear dust)"
            ));
        }
        if self.min_trade_sat < 1 {
            e.push("min_trade_sat: at least 1".to_owned());
        }
        if self.fee_maker_bps > MAX_FEE_BPS {
            e.push(format!("fee_maker_bps: 0..={MAX_FEE_BPS}"));
        }
        if self.fee_taker_bps > MAX_FEE_BPS {
            e.push(format!("fee_taker_bps: 0..={MAX_FEE_BPS}"));
        }
        // Only when the fee is switched on does the address matter. The signer's BIP352 capability is
        // checked where the live signer is known (the engine wiring), not in this pure validation; a
        // non-BIP352 signer refuses to enable fees there with a clear message (design 0010).
        if self.fee_enabled {
            let singles = [
                ("fee_btc_address", &self.fee_btc_address),
                ("fee_xbtc_address", &self.fee_xbtc_address),
            ];
            let sets = [
                ("fee_btc_addresses", &self.fee_btc_addresses),
                ("fee_xbtc_addresses", &self.fee_xbtc_addresses),
            ];
            let have_any = singles.iter().any(|(_, a)| !a.trim().is_empty())
                || sets
                    .iter()
                    .any(|(_, v)| v.iter().any(|a| !a.trim().is_empty()));
            if !have_any {
                e.push(
                    "fee: a BTC or xBTC fee address is required when the fee is enabled (a single \
                     address or a rotating set)"
                        .to_owned(),
                );
            }
            for (name, a) in singles {
                if !a.trim().is_empty() && !looks_like_fee_address(a) {
                    e.push(format!(
                        "{name}: must be a silent payment or a normal address"
                    ));
                }
            }
            for (name, v) in sets {
                for a in v {
                    if !a.trim().is_empty() && !looks_like_fee_address(a) {
                        e.push(format!(
                            "{name}: '{a}' must be a silent payment or a normal address"
                        ));
                    }
                }
            }
        }
        // Operator payout addresses (finding F5): optional, but if set must be a normal address, since
        // a claim/refund spend pays a plain scriptPubKey. The authoritative, network-checked parse is
        // in the node (`ChainNode::script_for`); this is the settings-time shape guard.
        for (name, a) in [
            ("btc_payout_address", &self.btc_payout_address),
            ("xbtc_payout_address", &self.xbtc_payout_address),
        ] {
            if !a.trim().is_empty() && !looks_like_normal_address(a) {
                e.push(format!(
                    "{name}: must be a normal address (not a silent payment address)"
                ));
            }
        }
        // Explorer base URLs (#67): optional; if set, a clearnet http(s) or a Tor .onion over http(s)
        // base. The UI appends `/tx/<txid>`; a malformed base would just make a dead link.
        for (name, url) in [
            ("btc_explorer_url", &self.btc_explorer_url),
            ("xbtc_explorer_url", &self.xbtc_explorer_url),
        ] {
            let u = url.trim();
            if !u.is_empty() && !(u.starts_with("http://") || u.starts_with("https://")) {
                e.push(format!(
                    "{name}: must be an http:// or https:// URL, or empty"
                ));
            }
        }
        // Fee scan keys (design 0013) are checked independently of `fee_enabled`: collecting fees
        // from third-party installs does not require charging a fee here. A present scan key must be
        // a valid secret key that matches its chain's silent payment fee address. The message never
        // echoes the key. This only reports; the scanner enforces the same checks before it starts.
        for (name, key, addr) in [
            (
                "fee_btc_scan_key",
                &self.fee_btc_scan_key,
                &self.fee_btc_address,
            ),
            (
                "fee_xbtc_scan_key",
                &self.fee_xbtc_scan_key,
                &self.fee_xbtc_address,
            ),
        ] {
            if !key.is_empty() {
                if let Err(msg) = crate::feescan::ScanConfig::new(addr, key.as_str(), 0) {
                    e.push(format!("{name}: {msg}"));
                }
            }
        }
        e
    }
}

/// A lightweight shape check for a fee address (design 0013): a silent payment (BIP352) address, or a
/// normal address that parses. This is a settings guard only; the authoritative parse and the
/// per-chain network check happen where the output is built (`FeeDest::parse`), which rejects anything
/// malformed or on the wrong network before a single sat is committed.
fn looks_like_fee_address(a: &str) -> bool {
    let a = a.trim();
    looks_like_sp_address(a)
        || a.parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .is_ok()
}

/// A settings-time shape check for an operator payout address (finding F5): it must parse as a normal
/// Bitcoin-format address and must NOT be a silent payment address, because a claim/refund spend pays
/// a plain scriptPubKey. The authoritative per-chain network check is in `ChainNode::script_for`.
fn looks_like_normal_address(a: &str) -> bool {
    let a = a.trim();
    !looks_like_sp_address(a)
        && a.parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .is_ok()
}

/// A lightweight shape check for a silent payment address (BIP352): the bech32m `sp1`/`tsp1` prefix
/// and a plausible length.
fn looks_like_sp_address(a: &str) -> bool {
    let a = a.trim();
    (a.starts_with("sp1") || a.starts_with("tsp1") || a.starts_with("sprt1"))
        && a.len() >= 110
        && a.len() <= 1023
}

/// What a `POST /offers` body must contain. Validated before an offer is created.
#[derive(Deserialize)]
pub(crate) struct NewOffer {
    pub(crate) sell_chain: Chain,
    pub(crate) amount_sat: u64,
    /// The relative price (counter amount = `amount_sat * price`). Mutually exclusive with
    /// `counter_amount_sat`: set exactly one. The price path is band-checked (`MIN_PRICE..=MAX_PRICE`)
    /// and rounds through an f64, so it fits parity-ish offers but cannot express a lopsided rate
    /// precisely.
    #[serde(default)]
    pub(crate) price: Option<f64>,
    /// The exact counter amount in sats, given directly rather than as a price. Mutually exclusive
    /// with `price`. Use this for a lopsided real-rate offer (xBTC is far cheaper than BTC, so the
    /// price would fall outside the band and the f64 round-trip would lose precision); the integer
    /// amount removes both problems, so the band check is skipped and the amount is taken verbatim.
    #[serde(default)]
    pub(crate) counter_amount_sat: Option<u64>,
    /// A human maker's margin off the market rate, in whole percent (design 0025, 1% steps): positive
    /// earns the maker more, negative undercuts. Only meaningful on the market-derived path, i.e. when
    /// neither `price` nor `counter_amount_sat` is given; the resolved price is band-checked at publish
    /// against the nonkyc reference. Default `0` (exactly the market).
    #[serde(default)]
    pub(crate) margin_pct: Option<i32>,
    /// Maker-set expiry in whole days (design 0026, #212): the offer is valid this many days from
    /// publish. `None` or 0 means no explicit expiry (the re-announce TTL still ages it out).
    #[serde(default)]
    pub(crate) valid_days: Option<u32>,
    pub(crate) min_amount_sat: u64,
    /// Per-trade destinations for THIS offer (#257): where our claimed proceeds land (the chain we
    /// receive on) and where our own lock refunds (the chain we lock). Local only, never on the wire
    /// offer. Empty falls back to the configured per-chain payout, then a fresh node address.
    #[serde(default)]
    pub(crate) claim_dest: Option<String>,
    #[serde(default)]
    pub(crate) refund_dest: Option<String>,
}

impl NewOffer {
    /// Validates the form against the operator's configured smallest leg `min_swap_sat` (which
    /// defaults to [`DUST_SAT`]). Every "smallest leg" bound, both legs and the per-bid minimum, is
    /// this one value, so lowering the setting lets a small real-rate offer through; the engine's bid
    /// validation enforces the same value on the other side.
    pub(crate) fn validate(&self, min_swap_sat: u64, max_swap_sat: u64) -> Vec<String> {
        let mut e = Vec::new();
        // #103 beta cap: bound the real-value (BTC) leg so a tester cannot swap a large amount. The BTC
        // leg is `amount_sat` when selling BTC, else what the taker pays in BTC (the exact counter, or
        // the price applied to the xBTC amount). The xBTC leg is uncapped: the swap rate keeps the two
        // sides roughly equal in value, so capping the BTC side bounds the exposure.
        let btc_leg = match self.sell_chain {
            Chain::Btc => Some(self.amount_sat),
            Chain::Xbtc => self
                .counter_amount_sat
                .or_else(|| self.price.map(|p| (self.amount_sat as f64 * p) as u64)),
        };
        if let Some(btc) = btc_leg {
            if btc > max_swap_sat {
                e.push(format!(
                    "BTC leg ({btc} sat) exceeds the per-swap cap max_swap_sat ({max_swap_sat}); raise it to allow larger swaps"
                ));
            }
        }
        if self.amount_sat < min_swap_sat {
            e.push(format!(
                "amount_sat: below the minimum leg ({min_swap_sat})"
            ));
        }
        if self.amount_sat > 21_000_000 * 100_000_000 {
            e.push("amount_sat: above the supply cap".to_owned());
        }
        // Pricing is market-anchored (design 0025): the structural rules here are shape-only; the
        // price-vs-market band check needs the live nonkyc reference and runs in `post_offer`, not here.
        // At most one explicit rate source (`price` or `counter_amount_sat`). `margin_pct` is only for
        // the market-derived path, so it may not be combined with an explicit source.
        match (self.price, self.counter_amount_sat) {
            (Some(_), Some(_)) => {
                e.push("price and counter_amount_sat: set at most one, not both".to_owned());
            }
            (Some(price), None) => {
                if !(price.is_finite() && price > 0.0) {
                    e.push("price: must be a positive number".to_owned());
                }
            }
            (None, Some(counter)) => {
                if counter < min_swap_sat {
                    e.push(format!(
                        "counter_amount_sat: below the minimum leg ({min_swap_sat})"
                    ));
                }
                if counter > 21_000_000 * 100_000_000 {
                    e.push("counter_amount_sat: above the supply cap".to_owned());
                }
            }
            // Neither given: the market-derived path (price = market * (1 + margin_pct/100)), resolved
            // in `post_offer`. Valid; nothing to check structurally here.
            (None, None) => {}
        }
        if self.margin_pct.is_some() && (self.price.is_some() || self.counter_amount_sat.is_some())
        {
            e.push(
                "margin_pct: only on the market-derived path; omit price and counter_amount_sat"
                    .to_owned(),
            );
        }
        // Offers are atomic: the whole amount is taken at once. Partial or pro-rata fills are not
        // supported yet (they need offer decrement, re-broadcast, and take-time concurrency), so the
        // minimum must equal the amount. This keeps a filled offer safe to prune outright.
        if self.min_amount_sat != self.amount_sat {
            e.push(
                "min_amount_sat: must equal amount_sat (partial takes are not supported yet)"
                    .to_owned(),
            );
        }
        e
    }

    /// Maps a validated API offer onto the engine's `Offer`. The timelocks and depths are defaults;
    /// the engine clamps them to policy regardless (design 0002), so the form cannot lower safety.
    pub(crate) fn into_swap_offer(self, s: &Settings) -> SwapOffer {
        let maker_chain = match self.sell_chain {
            Chain::Btc => SwapChain::Btc,
            Chain::Xbtc => SwapChain::Xbtc,
        };
        // Validation guarantees exactly one of the two is set. An exact counter amount is taken
        // verbatim; otherwise the relative price rounds through an f64. The `(None, None)` arm is
        // unreachable after `validate`; fall back to a 1:1 amount rather than panic.
        let taker_amount = match (self.counter_amount_sat, self.price) {
            (Some(counter), _) => Amount::from_sat(counter),
            (None, Some(price)) => {
                Amount::from_sat((self.amount_sat as f64 * price).round() as u64)
            }
            (None, None) => Amount::from_sat(self.amount_sat),
        };
        let maker_amount = Amount::from_sat(self.amount_sat);
        let margin = s.margin_blocks as u32;
        // Size the timelocks to the amount from policy, so a larger offer (needing deeper
        // confirmations) is not rejected for too-short locks. Fall back to the fixed defaults if the
        // amount is above the policy table; the engine then returns the precise error.
        let (maker_lock_blocks, taker_lock_blocks) = engine_config(s)
            .policy
            .min_lock_blocks(
                maker_chain,
                maker_amount,
                taker_amount,
                1,
                1,
                margin,
                s.signing_headroom_blocks as u32,
            )
            .unwrap_or((MAKER_LOCK_BLOCKS, TAKER_LOCK_BLOCKS));
        // The fee terms travel in the offer (design 0010), filled from the operator's settings when
        // the fee is on; a fee-less offer carries None. The address was shape-checked by
        // Settings::validate; the taker's engine parses it for its network before paying.
        let fee = s.fee_enabled.then(|| FeeTerms {
            maker_bps: s.fee_maker_bps,
            taker_bps: s.fee_taker_bps,
            btc_address: s.current_fee_address(Chain::Btc),
            xbtc_address: s.current_fee_address(Chain::Xbtc),
        });
        // Maker-set expiry (design 0026, #212): publish time + N days, or None for no explicit expiry.
        let valid_until = self.valid_days.filter(|&d| d > 0).map(|d| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|x| x.as_secs())
                .unwrap_or(0);
            now + d as u64 * 86_400
        });
        SwapOffer {
            id: random16(),
            maker_chain,
            maker_amount,
            taker_amount,
            min_maker_amount: Amount::from_sat(self.min_amount_sat),
            maker_lock_blocks,
            taker_lock_blocks,
            maker_lock_depth: 1,
            taker_lock_depth: 1,
            margin_blocks: margin,
            fee,
            valid_until,
        }
    }
}

/// Parses a BTC amount string into satoshis, accepting either `.` or `,` as the decimal separator
/// (a European `0,5` and an English `0.5` both mean half a coin). This is the canonical normalizer the
/// GUI uses before it calls the sats-only API, so a locale never reaches the protocol. A string with
/// both separators is ambiguous (thousands grouping) and refused rather than guessed; more than eight
/// decimals is sub-satoshi and refused.
pub fn parse_btc_to_sats(input: &str) -> Option<u64> {
    let s = input.trim();
    if s.contains('.') && s.contains(',') {
        return None;
    }
    let norm = s.replace(',', ".");
    let (whole, frac) = match norm.split_once('.') {
        Some((w, f)) => (w, f),
        None => (norm.as_str(), ""),
    };
    if (whole.is_empty() && frac.is_empty()) || frac.len() > 8 {
        return None;
    }
    if !whole.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let whole: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    let frac: u64 = format!("{frac:0<8}").parse().ok()?;
    whole.checked_mul(100_000_000)?.checked_add(frac)
}

/// Validates a node address against its CA and the configured Tor proxy, by the design-0011 rules:
/// a bare `host:port` or `http://` is fine; `https://` to a plain host needs a Root CA; any `.onion`
/// (which forces SOCKS) needs a Tor proxy address. Returns the reason a setting is refused.
pub(crate) fn validate_node(addr: &str, ca: &str, tor_socks: &str) -> Result<(), String> {
    let endpoint =
        crate::rpc::parse_endpoint(addr).map_err(|_| "expected host:port or http(s):// URL")?;
    if endpoint.is_onion() && !valid_host_port(tor_socks) {
        return Err("an .onion node needs a valid tor_socks host:port".to_owned());
    }
    if endpoint.is_https() && !endpoint.is_onion() && ca.trim().is_empty() {
        return Err("an https node needs a Root CA (paste the node's StartOS Root CA)".to_owned());
    }
    Ok(())
}

fn valid_host_port(s: &str) -> bool {
    match s.rsplit_once(':') {
        Some((host, port)) => {
            !host.is_empty()
                && port.parse::<u16>().map(|p| p > 0).unwrap_or(false)
                && !host.contains('/')
        }
        None => false,
    }
}

/// Validates a chain's funding config (design 0012). Hot needs nothing. Cold needs a signer endpoint
/// (checked by the same node-endpoint rules, reusing the signer's own CA) and both account
/// descriptors, so the watch-only funding wallet can build a change-handling PSBT. Never echoes a
/// descriptor or a credential: the messages are logged.
fn validate_funding(name: &str, cfg: &FundingConfig, tor_socks: &str) -> Vec<String> {
    let mut e = Vec::new();
    // Hot needs nothing. Cold needs a signer endpoint and both account descriptors. Interactive's
    // descriptors are OPTIONAL (design 0032): both set = the daemon builds a funded PSBT the user
    // signs; both empty = output-only (the user funds the whole lock from their own wallet and the
    // daemon holds no funding wallet). Interactive's signer is the user, so no signer endpoint.
    if cfg.mode == FundingMode::Hot {
        return e;
    }
    let have_receive = !cfg.descriptor_receive.trim().is_empty();
    let have_change = !cfg.descriptor_change.trim().is_empty();
    if cfg.mode == FundingMode::Cold {
        if cfg.signer_endpoint.trim().is_empty() {
            e.push(format!("{name}: cold mode needs a signer_endpoint"));
        } else if let Err(msg) = validate_node(&cfg.signer_endpoint, &cfg.signer_ca, tor_socks) {
            e.push(format!("{name} signer_endpoint: {msg}"));
        }
        if !have_receive || !have_change {
            e.push(format!(
                "{name}: cold mode needs a receive and a change account descriptor"
            ));
        }
    }
    // A half-set descriptor pair under Interactive is a mistake, not a mode: require both or neither.
    if cfg.mode == FundingMode::Interactive && have_receive != have_change {
        e.push(format!(
            "{name}: interactive mode needs both the receive and change descriptor, or neither (empty = output-only funding, design 0032)"
        ));
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    // A plausible-length sp1 string for the shape check (not a real key; the BIP352 layer parses it).
    fn sp_addr() -> String {
        format!("sp1q{}", "q".repeat(110))
    }

    fn a_new_offer() -> NewOffer {
        NewOffer {
            sell_chain: Chain::Xbtc,
            amount_sat: 50_000_000,
            price: Some(1.0),
            counter_amount_sat: None,
            margin_pct: None,
            valid_days: None,
            min_amount_sat: 50_000_000,
            claim_dest: None,
            refund_dest: None,
        }
    }

    #[test]
    fn the_beta_cap_bounds_the_btc_leg_not_the_xbtc_leg_103() {
        // Selling BTC: amount_sat is the BTC leg, so it is capped directly.
        let mut sell_btc = a_new_offer();
        sell_btc.sell_chain = Chain::Btc;
        sell_btc.amount_sat = 200_000;
        sell_btc.min_amount_sat = 200_000;
        sell_btc.price = None;
        sell_btc.counter_amount_sat = Some(3_000);
        assert!(
            sell_btc
                .validate(3_000, 100_000)
                .iter()
                .any(|m| m.contains("per-swap cap")),
            "a 200k-sat BTC leg should exceed the 100k cap"
        );
        assert!(
            sell_btc.validate(3_000, u64::MAX).is_empty(),
            "with no cap the same offer is fine"
        );
        // Selling xBTC at a real rate: the BTC leg is the small counter, not the large xBTC amount, so
        // a realistic dust swap (large xBTC, tiny BTC) must NOT be blocked by the BTC-leg cap.
        let mut sell_xbtc = a_new_offer();
        sell_xbtc.sell_chain = Chain::Xbtc;
        sell_xbtc.amount_sat = 942_043;
        sell_xbtc.min_amount_sat = 942_043;
        sell_xbtc.price = None;
        sell_xbtc.counter_amount_sat = Some(3_500);
        assert!(
            sell_xbtc.validate(3_000, 100_000).is_empty(),
            "a real-rate swap (large xBTC, tiny BTC) must pass the BTC-leg cap"
        );
    }

    #[test]
    fn an_offer_carries_fee_terms_only_when_the_fee_is_on() {
        // Fee off: the offer is fee-less.
        let off = Settings {
            fee_enabled: false,
            ..Default::default()
        };
        assert!(a_new_offer().into_swap_offer(&off).fee.is_none());
        // Fee on: the offer carries the operator's rates and the per-chain addresses, from settings.
        let on = Settings {
            fee_enabled: true,
            fee_btc_address: sp_addr(),
            fee_xbtc_address: sp_addr(),
            fee_maker_bps: 20,
            fee_taker_bps: 30,
            ..Default::default()
        };
        let terms = a_new_offer().into_swap_offer(&on).fee.expect("fee terms");
        assert_eq!((terms.maker_bps, terms.taker_bps), (20, 30));
        assert_eq!(terms.btc_address.as_deref(), Some(sp_addr().as_str()));
        assert_eq!(terms.xbtc_address.as_deref(), Some(sp_addr().as_str()));
    }

    #[test]
    fn user_held_spends_defaults_off_and_wires_through_to_the_engine() {
        use super::super::engine::engine_config;
        // A config written before 0027 has no user_held_spends; it loads off (serde default), so a
        // standalone node keeps local-signing, and the engine config reflects that.
        let old: Settings = serde_json::from_str(
            r#"{"btc_node":"x","xbtc_node":"y","relays":[],"signer":"hot","btc_conf":1,"xbtc_conf":1,"margin_blocks":2}"#,
        )
        .unwrap();
        assert!(!old.user_held_spends);
        assert!(!engine_config(&old).user_held_spends);
        // A 2b deployment opts in via config, and it reaches the engine.
        let on = Settings {
            user_held_spends: true,
            ..Settings::default()
        };
        assert!(engine_config(&on).user_held_spends);
    }

    #[test]
    fn signing_headroom_defaults_bounds_and_widens_the_sized_offer() {
        // #273: a config written before the field loads with the default 6 (serde default), so an
        // existing install gets the wider window on upgrade without a migration.
        let old: Settings = serde_json::from_str(
            r#"{"btc_node":"x","xbtc_node":"y","relays":[],"signer":"hot","btc_conf":1,"xbtc_conf":1,"margin_blocks":2}"#,
        )
        .unwrap();
        assert_eq!(old.signing_headroom_blocks, 6);
        // Floored at 2 (the old fixed value) and capped at 144.
        let too_low = Settings {
            signing_headroom_blocks: 1,
            ..Settings::default()
        };
        assert!(too_low
            .validate()
            .iter()
            .any(|m| m.contains("signing_headroom_blocks")));
        let too_high = Settings {
            signing_headroom_blocks: 145,
            ..Settings::default()
        };
        assert!(too_high
            .validate()
            .iter()
            .any(|m| m.contains("signing_headroom_blocks")));
        // A larger headroom sizes an offer's timelocks longer, which is what widens the window.
        let tight = Settings {
            signing_headroom_blocks: 2,
            ..Settings::default()
        };
        let roomy = Settings {
            signing_headroom_blocks: 6,
            ..Settings::default()
        };
        let o_tight = a_new_offer().into_swap_offer(&tight);
        let o_roomy = a_new_offer().into_swap_offer(&roomy);
        assert!(
            o_roomy.maker_lock_blocks > o_tight.maker_lock_blocks,
            "more headroom means a longer maker lock, hence a wider signing window"
        );
    }

    #[test]
    fn funding_fee_rate_defaults_bounds_and_wires_per_chain() {
        use super::super::engine::engine_config;
        // #269: a config written before the field loads at the previous fixed 2 (serde default), so an
        // existing install's funding fee is unchanged on upgrade.
        let old: Settings = serde_json::from_str(
            r#"{"btc_node":"x","xbtc_node":"y","relays":[],"signer":"hot","btc_conf":1,"xbtc_conf":1,"margin_blocks":2}"#,
        )
        .unwrap();
        assert_eq!(old.btc_funding_fee_rate, 2);
        assert_eq!(old.xbtc_funding_fee_rate, 2);
        // Capped at 1000; 0 is valid (means estimate).
        let too_high = Settings {
            btc_funding_fee_rate: 1001,
            ..Settings::default()
        };
        assert!(too_high
            .validate()
            .iter()
            .any(|m| m.contains("btc_funding_fee_rate")));
        // Per-chain values reach the engine config, keyed by chain; 0 = estimate stays 0.
        let s = Settings {
            btc_funding_fee_rate: 0,
            xbtc_funding_fee_rate: 7,
            ..Settings::default()
        };
        let cfg = engine_config(&s);
        assert_eq!(cfg.funding_fee_rate(SwapChain::Btc), 0);
        assert_eq!(cfg.funding_fee_rate(SwapChain::Xbtc), 7);
    }

    #[test]
    fn public_relay_profile_forces_user_held_signing() {
        use super::super::engine::engine_config;
        // The public-relay profile makes the node non-custodial: even with the raw flag off, the
        // engine signs nothing locally. (The hot-funding refusal is enforced at start().)
        let s = Settings {
            public_relay: true,
            ..Settings::default()
        };
        assert!(
            !s.user_held_spends,
            "the raw flag is independent and stays off"
        );
        assert!(
            engine_config(&s).user_held_spends,
            "public_relay forces user-held claim/refund signing on"
        );
    }

    #[test]
    fn fee_is_on_by_default_with_project_addresses_but_old_config_stays_off() {
        // A fresh install: fee on, with the project addresses, and it validates.
        let s = Settings::default();
        assert!(s.fee_enabled, "a fresh install has the fee on");
        assert!(
            !s.fee_btc_address.is_empty() && !s.fee_xbtc_address.is_empty(),
            "the on-by-default must ship with the project fee addresses"
        );
        assert_eq!((s.fee_maker_bps, s.fee_taker_bps), (20, 30));
        assert!(
            s.validate().is_empty(),
            "the on-by-default must validate: {:?}",
            s.validate()
        );
        // An existing config that never had the fee key stays OFF (serde default is false), so no
        // install is silently migrated on.
        let old = r#"{"btc_node":"127.0.0.1:8332","xbtc_node":"127.0.0.1:8442","relays":[],
            "signer":"cold","btc_conf":1,"xbtc_conf":2,"margin_blocks":2}"#;
        let s: Settings = serde_json::from_str(old).unwrap();
        assert!(!s.fee_enabled && s.fee_maker_bps == 20 && s.fee_taker_bps == 30);
    }

    #[test]
    fn enabling_the_fee_requires_a_silent_payment_address() {
        // Start from an explicit empty-address state (the default now ships the project addresses).
        let mut s = Settings {
            fee_enabled: true,
            fee_btc_address: String::new(),
            fee_xbtc_address: String::new(),
            ..Default::default()
        };
        assert!(
            s.validate()
                .iter()
                .any(|m| m.contains("fee address is required")),
            "enabled fee with no address must be refused"
        );
        // A fee address on one chain only is enough; the other side simply pays no fee.
        s.fee_btc_address = sp_addr();
        assert!(
            s.validate().is_empty(),
            "a well-formed sp address on one chain is accepted"
        );
        // A malformed address on the other chain is refused even though the first is valid.
        s.fee_xbtc_address = "not-an-sp-address".to_owned();
        assert!(
            s.validate().iter().any(|m| m.contains("fee_xbtc_address")),
            "a malformed per-chain address must be refused"
        );
        // Disabled again, the addresses are irrelevant and blank ones are fine.
        s.fee_enabled = false;
        s.fee_btc_address = String::new();
        s.fee_xbtc_address = String::new();
        assert!(s.validate().is_empty());
    }

    #[test]
    fn operator_payout_addresses_are_optional_and_shape_checked() {
        // Blank (the default) is fine: today's node-wallet behaviour.
        let s = Settings::default();
        assert!(
            s.validate().is_empty(),
            "blank payout addresses must validate"
        );
        // A well-formed normal address is accepted.
        let normal = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let s = Settings {
            btc_payout_address: normal.to_owned(),
            ..Default::default()
        };
        assert!(
            s.validate().is_empty(),
            "a normal payout address must be accepted: {:?}",
            s.validate()
        );
        // A silent payment address is refused: a claim/refund spend pays a plain scriptPubKey.
        let s = Settings {
            xbtc_payout_address: sp_addr(),
            ..Default::default()
        };
        assert!(
            s.validate()
                .iter()
                .any(|m| m.contains("xbtc_payout_address")),
            "a silent payment payout address must be refused"
        );
        // A malformed address is refused.
        let s = Settings {
            btc_payout_address: "not-an-address".to_owned(),
            ..Default::default()
        };
        assert!(s
            .validate()
            .iter()
            .any(|m| m.contains("btc_payout_address")));
    }

    #[test]
    fn engine_config_maps_payout_addresses_to_the_engine_config() {
        use crate::daemon::engine::engine_config;
        let normal = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let s = Settings {
            btc_payout_address: format!("  {normal}  "), // trimmed
            xbtc_payout_address: String::new(),
            ..Default::default()
        };
        let cfg = engine_config(&s);
        assert_eq!(cfg.btc_payout.as_deref(), Some(normal), "set + trimmed");
        assert_eq!(cfg.xbtc_payout, None, "blank maps to None (node wallet)");
    }

    #[test]
    fn explorer_urls_are_optional_and_scheme_checked() {
        // Blank (default) validates.
        assert!(Settings::default().validate().is_empty());
        // A clearnet https base and a Tor .onion over http both validate.
        let s = Settings {
            btc_explorer_url: "https://mempool.lan".to_owned(),
            xbtc_explorer_url: "http://abcd1234.onion".to_owned(),
            ..Default::default()
        };
        assert!(
            s.validate().is_empty(),
            "https and onion-over-http bases must validate: {:?}",
            s.validate()
        );
        // A base without a scheme is refused (it would make a dead link).
        let s = Settings {
            btc_explorer_url: "mempool.lan".to_owned(),
            ..Default::default()
        };
        assert!(s.validate().iter().any(|m| m.contains("btc_explorer_url")));
    }

    #[test]
    fn a_fat_finger_rate_is_capped() {
        let s = Settings {
            fee_maker_bps: MAX_FEE_BPS + 1,
            ..Default::default()
        };
        assert!(s.validate().iter().any(|m| m.contains("fee_maker_bps")));
    }

    #[test]
    fn min_trade_sat_defaults_to_the_production_value_and_validates() {
        // No config: the production default, and nothing changes for existing installs.
        let s = Settings::default();
        assert_eq!(s.min_trade_sat, 100_000);
        assert!(s.validate().is_empty(), "the default must validate");
        // Config written before the field existed still deserializes with the default.
        let old = r#"{"btc_node":"127.0.0.1:8332","xbtc_node":"127.0.0.1:8442","relays":[],
            "signer":"cold","btc_conf":1,"xbtc_conf":2,"margin_blocks":2}"#;
        let s: Settings = serde_json::from_str(old).unwrap();
        assert_eq!(s.min_trade_sat, 100_000);
        // A lowered value validates; zero is refused.
        let low = Settings {
            min_trade_sat: 50,
            ..Default::default()
        };
        assert!(low.validate().is_empty(), "a lowered minimum is accepted");
        let zero = Settings {
            min_trade_sat: 0,
            ..Default::default()
        };
        assert!(zero.validate().iter().any(|m| m.contains("min_trade_sat")));
    }

    #[test]
    fn an_exact_counter_amount_skips_the_price_band() {
        // A real-rate offer: xBTC far cheaper than BTC, so the implied price (287) is far outside the
        // [0.5, 2.0] band. Given as an exact counter amount it validates, and the taker amount is
        // taken verbatim with no float round-trip.
        let o = NewOffer {
            sell_chain: Chain::Btc,
            amount_sat: 1_000_000,
            price: None,
            counter_amount_sat: Some(287_000_000),
            margin_pct: None,
            valid_days: None,
            min_amount_sat: 1_000_000,
            claim_dest: None,
            refund_dest: None,
        };
        assert!(
            o.validate(DUST_SAT, u64::MAX).is_empty(),
            "an exact counter amount is not band-checked: {:?}",
            o.validate(DUST_SAT, u64::MAX)
        );
        let swap = o.into_swap_offer(&Settings::default());
        assert_eq!(swap.taker_amount, Amount::from_sat(287_000_000));
    }

    #[test]
    fn a_non_atomic_offer_is_refused() {
        // Partial takes are not supported yet, so an offer whose minimum is below its amount is
        // refused; an equal minimum and amount validates.
        let partial = NewOffer {
            sell_chain: Chain::Btc,
            amount_sat: 2_000_000,
            price: None,
            counter_amount_sat: Some(2_000_000),
            margin_pct: None,
            valid_days: None,
            min_amount_sat: 1_000_000,
            claim_dest: None,
            refund_dest: None,
        };
        assert!(partial
            .validate(DUST_SAT, u64::MAX)
            .iter()
            .any(|m| m.contains("min_amount_sat")));
        let atomic = NewOffer {
            margin_pct: None,
            valid_days: None,
            min_amount_sat: 2_000_000,
            claim_dest: None,
            refund_dest: None,
            ..partial
        };
        assert!(atomic.validate(DUST_SAT, u64::MAX).is_empty());
    }

    #[test]
    fn price_counter_and_margin_are_shaped_right() {
        // Both price and counter set: refused (at most one explicit source).
        let both = NewOffer {
            sell_chain: Chain::Btc,
            amount_sat: 1_000_000,
            price: Some(1.0),
            counter_amount_sat: Some(1_000_000),
            margin_pct: None,
            valid_days: None,
            min_amount_sat: 1_000_000,
            claim_dest: None,
            refund_dest: None,
        };
        assert!(both
            .validate(DUST_SAT, u64::MAX)
            .iter()
            .any(|m| m.contains("not both")));
        // Neither set: now VALID structurally - the market-derived path (design 0025). The market
        // requirement is enforced in post_offer against the reference, not here.
        let neither = NewOffer {
            sell_chain: Chain::Btc,
            amount_sat: 1_000_000,
            price: None,
            counter_amount_sat: None,
            margin_pct: None,
            valid_days: None,
            min_amount_sat: 1_000_000,
            claim_dest: None,
            refund_dest: None,
        };
        assert!(
            neither.validate(DUST_SAT, u64::MAX).is_empty(),
            "neither price nor counter is the valid market-derived path"
        );
        // margin_pct alongside an explicit source: refused (margin is only for the market path).
        let margin_and_price = NewOffer {
            sell_chain: Chain::Btc,
            amount_sat: 1_000_000,
            price: Some(1.0),
            counter_amount_sat: None,
            margin_pct: Some(2),
            valid_days: None,
            min_amount_sat: 1_000_000,
            claim_dest: None,
            refund_dest: None,
        };
        assert!(margin_and_price
            .validate(DUST_SAT, u64::MAX)
            .iter()
            .any(|m| m.contains("margin_pct")));
    }

    #[test]
    fn min_swap_sat_defaults_and_has_a_safety_floor() {
        // No config: the default smallest leg, and nothing changes for existing installs.
        let s = Settings::default();
        assert_eq!(s.min_swap_sat, DUST_SAT);
        assert!(s.validate().is_empty(), "the default must validate");
        // Config written before the field existed still deserializes with the default.
        let old = r#"{"btc_node":"127.0.0.1:8332","xbtc_node":"127.0.0.1:8442","relays":[],
            "signer":"cold","btc_conf":1,"xbtc_conf":2,"margin_blocks":2}"#;
        let s: Settings = serde_json::from_str(old).unwrap();
        assert_eq!(s.min_swap_sat, DUST_SAT);
        // At the floor it validates; one sat below the floor is rejected.
        let at_floor = Settings {
            min_swap_sat: MIN_SWAP_FLOOR_SAT,
            ..Default::default()
        };
        assert!(at_floor.validate().is_empty(), "the floor is accepted");
        let below = Settings {
            min_swap_sat: MIN_SWAP_FLOOR_SAT - 1,
            ..Default::default()
        };
        assert!(below.validate().iter().any(|m| m.contains("min_swap_sat")));
    }

    #[test]
    fn a_lowered_min_swap_lets_a_small_leg_be_offered() {
        // A 4_000-sat leg: refused at the default minimum, accepted once the setting is lowered. Both
        // the price form and the exact-counter form honour the configured minimum.
        let priced = NewOffer {
            sell_chain: Chain::Btc,
            amount_sat: 4_000,
            price: Some(1.0),
            counter_amount_sat: None,
            margin_pct: None,
            valid_days: None,
            min_amount_sat: 4_000,
            claim_dest: None,
            refund_dest: None,
        };
        assert!(
            !priced.validate(DUST_SAT, u64::MAX).is_empty(),
            "4_000 is below the 10_000 default"
        );
        assert!(
            priced.validate(3_000, u64::MAX).is_empty(),
            "4_000 is accepted when the minimum is lowered: {:?}",
            priced.validate(3_000, u64::MAX)
        );
        let exact = NewOffer {
            sell_chain: Chain::Btc,
            amount_sat: 4_000,
            price: None,
            counter_amount_sat: Some(4_000),
            margin_pct: None,
            valid_days: None,
            min_amount_sat: 4_000,
            claim_dest: None,
            refund_dest: None,
        };
        assert!(
            exact.validate(3_000, u64::MAX).is_empty(),
            "an exact 4_000-sat counter leg is accepted when the minimum is lowered: {:?}",
            exact.validate(3_000, u64::MAX)
        );
    }

    #[test]
    fn funding_defaults_hot_and_old_config_loads() {
        // The default is hot on both chains, so nothing changes for existing installs.
        let s = Settings::default();
        assert_eq!(s.btc_funding.mode, FundingMode::Hot);
        assert_eq!(s.xbtc_funding.mode, FundingMode::Hot);
        assert!(s.validate().is_empty(), "hot defaults must validate");
        // Config written before the funding fields existed still deserializes (serde defaults).
        let old = r#"{"btc_node":"127.0.0.1:8332","xbtc_node":"127.0.0.1:8442","relays":[],
            "signer":"cold","btc_conf":1,"xbtc_conf":2,"margin_blocks":2}"#;
        let s: Settings = serde_json::from_str(old).unwrap();
        assert_eq!(s.btc_funding.mode, FundingMode::Hot);
    }

    #[test]
    fn cold_mode_requires_an_endpoint_and_both_descriptors() {
        // Cold with nothing set: endpoint and descriptors both missing.
        let mut s = Settings::default();
        s.btc_funding.mode = FundingMode::Cold;
        let issues = s.validate();
        assert!(issues.iter().any(|m| m.contains("signer_endpoint")));
        assert!(issues.iter().any(|m| m.contains("descriptor")));

        // A plain host:port endpoint and both descriptors: valid.
        s.btc_funding.signer_endpoint = "127.0.0.1:8080".to_owned();
        s.btc_funding.descriptor_receive = "wpkh(tpub.../0/*)".to_owned();
        s.btc_funding.descriptor_change = "wpkh(tpub.../1/*)".to_owned();
        assert!(
            s.validate().is_empty(),
            "a complete cold config must validate: {:?}",
            s.validate()
        );

        // One descriptor missing is still refused.
        s.btc_funding.descriptor_change = String::new();
        assert!(s.validate().iter().any(|m| m.contains("descriptor")));

        // An https LAN signer with no CA is refused by the shared node-endpoint rule.
        s.btc_funding.descriptor_change = "wpkh(tpub.../1/*)".to_owned();
        s.btc_funding.signer_endpoint = "https://192.0.2.7:8080".to_owned();
        assert!(s
            .validate()
            .iter()
            .any(|m| m.contains("signer_endpoint") && m.contains("Root CA")));
    }

    #[test]
    fn interactive_descriptors_optional_and_output_only_requires_payout() {
        let normal = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        // Interactive with both descriptors empty = output-only (design 0032): the funding config is
        // valid on its own, but output-only has no funding wallet, so the per-chain payout address is
        // mandatory (else a claim/refund would reach new_destination() on a wallet that does not exist).
        let mut s = Settings {
            btc_funding: FundingConfig {
                mode: FundingMode::Interactive,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            s.validate()
                .iter()
                .any(|m| m.contains("btc_payout_address") && m.contains("output-only")),
            "output-only funding with no payout address must be refused: {:?}",
            s.validate()
        );
        // With the payout address set, output-only validates.
        s.btc_payout_address = normal.to_owned();
        assert!(
            s.validate().is_empty(),
            "output-only with a payout address must validate: {:?}",
            s.validate()
        );
        // A half-set descriptor pair under Interactive is a mistake, not a mode.
        s.btc_funding.descriptor_receive = "wpkh(tpub.../0/*)".to_owned();
        assert!(
            s.validate()
                .iter()
                .any(|m| m.contains("both the receive and change")),
            "a half-set interactive descriptor pair must be refused: {:?}",
            s.validate()
        );
        // Both descriptors set = descriptor-backed interactive: a funding wallet supplies the
        // claim/refund address, so no payout is required even with it cleared.
        s.btc_funding.descriptor_change = "wpkh(tpub.../1/*)".to_owned();
        s.btc_payout_address = String::new();
        assert!(
            s.validate().is_empty(),
            "descriptor-backed interactive needs no payout: {:?}",
            s.validate()
        );
    }

    #[test]
    fn funding_debug_redacts_the_secrets() {
        let cfg = FundingConfig {
            mode: FundingMode::Cold,
            signer_endpoint: "node.example:8080".to_owned(),
            signer_user: "operator".to_owned(),
            signer_pass: "hunter2".to_owned(),
            signer_ca: String::new(),
            descriptor_receive: "wpkh(tpub.../0/*)".to_owned(),
            descriptor_change: "wpkh(tpub.../1/*)".to_owned(),
            funding_birthday: None,
        };
        let shown = format!("{cfg:?}");
        assert!(!shown.contains("hunter2"), "password must not be logged");
        assert!(!shown.contains("tpub"), "descriptors must not be logged");
        // The non-secret fields stay visible for diagnosis.
        assert!(shown.contains("node.example:8080") && shown.contains("operator"));
    }

    #[test]
    fn is_output_only_is_interactive_without_a_descriptor() {
        // Hot and Cold are never output-only.
        assert!(!FundingConfig {
            mode: FundingMode::Hot,
            ..Default::default()
        }
        .is_output_only());
        assert!(!FundingConfig {
            mode: FundingMode::Cold,
            ..Default::default()
        }
        .is_output_only());
        // Interactive with no descriptor is output-only (the inputless-PSBT path, design 0032).
        assert!(FundingConfig {
            mode: FundingMode::Interactive,
            ..Default::default()
        }
        .is_output_only());
        // Interactive WITH descriptors is descriptor-backed, not output-only.
        assert!(!FundingConfig {
            mode: FundingMode::Interactive,
            descriptor_receive: "wpkh(tpub.../0/*)".to_owned(),
            descriptor_change: "wpkh(tpub.../1/*)".to_owned(),
            ..Default::default()
        }
        .is_output_only());
    }
}
