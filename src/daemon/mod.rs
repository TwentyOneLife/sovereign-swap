//! `sovereign-swap-daemon`: the long-running client service (design 0009, M4a). It owns the engine
//! and the config and exposes a small local HTTP+JSON API on `127.0.0.1` for a GUI to drive. This
//! module is the API surface and the config; every offer and swap it serves comes from the live
//! engine (publishing to and discovering from relays, driving swaps on the user's own nodes). The
//! daemon never fabricates data: until the user's nodes and a relay are configured and the engine
//! is running, the data endpoints return "engine not running" rather than empty or placeholder
//! results.
//!
//! Security posture, because this is an API a browser talks to:
//! - binds `127.0.0.1` only (never a routable address);
//! - every request needs the bearer token written to the data dir on first run (mode 600), checked
//!   in constant time, so another local process or a web page cannot drive the daemon;
//! - the request is size-capped and the body must parse as the expected JSON, or it is refused;
//! - there is no "move funds" or "freeze" route: the API starts and watches swaps, never seizes value.

use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bitcoin::hashes::Hash as _;
use bitcoin::hex::{Case, DisplayHex, FromHex};
use bitcoin::{Amount, PubkeyHash};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::electrum::ElectrumBackend;
use crate::engine::{Commitment, Engine};
use crate::envelope::Identity;
use crate::feescan;
use crate::htlc::PREIMAGE_LEN;
use crate::node::{ChainBackend, ChainNode};
use crate::routing::{MultiConn, RelayTransport};
use crate::rpc::Client;
use crate::signer::{InteractiveSigner, RemoteSigner};
use crate::ws::WsConn;

/// How often the engine thread drives a swap forward when no command arrives.
mod engine;
pub mod pow;
mod reference;
mod types;
// Visible to the reference signer's service module (`crate::signer_server`), which reuses the HTTP
// request reader and the constant-time auth comparison rather than reinventing a web server (design
// 0012). This is a visibility change only; the daemon's funding path is untouched.
pub(crate) mod wire;

pub use engine::SwapView;
pub use types::{parse_btc_to_sats, Chain, FundingConfig, FundingMode, Settings, Signer};

/// Per-call budget for a remote funding signer (design 0012): shorter than a node's long onion
/// budget, since funding signing is one round trip at the start of a swap, when there is time, and a
/// stalled signer must never hang the engine thread.
const SIGNER_TIMEOUT: Duration = Duration::from_secs(60);

/// `scantxoutset` (the split address scan) walks the whole UTXO set. On the Blake2b chain, which
/// inherited Bitcoin's full pre-fork set (~167M txouts), that is mainnet-sized and runs well past the
/// default per-call `TIMEOUT` (120s), so the scan must get its own generous budget or it fails with a
/// read timeout (WouldBlock) every time (#199). A live measurement through the node's RPC proxy took
/// ~368s; 900s leaves margin for a loaded node. It is a read-only, operator-initiated call on one of
/// 128 connection slots, so a long bound is safe.
const SCAN_TIMEOUT: Duration = Duration::from_secs(900);

/// How long a finished (or stale) async scan job is kept before pruning (#206).
const SCAN_JOB_TTL: Duration = Duration::from_secs(1800);

/// An async coin-scan job (#206). `done` is `None` while the background thread runs, `Some(Ok(coins))`
/// when the scan + classify finished, `Some(Err(msg))` on failure. `coins` are the same JSON objects
/// the old synchronous scan returned.
struct ScanJob {
    /// The scope that started it (design 0037 Decision 3): the split token sees only its own.
    scope: Scope,
    address: String,
    started_at: std::time::Instant,
    done: Option<Result<Vec<Value>, String>>,
}

use engine::{
    engine_config, offer_to_json, run_engine, Dispatch, EngineCmd, ENGINE_CALL_TIMEOUT,
    ENGINE_CMD_DEADLINE,
};
use reference::Reference;
use types::NewOffer;
use wire::{
    constant_time_eq, load_or_make_seed, load_or_make_split_token, load_or_make_token, offer_id_of,
    path_id, reachable, read_request, reason, strict_random_hex, valid_id, Request,
};

/// Who is calling (design 0037 Decision 1): the operator token opens everything; the split token,
/// when the operator has enabled one, opens only the split surface ([`on_split_surface`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    Operator,
    Split,
}

/// The routes the split token may call (design 0037 Decision 1), re-derived from the Split tab's calls
/// in `src/gui/app.js`. An explicit list: a `/split/` prefix would let in `/split/markers`, which
/// rescans the funding wallet. Everything else, the page, its assets and `/events` included, is 403.
fn on_split_surface(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        (
            "POST",
            "/split/classify"
                | "/split/scan"
                | "/split/check-address"
                | "/split/build"
                | "/split/submit"
                | "/split/cancel"
                | "/split/verify"
                | "/psbt/ur"
                | "/psbt/from-ur"
        ) | ("GET", "/split/status")
    ) || (matches!(method, "GET" | "DELETE")
        && path.strip_prefix("/split/scan/").is_some_and(valid_id))
}

/// The GUI (design 0009), embedded in the binary and served on the loopback API. `index.html` carries
/// a `__TOKEN__` placeholder the daemon fills with the API token before serving it.
const INDEX_HTML: &str = include_str!("../gui/index.html");
const APP_CSS: &str = include_str!("../gui/app.css");
const APP_JS: &str = include_str!("../gui/app.js");
/// Vendored QR Code generator (qrcode-generator 1.4.4, MIT), for the funding-PSBT animated QR (#274).
/// Served same-origin and compiled in, so it is pinned and reproducible; provenance in its header.
const QRCODE_JS: &str = include_str!("../gui/qrcode.js");
/// jsQR, the vendored QR DECODER for scan-back (#274 PR2); verified + audited, see its banner.
const JSQR_JS: &str = include_str!("../gui/jsQR.js");

/// Response headers that harden the embedded GUI: `frame-ancestors`/`X-Frame-Options` block framing
/// (clickjacking), the CSP pins every resource to this origin, and `base-uri`/`form-action` close the
/// base-tag and cross-origin-form vectors. `script-src 'self'` forbids inline scripts entirely: the
/// API token rides in a `<body data-token>` attribute (not an inline `<script>`) and the GUI uses
/// delegated listeners (no inline `onclick`), so no inline script is needed. `style-src` keeps
/// `'unsafe-inline'` for the GUI's inline style attributes; script injection, the real XSS risk, is
/// fully blocked. Each line ends in CRLF so it slots straight into the response header block.
const SECURITY_HEADERS: &str = "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'\r\nX-Frame-Options: DENY\r\n";

/// Fuzz entry: run the HTTP request reader over arbitrary bytes (a `Cursor` stands in for the socket).
/// Exposed only under the `fuzzing` feature so the normal build keeps the parser crate-private. The
/// reader takes fully untrusted client input, so a panic here is a remote DoS; the fuzzer hunts them.
#[cfg(feature = "fuzzing")]
pub fn fuzz_read_request(data: &[u8]) {
    let _ = wire::read_request(&mut std::io::Cursor::new(data), None);
}

struct DaemonState {
    settings: Settings,
}

pub struct Daemon {
    state: Arc<Mutex<DaemonState>>,
    token: String,
    data_dir: PathBuf,
    /// The channel to the engine thread, present once the engine is started from settings. Behind a
    /// Mutex because a configure can (re)start it.
    engine: Arc<Mutex<Option<Sender<Dispatch>>>>,
    /// This node's long-term identity and per-connection routing key seeds, persisted so the identity
    /// is stable across restarts.
    identity_seed: [u8; 32],
    routing_seed: [u8; 32],
    /// Optional external price reference (opt-in, over Tor).
    reference: Reference,
    /// Server-Sent-Events subscribers (the GUI). The engine thread broadcasts phase changes and new
    /// offers here so the GUI updates live instead of polling.
    events: Arc<Mutex<Vec<Sender<String>>>>,
    /// Optional web UI password (`SWAP_USERNAME`/`SWAP_PASSWORD`, set by the StartOS package). When
    /// present, the page and its assets (which carry the API token) are served only to a browser that
    /// passes HTTP Basic auth, so knowing the onion is no longer enough to reach the swaps.
    basic_auth: Option<(String, String)>,
    /// The split token (design 0037), present only when `SWAP_SPLIT_TOKEN_FILE` is set. It opens the
    /// split surface and nothing else; never equal to `token`.
    split_token: Option<String>,
    /// The per-chain fee-scanner state (design 0013), updated by the scanner threads and read by
    /// GET /status. Present (default, empty) even when no scanner runs, so /status always has the
    /// fields. Scan-only: these are counts and sats, never a key.
    scan_btc: Arc<Mutex<feescan::State>>,
    scan_xbtc: Arc<Mutex<feescan::State>>,
    /// Coin-split service state (P5): the lent-marker pool + pending build jobs, persisted to
    /// `split.json`. A reserved marker or a built-but-unsubmitted job must survive a restart, else a
    /// restart could double-lend a marker.
    split: Arc<Mutex<crate::split::SplitState>>,
    /// The Blake2b node's network, keyed by the node it came from, so the Split tab's address check
    /// does not ask the node on every keystroke. Refetched when the node setting changes.
    split_net: Arc<Mutex<Option<(String, bitcoin::Network)>>>,
    /// Both chains' state for the web UI's chain status (height, tip time, recent block interval,
    /// waiting transactions), refreshed by a background thread every [`CHAIN_WATCH_SECS`] so that
    /// `/status` never waits on a node. Keyed `btc` and `xbtc`; a chain the thread could not read is
    /// absent.
    chains: Arc<Mutex<HashMap<&'static str, ChainSnapshot>>>,
    /// In-flight async coin-scan jobs (#206): POST /split/scan runs scantxoutset + classify on a
    /// background thread (minutes on mainnet) so the request returns at once with a scan id, and the GUI
    /// polls GET /split/scan/{id}. In-memory only: a scan is cheap to re-run and need not survive a
    /// restart.
    scans: Arc<Mutex<HashMap<String, ScanJob>>>,
    /// Stamps accepted on the public split calls that cost work, so none is replayed (design 0037
    /// Decision 6).
    pow_seen: Mutex<pow::ReplayGuard>,
    /// An exclusive OS lock on the data dir, held for the daemon's whole life (design 0004). Two
    /// daemons on one seed and state would reuse per-swap key indices and secrets and double-broadcast,
    /// losing funds; this makes a second daemon on the same data dir refuse to start. Never read after
    /// `open`; it exists only to hold the lock until the file is dropped (daemon shutdown or exit).
    #[allow(dead_code)]
    _state_lock: File,
}

impl Daemon {
    /// Opens the daemon in `data_dir`: loads `settings.json` (or defaults), loads or creates the API
    /// token (`token`, mode 600), and the split token from `SWAP_SPLIT_TOKEN_FILE` when that is set
    /// and not empty (design 0037).
    pub fn open(data_dir: &Path) -> std::io::Result<Daemon> {
        let split_token_file = std::env::var_os("SWAP_SPLIT_TOKEN_FILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self::open_with(data_dir, split_token_file.as_deref())
    }

    /// [`Daemon::open`] with the split token file given directly (`None`: no split token).
    pub fn open_with(data_dir: &Path, split_token_file: Option<&Path>) -> std::io::Result<Daemon> {
        std::fs::create_dir_all(data_dir)?;
        // Single-writer guard (design 0004): take an exclusive, non-blocking lock on a lockfile in the
        // data dir and hold it for the daemon's life. A second daemon on the same seed and state would
        // reuse key indices and secrets and double-broadcast, which can lose funds, so refuse to start
        // rather than run two writers. The lock is advisory and released when the file is dropped or the
        // process exits (so a crash does not leave it stuck).
        let lock_path = data_dir.join("daemon.lock");
        let state_lock = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        match state_lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    format!(
                        "another sovereign-swap daemon already holds the state lock at {}; \
                         two daemons on one seed would double-broadcast and risk losing funds \
                         (design 0004). Refusing to start.",
                        lock_path.display()
                    ),
                ));
            }
            Err(TryLockError::Error(e)) => return Err(e),
        }
        let settings: Settings = match std::fs::read(data_dir.join("settings.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => Settings::default(),
        };
        // Config is owned by StartOS (the package action writes settings.json, which the daemon reads
        // here on each start). A malformed value cannot be fixed from the web UI, so surface it in the
        // log rather than failing silently; a blank default is not an error (just unconfigured).
        for issue in settings.validate() {
            eprintln!("settings issue: {issue}");
        }
        let token = load_or_make_token(data_dir)?;
        let split_token = split_token_file.map(load_or_make_split_token).transpose()?;
        if split_token
            .as_deref()
            .is_some_and(|t| constant_time_eq(t.as_bytes(), token.as_bytes()))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the split token equals the API token; it must be a separate secret (design 0037). \
                 Refusing to start.",
            ));
        }
        let basic_auth = match (
            std::env::var("SWAP_USERNAME"),
            std::env::var("SWAP_PASSWORD"),
        ) {
            (Ok(u), Ok(p)) if !u.is_empty() && !p.is_empty() => Some((u, p)),
            _ => None,
        };
        let daemon = Daemon {
            state: Arc::new(Mutex::new(DaemonState { settings })),
            token,
            data_dir: data_dir.to_owned(),
            engine: Arc::new(Mutex::new(None)),
            identity_seed: load_or_make_seed(data_dir, "identity.seed")?,
            routing_seed: load_or_make_seed(data_dir, "routing.seed")?,
            events: Arc::new(Mutex::new(Vec::new())),
            reference: Reference::default(),
            basic_auth,
            split_token,
            scan_btc: Arc::new(Mutex::new(feescan::State::default())),
            scan_xbtc: Arc::new(Mutex::new(feescan::State::default())),
            split: Arc::new(Mutex::new(crate::split::SplitState::load(
                &data_dir.join("split.json"),
            ))),
            scans: Arc::new(Mutex::new(HashMap::new())),
            pow_seen: Mutex::new(pow::ReplayGuard::default()),
            split_net: Arc::new(Mutex::new(None)),
            chains: Arc::new(Mutex::new(HashMap::new())),
            _state_lock: state_lock,
        };
        // If the saved settings are already complete, bring the engine up. A failure here is not fatal
        // (the GUI learns it from GET /status), but it is logged: a silently swallowed reason is very
        // hard to diagnose in the field, where the nodes or the relay may be the cause.
        if let Err(e) = daemon.start_engine() {
            eprintln!("engine not started on open: {e}");
        }
        // Start the per-chain fee scanners for any chain configured with an SP fee address and a scan
        // key (design 0013). Independent of the engine: a scanner needs only the node, not a relay.
        daemon.start_scanners();
        Ok(daemon)
    }

    /// Opens the engine from the current settings and spawns its thread. Returns an error string if
    /// the settings are incomplete or a node or relay cannot be reached. Idempotent-ish: a running
    /// engine is replaced (the old thread ends when its channel drops).
    pub fn start_engine(&self) -> Result<(), String> {
        let settings = self.state.lock().unwrap().settings.clone();
        // Safety floor on the configurable minimum leg: the engine handles funds, so it must never
        // run with a `min_swap_sat` that would leave a leg unspendable after the claim/refund spend
        // fee. A sub-floor value is logged at open (so the GUI can surface it) and refused here, so
        // the bad value never reaches the engine; the daemon keeps serving `GET /status`.
        if settings.min_swap_sat < types::MIN_SWAP_FLOOR_SAT {
            return Err(format!(
                "min_swap_sat {} below the safety floor {} (claim/refund subtract the 2000 sat spend fee; the remainder must clear dust)",
                settings.min_swap_sat,
                types::MIN_SWAP_FLOOR_SAT
            ));
        }
        let Some(relay) = settings.relays.first() else {
            return Err("no relay configured".to_owned());
        };
        // Public-relay profile (design 0030): a node serving other people must not hold a spendable
        // funding key on the infra. Refuse to start with hot funding on either chain; cold or
        // interactive funding keeps the keys off the host. (user_held_spends is forced on separately in
        // engine_config, so claim/refund are the user's too.)
        if settings.public_relay {
            for (chain, funding) in [
                ("btc", &settings.btc_funding),
                ("xbtc", &settings.xbtc_funding),
            ] {
                if funding.mode == FundingMode::Hot {
                    return Err(format!(
                        "public_relay is set but {chain}_funding is hot: a public relay must not hold hot keys on the infra; use cold or interactive funding"
                    ));
                }
            }
            // public_relay forces user_held_spends on (engine_config), so the engine signs no
            // claim/refund itself: a BROWSER (the hosted layer) must provision commitment bundles and
            // sign. On a STANDALONE node with no such browser, every swap stalls (a taker bid is
            // refused for want of a commitment, an incoming bid is dropped, and a parked spend is never
            // signed). We cannot detect from here whether a hosted layer is present, so warn loudly
            // rather than fail: set public_relay only behind the hosted browser layer, not on a plain
            // standalone node (use cold/interactive funding there instead).
            eprintln!(
                "WARNING: public_relay is on, so this node signs no claim/refund itself and needs the \
                 hosted browser layer to provision commitments and sign. On a standalone node without \
                 it, swaps will stall. If this is a standalone node, set public_relay=false and use \
                 cold or interactive funding instead."
            );
        }
        // A wallet name unique to this daemon's identity, so two daemons sharing one pair of nodes
        // (as in tests, or a shared node setup) do not collide on the same wallet.
        let wallet = format!(
            "swap-{}",
            self.identity_seed[..4].to_hex_string(Case::Lower)
        );
        // Tor-first: an .onion node or relay is dialed through the configured SOCKS5 proxy; a plain
        // host is direct. An https node is verified against its Root CA, an onion accepts its cert
        // (design 0011). All the rules are enforced in Client::connect.
        //
        // `SWAP_TOR_SOCKS`, when set, overrides the settings value: on StartOS the container has no
        // Tor at a fixed address, so the package resolves the proxy bridge address and injects it
        // here, and the user never has to guess it. The settings field stays the manual fallback.
        let tor_socks =
            resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &settings.tor_socks);
        // Per-chain funding mode (design 0012). Hot is unchanged: the node wallet signs. Cold opens a
        // watch-only funding wallet from the account descriptors and injects a `RemoteSigner` reached
        // over the same transport as a node; the signer is probed for reachability first, so the
        // daemon refuses to start rather than ever silently funding hot.
        let open_chain = |node_addr: &str,
                          node_user: &str,
                          node_pass: &str,
                          node_ca: &str,
                          funding: &FundingConfig,
                          chain: &'static str|
         -> Result<ChainNode, String> {
            let client = connect_client(node_addr, node_user, node_pass, node_ca, &tor_socks)
                .map_err(|e| format!("node {node_addr}: {e}"))?;
            // Guard against a node assigned to the wrong chain before using it for any funds.
            crate::node::check_chain_pow(&client, chain).map_err(|e| format!("{e:?}"))?;
            match funding.mode {
                FundingMode::Hot => {
                    ChainNode::open_hot(client, &wallet).map_err(|e| format!("{e:?}"))
                }
                FundingMode::Cold => {
                    let signer_client = connect_client(
                        &funding.signer_endpoint,
                        &funding.signer_user,
                        &funding.signer_pass,
                        &funding.signer_ca,
                        &tor_socks,
                    )
                    .map_err(|e| format!("{chain} signer: {e}"))?
                    .with_timeout(SIGNER_TIMEOUT);
                    let signer = RemoteSigner::new(signer_client, chain);
                    signer
                        .probe()
                        .map_err(|e| format!("{chain} signer probe failed: {e:?}"))?;
                    ChainNode::open_cold_from(
                        client,
                        &wallet,
                        &funding.descriptor_receive,
                        &funding.descriptor_change,
                        Box::new(signer),
                        funding.funding_birthday,
                    )
                    .map_err(|e| format!("{e:?}"))
                }
                // E2 (design 0017): a watch-only funding wallet as for cold, but the user signs out of
                // band. Funding parks the unsigned PSBT; the user submits it via /swaps/{id}/signed-psbt.
                FundingMode::Interactive => {
                    if funding.descriptor_receive.trim().is_empty()
                        && funding.descriptor_change.trim().is_empty()
                    {
                        // Output-only (design 0032): no descriptors, no funding wallet. Only the
                        // contract watch wallet is opened; the user funds the whole lock from their own
                        // wallet. Validation guarantees the per-chain payout address is set, so a
                        // claim/refund never falls back to a (nonexistent) funding-wallet address.
                        // #293: output-only is the advanced mode; Sparrow/Shrike cannot sign its
                        // inputless PSBT. Warn so an operator who meant to use the standard
                        // descriptor-backed interactive mode notices the missing descriptor.
                        eprintln!(
                            "funding[{chain}]: output-only (interactive, no descriptor) - advanced. \
                             Sparrow/Shrike cannot sign its inputless PSBT; set an account descriptor \
                             for descriptor-backed interactive (the standard) to sign in your wallet."
                        );
                        ChainNode::open_watch_only(client, &wallet, Box::new(InteractiveSigner))
                            .map_err(|e| format!("{e:?}"))
                    } else {
                        ChainNode::open_cold_from(
                            client,
                            &wallet,
                            &funding.descriptor_receive,
                            &funding.descriptor_change,
                            Box::new(InteractiveSigner),
                            funding.funding_birthday,
                        )
                        .map_err(|e| format!("{e:?}"))
                    }
                }
            }
        };
        let btc = open_chain(
            &settings.btc_node,
            &settings.btc_rpc_user,
            &settings.btc_rpc_pass,
            &settings.btc_rpc_ca,
            &settings.btc_funding,
            "btc",
        )?;
        let xbtc = open_chain(
            &settings.xbtc_node,
            &settings.xbtc_rpc_user,
            &settings.xbtc_rpc_pass,
            &settings.xbtc_rpc_ca,
            &settings.xbtc_funding,
            "xbtc",
        )?;
        let socks = relay.contains(".onion").then(|| tor_socks.to_owned());
        // Infallible by design (#113): a relay that is momentarily unreachable (a Tor-SOCKS race at
        // boot) must not stop the engine from starting and driving in-flight swaps. The connection's
        // worker attaches to the relay, and reconnects, asynchronously; /status shows the relay state.
        // Client-side federation (design 0029): connect to EVERY configured relay and present them as
        // one market via `MultiConn` (publish to all, poll + dedup). `relays.first()` above only
        // guaranteed at least one; here we use them all so separate sovereign-relays combine.
        let conn = MultiConn::new(
            settings
                .relays
                .iter()
                .map(|r| WsConn::connect(r, socks.as_deref()))
                .collect(),
        );
        let transport = RelayTransport::new(
            Identity::from_seed(&self.identity_seed),
            &self.routing_seed,
            conn,
        );
        let config = engine_config(&settings);
        let mut engine = Engine::open(&self.data_dir.join("engine"), btc, xbtc, transport, config)
            .map_err(|e| format!("engine: {e:?}"))?;
        engine.set_min_swap_sat(settings.min_swap_sat);
        engine.set_min_trade_sat(settings.min_trade_sat);
        engine.set_max_swap_sat(settings.max_swap_sat);
        // Take-side fee policy (security): refuse a taken offer whose taker fee exceeds our own cap, or
        // whose fee address for the chain we lock is not one we recognise. The offer's fee is set by
        // the maker, hostile on the public relay, so this stops a taker paying a large "fee" to an
        // attacker's address. The known set is our own per-chain addresses (single + rotating set).
        let known_fee = |single: &str, set: &[String]| -> Vec<String> {
            std::iter::once(single.trim().to_owned())
                .chain(set.iter().map(|a| a.trim().to_owned()))
                .filter(|a| !a.is_empty())
                .collect()
        };
        engine.set_fee_take_policy(
            crate::daemon::types::MAX_FEE_BPS,
            known_fee(&settings.fee_btc_address, &settings.fee_btc_addresses),
            known_fee(&settings.fee_xbtc_address, &settings.fee_xbtc_addresses),
        );
        // E1 (design 0016): when a chain has an Electrum endpoint configured, point its chain-data
        // reads and broadcasts at that server instead of the funding node's RPC. Empty leaves the
        // engine reading from the node, exactly as before. Funding and signing still use the node.
        // An ssl:// endpoint is verified against that chain's node Root CA (design 0016, Transport).
        for (chain, endpoint, ca) in [
            (
                crate::swap::Chain::Btc,
                settings.btc_electrum.trim(),
                settings.btc_rpc_ca.as_str(),
            ),
            (
                crate::swap::Chain::Xbtc,
                settings.xbtc_electrum.trim(),
                settings.xbtc_rpc_ca.as_str(),
            ),
        ] {
            if endpoint.is_empty() {
                continue;
            }
            let parsed = crate::electrum::parse_endpoint(endpoint)
                .map_err(|e| format!("{chain:?} electrum: {e}"))?;
            let network = engine.node(chain).network();
            let backend = ElectrumBackend::open(&parsed, &tor_socks, Some(ca), network)
                .map_err(|e| format!("{chain:?} electrum {endpoint}: {e:?}"))?;
            engine.set_read_backend(chain, Box::new(backend));
        }

        let (tx, rx) = mpsc::channel();
        let events = Arc::clone(&self.events);
        std::thread::spawn(move || run_engine(engine, rx, events));
        *self.engine.lock().unwrap() = Some(tx);
        Ok(())
    }

    /// Sends a command to the engine thread and waits for its reply. `Err` if the engine is not
    /// running or the thread is gone.
    fn engine_call<R>(&self, make: impl FnOnce(Sender<R>) -> EngineCmd) -> Result<R, String> {
        engine_call_on(&self.engine, make)
    }

    fn engine_running(&self) -> bool {
        self.engine.lock().unwrap().is_some()
    }

    /// Spawns one fee-scanner thread per chain configured with a silent payment fee address and a
    /// matching scan key (design 0013, stage 2). A chain with no scan key, or a normal fee address,
    /// is simply not scanned. A misconfigured scan key is logged (value-free) and skipped rather than
    /// starting a scanner that would find nothing. Each thread owns its own RPC client and persists
    /// its progress in the data dir, so it survives a restart without rescanning from the birthday.
    fn start_scanners(&self) {
        let settings = self.state.lock().unwrap().settings.clone();
        let tor_socks =
            resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &settings.tor_socks);
        let chains = [
            (
                "btc",
                &settings.btc_node,
                &settings.btc_rpc_user,
                &settings.btc_rpc_pass,
                &settings.btc_rpc_ca,
                &settings.fee_btc_address,
                settings.fee_btc_scan_key.as_str(),
                settings.fee_btc_birthday_height,
                Arc::clone(&self.scan_btc),
                "feescan-btc.json",
            ),
            (
                "xbtc",
                &settings.xbtc_node,
                &settings.xbtc_rpc_user,
                &settings.xbtc_rpc_pass,
                &settings.xbtc_rpc_ca,
                &settings.fee_xbtc_address,
                settings.fee_xbtc_scan_key.as_str(),
                settings.fee_xbtc_birthday_height,
                Arc::clone(&self.scan_xbtc),
                "feescan-xbtc.json",
            ),
        ];
        for (label, addr, user, pass, ca, fee_addr, scan_key, birthday, shared, file) in chains {
            let cfg = match feescan::ScanConfig::new(fee_addr, scan_key, birthday) {
                Ok(None) => continue, // not configured to scan this chain
                Ok(Some(cfg)) => cfg,
                Err(e) => {
                    eprintln!("fee-scanner {label}: not started: {e}");
                    continue;
                }
            };
            match connect_client(addr, user, pass, ca, &tor_socks) {
                Ok(client) => {
                    let state_file = self.data_dir.join(file);
                    eprintln!("fee-scanner {label}: started (birthday {})", cfg.birthday);
                    std::thread::spawn(move || {
                        feescan::run(label, client, cfg, state_file, shared)
                    });
                }
                Err(e) => eprintln!("fee-scanner {label}: not started: {e}"),
            }
        }
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    /// Binds and serves forever on `bind`. A thread per connection. Refuses an off-loopback bind with
    /// no web password set (see `serve_guard`): the page carries the API token.
    pub fn serve(self, bind: &str) -> std::io::Result<()> {
        // Fail closed. GET / serves the page with the API token substituted in, and that page is only
        // behind HTTP Basic auth when a web password is set. Off loopback with no password, the token
        // would be readable by anyone who can reach the port, which is full fund-touching API access.
        // Refuse to start in that case rather than serve an open API. On loopback the open page is
        // only reachable locally, so it is allowed (the plain non-StartOS daemon).
        serve_guard(bind, self.basic_auth.is_some())?;
        let listener = TcpListener::bind(bind)?;
        self.accept_loop(listener);
        Ok(())
    }

    /// Binds an ephemeral loopback port and serves in a background thread; for tests. Returns the
    /// bound address and the token a client must present.
    pub fn spawn(self) -> std::io::Result<(String, String)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?.to_string();
        let token = self.token.clone();
        std::thread::spawn(move || self.accept_loop(listener));
        Ok((addr, token))
    }

    /// Bound on concurrent API connections. This is a single-user local API, so a handful of
    /// connections is the norm and this is generous headroom; its purpose is to stop a flood (over
    /// the onion, every connection arrives from the Tor proxy, so per-client limiting is impossible)
    /// from spawning unbounded threads and exhausting memory. The relay server has the same guard.
    const MAX_CONNECTIONS: usize = 128;

    /// Absolute wall-clock bound on reading one request (headers + body). A real client, even over Tor,
    /// delivers a small request in well under this; the purpose is to cut a slowloris that dribbles
    /// bytes to hold a connection slot forever (the `MAX_CONNECTIONS` cap alone does not help, since a
    /// per-read socket timeout is reset by every trickled byte). Over the onion every connection shares
    /// the Tor proxy source, so per-client limiting is impossible; a short, firm read deadline is the
    /// defence. Generous enough not to cut a slow Tor circuit delivering a 64 KB body.
    const REQUEST_READ_DEADLINE_SECS: u64 = 5;

    fn accept_loop(self, listener: TcpListener) {
        let me = Arc::new(self);
        let watcher = Arc::clone(&me);
        std::thread::spawn(move || watcher.watch_chains());
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for stream in listener.incoming().flatten() {
            // At capacity, drop the connection without spawning a thread: a connection flood cannot
            // exhaust threads or memory, and a legitimate client simply retries. Accepting then
            // closing is cheaper than the work a served request would do.
            if active.load(std::sync::atomic::Ordering::Relaxed) >= Self::MAX_CONNECTIONS {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                continue;
            }
            active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let me = Arc::clone(&me);
            let active = Arc::clone(&active);
            std::thread::spawn(move || {
                me.serve_connection(stream);
                active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            });
        }
    }

    /// Read both chains every [`CHAIN_WATCH_SECS`] into `chains`, and tell the web UI when either has
    /// a new block (an event on the stream, so open tabs refresh at once, not at their next poll). Runs
    /// for the daemon's life; a node that cannot be read is dropped from `chains` until it can.
    fn watch_chains(&self) {
        loop {
            let (nodes, tor) = {
                let s = &self.state.lock().unwrap().settings;
                (
                    [
                        (
                            "btc",
                            s.btc_node.clone(),
                            s.btc_rpc_user.clone(),
                            s.btc_rpc_pass.clone(),
                            s.btc_rpc_ca.clone(),
                        ),
                        (
                            "xbtc",
                            s.xbtc_node.clone(),
                            s.xbtc_rpc_user.clone(),
                            s.xbtc_rpc_pass.clone(),
                            s.xbtc_rpc_ca.clone(),
                        ),
                    ],
                    resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &s.tor_socks),
                )
            };
            let mut new_block = false;
            for (key, node, user, pass, ca) in nodes {
                let snap = if node.is_empty() {
                    None
                } else {
                    connect_client(&node, &user, &pass, &ca, &tor)
                        .ok()
                        .and_then(|c| chain_snapshot(&c))
                };
                let mut chains = self.chains.lock().unwrap();
                match snap {
                    Some(snap) => {
                        let before = chains.get(key).map(|c| c.height);
                        new_block |= before.is_some_and(|h| h != snap.height);
                        chains.insert(key, snap);
                    }
                    None => {
                        chains.remove(key);
                    }
                }
            }
            if new_block {
                engine::broadcast(&self.events, r#"{"type":"tip"}"#);
            }
            std::thread::sleep(Duration::from_secs(CHAIN_WATCH_SECS));
        }
    }

    fn serve_connection(&self, mut stream: TcpStream) {
        // A short per-read timeout so a stalled read wakes often enough to re-check the absolute
        // deadline below; the deadline, not this, is what bounds a slow-drip (slowloris) connection.
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let req = match read_request(
            &mut stream,
            Some(Instant::now() + Duration::from_secs(Self::REQUEST_READ_DEADLINE_SECS)),
        ) {
            Ok(req) => req,
            Err(code) => {
                return self.write_json(&mut stream, code, &json!({"error": "bad request"}))
            }
        };
        // The split token reaches the split surface only (design 0037 Decision 1). Checked before
        // anything else, so the page (which carries the API token), its assets and `/events` are 403.
        if self.scope(&req) == Some(Scope::Split) && !on_split_surface(&req.method, &req.path) {
            return self.write_json(&mut stream, 403, &json!({"error": "forbidden"}));
        }
        // Web UI password: when StartOS has set credentials, the page and its assets (which carry the
        // API token) are served only to a Basic-authenticated browser. The API and event stream stay
        // token-gated, and the token is never served without the password, so the whole site is behind
        // it. When no credentials are set (a plain non-StartOS daemon), the page is open as before.
        if let Some((user, pass)) = self.basic_auth.clone() {
            let is_page = req.method == "GET"
                && matches!(
                    req.path.as_str(),
                    "/" | "/index.html" | "/app.css" | "/app.js" | "/qrcode.js" | "/jsQR.js"
                );
            if is_page && !self.basic_ok(&req, &user, &pass) {
                return self.write_unauthorized_basic(&mut stream);
            }
        }
        // The live event stream is a long-lived connection, not a single response.
        if req.method == "GET" && req.path == "/events" {
            if self.scope(&req) == Some(Scope::Operator) {
                self.serve_events(stream);
            } else {
                self.write_json(&mut stream, 401, &json!({"error": "unauthorized"}));
            }
            return;
        }
        // The GUI itself is served without the token (a cross-origin site cannot read the response,
        // so it cannot steal the token injected into the page); the API it then calls still needs it.
        if req.method == "GET" {
            match req.path.as_str() {
                "/" | "/index.html" => {
                    let page = INDEX_HTML
                        .replace("__TOKEN__", &self.token)
                        .replace("__VERSION__", env!("CARGO_PKG_VERSION"));
                    return self.write_asset(
                        &mut stream,
                        "text/html; charset=utf-8",
                        page.as_bytes(),
                    );
                }
                "/app.css" => {
                    return self.write_asset(
                        &mut stream,
                        "text/css; charset=utf-8",
                        APP_CSS.as_bytes(),
                    )
                }
                "/app.js" => {
                    return self.write_asset(
                        &mut stream,
                        "application/javascript; charset=utf-8",
                        APP_JS.as_bytes(),
                    )
                }
                "/qrcode.js" => {
                    return self.write_asset(
                        &mut stream,
                        "application/javascript; charset=utf-8",
                        QRCODE_JS.as_bytes(),
                    )
                }
                "/jsQR.js" => {
                    return self.write_asset(
                        &mut stream,
                        "application/javascript; charset=utf-8",
                        JSQR_JS.as_bytes(),
                    )
                }
                _ => {}
            }
        }
        let (status, body) = self.route(&req);
        let (status, body) = if self.scope(&req) == Some(Scope::Split) {
            public_answer(&req.path, status, body)
        } else {
            (status, body)
        };
        self.write_json(&mut stream, status, &body);
    }

    fn write_asset(&self, stream: &mut TcpStream, content_type: &str, body: &[u8]) {
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
             Connection: close\r\nX-Content-Type-Options: nosniff\r\n{SECURITY_HEADERS}\r\n",
            body.len()
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(body);
    }

    /// A 401 that makes the browser prompt for the web UI password (HTTP Basic).
    fn write_unauthorized_basic(&self, stream: &mut TcpStream) {
        let body = br#"{"error":"authentication required"}"#;
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"sovereign-swap\", charset=\"UTF-8\"\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(body);
    }

    fn write_json(&self, stream: &mut TcpStream, status: u16, body: &Value) {
        let body = body.to_string();
        let resp = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {len}\r\n\
             Connection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n{body}",
            reason = reason(status),
            len = body.len(),
        );
        let _ = stream.write_all(resp.as_bytes());
    }

    /// Serves the live event stream (Server-Sent Events): headers, then one `data:` line per event
    /// the engine broadcasts, with a periodic keepalive. Returns (and the subscriber is pruned on the
    /// next broadcast) when the client disconnects.
    fn serve_events(&self, mut stream: TcpStream) {
        let headers =
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\
                       Connection: keep-alive\r\nX-Content-Type-Options: nosniff\r\n\r\n";
        if stream.write_all(headers.as_bytes()).is_err() {
            return;
        }
        let (tx, rx) = mpsc::channel::<String>();
        self.events.lock().unwrap().push(tx);
        let _ = stream.write_all(b": connected\n\n");
        loop {
            let frame = match rx.recv_timeout(Duration::from_secs(20)) {
                Ok(line) => format!("data: {line}\n\n"),
                Err(RecvTimeoutError::Timeout) => ": keepalive\n\n".to_owned(),
                Err(RecvTimeoutError::Disconnected) => return,
            };
            if stream.write_all(frame.as_bytes()).is_err() {
                return; // client gone; the broadcaster prunes our sender when its send next fails
            }
        }
    }

    fn route(&self, req: &Request) -> (u16, Value) {
        // Auth first, on every route: a missing or wrong token is 401 before anything else happens,
        // and the split token off the split surface is 403 (also refused in `handle`).
        let Some(scope) = self.scope(req) else {
            return (401, json!({"error": "unauthorized"}));
        };
        if scope == Scope::Split && !on_split_surface(&req.method, &req.path) {
            return (403, json!({"error": "forbidden"}));
        }
        // Design 0037 Decision 6: the public calls that cost work carry a proof-of-work stamp, checked
        // before the body is parsed and before any node or Electrum call.
        if scope == Scope::Split && pow::needs_stamp(&req.method, &req.path) {
            if let Err(refusal) = self.check_stamp(req) {
                return refusal;
            }
        }
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/split/status") => (200, self.split_status()),
            ("GET", "/status") => (200, self.status()),
            ("GET", p) if p == "/reference-rate" || p.starts_with("/reference-rate?") => {
                // `?fresh=1` forces a live fetch (Create-offer form open + Refresh, #254); the bare
                // path stays cached for the header's background poll.
                self.reference_rate(p.contains("fresh=1"))
            }
            ("GET", "/offers") => self.get_offers(),
            ("GET", "/my-offers") => self.get_my_offers(),
            ("POST", "/offers") => self.post_offer(&req.body),
            ("GET", "/swaps") => self.get_swaps(),
            ("GET", "/history") => self.get_history(),
            ("POST", "/psbt/ur") => self.psbt_ur(&req.body),
            ("POST", "/psbt/from-ur") => self.psbt_from_ur(&req.body),
            ("POST", "/funding/survey") => self.funding_survey(&req.body),
            ("POST", "/split/classify") => self.split_classify(&req.body),
            ("POST", "/split/scan") => self.split_scan(scope, &req.body),
            ("GET", p) if p.starts_with("/split/scan/") => {
                self.get_scan(scope, &p["/split/scan/".len()..])
            }
            ("DELETE", p) if p.starts_with("/split/scan/") => {
                self.cancel_scan(scope, &p["/split/scan/".len()..])
            }
            ("POST", "/split/verify") => self.split_verify(&req.body),
            ("POST", "/split/build") => self.split_build(scope, &req.body),
            ("POST", "/split/submit") => self.split_submit(scope, &req.body),
            ("POST", "/split/cancel") => self.split_cancel(scope, &req.body),
            ("POST", "/split/check-address") => self.split_check_address(&req.body),
            ("POST", "/split/markers") => self.split_markers(),
            ("POST", p)
                if p.starts_with("/offers/")
                    && p.ends_with("/take")
                    && valid_id(offer_id_of(p)) =>
            {
                self.post_take(offer_id_of(p), &req.body)
            }
            ("POST", p)
                if p.starts_with("/offers/")
                    && p.ends_with("/withdraw")
                    && valid_id(path_id(p, "/offers/", "/withdraw")) =>
            {
                self.post_withdraw(path_id(p, "/offers/", "/withdraw"))
            }
            ("POST", p)
                if p.starts_with("/offers/")
                    && p.ends_with("/dismiss")
                    && valid_id(path_id(p, "/offers/", "/dismiss")) =>
            {
                self.post_dismiss(path_id(p, "/offers/", "/dismiss"))
            }
            ("POST", p)
                if p.starts_with("/swaps/")
                    && p.ends_with("/abort")
                    && valid_id(path_id(p, "/swaps/", "/abort")) =>
            {
                self.post_abort(path_id(p, "/swaps/", "/abort"))
            }
            ("POST", p)
                if p.starts_with("/swaps/")
                    && p.ends_with("/signed-psbt")
                    && valid_id(path_id(p, "/swaps/", "/signed-psbt")) =>
            {
                self.post_signed_psbt(path_id(p, "/swaps/", "/signed-psbt"), &req.body)
            }
            ("POST", p)
                if p.starts_with("/swaps/")
                    && p.ends_with("/signed-spend")
                    && valid_id(path_id(p, "/swaps/", "/signed-spend")) =>
            {
                self.post_signed_spend(path_id(p, "/swaps/", "/signed-spend"), &req.body)
            }
            ("POST", "/commitments") => self.post_commitments(&req.body),
            ("GET", "/commitments") => self.get_commitments(),
            ("GET", p)
                if p.starts_with("/swaps/")
                    && p.ends_with("/spv")
                    && valid_id(path_id(p, "/swaps/", "/spv")) =>
            {
                self.get_swap_spv(path_id(p, "/swaps/", "/spv"))
            }
            // A bounded dynamic path. Kept strict so nothing is mistaken for a file to serve.
            ("GET", p) if p.starts_with("/swaps/") && valid_id(&p[7..]) => self.get_swap(&p[7..]),
            ("GET", p) if p.starts_with("/offers/") || p.starts_with("/swaps/") => {
                (404, json!({"error": "not found"}))
            }
            (_, _) => (404, json!({"error": "not found"})),
        }
    }

    /// The caller's scope from its bearer token, or `None` (401). Both tokens are compared on every
    /// request, in constant time, so timing does not tell which one a guess came close to.
    fn scope(&self, req: &Request) -> Option<Scope> {
        let presented = req
            .headers
            .get("authorization")
            .and_then(|h| h.strip_prefix("Bearer "))
            .unwrap_or("")
            .as_bytes();
        let operator = !presented.is_empty() && constant_time_eq(presented, self.token.as_bytes());
        let split = match &self.split_token {
            Some(t) => !presented.is_empty() && constant_time_eq(presented, t.as_bytes()),
            None => false,
        };
        match (operator, split) {
            (true, _) => Some(Scope::Operator),
            (false, true) => Some(Scope::Split),
            (false, false) => None,
        }
    }

    /// Whether `scope` may see split job `job_id` (design 0037 Decision 3): the operator sees every job,
    /// the split token only the jobs it built.
    fn job_visible(&self, scope: Scope, job_id: &str) -> bool {
        scope == Scope::Operator || self.split.lock().unwrap().is_public(job_id)
    }

    /// The current proof-of-work difficulty: the base, raised as public reservations fill the cap.
    fn pow_bits(&self) -> u32 {
        let mut st = self.split.lock().unwrap();
        expire_split(&mut st, unix_now());
        pow::bits_for(st.public_reserved_count(), st.public_cap())
    }

    /// Checks a public request's stamp (design 0037 Decision 6): 428 with the current difficulty and
    /// the daemon's clock when it does not hold, so the client can stamp again; 503 busy when the
    /// replay memory is full.
    fn check_stamp(&self, req: &Request) -> Result<(), (u16, Value)> {
        let bits = self.pow_bits();
        let now = unix_now();
        let checked = self.pow_seen.lock().unwrap().check(
            req.headers.get("x-split-pow").map(String::as_str),
            &req.method,
            &req.path,
            &req.body,
            now,
            bits,
        );
        match checked {
            Ok(()) => Ok(()),
            Err(pow::Refusal::Busy) => Err((503, json!({"error": PUBLIC_BUSY}))),
            Err(r) => Err((
                428,
                json!({"error": r.message(), "pow_bits": bits, "now": now}),
            )),
        }
    }

    /// `GET /split/status` (design 0037 Decision 2): what the public split page needs, from caches only
    /// (no node call): each chain's height and whether its node answers, the markers a public Build
    /// could reserve now, whether the fast Electrum lookup is set, and the current proof-of-work
    /// difficulty with the daemon's clock. Nothing about offers or funding.
    fn split_status(&self) -> Value {
        let chains = self.chains.lock().unwrap();
        let chain = |k: &str| match chains.get(k) {
            Some(c) => json!({"answers": true, "height": c.height}),
            None => json!({"answers": false, "height": null}),
        };
        let (btc, xbtc) = (chain("btc"), chain("xbtc"));
        drop(chains);
        // What a public Build could reserve now: available markers within the public cap.
        let markers_available = {
            let mut st = self.split.lock().unwrap();
            expire_split(&mut st, unix_now());
            st.public_room()
        };
        let electrum_lookup = {
            let st = self.state.lock().unwrap();
            !split_lookup_electrum(&st.settings).is_empty()
        };
        json!({
            "chains": {"btc": btc, "xbtc": xbtc},
            "markers_available": markers_available,
            "electrum_lookup": electrum_lookup,
            "pow_bits": self.pow_bits(),
            "now": unix_now(),
        })
    }

    /// Whether the request carries the correct HTTP Basic credentials. Compared in constant time
    /// against the expected header, so neither the username nor the password leaks by timing.
    fn basic_ok(&self, req: &Request, user: &str, pass: &str) -> bool {
        match req.headers.get("authorization") {
            Some(h) => {
                let expected = format!(
                    "Basic {}",
                    crate::rpc::base64(format!("{user}:{pass}").as_bytes())
                );
                constant_time_eq(h.as_bytes(), expected.as_bytes())
            }
            None => false,
        }
    }

    /// The opt-in external price reference (nonkyc BTCB2/BTC, over Tor). `{enabled:false}` when off;
    /// a hint only, never a price the protocol relies on.
    fn reference_rate(&self, force: bool) -> (u16, Value) {
        let settings = self.state.lock().unwrap().settings.clone();
        if !settings.price_reference {
            return (200, json!({ "enabled": false }));
        }
        // The reference must dial the same Tor proxy as the engine (SWAP_TOR_SOCKS, else the
        // setting), not a hardcoded default: on StartOS the proxy is at an injected address.
        let socks = resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &settings.tor_socks);
        match self.reference.get(&settings.relays, &socks, force) {
            Ok((r, via)) => {
                let source = match via {
                    crate::daemon::reference::RateVia::Relay => "nonkyc BTCB2/BTC, via relay (Tor)",
                    crate::daemon::reference::RateVia::Direct => "nonkyc BTCB2/BTC, direct (Tor)",
                };
                (
                    200,
                    json!({
                        "enabled": true,
                        "rate": r.rate, "bid": r.bid, "ask": r.ask,
                        "source": source,
                        "verify_url": "https://nonkyc.io/market/BTCB2_BTC",
                        // The operator's pricing band (design 0025), so the Create-offer form can show
                        // the allowed range and keep the margin stepper inside it.
                        "price_band_pct": settings.price_band_pct,
                    }),
                )
            }
            Err(e) => (200, json!({ "enabled": true, "error": e })),
        }
    }

    fn status(&self) -> Value {
        let settings = self.state.lock().unwrap().settings.clone();
        let running = self.engine_running();
        let active_swaps = if running {
            match self.engine_call::<Vec<SwapView>>(EngineCmd::Swaps) {
                Ok(swaps) => json!(swaps.iter().filter(|s| s.is_active()).count()),
                // The engine is up but did not answer (busy or timed out): report that it could not
                // be read, not a misleading zero that once hid an armed, fund-retrying maker.
                Err(_) => serde_json::Value::Null,
            }
        } else {
            json!(0)
        };
        // Per-relay connection status (design 0029): which sovereign-relays (markets) this node is
        // connected to. Only meaningful with the engine up; the count stays in `relays` for compat.
        let relay_list = if running {
            self.engine_call::<Value>(EngineCmd::RelayStatus)
                .unwrap_or(serde_json::Value::Null)
        } else {
            serde_json::Value::Null
        };
        // Per-chain funding-wallet balances (#295), for the funding-readiness display. Only with the
        // engine up (it holds the nodes); on an engine-call error each chain falls back to null.
        let funding_balances = if running {
            self.engine_call::<Value>(EngineCmd::FundingBalances)
                .unwrap_or(serde_json::Value::Null)
        } else {
            serde_json::Value::Null
        };
        // #308: per-chain runtime health (tip age, pace, stalled/slow). The taker-fund guard refuses to
        // lock into a degraded taker chain; exposing it here lets the operator see why, and a GUI warn.
        let chain_health = if running {
            self.engine_call::<Value>(EngineCmd::ChainHealth)
                .unwrap_or(serde_json::Value::Null)
        } else {
            serde_json::Value::Null
        };
        // Fee scanner totals, per chain (design 0013, scan-only): how many fee outputs the operator
        // has collected and their total sats. Zero and present even when no scanner runs.
        let btc_scan = self.scan_btc.lock().unwrap().clone();
        let xbtc_scan = self.scan_xbtc.lock().unwrap().clone();
        // Split markers from the pool, no node lookup: lendable now, held by an open job, and split
        // change that is never lent. A refill shows here after the next build scans the wallet.
        let markers = self.marker_counts();
        // Both chains from the watcher's cache (no node lookup here): height, seconds since the last
        // block, recent average block interval, transactions waiting in the node's mempool.
        let now = unix_now() as i64;
        let chains: serde_json::Map<String, Value> = self
            .chains
            .lock()
            .unwrap()
            .iter()
            .map(|(k, c)| {
                (
                    (*k).to_owned(),
                    json!({
                        "height": c.height,
                        "tip_age_secs": (now - c.tip_time).max(0),
                        "interval_secs": c.interval_secs,
                        "mempool_txs": c.mempool_txs,
                    }),
                )
            })
            .collect();
        json!({
            "markers": markers,
            "chains": chains,
            "btc_node": reachable(&settings.btc_node),
            "xbtc_node": reachable(&settings.xbtc_node),
            "chain_health": chain_health,
            "relays": settings.relays.len(),
            "relay_list": relay_list,
            "engine": running,
            "active_swaps": active_swaps,
            // Per-chain explorer bases for the web UI to link txids (#67); empty = render as plain text.
            "btc_explorer_url": settings.btc_explorer_url,
            "xbtc_explorer_url": settings.xbtc_explorer_url,
            // Per-chain funding mode, so the GUI can warn BEFORE a leg commits to output-only funding
            // (#292). Only the mode and a derived `output_only` boolean are exposed, never the account
            // descriptors (operator secrets); `output_only` says the leg's PSBT cannot be signed in
            // Sparrow/Shrike and needs a template-funding wallet instead.
            "funding": {
                "btc": funding_status(&settings.btc_funding, funding_balances.get("btc")),
                "xbtc": funding_status(&settings.xbtc_funding, funding_balances.get("xbtc")),
            },
            // Fee scanner totals, per chain (design 0013, scan-only): outputs collected and total sats.
            "fees_found_btc": btc_scan.count(),
            "fees_sat_btc": btc_scan.sats(),
            "fees_found_xbtc": xbtc_scan.count(),
            "fees_sat_xbtc": xbtc_scan.sats(),
        })
    }

    /// The one response for every data path when no engine is running: the daemon never fabricates
    /// offers or swaps, so until the user's nodes are connected it says so plainly rather than
    /// returning empty or placeholder data (design 0009; all data comes from the live engine).
    fn not_running() -> (u16, Value) {
        (
            503,
            json!({ "error": "engine not running; connect your BTC and xBTC nodes in Settings" }),
        )
    }

    fn get_offers(&self) -> (u16, Value) {
        if !self.engine_running() {
            return Self::not_running();
        }
        match self.engine_call(EngineCmd::Offers) {
            Ok(offers) => (
                200,
                json!(offers
                    .iter()
                    .map(|(o, seen_at)| offer_to_json(o, *seen_at))
                    .collect::<Vec<_>>()),
            ),
            Err(e) => (503, json!({ "error": e })),
        }
    }

    /// The maker's own live offers (#211), so the UI can list them with a Withdraw button. Distinct
    /// from GET /offers, which is the market (other peers' offers, with our own filtered out).
    fn get_my_offers(&self) -> (u16, Value) {
        if !self.engine_running() {
            return Self::not_running();
        }
        match self.engine_call(EngineCmd::OwnOffers) {
            Ok(offers) => (
                200,
                json!(offers
                    .iter()
                    .map(|(o, posted_at)| offer_to_json(o, *posted_at))
                    .collect::<Vec<_>>()),
            ),
            Err(e) => (503, json!({ "error": e })),
        }
    }

    fn get_swaps(&self) -> (u16, Value) {
        if !self.engine_running() {
            return Self::not_running();
        }
        match self.engine_call(EngineCmd::Swaps) {
            Ok(swaps) => (
                200,
                json!(swaps.iter().map(SwapView::to_json).collect::<Vec<_>>()),
            ),
            Err(e) => (503, json!({ "error": e })),
        }
    }

    /// The operator reporting ledger (#67): per-swap history plus totals, derived from the engine's
    /// own records. The web UI pairs the txids here with the configured explorer URLs (from
    /// `GET /status`) to render links.
    fn get_history(&self) -> (u16, Value) {
        if !self.engine_running() {
            return Self::not_running();
        }
        match self.engine_call(EngineCmd::History) {
            Ok(mut v) => {
                // Unified ledger (#218): add split operations as a `splits` array (newest first). Swap
                // entries carry no `kind`; split entries carry `kind:"split"`, so the GUI can render both
                // in one History table. Splits are daemon-local state, not the engine's.
                let splits: Vec<Value> = {
                    let st = self.split.lock().unwrap();
                    st.history()
                        .iter()
                        .rev()
                        .map(|r| {
                            json!({
                                "kind": "split",
                                "txid": r.txid,
                                "time": r.time,
                                "protected_sat": r.protected_sat,
                                "fee_sat": r.fee_sat,
                                "inputs": r.inputs,
                                "dest": r.dest,
                            })
                        })
                        .collect()
                };
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("splits".to_owned(), json!(splits));
                }
                (200, v)
            }
            Err(e) => (503, json!({ "error": e })),
        }
    }

    /// Coin-split service (P5), read-only: classify a UTXO on the Blake2b chain as a pre-fork
    /// **SHA-Coin** (exists on both chains, replayable, needs splitting) or a post-fork
    /// **Blake2b-Coin** (chain-specific). Moves nothing; it only reads the Blake2b node. Body:
    /// `{"txid": "...", "vout": N}`, both required. It checks the coin itself, not only its transaction:
    /// the output must exist and be unspent on the Blake2b chain, and its value is returned. The
    /// money-moving steps (build the separating PSBT, verify separation on the SHA256 node) are separate
    /// endpoints.
    fn split_classify(&self, body: &[u8]) -> (u16, Value) {
        let Ok(req) = serde_json::from_slice::<Value>(body) else {
            return (400, json!({"error": "body must be JSON"}));
        };
        let Some(txid) = req["txid"].as_str() else {
            return (422, json!({"error": "txid required"}));
        };
        // No default: a txid without its vout used to become output 0, a different coin (2026-12-04).
        let Some(vout) = req["vout"].as_u64().and_then(|v| u32::try_from(v).ok()) else {
            return (422, json!({"error": "vout required: a coin is txid:vout"}));
        };
        // Snapshot the node config, then release the state lock before any network I/O.
        let (node, user, pass, ca, tor_socks, fork_height, fee_cfg) = {
            let s = &self.state.lock().unwrap().settings;
            (
                s.xbtc_node.clone(),
                s.xbtc_rpc_user.clone(),
                s.xbtc_rpc_pass.clone(),
                s.xbtc_rpc_ca.clone(),
                resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &s.tor_socks),
                s.split_fork_height,
                s.current_fee_address(Chain::Xbtc),
            )
        };
        let client = match connect_client(&node, &user, &pass, &ca, &tor_socks) {
            Ok(c) => c,
            Err(e) => return (502, json!({"error": format!("Blake2b node: {e}")})),
        };
        match crate::split::prepare_input(&client, fork_height, txid, vout) {
            Ok(p) => {
                // The smallest coin the service can separate (dust, 2026-12-04 end-user test), so
                // the user learns a coin is too small at Check, not after signing. The destination is
                // not known yet; the coin's own address type stands in for it. Left out when there is
                // no plain fee address to work it out from.
                let fee_spk = net_of(&client).ok().and_then(|n| {
                    fee_cfg
                        .as_deref()?
                        .parse::<bitcoin::Address<_>>()
                        .ok()?
                        .require_network(n)
                        .ok()
                        .map(|a| a.script_pubkey())
                });
                let min_value_sat = fee_spk.map(|f| {
                    split_min_coin_sat(
                        &client,
                        std::slice::from_ref(&p.script_pubkey),
                        &f,
                        std::slice::from_ref(&p.script_pubkey),
                    )
                });
                (
                    200,
                    json!({
                        "txid": txid,
                        "vout": vout,
                        "value_sat": p.input.value_sat,
                        "kind": match p.input.kind {
                            crate::split::CoinKind::ShaCoin => "sha_coin",
                            crate::split::CoinKind::Blake2bCoin => "blake2b_coin",
                        },
                        "needs_split": p.input.kind.needs_split(),
                        "min_value_sat": min_value_sat,
                        "too_small": min_value_sat.is_some_and(|m| p.input.value_sat < m),
                    }),
                )
            }
            Err(
                e @ (crate::split::SplitError::NoSuchOutput { .. }
                | crate::split::SplitError::AlreadySpent { .. }),
            ) => (422, json!({"error": e.to_string()})),
            // A -5 "no such transaction" on the first fetch means the coin is not on the Blake2b chain
            // at all (#200): the user pasted a post-fork chain-exclusive coin or a wrong txid. That is
            // an ineligible input, not a node fault, so return a plain-language 422 instead of leaking
            // the raw RPC error. (classify needs a synced txindex; if the coin is genuinely a pre-fork
            // one, a -5 would instead mean the node's txindex is not caught up, noted in the message.)
            Err(crate::split::SplitError::Rpc(crate::rpc::RpcError::Rpc { code: -5, .. })) => (
                422,
                json!({"error": "this transaction is not found on the Blake2b chain, so it has no pre-fork counterpart to protect: only a pre-fork coin (present on both chains) needs separating. If you expected it here, check the txid is a Blake2b-chain coin and that the node's txindex is synced."}),
            ),
            Err(e) => (502, json!({"error": e.to_string()})),
        }
    }

    /// Coin-split service (P5), read-only: verify that a Blake2b **separating** transaction has
    /// actually separated the coin - it is confirmed deep enough on the Blake2b chain AND at least one
    /// of its inputs does not exist on the SHA256 chain, so the transaction can never be replayed there.
    /// Only a genuine "not found" (RPC code -5) on the SHA256 node counts an input as absent; any
    /// transport error is surfaced as "could not verify", NEVER as "separated" (a false "separated"
    /// would wrongly tell the operator the SHA256 side is safe to spend). Body: `{"txid": "..."}`.
    fn split_verify(&self, body: &[u8]) -> (u16, Value) {
        let Ok(req) = serde_json::from_slice::<Value>(body) else {
            return (400, json!({"error": "body must be JSON"}));
        };
        let Some(txid) = req["txid"].as_str() else {
            return (422, json!({"error": "txid required"}));
        };
        // Snapshot both nodes' config, then release the state lock before network I/O.
        let (xn, xu, xp, xca, bn, bu, bp, bca, tor) = {
            let s = &self.state.lock().unwrap().settings;
            (
                s.xbtc_node.clone(),
                s.xbtc_rpc_user.clone(),
                s.xbtc_rpc_pass.clone(),
                s.xbtc_rpc_ca.clone(),
                s.btc_node.clone(),
                s.btc_rpc_user.clone(),
                s.btc_rpc_pass.clone(),
                s.btc_rpc_ca.clone(),
                resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &s.tor_socks),
            )
        };
        let xbtc = match connect_client(&xn, &xu, &xp, &xca, &tor) {
            Ok(c) => c,
            Err(e) => return (502, json!({"error": format!("Blake2b node: {e}")})),
        };
        let tx = match xbtc.call("getrawtransaction", json!([txid, true])) {
            Ok(v) => v,
            Err(e) => {
                return (
                    502,
                    json!({"error": format!("Blake2b getrawtransaction: {e:?}")}),
                )
            }
        };
        let confirmations = tx["confirmations"].as_u64().unwrap_or(0) as u32;
        let inputs: Vec<(String, u32)> = tx["vin"]
            .as_array()
            .map(|vin| {
                vin.iter()
                    .filter_map(|i| {
                        Some((i["txid"].as_str()?.to_owned(), i["vout"].as_u64()? as u32))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if inputs.is_empty() {
            return (
                422,
                json!({"error": "not a spendable transaction (no inputs)"}),
            );
        }
        let btc = match connect_client(&bn, &bu, &bp, &bca, &tor) {
            Ok(c) => c,
            Err(e) => return (502, json!({"error": format!("SHA256 node: {e}")})),
        };
        // Safety gate: without a synced txindex the SHA256 node returns -5 for every confirmed tx not in
        // its mempool, which would make a replayable input look absent and the move look separated. Refuse
        // rather than risk a false "safe to spend".
        if let Err(e) = crate::split::require_txindex(&btc) {
            return (502, json!({"error": format!("cannot verify: {e}")}));
        }
        // Exists on SHA256 iff getrawtransaction succeeds; a genuine -5 means absent; anything else is a
        // real error we must not misread as absence. Shared with the regtest test.
        let exists = |t: &str| crate::split::exists_on_node(&btc, t);
        match crate::split::verify_separation(&inputs, confirmations, exists) {
            Ok(sep) => (
                200,
                json!({
                    "txid": txid,
                    "separated": sep.separated,
                    "confirmations": sep.confirmations,
                    "deep_enough": sep.deep_enough,
                    "final": sep.is_final(),
                    "sha256_only_input": sep.sha256_only_input,
                    "min_confirmations": crate::split::MIN_SEPARATION_CONFIRMATIONS,
                }),
            ),
            Err(e) => (
                502,
                json!({"error": format!("could not verify on the SHA256 node: {e}")}),
            ),
        }
    }

    /// Coin-split service: list the coins at a BTC (SHA256) address and classify each, so a user can give
    /// an address instead of a specific coin. Body `{"address":"..."}`. Uses `scantxoutset` on the
    /// Blake2b node (the shared pre-fork UTXOs live there too); that scans the UTXO set and can take a
    /// while. Returns each coin as `{txid, vout, value_sat, kind, needs_split}`; the pre-fork ones (kind
    /// `sha_coin`, `needs_split` true) are the ones to protect. The actual split still builds from a
    /// specific coin (`/split/build`); this only resolves an address to its coins.
    /// Encode a PSBT as `ur:crypto-psbt` QR part strings for animated-QR display (#274). Stateless:
    /// the client passes the unsigned PSBT it already holds, so the QR can never diverge from the
    /// paste field, there is no engine call, and the Split tab can reuse it. Validates the input
    /// parses as a PSBT (never QR-encode garbage) and caps its size.
    fn psbt_ur(&self, body: &[u8]) -> (u16, Value) {
        #[derive(Deserialize)]
        struct Req {
            psbt: String,
            #[serde(default)]
            max_fragment_len: Option<usize>,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return (
                400,
                json!({"error": "expected a JSON object with a psbt field"}),
            );
        };
        if req.psbt.len() > 200_000 {
            return (413, json!({"error": "PSBT too large to encode as a QR"}));
        }
        let psbt = match req.psbt.trim().parse::<bitcoin::Psbt>() {
            Ok(p) => p,
            Err(e) => return (422, json!({"error": format!("not a valid PSBT: {e}")})),
        };
        let max = req
            .max_fragment_len
            .filter(|n| *n > 0)
            .unwrap_or(crate::ur::DEFAULT_MAX_FRAGMENT_LEN);
        let parts = crate::ur::psbt_to_ur_parts(&psbt.serialize(), max);
        (200, json!({ "count": parts.len(), "parts": parts }))
    }

    /// Scan-back (#274 PR2): decode a set of `ur:crypto-psbt` QR fragments (pure or fountain-mixed) read
    /// from an air-gapped signer's animated reply back into a base64 PSBT. Stateless , the GUI posts the
    /// growing set of frames the camera has read; `complete:false` means keep scanning , so the fountain
    /// decode runs fresh over the whole set each time. The result is validated as a PSBT before return.
    fn psbt_from_ur(&self, body: &[u8]) -> (u16, Value) {
        #[derive(Deserialize)]
        struct Req {
            parts: Vec<String>,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return (
                400,
                json!({"error": "expected a JSON object with a parts array"}),
            );
        };
        if req.parts.is_empty() {
            return (422, json!({"error": "parts required"}));
        }
        // Bound the input: a flood of frames must not grow unbounded.
        if req.parts.len() > 4096 || req.parts.iter().map(String::len).sum::<usize>() > 2_000_000 {
            return (413, json!({"error": "too many or too large UR parts"}));
        }
        let refs: Vec<&str> = req.parts.iter().map(String::as_str).collect();
        match crate::ur::decode_ur_psbt(&refs) {
            Ok(Some(bytes)) => match bitcoin::Psbt::deserialize(&bytes) {
                Ok(psbt) => (200, json!({ "complete": true, "psbt": psbt.to_string() })),
                Err(e) => (
                    422,
                    json!({"error": format!("the scanned data is not a valid PSBT: {e}")}),
                ),
            },
            Ok(None) => (200, json!({ "complete": false })),
            Err(e) => (422, json!({"error": format!("{e}")})),
        }
    }

    /// Funding-view replay pre-check (#312): classify the funding wallet's own UTXOs by the runtime
    /// guard's predicate (unspent on the OTHER chain = cross-chain replayable), so the GUI can offer
    /// split-first before a swap instead of hitting the guard and failing at signing time. One
    /// `gettxout` per funding UTXO on the other chain: synchronous and cheap (no txindex, no scan),
    /// and fails closed (a lookup error is reported `unverified`, never counted as safe).
    fn funding_survey(&self, body: &[u8]) -> (u16, Value) {
        let Ok(req) = serde_json::from_slice::<Value>(body) else {
            return (400, json!({"error": "body must be JSON"}));
        };
        let chain = match req["chain"].as_str() {
            Some("btc") => Chain::Btc,
            Some("xbtc") => Chain::Xbtc,
            _ => return (422, json!({"error": "chain must be \"btc\" or \"xbtc\""})),
        };
        let chain_str = match chain {
            Chain::Btc => "btc",
            Chain::Xbtc => "xbtc",
        };
        // This chain's node + funding mode (whose wallet we survey), and the OTHER chain's node (the
        // replay lookup target, as `check_inputs` uses at swap time). Read under one lock.
        #[allow(clippy::type_complexity)]
        let (
            (this_node, this_user, this_pass, this_ca),
            (other_node, other_user, other_pass, other_ca),
            output_only,
            want_keyed,
            tor,
            wallet_base,
        ) = {
            let s = &self.state.lock().unwrap().settings;
            let btc = (
                s.btc_node.clone(),
                s.btc_rpc_user.clone(),
                s.btc_rpc_pass.clone(),
                s.btc_rpc_ca.clone(),
            );
            let xbtc = (
                s.xbtc_node.clone(),
                s.xbtc_rpc_user.clone(),
                s.xbtc_rpc_pass.clone(),
                s.xbtc_rpc_ca.clone(),
            );
            let funding = match chain {
                Chain::Btc => &s.btc_funding,
                Chain::Xbtc => &s.xbtc_funding,
            };
            let (this_creds, other_creds) = match chain {
                Chain::Btc => (btc, xbtc),
                Chain::Xbtc => (xbtc, btc),
            };
            (
                this_creds,
                other_creds,
                funding.is_output_only(),
                funding.mode == FundingMode::Hot,
                resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &s.tor_socks),
                format!(
                    "swap-{}",
                    self.identity_seed[..4].to_hex_string(Case::Lower)
                ),
            )
        };
        // Output-only funding keeps no daemon wallet to survey; the user funds from their own wallet,
        // so the runtime guard is the only protection there (#313), nothing to pre-check here.
        if output_only {
            return (
                200,
                json!({
                    "chain": chain_str, "output_only": true,
                    "replayable": [], "replayable_sat": 0, "safe_sat": 0, "unverified": false,
                }),
            );
        }
        let this = match connect_client(&this_node, &this_user, &this_pass, &this_ca, &tor) {
            Ok(c) => c,
            Err(e) => return (502, json!({"error": format!("{chain_str} node: {e}")})),
        };
        let funding_name =
            match crate::node::resolve_funding_wallet_name(&this, &wallet_base, want_keyed) {
                Ok(n) => n,
                Err(e) => {
                    return (
                        502,
                        json!({"error": format!("resolve funding wallet: {e:?}")}),
                    )
                }
            };
        // Call listunspent directly (not the shared `list_unspent`, which swallows RPC errors): a
        // failure here, e.g. the funding wallet not loaded, must be a 502, never a false "no coins /
        // all safe". Fail closed.
        let wallet = this.wallet(&funding_name);
        let unspent = match wallet.call("listunspent", json!([1])) {
            Ok(v) => v,
            Err(e) => {
                return (
                    502,
                    json!({"error": format!("{chain_str} funding wallet listunspent: {e:?}")}),
                )
            }
        };
        let utxos: Vec<(bitcoin::OutPoint, u64)> = unspent
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|u| {
                Some((
                    bitcoin::OutPoint {
                        txid: u["txid"].as_str()?.parse().ok()?,
                        vout: u["vout"].as_u64()? as u32,
                    },
                    (u["amount"].as_f64()? * 1e8).round() as u64,
                ))
            })
            .collect();
        // The other chain is the replay lookup target; a timeout so an unreachable node yields
        // `unverified` (fail closed) rather than hanging the request.
        let other = match connect_client(&other_node, &other_user, &other_pass, &other_ca, &tor) {
            Ok(c) => c.with_timeout(SIGNER_TIMEOUT),
            Err(e) => return (502, json!({"error": format!("other node: {e}")})),
        };
        let survey = crate::replay::survey_replay(&utxos, &other);
        let replayable: Vec<Value> = survey
            .replayable
            .iter()
            .map(|(op, v)| json!({"txid": op.txid.to_string(), "vout": op.vout, "value_sat": v}))
            .collect();
        (
            200,
            json!({
                "chain": chain_str,
                "output_only": false,
                "replayable": replayable,
                "replayable_sat": survey.replayable_sat,
                "safe_sat": survey.safe_sat,
                "unverified": survey.unverified,
            }),
        )
    }

    fn split_scan(&self, scope: Scope, body: &[u8]) -> (u16, Value) {
        let Ok(req) = serde_json::from_slice::<Value>(body) else {
            return (400, json!({"error": "body must be JSON"}));
        };
        let Some(address) = req["address"].as_str() else {
            return (422, json!({"error": "address required"}));
        };
        // The split-only Electrum setting wins, so the lookup can be fast while swaps keep reading
        // from the node (design 0033).
        let electrum = {
            let st = self.state.lock().unwrap();
            split_lookup_electrum(&st.settings).to_owned()
        };
        // Design 0037 Decision 5: a public lookup uses Electrum only. Without a server it is refused
        // here, before any node call, so the split token never starts a node-wide `scantxoutset`.
        if scope == Scope::Split && electrum.is_empty() {
            return (503, json!({ "error": LOOKUP_UNAVAILABLE }));
        }
        let (xn, xu, xp, xca, tor, fork_height) = {
            let s = &self.state.lock().unwrap().settings;
            (
                s.xbtc_node.clone(),
                s.xbtc_rpc_user.clone(),
                s.xbtc_rpc_pass.clone(),
                s.xbtc_rpc_ca.clone(),
                resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &s.tor_socks),
                s.split_fork_height,
            )
        };
        let xbtc = match connect_client(&xn, &xu, &xp, &xca, &tor) {
            Ok(c) => c,
            Err(e) => return (502, json!({"error": format!("Blake2b node: {e}")})),
        };
        let network = match net_of(&xbtc) {
            Ok(n) => n,
            Err(e) => return (502, json!({"error": e})),
        };
        if address
            .parse::<bitcoin::Address<_>>()
            .ok()
            .and_then(|a| a.require_network(network).ok())
            .is_none()
        {
            return (422, json!({"error": "not a valid address for this chain"}));
        }
        // classify reads getrawtransaction, so the Blake2b node needs a synced txindex.
        if crate::split::require_txindex(&xbtc).is_err() {
            return (
                502,
                json!({"error": "the Blake2b node needs a synced txindex to classify coins"}),
            );
        }
        // Design 0033: with a BTC (Blake2b) Electrum server set, its scripthash index answers in well
        // under a second, so the lookup is a normal request: no job, no polling. Every coin it returns
        // is checked again on the node. The address is not logged or kept.
        if !electrum.is_empty() {
            return match scan_address_electrum(&electrum, &tor, &xca, &xbtc, fork_height, address) {
                Ok(coins) => (
                    200,
                    json!({"status": "done", "address": address, "coins": coins, "via": "electrum"}),
                ),
                Err((code, e)) => (code, json!({ "error": e })),
            };
        }
        // Only the operator gets here: the split scope was refused above. scantxoutset walks the whole
        // (mainnet-sized) UTXO set and classify reads a tx per coin, which takes minutes (#199). Run it
        // on a background thread (#206) so the request returns at once with a scan id; the GUI polls
        // GET /split/scan/{id}. The fast checks above (address, txindex) have already run, so the job
        // only fails on a transport error, surfaced through the job status.
        let address = address.to_owned();
        let Some(scan_id) = new_job_id() else {
            return (503, json!({"error": "could not read the random source"}));
        };
        {
            let mut jobs = self.scans.lock().unwrap();
            jobs.retain(|_, j| j.done.is_none() || j.started_at.elapsed() < SCAN_JOB_TTL);
            jobs.insert(
                scan_id.clone(),
                ScanJob {
                    scope,
                    address: address.clone(),
                    started_at: Instant::now(),
                    done: None,
                },
            );
        }
        let scans = Arc::clone(&self.scans);
        let id = scan_id.clone();
        std::thread::spawn(move || {
            let result = scan_address(&xn, &xu, &xp, &xca, &tor, fork_height, &address);
            if let Some(job) = scans.lock().unwrap().get_mut(&id) {
                // A cancelled job keeps its "cancelled".
                if job.done.is_none() {
                    job.done = Some(result);
                }
            }
        });
        (202, json!({ "scan_id": scan_id, "status": "scanning" }))
    }

    /// Whether `scope` may see scan `scan_id`: the operator sees every scan, the split token its own.
    fn scan_visible(&self, scope: Scope, scan_id: &str) -> bool {
        matches!(self.scans.lock().unwrap().get(scan_id),
            Some(j) if scope == Scope::Operator || j.scope == Scope::Split)
    }

    /// A connection to the BTC (Blake2b) node from the current settings, for the scan's progress and
    /// cancel (design 0033).
    fn xbtc_client(&self) -> Option<crate::rpc::Client> {
        let s = &self.state.lock().unwrap().settings;
        let tor = resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &s.tor_socks);
        connect_client(
            &s.xbtc_node,
            &s.xbtc_rpc_user,
            &s.xbtc_rpc_pass,
            &s.xbtc_rpc_ca,
            &tor,
        )
        .ok()
    }

    /// Poll an async coin-scan job (#206): `{status:"scanning", progress}` while it runs (progress is
    /// the percent the node reports, design 0033), `{status:"done", coins}` when finished,
    /// `{status:"error", error}` on failure, or 404 for an unknown or expired id.
    fn get_scan(&self, scope: Scope, scan_id: &str) -> (u16, Value) {
        // Another scope's scan does not exist for this caller (design 0037 Decision 3); checked before
        // the node-wide `scantxoutset status` below.
        if !self.scan_visible(scope, scan_id) {
            return (404, json!({"error": "unknown or expired scan"}));
        }
        let running =
            matches!(self.scans.lock().unwrap().get(scan_id), Some(j) if j.done.is_none());
        // Asked outside the lock: the node may take a moment, and the scan thread writes the result.
        let progress = running
            .then(|| self.xbtc_client())
            .flatten()
            .and_then(|c| c.call("scantxoutset", json!(["status"])).ok())
            .and_then(|v| v["progress"].as_f64());
        let jobs = self.scans.lock().unwrap();
        match jobs.get(scan_id) {
            None => (404, json!({"error": "unknown or expired scan"})),
            Some(j) => match &j.done {
                None => (
                    200,
                    json!({"status": "scanning", "address": j.address, "progress": progress}),
                ),
                Some(Ok(coins)) => (
                    200,
                    json!({"status": "done", "address": j.address, "coins": coins}),
                ),
                Some(Err(e)) => (200, json!({"status": "error", "error": e})),
            },
        }
    }

    /// Cancel a running coin-scan job (design 0033): `scantxoutset abort` on the node, and the job
    /// ends as an error "cancelled". The node runs one scan at a time, so this is the one running.
    fn cancel_scan(&self, scope: Scope, scan_id: &str) -> (u16, Value) {
        if !self.scan_visible(scope, scan_id)
            || !matches!(self.scans.lock().unwrap().get(scan_id), Some(j) if j.done.is_none())
        {
            return (404, json!({"error": "no running scan with that id"}));
        }
        let aborted = self
            .xbtc_client()
            .and_then(|c| c.call("scantxoutset", json!(["abort"])).ok())
            .is_some_and(|v| v == json!(true));
        if let Some(j) = self.scans.lock().unwrap().get_mut(scan_id) {
            j.done = Some(Err("cancelled".to_owned()));
        }
        (200, json!({ "cancelled": true, "aborted": aborted }))
    }

    /// Coin-split service (P5): build the UNSIGNED separating PSBT for the lent-marker move. Body
    /// `{"sha_coins":[{"txid","vout"}...],"dest":"<Blake2b address>"}`. Reserves a marker (auto-scanning
    /// the swap wallet's Blake2b-Coins when the pool is empty), builds the PSBT with the user's
    /// SHA-Coin(s) + our marker (consumed into the fee, design 0035), persists the exact transaction as
    /// a job, and returns it to sign.
    /// We co-sign the marker only at `/split/submit`, after checking the signed tx is the one we built.
    fn split_build(&self, scope: Scope, body: &[u8]) -> (u16, Value) {
        let Ok(req) = serde_json::from_slice::<Value>(body) else {
            return (400, json!({"error": "body must be JSON"}));
        };
        // Design 0034: `groups`, a list of {coins, dest}, sends each group's coins to its destination
        // in one transaction. The single form, `sha_coins` + `dest`, is one group. A destination is
        // optional: required only for user-held coins. For hot funding-wallet coins the daemon picks
        // the destination itself (below, #314), so the caller need not, and must not, name one.
        let parse_coins = |v: &Value| -> Vec<(String, u32)> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|c| {
                            Some((c["txid"].as_str()?.to_owned(), c["vout"].as_u64()? as u32))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        // (coins, destination) per group.
        type Group = (Vec<(String, u32)>, Option<String>);
        let groups: Vec<Group> = match req["groups"].as_array() {
            Some(gs) => gs
                .iter()
                .map(|g| {
                    (
                        parse_coins(&g["coins"]),
                        g["dest"].as_str().map(str::to_owned),
                    )
                })
                .collect(),
            None => vec![(
                parse_coins(&req["sha_coins"]),
                req["dest"].as_str().map(str::to_owned),
            )],
        };
        if groups.iter().all(|g| g.0.is_empty()) {
            return (422, json!({"error": "sha_coins required"}));
        }
        if groups.iter().any(|g| g.0.is_empty()) {
            return (
                422,
                json!({"error": "every destination needs at least one coin"}),
            );
        }
        let coins: Vec<(String, u32)> = groups.iter().flat_map(|g| g.0.clone()).collect();
        if coins.len() > crate::split::MAX_SPLIT_COINS {
            let e = crate::split::SplitError::TooManyCoins {
                count: coins.len(),
                max: crate::split::MAX_SPLIT_COINS,
            };
            return (422, json!({"error": e.to_string()}));
        }
        let mut seen = std::collections::HashSet::new();
        if let Some((t, v)) = coins.iter().find(|c| !seen.insert((*c).clone())) {
            return (
                422,
                json!({"error": format!("coin {t}:{v} is listed twice")}),
            );
        }
        // Design 0037 Decision 7: a marker is never a coin to split, in any scope. Naming one reserved
        // for another job would spend it under that job and make its Submit fail.
        {
            let st = self.split.lock().unwrap();
            if let Some((t, v)) = coins.iter().find(|(t, v)| st.pool.holds(t, *v)) {
                return (422, json!({"error": not_splittable(t, *v)}));
            }
        }
        let (
            xn,
            xu,
            xp,
            xca,
            bn,
            bu,
            bp,
            bca,
            tor,
            fee_cfg,
            fork_height,
            wallet_name,
            xbtc_mode,
            xbtc_output_only,
        ) = {
            let s = &self.state.lock().unwrap().settings;
            (
                s.xbtc_node.clone(),
                s.xbtc_rpc_user.clone(),
                s.xbtc_rpc_pass.clone(),
                s.xbtc_rpc_ca.clone(),
                s.btc_node.clone(),
                s.btc_rpc_user.clone(),
                s.btc_rpc_pass.clone(),
                s.btc_rpc_ca.clone(),
                resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &s.tor_socks),
                s.current_fee_address(Chain::Xbtc),
                s.split_fork_height,
                format!(
                    "swap-{}",
                    self.identity_seed[..4].to_hex_string(Case::Lower)
                ),
                s.xbtc_funding.mode,
                s.xbtc_funding.is_output_only(),
            )
        };
        let Some(fee_cfg) = fee_cfg else {
            return (503, json!({"error": "no XBT fee address configured"}));
        };
        // #301/#310/#314: the split needs a Blake2b funding wallet to lend a chain-exclusive marker, and
        // (when the wallet is KEYED) to co-sign it. Output-only interactive funding has no wallet at all,
        // so refuse with a clear message. Hot funding is keyed: the daemon signs the marker, and any coin
        // it holds (#314). Cold / descriptor-backed interactive funding is watch-only: the user signs
        // EVERY input, including the marker, out of band (#310).
        if xbtc_output_only {
            return (
                409,
                json!({"error": "output-only Blake2b funding has no wallet to lend a split marker from; use hot or descriptor-backed funding"}),
            );
        }
        let xbtc_keyed = xbtc_mode == FundingMode::Hot;
        let xbtc = match connect_client(&xn, &xu, &xp, &xca, &tor) {
            Ok(c) => c,
            Err(e) => return (502, json!({"error": format!("Blake2b node: {e}")})),
        };
        // Resolve the funding wallet name the engine's way: hot targets the keyed `<base>-hot`, cold the
        // watch-only `<base>-cold`, never the base left behind by a flip (#301).
        let wallet_name =
            match crate::node::resolve_funding_wallet_name(&xbtc, &wallet_name, xbtc_keyed) {
                Ok(n) => n,
                Err(e) => {
                    return (
                        502,
                        json!({"error": format!("resolve Blake2b funding wallet: {e:?}")}),
                    )
                }
            };
        let btc = match connect_client(&bn, &bu, &bp, &bca, &tor) {
            Ok(c) => c,
            Err(e) => return (502, json!({"error": format!("SHA256 node: {e}")})),
        };
        if let Err(e) = crate::split::require_txindex(&btc) {
            return (502, json!({"error": format!("SHA256 node: {e}")}));
        }
        let network = match net_of(&xbtc) {
            Ok(n) => n,
            Err(e) => return (502, json!({"error": e})),
        };
        let parse_addr = |s: &str| -> Option<bitcoin::Address> {
            s.parse::<bitcoin::Address<_>>()
                .ok()
                .and_then(|a| a.require_network(network).ok())
        };
        // The fee address must be a plain address: we cannot derive a silent-payment output without the
        // keys of every input, and in a two-owner move we hold only the marker's.
        let Some(fee_addr) = parse_addr(&fee_cfg) else {
            return (
                503,
                json!({"error": "the XBT fee address must be a plain address, not a silent-payment address"}),
            );
        };
        let wallet = xbtc.wallet(&wallet_name);
        let now = unix_now();

        // Design 0037 Decision 7: a public caller never names a coin the funding wallet holds or
        // watches. Under hot funding the daemon would sign it (#314); under any funding the answer
        // would say whose it is. First every coin the wallet lists, unconfirmed included, hot or cold
        // (a superset of `daemon_owned` below); then, per coin once it is fetched, its script, which
        // also catches a locked coin.
        if scope == Scope::Split {
            let Some(listed) = try_list_unspent_from(&wallet, 0) else {
                return (
                    502,
                    json!({"error": "Blake2b funding wallet: listunspent failed"}),
                );
            };
            if let Some((t, v)) = coins
                .iter()
                .find(|(t, v)| listed.iter().any(|(lt, lv, _, _)| lt == t && lv == v))
            {
                return (422, json!({"error": not_splittable(t, *v)}));
            }
        }

        // #314: which of the SHA-Coins to split does OUR hot funding wallet hold? The user cannot sign
        // those (the key is on the engine host), so the daemon signs them at co-sign; the rest the user
        // signs out of band. Decide ownership now, at build, and persist it with the job so the submit
        // gate treats exactly this set as daemon-signed.
        // Only a KEYED (hot) funding wallet can sign a coin itself. A watch-only (cold) wallet also lists
        // the coin in listunspent, but cannot sign it, so under cold funding the daemon owns NOTHING to
        // sign: the user signs every input, including the marker (#310). Deciding this here keeps the
        // submit gate honest (it never expects the daemon to sign a watch-only input).
        let daemon_owned: Vec<(String, u32)> = if xbtc_keyed {
            let owned: std::collections::HashSet<(String, u32)> = list_unspent(&wallet)
                .into_iter()
                .map(|(t, v, _)| (t, v))
                .collect();
            coins
                .iter()
                .filter(|(t, v)| owned.contains(&(t.clone(), *v)))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        // Keep the flow binary for now (#314): a job is either all user-held or all daemon-held. A mixed
        // job would need both a user signature and our co-sign on different inputs; deferred.
        if !daemon_owned.is_empty() && daemon_owned.len() != coins.len() {
            return (
                422,
                json!({"error": "a split job must be either all user-held coins or all hot funding-wallet coins, not a mix"}),
            );
        }
        // #314 drain guard + destination. Once the daemon signs the inputs, the only thing stopping
        // /split/build + /split/submit from moving any hot-wallet coin to an arbitrary address (anyone
        // holding the GUI token, or a same-origin script) is that the destination must be ours. The
        // separated value must return to the funding wallet anyway (that is what lets the funding view's
        // safe balance cover the leg), so the daemon picks a fresh funding-wallet address and ignores any
        // caller-supplied `dest`. A user-held coin keeps naming its own destination.
        // One destination per group (design 0034); a hot job gets a fresh funding-wallet address each.
        let mut dests: Vec<(bitcoin::Address, String)> = Vec::new();
        for (_, dest_req) in &groups {
            let picked = if !daemon_owned.is_empty() {
                let picked = wallet
                    .call("getnewaddress", json!(["", "bech32"]))
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned));
                match picked.as_deref().and_then(parse_addr) {
                    Some(d) => (d, picked.unwrap()),
                    None => {
                        return (
                            502,
                            json!({"error": "could not get a funding-wallet destination for the split"}),
                        )
                    }
                }
            } else {
                let Some(dest_str) = dest_req.clone() else {
                    return (422, json!({"error": "dest required"}));
                };
                let Some(dest) = parse_addr(&dest_str) else {
                    return (
                        422,
                        json!({"error": format!("dest {dest_str} is not a valid address for this chain")}),
                    );
                };
                (dest, dest_str)
            };
            dests.push(picked);
        }

        // Check the user's coins before a marker is reserved: a coin that is spent, or a vout that does
        // not exist, must not hold a marker for an hour, nor be hidden behind "no lendable marker".
        let mut user_inputs = Vec::new();
        let mut split_dests = Vec::new();
        for ((group, _), (dest, _)) in groups.iter().zip(&dests) {
            let mut sha_value_sat = 0;
            for (txid, vout) in group {
                match crate::split::prepare_input(&xbtc, fork_height, txid, *vout) {
                    // Decision 7: a post-fork coin needs no split, and the public service splits
                    // nothing else.
                    Ok(p)
                        if scope == Scope::Split
                            && p.input.kind != crate::split::CoinKind::ShaCoin =>
                    {
                        return (422, json!({"error": not_splittable(txid, *vout)}));
                    }
                    Ok(p) if scope == Scope::Split => {
                        match wallet_owns_script(&wallet, &p.script_pubkey, network) {
                            Ok(false) => {
                                sha_value_sat += p.input.value_sat;
                                user_inputs.push(p);
                            }
                            Ok(true) => {
                                return (422, json!({"error": not_splittable(txid, *vout)}));
                            }
                            Err(e) => {
                                return (
                                    502,
                                    json!({"error": format!("Blake2b funding wallet: {e:?}")}),
                                );
                            }
                        }
                    }
                    Ok(p) => {
                        sha_value_sat += p.input.value_sat;
                        user_inputs.push(p);
                    }
                    // Decision 8: only "no such transaction" is about the caller's coin; any other
                    // node failure is the service's, so it is a 502 and never rides on a 4xx.
                    Err(crate::split::SplitError::Rpc(e))
                        if !matches!(e, crate::rpc::RpcError::Rpc { code: -5, .. }) =>
                    {
                        return (
                            502,
                            json!({"error": format!("input {txid}:{vout}: node RPC error: {e:?}")}),
                        );
                    }
                    Err(e) => return (422, json!({"error": format!("input {txid}:{vout}: {e}")})),
                }
            }
            split_dests.push(crate::split::SplitDest {
                address: dest.clone(),
                sha_value_sat,
            });
        }
        let dest_spks: Vec<_> = dests.iter().map(|(d, _)| d.script_pubkey()).collect();
        // A coin too small to clear dust is refused here too, before a marker is held for it.
        let user_total: u64 = user_inputs.iter().map(|p| p.input.value_sat).sum();
        let user_spks: Vec<_> = user_inputs
            .iter()
            .map(|p| p.script_pubkey.clone())
            .collect();
        let min_coin =
            split_min_coin_sat(&wallet, &user_spks, &fee_addr.script_pubkey(), &dest_spks);
        if dests.len() == 1 && user_total < min_coin {
            return (
                422,
                json!({"error": format!("this coin is too small for the service: the smallest coin it can separate is {min_coin} sats, this one is {user_total}"), "min_value_sat": min_coin}),
            );
        }
        if dests.len() > 1 {
            // Several destinations: each separated output must clear dust after its share of the
            // fees, counted as if the user paid the whole network fee (the marker usually does).
            let (net_fee, _) = split_fee_with_a_segwit_marker(
                &wallet,
                &user_spks,
                &fee_addr.script_pubkey(),
                &dest_spks,
            );
            let fee_sat = crate::split::project_fee_sat(user_total, crate::split::FEE_BPS);
            let fee_dust = crate::split::dust_limit_sat(&fee_addr.script_pubkey());
            if fee_sat < fee_dust {
                return (
                    422,
                    json!({"error": format!("these coins are too small for the service together: the service fee would be {fee_sat} sats, under the {fee_dust}-sat dust limit")}),
                );
            }
            let named: Vec<_> = split_dests
                .iter()
                .zip(&dests)
                .map(|(d, (a, s))| (s.clone(), a.script_pubkey(), d.sha_value_sat))
                .collect();
            if let Err(e) = crate::split::split_outputs(&named, fee_sat, net_fee) {
                return (422, json!({"error": e.to_string()}));
            }
        }

        // One open job per browser session: a new build first ends the session's previous job (sent as
        // `replaces`), so an abandoned build does not hold a marker for the full reservation time.
        // Best effort: a job being submitted, or whose marker is already spent, is left alone.
        if let Some(old) = req["replaces"].as_str() {
            let _ = self.cancel_split_job(old, &xbtc);
        }

        // Bring every lendable Blake2b-Coin of the funding wallet into the pool, then reserve the
        // smallest. A marker found spent or gone is dropped from the pool and the next one is tried.
        self.refresh_markers(&wallet, &xbtc, &btc, fork_height);
        let mut reserved = None;
        for _ in 0..3 {
            let (job_id, marker) = {
                let mut st = self.split.lock().unwrap();
                expire_split(&mut st, now);
                // Public Builds may hold at most half the pool (design 0037 Decision 4); above that
                // they wait, and the operator can still build. Also the public answer for an empty
                // pool, so a stranger is not told about the operator's wallet.
                if scope == Scope::Split && st.public_room() == 0 {
                    let _ = st.save(&self.data_dir.join("split.json"));
                    return (503, json!({"error": PUBLIC_BUSY}));
                }
                let Some(job_id) = new_job_id() else {
                    return (503, json!({"error": "could not read the random source"}));
                };
                let Some(m) = st.pool.reserve(&job_id, now) else {
                    let _ = st.save(&self.data_dir.join("split.json"));
                    return (
                        503,
                        json!({"error": "no lendable Blake2b-Coin marker available; fund the swap wallet"}),
                    );
                };
                if scope == Scope::Split {
                    st.mark_public(&job_id);
                }
                (job_id, m)
            };
            match crate::split::prepare_input(&xbtc, fork_height, &marker.txid, marker.vout) {
                Ok(p) => {
                    reserved = Some((job_id, p));
                    break;
                }
                Err(
                    crate::split::SplitError::AlreadySpent { .. }
                    | crate::split::SplitError::NoSuchOutput { .. },
                ) => {
                    let mut st = self.split.lock().unwrap();
                    st.discard_job(&job_id);
                    let _ = st.save(&self.data_dir.join("split.json"));
                }
                Err(e) => {
                    let mut st = self.split.lock().unwrap();
                    st.release_job(&job_id);
                    return (502, json!({"error": format!("marker: {e}")}));
                }
            }
        }
        let Some((job_id, marker_input)) = reserved else {
            return (
                503,
                json!({"error": "no lendable Blake2b-Coin marker available; fund the swap wallet"}),
            );
        };
        let marker_out = (marker_input.input.txid.clone(), marker_input.input.vout);
        // The consumed marker's whole value goes to the network fee (design 0035).
        let marker_fee_sat = marker_input.input.value_sat;

        // Build. On any failure, release the reservation.
        // psbt, project fee, unsigned tx hex, protected value, network fee, network fee rate,
        // per-destination outputs
        type Built = (
            String,
            u64,
            String,
            u64,
            u64,
            f64,
            Vec<crate::split::SplitOutput>,
        );
        let build = (|| -> Result<Built, (u16, Value)> {
            let mut prepared = user_inputs;
            prepared.push(marker_input);
            // Two outputs, no marker change (design 0035): the marker is consumed into the network
            // fee, and the user pays only what it does not cover.
            let input_scripts: Vec<_> = prepared.iter().map(|p| p.script_pubkey.clone()).collect();
            let mut output_spks = dest_spks.clone();
            output_spks.push(fee_addr.script_pubkey());
            let (needed_fee, rate) = estimate_network_fee(&wallet, &input_scripts, &output_spks);
            let net_fee = crate::split::user_network_fee_sat(needed_fee, marker_fee_sat);
            let psbt =
                crate::split::build_split_psbt_to(&prepared, &split_dests, &fee_addr, needed_fee)
                    .map_err(|e| (422, json!({"error": format!("{e}")})))?;
            // #310: the PSBT is built directly, so its inputs carry no BIP32 derivation. A watch-only
            // (cold) funding wallet is signed by the USER's own wallet or an air-gapped device (Sparrow,
            // SeedSigner), which finds keys by derivation path, so add the derivations the funding wallet
            // knows WITHOUT signing (sign=false). The unsigned tx is unchanged, so the byte-for-byte
            // submit gate still holds. Hot funding signs by script, so it needs none of this.
            let psbt = if xbtc_keyed {
                psbt
            } else {
                wallet
                    .call("walletprocesspsbt", json!([psbt, false, "DEFAULT", true]))
                    .ok()
                    .and_then(|v| v["psbt"].as_str().map(str::to_owned))
                    .ok_or((502, json!({"error": "could not add signing metadata for the cold funding wallet"})))?
            };
            let unsigned_hex = psbt_unsigned_hex(&psbt)
                .ok_or((500, json!({"error": "could not read built tx"})))?;
            let protected_sat: u64 = prepared
                .iter()
                .filter(|p| p.input.kind == crate::split::CoinKind::ShaCoin)
                .map(|p| p.input.value_sat)
                .sum();
            let fee_sat = crate::split::project_fee_sat(protected_sat, crate::split::FEE_BPS);
            // The same shares the builder used, for the web app to show per destination.
            let outputs = crate::split::split_outputs(
                &split_dests
                    .iter()
                    .map(|d| {
                        (
                            d.address.to_string(),
                            d.address.script_pubkey(),
                            d.sha_value_sat,
                        )
                    })
                    .collect::<Vec<_>>(),
                fee_sat,
                net_fee,
            )
            .map_err(|e| (422, json!({"error": format!("{e}")})))?;
            Ok((
                psbt,
                fee_sat,
                unsigned_hex,
                protected_sat,
                net_fee,
                rate,
                outputs,
            ))
        })();
        let (psbt, fee_sat, unsigned_hex, protected_sat, network_fee_sat, fee_rate, outputs) =
            match build {
                Ok(v) => v,
                Err(err) => {
                    let mut st = self.split.lock().unwrap();
                    st.release_job(&job_id);
                    let _ = st.save(&self.data_dir.join("split.json"));
                    return err;
                }
            };
        {
            let mut st = self.split.lock().unwrap();
            st.set_job(&job_id, unsigned_hex);
            // Park the display metadata (#218) so a successful submit becomes a History entry.
            st.set_meta(
                &job_id,
                crate::split::SplitMeta {
                    protected_sat,
                    fee_sat,
                    inputs: coins.iter().map(|(t, v)| format!("{t}:{v}")).collect(),
                    // Several destinations (design 0034) are listed in order, comma separated.
                    dest: dests
                        .iter()
                        .map(|(_, s)| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                },
            );
            // #314: persist which inputs the daemon will sign, so submit treats exactly this set (plus the
            // marker) as daemon-signed and leaves the others to the user.
            st.set_daemon_inputs(
                &job_id,
                daemon_owned
                    .iter()
                    .map(|(t, v)| format!("{t}:{v}"))
                    .collect(),
            );
            // #310: under watch-only (cold) funding the user signs the marker too, so the daemon must not
            // co-sign at submit. Record it; a hot job never does, keeping the #314 behaviour by default.
            if !xbtc_keyed {
                st.set_user_signed_marker(&job_id);
            }
            let _ = st.save(&self.data_dir.join("split.json"));
        }
        (
            200,
            json!({
                "job_id": job_id,
                "psbt": psbt,
                "fee_sat": fee_sat,
                // The part of the network fee the user pays out of their own output (usually 0: the
                // consumed marker pays it), the marker's own contribution, and the rate, so the web app
                // can show the full cost before the user signs.
                "network_fee_sat": network_fee_sat,
                "marker_fee_sat": marker_fee_sat,
                "fee_rate_sat_vb": fee_rate,
                "marker": {"txid": marker_out.0, "vout": marker_out.1},
                // Design 0034: what each destination receives and the fee shares taken from it, in the
                // order of the request's groups.
                "outputs": dests
                    .iter()
                    .zip(&outputs)
                    .map(|((_, s), o)| json!({
                        "dest": s,
                        "value_sat": o.value_sat,
                        "fee_share_sat": o.fee_share_sat,
                        "network_fee_share_sat": o.network_fee_share_sat,
                    }))
                    .collect::<Vec<_>>(),
                // #314: true when the daemon signs the coin inputs itself (a hot funding-wallet coin), so
                // the GUI skips the "sign in your wallet" step and posts straight to /split/submit.
                "daemon_signed": !daemon_owned.is_empty(),
            }),
        )
    }

    /// Coin-split service (P5): co-sign our marker on a user-signed split PSBT and broadcast it. Body
    /// `{"job_id":"...","psbt":"<base64>"}`. Validates the signed transaction is byte-for-byte the one we
    /// built for this job and that the user's inputs use an ALL-family sighash (never ANYONECANPAY), then
    /// co-signs ONLY the marker on the ORIGINAL base64 (so a 0x21 sighash byte is not rewritten),
    /// finalizes and broadcasts. The marker is consumed into the network fee (design 0035).
    /// `POST /split/check-address {address, role}`: is this a usable address for the Split tab, so the
    /// field can turn green or red while the user types. `role` is `source` (the BTC (SHA256) address
    /// to look up) or `dest` (the BTC (Blake2b) destination, which must not be the service's own fee
    /// address). For the user, not for safety: Build parses every address again.
    fn split_check_address(&self, body: &[u8]) -> (u16, Value) {
        let Ok(req) = serde_json::from_slice::<Value>(body) else {
            return (400, json!({"error": "body must be JSON"}));
        };
        let Some(address) = req["address"].as_str().map(str::trim) else {
            return (422, json!({"error": "address required"}));
        };
        let dest = req["role"].as_str() == Some("dest");
        let (node, user, pass, ca, tor, fee) = {
            let s = &self.state.lock().unwrap().settings;
            (
                s.xbtc_node.clone(),
                s.xbtc_rpc_user.clone(),
                s.xbtc_rpc_pass.clone(),
                s.xbtc_rpc_ca.clone(),
                resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &s.tor_socks),
                s.current_fee_address(Chain::Xbtc),
            )
        };
        let cached = self
            .split_net
            .lock()
            .unwrap()
            .clone()
            .filter(|(n, _)| *n == node)
            .map(|(_, net)| net);
        let network = match cached {
            Some(n) => n,
            None => {
                let fetched = connect_client(&node, &user, &pass, &ca, &tor)
                    .map_err(|e| e.to_string())
                    .and_then(|c| net_of(&c));
                match fetched {
                    Ok(n) => {
                        *self.split_net.lock().unwrap() = Some((node, n));
                        n
                    }
                    Err(e) => return (502, json!({"error": format!("Blake2b node: {e}")})),
                }
            }
        };
        let verdict = |valid: bool, reason: &str| (200, json!({"valid": valid, "reason": reason}));
        let Ok(parsed) = address.parse::<bitcoin::Address<_>>() else {
            return verdict(false, "not a valid address, check for a typo");
        };
        let Ok(parsed) = parsed.require_network(network) else {
            return verdict(false, "an address for a different network");
        };
        if dest {
            let is_fee = fee
                .as_deref()
                .and_then(|f| f.parse::<bitcoin::Address<_>>().ok())
                .and_then(|f| f.require_network(network).ok())
                .is_some_and(|f| f == parsed);
            if is_fee {
                return verdict(
                    false,
                    "this is the service's fee address, use one of your own",
                );
            }
        }
        verdict(true, "")
    }

    /// `POST /split/markers`: scan the funding wallet into the marker pool, then return the counts, so
    /// the Split tab can tell a free marker from none before the user presses Build (a refill is
    /// otherwise seen only at the next build). After the first scan only new coins cost a lookup.
    fn split_markers(&self) -> (u16, Value) {
        let (xn, xu, xp, xca, bn, bu, bp, bca, tor, fork_height, base, keyed, output_only) = {
            let s = &self.state.lock().unwrap().settings;
            (
                s.xbtc_node.clone(),
                s.xbtc_rpc_user.clone(),
                s.xbtc_rpc_pass.clone(),
                s.xbtc_rpc_ca.clone(),
                s.btc_node.clone(),
                s.btc_rpc_user.clone(),
                s.btc_rpc_pass.clone(),
                s.btc_rpc_ca.clone(),
                resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &s.tor_socks),
                s.split_fork_height,
                format!(
                    "swap-{}",
                    self.identity_seed[..4].to_hex_string(Case::Lower)
                ),
                s.xbtc_funding.mode == FundingMode::Hot,
                s.xbtc_funding.is_output_only(),
            )
        };
        if !output_only {
            let xbtc = match connect_client(&xn, &xu, &xp, &xca, &tor) {
                Ok(c) => c,
                Err(e) => return (502, json!({"error": format!("Blake2b node: {e}")})),
            };
            let btc = match connect_client(&bn, &bu, &bp, &bca, &tor) {
                Ok(c) => c,
                Err(e) => return (502, json!({"error": format!("SHA256 node: {e}")})),
            };
            if let Err(e) = crate::split::require_txindex(&btc) {
                return (502, json!({"error": format!("SHA256 node: {e}")}));
            }
            let name = match crate::node::resolve_funding_wallet_name(&xbtc, &base, keyed) {
                Ok(n) => n,
                Err(e) => {
                    return (
                        502,
                        json!({"error": format!("resolve Blake2b funding wallet: {e:?}")}),
                    )
                }
            };
            self.refresh_markers(&xbtc.wallet(&name), &xbtc, &btc, fork_height);
        }
        (200, self.marker_counts())
    }

    /// The marker pool's counts (after expiring stale reservations), for `/status` and the Split tab.
    fn marker_counts(&self) -> Value {
        let mut st = self.split.lock().unwrap();
        expire_split(&mut st, unix_now());
        json!({
            "available": st.pool.available_count(),
            "reserved": st.pool.reserved_count(),
            "tainted": st.pool.tainted_count(),
        })
    }

    /// `POST /split/cancel {job_id}`: end a job before broadcast and return its marker to the pool at
    /// once, instead of holding it for the full reservation time.
    fn split_cancel(&self, scope: Scope, body: &[u8]) -> (u16, Value) {
        let Ok(req) = serde_json::from_slice::<Value>(body) else {
            return (400, json!({"error": "body must be JSON"}));
        };
        let Some(job_id) = req["job_id"].as_str() else {
            return (422, json!({"error": "job_id required"}));
        };
        // Another scope's job answers exactly as an unknown one (design 0037 Decision 3), before
        // the node is asked anything.
        if !self.job_visible(scope, job_id) {
            return (404, json!({"error": UNKNOWN_JOB_TO_CANCEL}));
        }
        let (xn, xu, xp, xca, tor) = {
            let s = &self.state.lock().unwrap().settings;
            (
                s.xbtc_node.clone(),
                s.xbtc_rpc_user.clone(),
                s.xbtc_rpc_pass.clone(),
                s.xbtc_rpc_ca.clone(),
                resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &s.tor_socks),
            )
        };
        let xbtc = match connect_client(&xn, &xu, &xp, &xca, &tor) {
            Ok(c) => c,
            Err(e) => return (502, json!({"error": format!("Blake2b node: {e}")})),
        };
        match self.cancel_split_job(job_id, &xbtc) {
            Ok(()) => (200, json!({"cancelled": job_id})),
            Err(e) => e,
        }
    }

    /// Cancel a split job if it is safe: not being submitted, and its marker still unspent on the
    /// Blake2b node (mempool included). A marker already spent means the split was broadcast (a submit
    /// that reported an error but relayed, or a cold-funding user who broadcast it); the job is then
    /// left to expire, and the change is tainted if its submit completes.
    fn cancel_split_job(&self, job_id: &str, xbtc: &Client) -> Result<(), (u16, Value)> {
        let refused = |e| match e {
            crate::split::CancelRefused::Unknown => (404, json!({"error": UNKNOWN_JOB_TO_CANCEL})),
            crate::split::CancelRefused::Submitting => (
                409,
                json!({"error": "this job is being submitted now and cannot be cancelled"}),
            ),
        };
        let marker = self
            .split
            .lock()
            .unwrap()
            .cancellable(job_id)
            .map_err(refused)?;
        match xbtc.call("gettxout", json!([marker.txid, marker.vout, true])) {
            Ok(v) if !v.is_null() => {}
            Ok(_) => {
                return Err((
                    409,
                    json!({"error": "this job's transaction is already on the network; it cannot be cancelled"}),
                ))
            }
            Err(e) => {
                return Err((
                    502,
                    json!({"error": format!("Blake2b node: could not check the marker: {e:?}")}),
                ))
            }
        }
        let mut st = self.split.lock().unwrap();
        st.cancel_job(job_id).map_err(refused)?;
        let _ = st.save(&self.data_dir.join("split.json"));
        Ok(())
    }

    /// Bring every lendable Blake2b-Coin in the funding wallet into the marker pool, so the pool (and
    /// the counts in `/status`) cover the whole wallet, not just the coin a build happened to need.
    /// Coins already judged (split change, pooled, known not to be markers, under the minimum) cost no
    /// lookup; the node lookups run outside the split lock, so a long first scan does not hold up a
    /// submit. A coin is a marker when it is a Blake2b-Coin and absent on the SHA256 chain. Call only
    /// after `require_txindex` on `btc`.
    fn refresh_markers(&self, wallet: &Client, xbtc: &Client, btc: &Client, fork_height: u32) {
        // A failed `listunspent` must not empty the pool: skip the whole scan and try again next time.
        let Some(listed) = try_list_unspent_addressed(wallet) else {
            return;
        };
        // A coin paid to a fee address is never a marker: since design 0035 nothing is tainted, and a
        // service fee output in the funding wallet has a user's coin in its history.
        let fee_addresses: std::collections::HashSet<String> = {
            let s = &self.state.lock().unwrap().settings;
            std::iter::once(&s.fee_xbtc_address)
                .chain(s.fee_xbtc_addresses.iter())
                .map(|a| a.trim().to_owned())
                .filter(|a| !a.is_empty())
                .collect()
        };
        let unspent: Vec<(String, u32, u64)> = listed
            .iter()
            .map(|(t, v, sat, _)| (t.clone(), *v, *sat))
            .collect();
        let fee_paid: std::collections::HashSet<(String, u32)> = listed
            .into_iter()
            .filter(|(_, _, _, a)| fee_addresses.contains(a))
            .map(|(t, v, _, _)| (t, v))
            .collect();
        let mut candidates: Vec<(String, u32, u64)> = {
            let mut st = self.split.lock().unwrap();
            let held: std::collections::HashSet<(String, u32)> =
                unspent.iter().map(|(t, v, _)| (t.clone(), *v)).collect();
            st.pool.retain_unspent(&held);
            unspent
                .into_iter()
                .filter(|(t, v, sat)| {
                    !fee_paid.contains(&(t.clone(), *v)) && st.marker_candidate(t, *v, *sat)
                })
                .collect()
        };
        candidates.sort_by_key(|c| c.2);
        let mut found = Vec::new();
        let mut not_markers = Vec::new();
        for (txid, vout, value_sat) in candidates {
            match classify_on(xbtc, fork_height, &txid) {
                Ok(crate::split::CoinKind::Blake2bCoin) => {}
                Ok(_) => {
                    not_markers.push((txid, vout));
                    continue;
                }
                Err(_) => continue, // a lookup error: try again at the next scan
            }
            // The caller has checked the SHA256 node's txindex (`require_txindex`), so "absent" is
            // reliable here; a lookup error is retried at the next scan, never remembered.
            match crate::split::exists_on_node(btc, &txid) {
                Ok(false) => found.push(crate::split::Marker {
                    txid,
                    vout,
                    value_sat,
                }),
                Ok(true) => not_markers.push((txid, vout)),
                Err(_) => {}
            }
        }
        let mut st = self.split.lock().unwrap();
        for (t, v) in not_markers {
            st.note_not_marker(&t, v);
        }
        for m in found {
            let _ = st.pool.add_marker(m);
        }
        let _ = st.save(&self.data_dir.join("split.json"));
    }

    fn split_submit(&self, scope: Scope, body: &[u8]) -> (u16, Value) {
        let Ok(req) = serde_json::from_slice::<Value>(body) else {
            return (400, json!({"error": "body must be JSON"}));
        };
        let (Some(job_id), Some(signed)) = (req["job_id"].as_str(), req["psbt"].as_str()) else {
            return (422, json!({"error": "job_id and psbt required"}));
        };
        // Another scope's job answers exactly as an unknown one (design 0037 Decision 3). Checked
        // before `begin_submit`, so a public caller can neither learn of an operator job from a 409
        // nor hold up its submit.
        if !self.job_visible(scope, job_id) {
            return (410, json!({"error": UNKNOWN_JOB_TO_SUBMIT}));
        }
        // Design 0037 Decision 7, the second barrier: the daemon never co-signs its own coins for a
        // public caller. Build refuses such a job, so this holds only if that check ever breaks.
        if scope == Scope::Split && !self.split.lock().unwrap().daemon_inputs(job_id).is_empty() {
            return (422, json!({"error": PUBLIC_NOT_SUBMITTABLE}));
        }
        // While the submit runs the job cannot be cancelled: its marker may be on its way to the
        // network, and returning it to the pool would lend a spent coin.
        if !self.split.lock().unwrap().begin_submit(job_id) {
            return (409, json!({"error": "this job is already being submitted"}));
        }
        let out = self.split_submit_job(scope, job_id, signed);
        self.split.lock().unwrap().end_submit(job_id);
        out
    }

    fn split_submit_job(&self, scope: Scope, job_id: &str, signed: &str) -> (u16, Value) {
        let (expected, marker, owned_inputs, user_signs_marker) = {
            let st = self.split.lock().unwrap();
            let Some(expected) = st.job(job_id).map(str::to_owned) else {
                return (410, json!({"error": UNKNOWN_JOB_TO_SUBMIT}));
            };
            let Some(marker) = st.pool.reserved_marker(job_id) else {
                return (410, json!({"error": "no marker reserved for this job"}));
            };
            (
                expected,
                marker,
                st.daemon_inputs(job_id).to_vec(),
                st.is_user_signed_marker(job_id),
            )
        };
        let marker_out = match marker.txid.parse() {
            Ok(txid) => bitcoin::OutPoint {
                txid,
                vout: marker.vout,
            },
            Err(_) => return (500, json!({"error": "bad marker txid in state"})),
        };
        // The inputs the DAEMON signs: under hot funding, the lent marker plus (since #314) any SHA-Coin
        // held in our own hot wallet; under cold / descriptor-backed funding (#310) the wallet is
        // watch-only, so the daemon signs NOTHING and the marker is one of the user-signed inputs. The
        // gate requires exactly the daemon's inputs to be unsigned and every other input user-ALL-signed.
        let mut daemon_inputs: Vec<bitcoin::OutPoint> = Vec::new();
        if !user_signs_marker {
            daemon_inputs.push(marker_out);
        }
        for coin in &owned_inputs {
            let Some(op) = coin
                .split_once(':')
                .and_then(|(t, v)| Some((t.parse().ok()?, v.parse().ok()?)))
                .map(|(txid, vout)| bitcoin::OutPoint { txid, vout })
            else {
                return (500, json!({"error": "bad daemon-input outpoint in state"}));
            };
            daemon_inputs.push(op);
        }
        if let Err(e) = crate::split::validate_user_signed(&expected, signed, &daemon_inputs) {
            return (400, json!({"error": format!("{e}")}));
        }
        let (xn, xu, xp, xca, tor, wallet_name, xbtc_mode) = {
            let s = &self.state.lock().unwrap().settings;
            (
                s.xbtc_node.clone(),
                s.xbtc_rpc_user.clone(),
                s.xbtc_rpc_pass.clone(),
                s.xbtc_rpc_ca.clone(),
                resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &s.tor_socks),
                format!(
                    "swap-{}",
                    self.identity_seed[..4].to_hex_string(Case::Lower)
                ),
                s.xbtc_funding.mode,
            )
        };
        // #301: never co-sign on the engine host under a cold config. A job built hot carries daemon
        // inputs; if the operator flipped to cold and restarted (the parked job survives in split.json),
        // co-signing now would resolve a keyed left-over wallet and sign the user's balance on the host.
        // Refuse and have the user rebuild under the current mode.
        if !daemon_inputs.is_empty() && xbtc_mode != FundingMode::Hot {
            return (
                409,
                json!({"error": "Blake2b funding mode changed since this split was built; rebuild it under the current mode"}),
            );
        }
        let xbtc = match connect_client(&xn, &xu, &xp, &xca, &tor) {
            Ok(c) => c,
            Err(e) => return (502, json!({"error": format!("Blake2b node: {e}")})),
        };
        // Produce the PSBT to finalize. Hot (#314): the daemon co-signs its inputs (the marker, and any
        // coin it holds) with the keyed funding wallet, on the ORIGINAL base64 (never a re-serialized
        // PSBT, so a 0x21 fork sighash byte is not rewritten). Cold (#310): the daemon signs nothing - the
        // user already signed every input, including the marker - so the submitted PSBT is finalized as is.
        let cosigned: String = if daemon_inputs.is_empty() {
            signed.to_owned()
        } else {
            let wallet_name =
                match crate::node::resolve_funding_wallet_name(&xbtc, &wallet_name, true) {
                    Ok(n) => n,
                    Err(e) => {
                        return (
                            502,
                            json!({"error": format!("resolve Blake2b funding wallet: {e:?}")}),
                        )
                    }
                };
            let wallet = xbtc.wallet(&wallet_name);
            let processed = match wallet.call("walletprocesspsbt", json!([signed])) {
                Ok(v) => v,
                Err(e) => return (502, json!({"error": format!("co-sign: {e:?}")})),
            };
            match processed["psbt"].as_str() {
                Some(p) => p.to_owned(),
                None => return (502, json!({"error": "co-sign returned no psbt"})),
            }
        };
        // Backstop (#314): before broadcast, EVERY input (the daemon's and the user's) must carry an
        // ALL-family signature. The byte-for-byte check does not cover per-input sighash fields, which the
        // submitter controls, so a daemon-owned input accepted as unsigned above is held to the same
        // no-ANYONECANPAY bar here, and so is every user-signed input under cold funding.
        if let Err(e) = crate::split::verify_cosigned_all_family(&cosigned) {
            return (400, json!({"error": format!("{e}")}));
        }
        let finalized = match xbtc.call("finalizepsbt", json!([cosigned])) {
            Ok(v) => v,
            Err(e) => return (502, json!({"error": format!("finalize: {e:?}")})),
        };
        if finalized["complete"] != true {
            return (
                400,
                json!({"error": "not fully signed: sign your input before submitting"}),
            );
        }
        let Some(hex) = finalized["hex"].as_str() else {
            return (502, json!({"error": "finalize returned no tx"}));
        };
        let txid = match xbtc.call("sendrawtransaction", json!([hex])) {
            Ok(v) => v.as_str().unwrap_or_default().to_owned(),
            // Keep the job + reservation on a broadcast failure so the user can retry; it expires if
            // abandoned. The marker is committed in this exact tx, so a retry re-broadcasts the same one.
            Err(e) => {
                let raw = format!("{e:?}");
                // The node's own dust policy can be stricter than the standard rule checked at build.
                if raw.contains("dust") {
                    let mut text = "the Blake2b node refused the transaction because one of its outputs is too small to relay (dust); nothing was broadcast and your coin is untouched. The coin is too small for this service".to_owned();
                    // Decision 8: the node's own reply is for the operator only.
                    if scope == Scope::Operator {
                        text.push_str(&format!(" ({raw})"));
                    }
                    return (422, json!({ "error": text }));
                }
                return (502, json!({"error": format!("broadcast failed: {raw}")}));
            }
        };
        {
            // Broadcast accepted: the marker is consumed. No taint entry (design 0035): the split has
            // no marker change, and the marker scan skips the fee address.
            let mut st = self.split.lock().unwrap();
            st.finish_job(job_id);
            // Record the completed split in the History ledger (#218).
            st.record_submit(job_id, txid.clone(), unix_now());
            let _ = st.save(&self.data_dir.join("split.json"));
        }
        (200, json!({"txid": txid}))
    }

    fn get_swap(&self, id_hex: &str) -> (u16, Value) {
        let Ok(id) = <[u8; 16]>::from_hex(id_hex) else {
            return (404, json!({"error": "no such swap"}));
        };
        if !self.engine_running() {
            return Self::not_running();
        }
        match self.engine_call(move |reply| EngineCmd::Detail(id, reply)) {
            Ok(Some(detail)) => (200, detail),
            Ok(None) => (404, json!({"error": "no such swap"})),
            Err(e) => (503, json!({ "error": e })),
        }
    }

    /// SPV proof data for a swap's confirmed locks (#247), for a client that does not trust this
    /// daemon: raw tx + Merkle proof + block header per lock. 404 if no such swap, 502 if a proof
    /// could not be built (e.g. the block was pruned).
    fn get_swap_spv(&self, id_hex: &str) -> (u16, Value) {
        let Ok(id) = <[u8; 16]>::from_hex(id_hex) else {
            return (404, json!({"error": "no such swap"}));
        };
        if !self.engine_running() {
            return Self::not_running();
        }
        match self.engine_call(move |reply| EngineCmd::SpvProof(id, reply)) {
            Ok(Some(Ok(proof))) => (200, proof),
            Ok(Some(Err(e))) => (502, json!({ "error": e })),
            Ok(None) => (404, json!({"error": "no such swap"})),
            Err(e) => (503, json!({ "error": e })),
        }
    }

    fn post_take(&self, offer_id_hex: &str, body: &[u8]) -> (u16, Value) {
        let Ok(offer_id) = <[u8; 16]>::from_hex(offer_id_hex) else {
            return (400, json!({"error": "bad offer id"}));
        };
        #[derive(Deserialize)]
        struct Take {
            amount_sat: u64,
            #[serde(default)]
            claim_dest: Option<String>,
            #[serde(default)]
            refund_dest: Option<String>,
        }
        let Ok(take) = serde_json::from_slice::<Take>(body) else {
            return (400, json!({"error": "take needs amount_sat"}));
        };
        // #257: the taker's per-trade destinations (local; stashed with the bid until Accept).
        if let Some(err) =
            dest_shape_error(&take.claim_dest).or_else(|| dest_shape_error(&take.refund_dest))
        {
            return (422, json!({ "error": err }));
        }
        if !self.engine_running() {
            return Self::not_running();
        }
        // Take-side market band check (design 0025: the "pre-take" half of the local checks). The
        // publish-time band check (post_offer) does not protect a TAKER: an offer may have been
        // published before #208, by a peer that does not enforce the band, or priced when the market
        // sat elsewhere, yet it still shows in /offers and stays takeable. Re-validate the offer's
        // implied price against THIS node's live reference and refuse an off-market take, so no swap
        // ever executes outside the band regardless of how the offer was posted. Liveness over the
        // feed: when the reference is off or unavailable, or the offer is not in view, we do not block
        // the take (mirrors post_offer, which only hard-requires a reference on the market-derived
        // publish path).
        {
            let (price_ref_on, band_pct, relays, tor_socks) = {
                let s = &self.state.lock().unwrap().settings;
                (
                    s.price_reference,
                    s.price_band_pct,
                    s.relays.clone(),
                    resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &s.tor_socks),
                )
            };
            if price_ref_on {
                if let Ok(offers) = self.engine_call(EngineCmd::Offers) {
                    if let Some((offer, _)) = offers.iter().find(|(o, _)| o.id == offer_id) {
                        // The offer carries the swap-layer Chain; pricing takes the daemon Chain.
                        let sell_chain = match offer.maker_chain {
                            crate::swap::Chain::Btc => Chain::Btc,
                            crate::swap::Chain::Xbtc => Chain::Xbtc,
                        };
                        let market = self
                            .reference
                            .get(&relays, &tor_socks, false)
                            .ok()
                            .and_then(|(r, _)| crate::pricing::market_price(sell_chain, r.rate));
                        if let Some(m) = market {
                            let price = offer.taker_amount.to_sat() as f64
                                / offer.maker_amount.to_sat() as f64;
                            if !crate::pricing::in_band(price, m, band_pct) {
                                let (lo, hi) = crate::pricing::band_range(m, band_pct);
                                return (
                                    422,
                                    json!({"error": format!(
                                        "offer price {price:.8} is outside {band_pct}% of the market rate {m:.8} (allowed {lo:.8}..{hi:.8}); the offer may be stale - refusing an off-market take"
                                    )}),
                                );
                            }
                        }
                    }
                }
            }
        }
        let maker_part = Amount::from_sat(take.amount_sat);
        let (claim_dest, refund_dest) = (take.claim_dest, take.refund_dest);
        match self.engine_call(move |reply| EngineCmd::Take {
            offer_id,
            maker_part,
            claim_dest,
            refund_dest,
            reply,
        }) {
            Ok(Ok(swap_id)) => (
                200,
                json!({ "swap_id": swap_id.to_hex_string(Case::Lower) }),
            ),
            Ok(Err(e)) => (422, json!({ "error": e })),
            Err(e) => (503, json!({ "error": e })),
        }
    }

    fn post_withdraw(&self, offer_id_hex: &str) -> (u16, Value) {
        let Ok(offer_id) = <[u8; 16]>::from_hex(offer_id_hex) else {
            return (400, json!({"error": "bad offer id"}));
        };
        if !self.engine_running() {
            return Self::not_running();
        }
        match self.engine_call(move |reply| EngineCmd::Withdraw { offer_id, reply }) {
            Ok(Ok(())) => (
                200,
                json!({ "withdrawn": offer_id.to_hex_string(Case::Lower) }),
            ),
            Ok(Err(e)) => (422, json!({ "error": e })),
            Err(e) => (503, json!({ "error": e })),
        }
    }

    fn post_dismiss(&self, offer_id_hex: &str) -> (u16, Value) {
        let Ok(offer_id) = <[u8; 16]>::from_hex(offer_id_hex) else {
            return (400, json!({"error": "bad offer id"}));
        };
        if !self.engine_running() {
            return Self::not_running();
        }
        match self.engine_call(move |reply| EngineCmd::Dismiss { offer_id, reply }) {
            Ok(Ok(())) => (
                200,
                json!({ "dismissed": offer_id.to_hex_string(Case::Lower) }),
            ),
            Ok(Err(e)) => (422, json!({ "error": e })),
            Err(e) => (503, json!({ "error": e })),
        }
    }

    fn post_abort(&self, swap_id_hex: &str) -> (u16, Value) {
        let Ok(swap_id) = <[u8; 16]>::from_hex(swap_id_hex) else {
            return (400, json!({"error": "bad swap id"}));
        };
        if !self.engine_running() {
            return Self::not_running();
        }
        match self.engine_call(move |reply| EngineCmd::Abort { swap_id, reply }) {
            Ok(Ok(())) => (
                200,
                json!({ "aborted": swap_id.to_hex_string(Case::Lower) }),
            ),
            Ok(Err(e)) => (422, json!({ "error": e })),
            Err(e) => (503, json!({ "error": e })),
        }
    }

    /// E2 (design 0017): the user submits the signed funding PSBT for a swap parked awaiting it. The
    /// engine validates it is the same transaction, finalizes, broadcasts, and the swap proceeds.
    fn post_signed_psbt(&self, swap_id_hex: &str, body: &[u8]) -> (u16, Value) {
        let Ok(swap_id) = <[u8; 16]>::from_hex(swap_id_hex) else {
            return (400, json!({"error": "bad swap id"}));
        };
        #[derive(Deserialize)]
        struct Submit {
            psbt: String,
        }
        let Ok(submit) = serde_json::from_slice::<Submit>(body) else {
            return (
                400,
                json!({"error": "expected a JSON object with a base64 psbt field"}),
            );
        };
        if !self.engine_running() {
            return Self::not_running();
        }
        match self.engine_call(move |reply| EngineCmd::SubmitSignedLock {
            swap_id,
            psbt: submit.psbt,
            reply,
        }) {
            Ok(Ok(())) => (200, json!({ "funded": swap_id.to_hex_string(Case::Lower) })),
            Ok(Err(e)) => (422, json!({ "error": e })),
            Err(e) => (503, json!({ "error": e })),
        }
    }

    /// 0027: the user submits their signature over a parked claim/refund's sighash (user-held spends).
    /// Body `{"sig":"<DER hex>","pubkey":"<compressed hex>"}`. The engine finalizes and broadcasts.
    fn post_signed_spend(&self, swap_id_hex: &str, body: &[u8]) -> (u16, Value) {
        let Ok(swap_id) = <[u8; 16]>::from_hex(swap_id_hex) else {
            return (400, json!({"error": "bad swap id"}));
        };
        #[derive(Deserialize)]
        struct Submit {
            sig: String,
            pubkey: String,
            /// 0027: the maker's secret (hex, 32 bytes), supplied by a user-held maker with its claim
            /// signature. Omitted for a refund or a taker claim.
            #[serde(default)]
            preimage: Option<String>,
        }
        let Ok(submit) = serde_json::from_slice::<Submit>(body) else {
            return (
                400,
                json!({"error": "expected a JSON object with hex sig and pubkey fields"}),
            );
        };
        let Ok(sig_bytes) = Vec::<u8>::from_hex(&submit.sig) else {
            return (400, json!({"error": "sig must be hex"}));
        };
        let Ok(sig) = bitcoin::secp256k1::ecdsa::Signature::from_der(&sig_bytes) else {
            return (
                400,
                json!({"error": "sig is not a valid DER ECDSA signature"}),
            );
        };
        let Ok(pub_bytes) = Vec::<u8>::from_hex(&submit.pubkey) else {
            return (400, json!({"error": "pubkey must be hex"}));
        };
        let Ok(pubkey) = bitcoin::PublicKey::from_slice(&pub_bytes) else {
            return (400, json!({"error": "pubkey is not a valid public key"}));
        };
        let preimage = match submit.preimage {
            None => None,
            Some(ref hex) => {
                let Ok(bytes) = Vec::<u8>::from_hex(hex) else {
                    return (400, json!({"error": "preimage must be hex"}));
                };
                let Ok(arr) = <[u8; PREIMAGE_LEN]>::try_from(bytes.as_slice()) else {
                    return (
                        400,
                        json!({"error": format!("preimage must be {PREIMAGE_LEN} bytes")}),
                    );
                };
                Some(arr)
            }
        };
        if !self.engine_running() {
            return Self::not_running();
        }
        match self.engine_call(move |reply| EngineCmd::SubmitSignedSpend {
            swap_id,
            sig,
            pubkey,
            preimage,
            reply,
        }) {
            Ok(Ok(())) => (200, json!({ "spent": swap_id.to_hex_string(Case::Lower) })),
            Ok(Err(e)) => (422, json!({ "error": e })),
            Err(e) => (503, json!({ "error": e })),
        }
    }

    /// 0027: the next swap index and the indices the pool already holds, so the browser knows which
    /// upcoming indices still need a commitment bundle (it tops up from `next_index` upward).
    fn get_commitments(&self) -> (u16, Value) {
        if !self.engine_running() {
            return Self::not_running();
        }
        match self.engine_call(EngineCmd::CommitmentStatus) {
            Ok(v) => (200, v),
            Err(e) => (503, json!({ "error": e })),
        }
    }

    /// 0027: pre-provision user-held commitment bundles for upcoming swap indices. The body is a JSON
    /// array of `{index, secret_hash, claim_pkh, refund_pkh}` (hex), all PUBLIC data the browser
    /// derives from the user's own seed. The engine commits one per swap and never reuses it.
    fn post_commitments(&self, body: &[u8]) -> (u16, Value) {
        #[derive(Deserialize)]
        struct Entry {
            index: u32,
            secret_hash: String,
            claim_pkh: String,
            refund_pkh: String,
        }
        let Ok(entries) = serde_json::from_slice::<Vec<Entry>>(body) else {
            return (
                400,
                json!({"error": "expected a JSON array of {index, secret_hash, claim_pkh, refund_pkh} (hex)"}),
            );
        };
        let parse_pkh = |hex: &str| -> Option<PubkeyHash> {
            let bytes = Vec::<u8>::from_hex(hex).ok()?;
            PubkeyHash::from_slice(&bytes).ok()
        };
        let mut parsed = Vec::with_capacity(entries.len());
        for e in &entries {
            let Ok(sh_bytes) = Vec::<u8>::from_hex(&e.secret_hash) else {
                return (400, json!({"error": "secret_hash must be hex"}));
            };
            let Ok(secret_hash) = <[u8; 32]>::try_from(sh_bytes.as_slice()) else {
                return (400, json!({"error": "secret_hash must be 32 bytes"}));
            };
            let (Some(claim_pkh), Some(refund_pkh)) =
                (parse_pkh(&e.claim_pkh), parse_pkh(&e.refund_pkh))
            else {
                return (
                    400,
                    json!({"error": "claim_pkh and refund_pkh must be 20-byte hex pubkey hashes"}),
                );
            };
            parsed.push((
                e.index,
                Commitment {
                    secret_hash,
                    claim_pkh,
                    refund_pkh,
                },
            ));
        }
        if !self.engine_running() {
            return Self::not_running();
        }
        match self.engine_call(move |reply| EngineCmd::ProvisionCommitments {
            entries: parsed,
            reply,
        }) {
            Ok(Ok(())) => (200, json!({ "provisioned": entries.len() })),
            Ok(Err(e)) => (422, json!({ "error": e })),
            Err(e) => (503, json!({ "error": e })),
        }
    }

    fn post_offer(&self, body: &[u8]) -> (u16, Value) {
        let Ok(mut new) = serde_json::from_slice::<NewOffer>(body) else {
            return (400, json!({"error": "offer must be a valid JSON object"}));
        };
        let (min_swap_sat, max_swap_sat) = {
            let s = &self.state.lock().unwrap().settings;
            (s.min_swap_sat, s.max_swap_sat)
        };
        let errors = new.validate(min_swap_sat, max_swap_sat);
        if !errors.is_empty() {
            return (422, json!({"error": "invalid offer", "fields": errors}));
        }
        if !self.engine_running() {
            return Self::not_running();
        }
        // F3 local band: refuse to publish an offer whose own voluntary fee would be a
        // disproportionate fraction of the leg. Local only; cannot fire under today's constants.
        {
            let guard = self.state.lock().unwrap();
            let s = &guard.settings;
            let addr = s.current_fee_address(new.sell_chain);
            if s.fee_enabled && addr.is_some() {
                let rates = crate::fee::FeeRates {
                    maker_bps: s.fee_maker_bps,
                    taker_bps: s.fee_taker_bps,
                };
                let leg = Amount::from_sat(new.amount_sat);
                if let Ok(fee) = crate::fee::fee_amount_min(
                    rates,
                    crate::swap::Role::Maker,
                    leg,
                    s.min_trade_sat,
                ) {
                    if crate::fee::fee_exceeds_band(fee, leg) {
                        return (
                            422,
                            json!({"error": format!(
                                "voluntary fee ({} sat) would exceed {}% of the {}-sat leg",
                                fee.to_sat(),
                                crate::fee::MAX_FEE_FRACTION_BPS / 100,
                                new.amount_sat
                            )}),
                        );
                    }
                }
            }
        }
        // Market-anchored pricing (design 0025): resolve the offer's price against the nonkyc reference
        // and refuse an off-market rate. Closes the 1:1 hole - a silent parity fallback, or a raw
        // off-market counter_amount_sat taken verbatim. Local check, like the F3 fee band; no wire
        // change. The market-derived path (no explicit price or counter) REQUIRES a live reference, so
        // automation can never post a parity offer by omission.
        {
            let (price_ref_on, band_pct, relays, tor_socks) = {
                let s = &self.state.lock().unwrap().settings;
                (
                    s.price_reference,
                    s.price_band_pct,
                    s.relays.clone(),
                    resolve_tor_socks(std::env::var("SWAP_TOR_SOCKS").ok(), &s.tor_socks),
                )
            };
            // The live market price for this direction (counter per unit sold), when the reference is
            // on and resolves; None when off or unavailable.
            let market = if price_ref_on {
                self.reference
                    .get(&relays, &tor_socks, false)
                    .ok()
                    .and_then(|(r, _)| crate::pricing::market_price(new.sell_chain, r.rate))
            } else {
                None
            };
            // The offer's implied price (counter per unit sold): an explicit counter or price verbatim,
            // else the market-derived path (market * (1 + margin_pct/100)), which needs a reference.
            let price = if let Some(counter) = new.counter_amount_sat {
                counter as f64 / new.amount_sat as f64
            } else if let Some(p) = new.price {
                p
            } else {
                match market {
                    Some(m) => crate::pricing::effective_price(m, new.margin_pct.unwrap_or(0)),
                    None => {
                        return (
                            503,
                            json!({"error": "market reference required to price an offer from the market rate (design 0025): enable the price reference, or give an explicit price or counter_amount_sat"}),
                        );
                    }
                }
            };
            // Band check against the market when we have one; an off-market offer is refused with range.
            if let Some(m) = market {
                if !crate::pricing::in_band(price, m, band_pct) {
                    let (lo, hi) = crate::pricing::band_range(m, band_pct);
                    return (
                        422,
                        json!({"error": format!(
                            "price {price:.8} is outside {band_pct}% of the market rate {m:.8} (allowed {lo:.8}..{hi:.8})"
                        )}),
                    );
                }
            }
            // Resolve to a concrete counter amount, floor-checked, and let into_swap_offer take it
            // verbatim (clear the price/margin inputs so only the resolved counter remains).
            let counter = new
                .counter_amount_sat
                .unwrap_or_else(|| crate::pricing::counter_from(new.amount_sat, price));
            if counter < min_swap_sat {
                return (
                    422,
                    json!({"error": format!(
                        "resolved counter_amount_sat ({counter}) is below the minimum leg ({min_swap_sat})"
                    )}),
                );
            }
            new.counter_amount_sat = Some(counter);
            new.price = None;
            new.margin_pct = None;
        }
        // #257: the maker's per-trade destinations travel with the offer locally (never on the wire).
        let (claim_dest, refund_dest) = (new.claim_dest.take(), new.refund_dest.take());
        if let Some(err) = dest_shape_error(&claim_dest).or_else(|| dest_shape_error(&refund_dest))
        {
            return (422, json!({ "error": err }));
        }
        let offer = new.into_swap_offer(&self.state.lock().unwrap().settings);
        let id = offer.id.to_hex_string(Case::Lower);
        match self
            .engine_call(move |reply| EngineCmd::Publish(offer, claim_dest, refund_dest, reply))
        {
            Ok(Ok(())) => (200, json!({ "offer_id": id })),
            Ok(Err(e)) => (422, json!({ "error": e })),
            Err(e) => (503, json!({ "error": e })),
        }
    }
}

/// The per-chain funding status for `/status` (#292): the mode as a lowercase string and a derived
/// `output_only` flag (interactive with no descriptor). Exposes no descriptor (an operator secret),
/// only whether the leg is output-only, so the GUI can warn before a leg commits to a funding mode
/// whose inputless PSBT cannot be signed in Sparrow/Shrike.
fn funding_status(cfg: &FundingConfig, balance_sat: Option<&Value>) -> Value {
    let mode = match cfg.mode {
        FundingMode::Hot => "hot",
        FundingMode::Cold => "cold",
        FundingMode::Interactive => "interactive",
    };
    // balance_sat (#295): spendable sats in the funding wallet, or null when there is no funding wallet
    // (output-only) or the engine is down. A 0 on a descriptor-backed chain means configured-but-unfunded.
    json!({
        "mode": mode,
        "output_only": cfg.is_output_only(),
        "balance_sat": balance_sat.cloned().unwrap_or(Value::Null),
    })
}

/// Sends one command to the engine thread and waits for its reply, holding the engine lock only for
/// the moment it takes to clone the command sender, never across the reply wait. The engine is a
/// single thread, so commands still serialize there; what this buys is that a slow or wedged reply
/// (up to the 10 s timeout) no longer holds the mutex. Lock-only checks (`engine_running`, the
/// publish pre-check) stay responsive, and N stalled calls each time out in parallel at ~10 s
/// instead of compounding. Free function (not a method) so it is unit-testable without a `Daemon`.
fn engine_call_on<R>(
    engine: &Mutex<Option<Sender<Dispatch>>>,
    make: impl FnOnce(Sender<R>) -> EngineCmd,
) -> Result<R, String> {
    let tx = {
        let guard = engine.lock().unwrap();
        guard.as_ref().ok_or("engine not running")?.clone()
    };
    let (reply_tx, reply_rx) = mpsc::channel();
    let dispatch = Dispatch {
        cmd: make(reply_tx),
        deadline: Instant::now() + ENGINE_CMD_DEADLINE,
    };
    tx.send(dispatch).map_err(|_| "engine stopped")?;
    drop(tx); // release our clone before the wait; the engine keeps its own sender
    reply_rx.recv_timeout(ENGINE_CALL_TIMEOUT).map_err(|e| {
        match e {
            // The engine dropped the command without replying: it gated a stale Publish/Take (#176),
            // so the action definitely did not happen and retrying is safe.
            RecvTimeoutError::Disconnected => "not applied; safe to retry",
            // The engine is still busy and never replied in time: the action may or may not have run,
            // so the caller should check Swaps/Offers before retrying rather than blindly resend.
            RecvTimeoutError::Timeout => "outcome unknown; check Swaps and Offers before retrying",
        }
        .to_owned()
    })
}

/// The Tor SOCKS proxy to dial through: `SWAP_TOR_SOCKS` wins when set and non-empty (StartOS
/// injects the proxy bridge address there, as its container has no Tor at a fixed address),
/// otherwise the `tor_socks` setting. Pure (the env value is passed in) so it is testable without
/// touching process-global state. The node RPC, the relay, and the price reference all resolve the
/// proxy this one way, so none of them can target a stale default the others do not.
fn resolve_tor_socks(env: Option<String>, setting: &str) -> String {
    env.filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| setting.to_owned())
}

/// Builds an RPC client for a node or a cold signer endpoint, applying the design-0011 transport
/// rules: an `.onion` is dialed through `tor_socks`, an `https` LAN address is verified against its
/// Root CA, plain `http` is direct. A node and a signer share this one builder (design 0012), so a
/// signer endpoint reaches the engine the same way a node does, with no new network code. The fee
/// scanner (design 0013) reaches a node through it too.
fn connect_client(
    addr: &str,
    user: &str,
    pass: &str,
    ca: &str,
    tor_socks: &str,
) -> Result<Client, String> {
    let socks = addr.contains(".onion").then_some(tor_socks);
    let ca = (!ca.trim().is_empty()).then_some(ca);
    Client::connect(addr, user, pass, ca, socks).map_err(|e| format!("{e:?}"))
}

/// The slow half of a coin scan (#206), run on a background thread: scantxoutset at `address`, then
/// classify each unspent. Returns the coin JSON objects the synchronous scan used to return, or an
/// error string. The caller has already validated the address and the node's txindex.
fn scan_address(
    xn: &str,
    xu: &str,
    xp: &str,
    xca: &str,
    tor: &str,
    fork_height: u32,
    address: &str,
) -> Result<Vec<Value>, String> {
    let xbtc = connect_client(xn, xu, xp, xca, tor).map_err(|e| format!("Blake2b node: {e}"))?;
    let scan = xbtc
        .clone()
        .with_timeout(SCAN_TIMEOUT)
        .call(
            "scantxoutset",
            json!(["start", [{"desc": format!("addr({address})")}]]),
        )
        .map_err(|e| format!("scan failed: {e:?}"))?;
    let src = crate::split::NodeTxSource::new(&xbtc).map_err(|e| e.to_string())?;
    let mut coins = Vec::new();
    for u in scan["unspents"].as_array().into_iter().flatten() {
        let (Some(txid), Some(vout)) = (u["txid"].as_str(), u["vout"].as_u64()) else {
            continue;
        };
        let value_sat = u["amount"]
            .as_f64()
            .map(|b| (b * 1e8).round() as u64)
            .unwrap_or(0);
        let Ok(kind) =
            crate::split::classify(&src, fork_height, txid, crate::split::DEFAULT_MAX_LOOKUPS)
        else {
            continue;
        };
        coins.push(json!({
            "txid": txid,
            "vout": vout,
            "value_sat": value_sat,
            "kind": match kind { crate::split::CoinKind::ShaCoin => "sha_coin", _ => "blake2b_coin" },
            "needs_split": kind.needs_split(),
        }));
    }
    Ok(coins)
}

/// The most coins one Electrum address lookup classifies (design 0033). Each coin costs a node lookup
/// and a classification inline in the request, so an address with more would outlast a proxy's
/// timeout; it is refused with a reason, and the coins can still be named one by one.
const MAX_LOOKUP_COINS: usize = 100;

/// The refusal for an address holding `n` coins, if over [`MAX_LOOKUP_COINS`].
fn too_many_coins(n: usize) -> Option<String> {
    (n > MAX_LOOKUP_COINS).then(|| {
        format!(
            "this address holds {n} coins, more than the {MAX_LOOKUP_COINS} one lookup checks; \
             enter its coins as txid:vout instead"
        )
    })
}

/// The answer to a lookup under the split token when no Electrum server is set (design 0037 Decision 5).
const LOOKUP_UNAVAILABLE: &str = "lookup unavailable, enter your coins as txid:vout";

/// The Electrum endpoint the split address lookup uses (design 0033): the split-only setting, else the
/// swap engine's BTC (Blake2b) one, else none (the slow node scan).
fn split_lookup_electrum(settings: &Settings) -> &str {
    match settings.split_electrum.trim() {
        "" => settings.xbtc_electrum.trim(),
        own => own,
    }
}

/// The `(txid, vout)` of each coin in an Electrum `blockchain.scripthash.listunspent` reply (design
/// 0033); malformed entries are skipped.
fn parse_listunspent(reply: &Value) -> Vec<(String, u32)> {
    reply
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|u| {
            let txid = u["tx_hash"].as_str()?;
            let vout = u32::try_from(u["tx_pos"].as_u64()?).ok()?;
            (txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| (txid.to_ascii_lowercase(), vout))
        })
        .collect()
}

/// Design 0033: an address's coins through the BTC (Blake2b) Electrum server at `endpoint`
/// (`host:port` or `ssl://host:port`, through `tor` for an onion, an ssl:// LAN server verified
/// against `ca`, the node's Root CA), each checked again on the node: it must be unspent there
/// (`gettxout`, mempool included) and pay exactly this address's script, so a stale or lying server
/// can hide a coin but never add one. Value from the node; classified as `scan_address` does.
fn scan_address_electrum(
    endpoint: &str,
    tor: &str,
    ca: &str,
    xbtc: &crate::rpc::Client,
    fork_height: u32,
    address: &str,
) -> Result<Vec<Value>, (u16, String)> {
    let gateway = |e: String| (502, e);
    let script = address
        .parse::<bitcoin::Address<_>>()
        .map_err(|_| (422, "not a valid address".to_owned()))?
        .assume_checked()
        .script_pubkey();
    let parsed = crate::electrum::parse_endpoint(endpoint)
        .map_err(|e| gateway(format!("BTC (Blake2b) Electrum setting: {e}")))?;
    // On the LAN an ssl:// server is verified against the BTC (Blake2b) node's Root CA.
    let client = crate::electrum::ElectrumClient::open(&parsed, tor, Some(ca))
        .map_err(|e| gateway(format!("BTC (Blake2b) Electrum server: {e:?}")))?;
    let reply = client
        .call(
            "blockchain.scripthash.listunspent",
            json!([crate::electrum::scripthash(&script)]),
        )
        .map_err(|e| gateway(format!("BTC (Blake2b) Electrum server: {e:?}")))?;
    let listed = parse_listunspent(&reply);
    if let Some(e) = too_many_coins(listed.len()) {
        return Err((422, e));
    }
    let src = crate::split::NodeTxSource::new(xbtc).map_err(|e| gateway(e.to_string()))?;
    let want = script.to_hex_string();
    let mut coins = Vec::new();
    for (txid, vout) in listed {
        let utxo = xbtc
            .call("gettxout", json!([txid, vout, true]))
            .map_err(|e| gateway(format!("Blake2b node: {e:?}")))?;
        if utxo.is_null() || utxo["scriptPubKey"]["hex"].as_str() != Some(want.as_str()) {
            continue;
        }
        let value_sat = utxo["value"]
            .as_f64()
            .map(|b| (b * 1e8).round() as u64)
            .unwrap_or(0);
        let Ok(kind) =
            crate::split::classify(&src, fork_height, &txid, crate::split::DEFAULT_MAX_LOOKUPS)
        else {
            continue;
        };
        coins.push(json!({
            "txid": txid,
            "vout": vout,
            "value_sat": value_sat,
            "kind": match kind { crate::split::CoinKind::ShaCoin => "sha_coin", _ => "blake2b_coin" },
            "needs_split": kind.needs_split(),
        }));
    }
    Ok(coins)
}

/// Seconds since the Unix epoch (for marker-reservation timestamps).
/// #257: a cheap up-front shape check for a per-trade claim/refund destination. The full network
/// check happens at swap start (the node's `script_for`), but a silent-payment address can never be a
/// claim/refund destination (it is not a plain spend-to script), so reject it early with a clear
/// message instead of failing the swap after it has started. `None` = acceptable (or unset).
fn dest_shape_error(d: &Option<String>) -> Option<String> {
    match d {
        Some(a) if !a.trim().is_empty() => {
            // Case-fold, since bech32m is case-insensitive (SP1.../ TSP1... are valid and apply on
            // mainnet), and cover the regtest HRP (sprt1), which the 0.7.0 adversarial pass showed the
            // old lowercase-prefix-only check missed. This is the fast, friendly early message; the
            // engine's `validate_dest` (a real address parse) is the authoritative catch-all for any
            // other obfuscated or malformed form.
            let a = a.trim().to_lowercase();
            if a.starts_with("sp1") || a.starts_with("tsp1") || a.starts_with("sprt1") {
                Some("a claim/refund destination cannot be a silent-payment address".to_owned())
            } else {
                None
            }
        }
        _ => None,
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A random split job id (8 bytes of /dev/urandom, hex).
/// A split job or scan id: 128 random bits, or `None` if the OS random source cannot be read (design
/// 0037 Decision 3). Fails closed: an id that ignored a read error would be all zeros, the same for
/// every job, and a public caller could then act on another caller's job.
fn new_job_id() -> Option<String> {
    strict_random_hex(16).ok()
}

/// Expire split reservations with both windows (design 0037 Decision 4): an hour for an operator job,
/// fifteen minutes for a public one. Every expiry goes through here.
fn expire_split(st: &mut crate::split::SplitState, now: u64) {
    st.expire(
        now,
        crate::split::MARKER_RESERVATION_SECS,
        crate::split::SPLIT_PUBLIC_RESERVATION_SECS,
    );
}

/// What an unknown split job answers, also given for another scope's job, so the two cannot be told
/// apart (design 0037 Decision 3).
/// A public Build when the public share of the pool is in use (design 0037 Decision 4).
const PUBLIC_BUSY: &str = "the split service is busy, try again in a few minutes";

const UNKNOWN_JOB_TO_SUBMIT: &str = "unknown or expired job";
/// Design 0037 Decision 8: the one answer a public caller gets for a failure of the service itself.
const PUBLIC_UNREACHABLE: &str =
    "the split service cannot reach its nodes right now, please try again later";
/// Design 0037 Decision 7: a public job holding coins the daemon would sign.
const PUBLIC_NOT_SUBMITTABLE: &str = "this split cannot be submitted by this service";

/// Design 0037 Decision 7: one answer for every coin a caller may not name, so it does not say why.
fn not_splittable(txid: &str, vout: u32) -> String {
    format!("input {txid}:{vout}: this coin cannot be split by this service")
}

/// Design 0037 Decision 8: what a split-token caller is told. A 4xx is about the caller's own input
/// and passes; a 5xx keeps its text only if that text is public. Any other is replaced, and the
/// original goes to the operator log.
fn public_answer(path: &str, status: u16, body: Value) -> (u16, Value) {
    if status < 500 {
        return (status, body);
    }
    let text = body["error"].as_str().unwrap_or_default();
    if text == PUBLIC_BUSY || text == LOOKUP_UNAVAILABLE {
        return (status, body);
    }
    eprintln!("split {path}: {status} {text}");
    (status, json!({ "error": PUBLIC_UNREACHABLE }))
}

/// Whether this wallet owns or watches a script (design 0037 Decision 7). A script with no address
/// form (a bare public key, say) cannot be asked this way; such a coin is covered by `listunspent` only.
fn wallet_owns_script(
    wallet: &Client,
    script: &bitcoin::ScriptBuf,
    network: bitcoin::Network,
) -> Result<bool, crate::rpc::RpcError> {
    let Ok(address) = bitcoin::Address::from_script(script, network) else {
        return Ok(false);
    };
    let info = wallet.call("getaddressinfo", json!([address.to_string()]))?;
    Ok(info["ismine"].as_bool() == Some(true) || info["iswatchonly"].as_bool() == Some(true))
}
const UNKNOWN_JOB_TO_CANCEL: &str =
    "no open job with this id (it expired, was cancelled or was broadcast)";

/// The bitcoin `Network` a node serves, from `getblockchaininfo` (so addresses are parsed for the right
/// network).
fn net_of(rpc: &Client) -> Result<bitcoin::Network, String> {
    let info = rpc
        .call("getblockchaininfo", json!([]))
        .map_err(|e| format!("getblockchaininfo: {e:?}"))?;
    match info["chain"].as_str() {
        Some("main") => Ok(bitcoin::Network::Bitcoin),
        Some("test") => Ok(bitcoin::Network::Testnet),
        Some("signet") => Ok(bitcoin::Network::Signet),
        Some("regtest") => Ok(bitcoin::Network::Regtest),
        other => Err(format!("unknown network {other:?}")),
    }
}

/// A wallet's unspent outputs as (txid, vout, value_sat).
fn list_unspent(wallet: &Client) -> Vec<(String, u32, u64)> {
    try_list_unspent(wallet).unwrap_or_default()
}

/// The wallet's confirmed unspent coins, or `None` when the node could not be asked (so a caller can
/// tell "no coins" from "no answer").
fn try_list_unspent(wallet: &Client) -> Option<Vec<(String, u32, u64)>> {
    Some(
        try_list_unspent_addressed(wallet)?
            .into_iter()
            .map(|(t, v, sat, _)| (t, v, sat))
            .collect(),
    )
}

/// `try_list_unspent` with each coin's address (empty when the node gives none).
fn try_list_unspent_addressed(wallet: &Client) -> Option<Vec<(String, u32, u64, String)>> {
    try_list_unspent_from(wallet, 1)
}

/// `try_list_unspent_addressed` from `minconf` confirmations (0 includes the mempool).
fn try_list_unspent_from(wallet: &Client, minconf: u32) -> Option<Vec<(String, u32, u64, String)>> {
    let listed = wallet.call("listunspent", json!([minconf])).ok()?;
    Some(
        listed
            .as_array()?
            .iter()
            .filter_map(|u| {
                Some((
                    u["txid"].as_str()?.to_owned(),
                    u["vout"].as_u64()? as u32,
                    (u["amount"].as_f64()? * 1e8).round() as u64,
                    u["address"].as_str().unwrap_or("").to_owned(),
                ))
            })
            .collect(),
    )
}

/// Classify a coin by its funding txid on the Blake2b node (for the marker auto-scan).
fn classify_on(
    xbtc: &Client,
    fork_height: u32,
    txid: &str,
) -> Result<crate::split::CoinKind, crate::split::SplitError> {
    let src = crate::split::NodeTxSource::new(xbtc)?;
    crate::split::classify(&src, fork_height, txid, crate::split::DEFAULT_MAX_LOOKUPS)
}

/// The split's network fee: the node's `estimatesmartfee` for 6 blocks (economical), floored at its
/// `mempoolminfee` and capped (`split::split_fee_rate`), times the vsize of this very transaction
/// (`split::split_vsize`, from its input and output scripts). Returns (fee sats, rate sat/vB).
fn estimate_network_fee(
    wallet: &Client,
    inputs: &[bitcoin::ScriptBuf],
    outputs: &[bitcoin::ScriptBuf],
) -> (u64, f64) {
    let btc_kvb_to_sat_vb = |v: f64| v * 1e8 / 1000.0;
    let estimate = wallet
        .call("estimatesmartfee", json!([6]))
        .ok()
        .and_then(|v| v["feerate"].as_f64())
        .map(btc_kvb_to_sat_vb);
    let mempool_min = wallet
        .call("getmempoolinfo", json!([]))
        .ok()
        .and_then(|v| v["mempoolminfee"].as_f64())
        .map(btc_kvb_to_sat_vb);
    let rate = crate::split::split_fee_rate(estimate, mempool_min);
    let vsize = crate::split::split_vsize(inputs, outputs);
    (crate::split::split_network_fee(rate, vsize), rate)
}

/// The smallest coin the split service can separate, before a marker is chosen: the network fee is
/// estimated with a native segwit marker and the two outputs, and counted as if the user paid all of it
/// (the marker usually pays it), so this never admits a coin the build would refuse; `build_split_psbt`
/// makes the final check.
fn split_min_coin_sat(
    node: &Client,
    user_inputs: &[bitcoin::ScriptBuf],
    fee_spk: &bitcoin::ScriptBuf,
    dest_spks: &[bitcoin::ScriptBuf],
) -> u64 {
    let (net_fee, _) = split_fee_with_a_segwit_marker(node, user_inputs, fee_spk, dest_spks);
    crate::split::min_split_value_sat(fee_spk, &dest_spks[0], net_fee)
}

/// The network fee of a split with these user inputs, a native segwit marker, these destinations and
/// the fee output: the estimate before a marker is chosen. Returns (fee sats, rate sat/vB).
fn split_fee_with_a_segwit_marker(
    node: &Client,
    user_inputs: &[bitcoin::ScriptBuf],
    fee_spk: &bitcoin::ScriptBuf,
    dest_spks: &[bitcoin::ScriptBuf],
) -> (u64, f64) {
    use bitcoin::hashes::Hash as _;
    let mut inputs = user_inputs.to_vec();
    inputs.push(bitcoin::ScriptBuf::new_p2wpkh(
        &bitcoin::WPubkeyHash::all_zeros(),
    ));
    let mut outputs = dest_spks.to_vec();
    outputs.push(fee_spk.clone());
    estimate_network_fee(node, &inputs, &outputs)
}

/// How often the chain watcher reads both nodes, in seconds.
const CHAIN_WATCH_SECS: u64 = 30;

/// Blocks the recent block interval is averaged over: one confirmation run of a split.
const CHAIN_INTERVAL_BLOCKS: u64 = 12;

/// One chain's state for the web UI, as the watcher last read it.
#[derive(Debug, Clone, Copy)]
struct ChainSnapshot {
    height: u64,
    /// Unix time of the tip block (its header time).
    tip_time: i64,
    /// Average seconds between the last [`CHAIN_INTERVAL_BLOCKS`] blocks, from their header times;
    /// `None` on a chain too short to measure.
    interval_secs: Option<u64>,
    /// Transactions waiting in the node's mempool.
    mempool_txs: u64,
}

/// Read a chain's tip, recent block interval and mempool size: four light RPCs. `None` if any fails.
fn chain_snapshot(rpc: &Client) -> Option<ChainSnapshot> {
    let header_time = |hash: &Value| -> Option<i64> {
        rpc.call("getblockheader", json!([hash.as_str()?])).ok()?["time"].as_i64()
    };
    let info = rpc.call("getblockchaininfo", json!([])).ok()?;
    let height = info["blocks"].as_u64()?;
    let tip_time = header_time(&info["bestblockhash"])?;
    let interval_secs = (height >= CHAIN_INTERVAL_BLOCKS)
        .then(|| {
            let back = rpc
                .call("getblockhash", json!([height - CHAIN_INTERVAL_BLOCKS]))
                .ok()?;
            let back_time = header_time(&back)?;
            u64::try_from(tip_time - back_time)
                .ok()
                .map(|d| d / CHAIN_INTERVAL_BLOCKS)
        })
        .flatten();
    let mempool_txs = rpc.call("getmempoolinfo", json!([])).ok()?["size"].as_u64()?;
    Some(ChainSnapshot {
        height,
        tip_time,
        interval_secs,
        mempool_txs,
    })
}

/// The hex of a base64 PSBT's unsigned transaction (what `/split/submit` matches byte-for-byte).
fn psbt_unsigned_hex(psbt_b64: &str) -> Option<String> {
    use std::str::FromStr;
    bitcoin::Psbt::from_str(psbt_b64)
        .ok()
        .map(|p| bitcoin::consensus::encode::serialize_hex(&p.unsigned_tx))
}

/// True if `bind`'s host is a loopback address (reachable only from the same machine). `0.0.0.0` and
/// `::` bind all interfaces and are reachable off-host, so they are not loopback.
fn bind_is_loopback(bind: &str) -> bool {
    let host = bind.rsplit_once(':').map(|(h, _)| h).unwrap_or(bind);
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

/// Fail closed: an off-loopback bind with no web password would serve the API token (in GET /) to the
/// network. Returns an error so `serve` refuses to start rather than exposing a fund-touching API.
fn serve_guard(bind: &str, has_basic_auth: bool) -> std::io::Result<()> {
    if !bind_is_loopback(bind) && !has_basic_auth {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to serve off-loopback with no web password set \
             (SWAP_USERNAME/SWAP_PASSWORD): GET / carries the API token and would be reachable by \
             anyone on the network",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        bind_is_loopback, dest_shape_error, engine_call_on, parse_listunspent, public_answer,
        resolve_tor_socks, serve_guard, split_lookup_electrum, too_many_coins, Dispatch, EngineCmd,
        Settings, ENGINE_CALL_TIMEOUT, LOOKUP_UNAVAILABLE, MAX_LOOKUP_COINS, PUBLIC_BUSY,
        PUBLIC_UNREACHABLE,
    };

    /// Design 0037 Decision 8: an Electrum or node failure naming its server reaches a public caller only
    /// as the generic answer; the public 5xx texts and every 4xx pass.
    #[test]
    fn a_public_answer_never_carries_an_internal_error() {
        let leak = json!({"error": "BTC (Blake2b) Electrum server: Io(ConnectionRefused) ssl://electrum.example:50002"});
        let (code, body) = public_answer("/split/scan", 502, leak);
        assert_eq!(code, 502);
        assert_eq!(body, json!({ "error": PUBLIC_UNREACHABLE }));
        for text in [PUBLIC_BUSY, LOOKUP_UNAVAILABLE] {
            let kept = json!({ "error": text });
            assert_eq!(
                public_answer("/split/build", 503, kept.clone()),
                (503, kept)
            );
        }
        let mine = json!({"error": "input 11:0: this coin cannot be split by this service"});
        assert_eq!(
            public_answer("/split/build", 422, mine.clone()),
            (422, mine)
        );
    }
    use serde_json::json;
    use std::sync::mpsc::{self, Sender};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    /// Design 0037 Decision 3: a scan the operator started does not exist for the split token, for
    /// both poll and cancel, while the operator still sees it. Checked on finished scans, so no node
    /// is involved; the visibility check runs before any node call either way.
    #[test]
    fn the_split_token_sees_only_its_own_scans() {
        use super::{Daemon, ScanJob, Scope};
        let dir = std::env::temp_dir().join(format!("sovswap-scanscope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let d = Daemon::open_with(&dir, Some(&dir.join("split_token"))).unwrap();
        for (id, scope) in [("opscan", Scope::Operator), ("pubscan", Scope::Split)] {
            d.scans.lock().unwrap().insert(
                id.to_owned(),
                ScanJob {
                    scope,
                    address: "a".into(),
                    started_at: Instant::now(),
                    done: Some(Ok(vec![])),
                },
            );
        }
        let unknown = d.get_scan(Scope::Split, "nosuch");
        assert_eq!(unknown.0, 404);
        assert_eq!(d.get_scan(Scope::Split, "opscan"), unknown);
        assert_eq!(d.get_scan(Scope::Split, "pubscan").0, 200);
        assert_eq!(d.get_scan(Scope::Operator, "opscan").0, 200);
        assert_eq!(d.get_scan(Scope::Operator, "pubscan").0, 200);
        assert_eq!(
            d.cancel_scan(Scope::Split, "opscan"),
            d.cancel_scan(Scope::Split, "nosuch")
        );
        drop(d);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_split_only_electrum_setting_wins_and_falls_back() {
        let mut s = Settings::default();
        assert_eq!(split_lookup_electrum(&s), "");
        s.xbtc_electrum = " swap.example:50001 ".into();
        assert_eq!(split_lookup_electrum(&s), "swap.example:50001");
        s.split_electrum = "split.example:50001".into();
        assert_eq!(split_lookup_electrum(&s), "split.example:50001");
        s.xbtc_electrum.clear();
        assert_eq!(split_lookup_electrum(&s), "split.example:50001");
    }

    #[test]
    fn an_electrum_listunspent_reply_gives_its_coins() {
        let t = "ab".repeat(32);
        let reply = json!([
            {"tx_hash": t, "tx_pos": 1, "value": 5000, "height": 120},
            {"tx_hash": t.to_uppercase(), "tx_pos": 0, "value": 7, "height": 0},
            {"tx_hash": "nothex", "tx_pos": 0},
            {"tx_hash": t, "tx_pos": -1},
            {"tx_pos": 2}
        ]);
        assert_eq!(
            parse_listunspent(&reply),
            vec![(t.clone(), 1), (t.clone(), 0)],
            "coins in the mempool count; malformed entries are skipped"
        );
        assert!(parse_listunspent(&json!(null)).is_empty());
    }

    #[test]
    fn a_lookup_refuses_an_address_with_too_many_coins() {
        assert_eq!(too_many_coins(MAX_LOOKUP_COINS), None);
        let e = too_many_coins(MAX_LOOKUP_COINS + 1).unwrap();
        assert!(e.contains("101 coins") && e.contains("txid:vout"), "{e}");
    }

    #[test]
    fn dest_shape_error_catches_silent_payment_forms_case_and_hrp_insensitively() {
        // #257 hardening (0.7.0 adversarial finding): the early guard must reject silent-payment
        // destinations regardless of case or HRP, not just a bare lowercase `sp1`/`tsp1` prefix.
        for sp in [
            "sp1qqexample",
            "SP1QQEXAMPLE",
            "tsp1qqexample",
            "TSP1QQEXAMPLE",
            "sprt1qqexample",
            "  sp1qqexample  ",
        ] {
            assert!(
                dest_shape_error(&Some(sp.to_owned())).is_some(),
                "a silent-payment destination must be rejected early: {sp:?}"
            );
        }
        // A normal bech32 address and an unset/blank destination are accepted (the authoritative
        // address parse happens in the engine's validate_dest).
        assert!(dest_shape_error(&Some("bc1qexampleaddress".to_owned())).is_none());
        assert!(dest_shape_error(&None).is_none());
        assert!(dest_shape_error(&Some("   ".to_owned())).is_none());
    }

    #[test]
    fn engine_call_does_not_hold_the_lock_across_the_reply_wait() {
        // Regression: engine_call_on must clone the command sender and release the engine lock
        // before it blocks waiting for the reply. If it held the guard across the wait (the old
        // behaviour), a slow engine reply would freeze every lock-only check (engine_running, the
        // publish pre-check) and serialize unrelated API calls. We prove the lock is free while a
        // call is parked in recv_timeout.
        let (eng_tx, eng_rx) = mpsc::channel::<Dispatch>();
        let engine: Arc<Mutex<Option<Sender<Dispatch>>>> = Arc::new(Mutex::new(Some(eng_tx)));

        let eng = Arc::clone(&engine);
        let (sent_tx, sent_rx) = mpsc::channel();
        let caller = std::thread::spawn(move || {
            // Any variant carrying a reply Sender; Offers replies with a plain Vec.
            let r = engine_call_on(&eng, |reply| {
                sent_tx.send(()).unwrap(); // signal: command built, about to send then wait
                EngineCmd::Offers(reply)
            });
            r.unwrap()
        });

        // The caller has handed us its command and is now parked in recv_timeout.
        sent_rx.recv().unwrap();
        let d = eng_rx.recv().unwrap();

        // The command's deadline must be strictly before the caller's wait would expire, so a dropped
        // (gated) command disconnects the reply channel before the caller times out (#176).
        assert!(
            d.deadline < Instant::now() + ENGINE_CALL_TIMEOUT,
            "command deadline must be earlier than the caller's wait"
        );

        // The mutex must be free while the caller waits. Under the old code the caller still holds
        // the guard here and this try_lock returns WouldBlock, failing the test.
        assert!(
            engine.try_lock().is_ok(),
            "engine lock held across the reply wait"
        );

        // Reply so the caller returns promptly, then join.
        match d.cmd {
            EngineCmd::Offers(reply) => reply.send(Vec::new()).unwrap(),
            _ => panic!("expected Offers"),
        }
        let got = caller.join().unwrap();
        assert!(got.is_empty());
    }

    #[test]
    fn a_dropped_stale_command_returns_not_applied_at_once() {
        // When the engine gates a stale Publish/Take, it drops the Dispatch without replying, which
        // disconnects the reply channel. engine_call_on must surface that as the "not applied" case
        // promptly (not wait out the full timeout, not report an ambiguous "outcome unknown").
        let (eng_tx, eng_rx) = mpsc::channel::<Dispatch>();
        let engine: Arc<Mutex<Option<Sender<Dispatch>>>> = Arc::new(Mutex::new(Some(eng_tx)));
        let started = Instant::now();
        let caller = std::thread::spawn(move || engine_call_on(&engine, EngineCmd::Offers));
        // Receive and immediately drop the Dispatch (simulating the gate dropping a stale command).
        drop(eng_rx.recv().unwrap());
        let res = caller.join().unwrap();
        assert_eq!(res, Err("not applied; safe to retry".to_owned()));
        assert!(
            started.elapsed() < ENGINE_CALL_TIMEOUT,
            "a disconnected reply must return before the full timeout"
        );
    }

    #[test]
    fn loopback_binds_are_recognised() {
        for b in ["127.0.0.1:8787", "localhost:8787", "::1:8787", "[::1]:8787"] {
            assert!(bind_is_loopback(b), "{b} should be loopback");
        }
        for b in ["0.0.0.0:8787", "203.0.113.1:8787", "::0:8787"] {
            assert!(!bind_is_loopback(b), "{b} should not be loopback");
        }
    }

    #[test]
    fn serve_guard_refuses_off_loopback_without_password() {
        // The dangerous combination: reachable off-host, no web password. Must refuse.
        assert!(serve_guard("0.0.0.0:8787", false).is_err());
        assert!(serve_guard("203.0.113.1:8787", false).is_err());
    }

    #[test]
    fn serve_guard_allows_the_safe_combinations() {
        // Off-loopback is fine with a password (the StartOS case).
        assert!(serve_guard("0.0.0.0:8787", true).is_ok());
        // Loopback is fine either way (reachable only locally).
        assert!(serve_guard("127.0.0.1:8787", false).is_ok());
        assert!(serve_guard("127.0.0.1:8787", true).is_ok());
    }

    #[test]
    fn tor_socks_env_overrides_the_setting() {
        // The injected env address wins, so the reference dials the same proxy as the engine.
        assert_eq!(
            resolve_tor_socks(Some("127.0.0.1:9150".to_owned()), "127.0.0.1:9050"),
            "127.0.0.1:9150"
        );
        // Absent or blank env falls back to the setting (the manual fallback).
        assert_eq!(resolve_tor_socks(None, "127.0.0.1:9050"), "127.0.0.1:9050");
        assert_eq!(
            resolve_tor_socks(Some("   ".to_owned()), "127.0.0.1:9050"),
            "127.0.0.1:9050"
        );
    }

    #[test]
    fn funding_status_reports_mode_and_output_only_without_leaking_the_descriptor() {
        use crate::daemon::types::{FundingConfig, FundingMode};
        use serde_json::json;
        let hot = super::funding_status(
            &FundingConfig {
                mode: FundingMode::Hot,
                ..Default::default()
            },
            Some(&json!(123_456)),
        );
        assert_eq!(hot["mode"], "hot");
        assert_eq!(hot["output_only"], false);
        assert_eq!(
            hot["balance_sat"], 123_456,
            "the funding balance is surfaced (#295)"
        );
        // Interactive with no descriptor is output-only (the #292 preflight warning fires on this); a
        // missing balance (output-only has no funding wallet) serializes as null.
        let oo = super::funding_status(
            &FundingConfig {
                mode: FundingMode::Interactive,
                ..Default::default()
            },
            None,
        );
        assert_eq!(oo["mode"], "interactive");
        assert_eq!(oo["output_only"], true);
        assert!(
            oo["balance_sat"].is_null(),
            "no funding wallet -> null balance"
        );
        // Interactive WITH descriptors is descriptor-backed, and the descriptor is never serialized.
        let backed = super::funding_status(
            &FundingConfig {
                mode: FundingMode::Interactive,
                descriptor_receive: "wpkh(tpub.../0/*)".to_owned(),
                descriptor_change: "wpkh(tpub.../1/*)".to_owned(),
                ..Default::default()
            },
            Some(&json!(0)),
        );
        assert_eq!(backed["output_only"], false);
        assert_eq!(
            backed["balance_sat"], 0,
            "a configured-but-unfunded wallet shows 0"
        );
        assert!(
            !backed.to_string().contains("tpub"),
            "funding_status must never leak the account descriptor"
        );
    }
}
