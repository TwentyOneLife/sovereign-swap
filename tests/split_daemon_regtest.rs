//! P5 end-to-end: drive the whole lent-marker split through the daemon's HTTP API against a forked
//! pair. POST /split/build -> the user signs their input -> POST /split/submit -> the daemon co-signs
//! the marker and broadcasts. The move is accepted on Blake2b and rejected on SHA256 for MISSING INPUTS
//! (the marker is absent there), so it is non-replayable. This certifies the fund-touching handler path
//! (marker auto-scan, co-sign on the original base64, broadcast, change-taint) that the unit tests and
//! the pure-logic regtest cannot reach. Needs BTC_BITCOIND + XBTC_BITCOIND; skips otherwise.

mod common;
mod tls_fixtures;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use common::ForkedPair;
use sovereign_swap::daemon::{pow, Daemon};
use sovereign_swap::relay_server::{RelayConfig, RelayServer};

static NEXT: AtomicU32 = AtomicU32::new(0);

/// One request; on a 428 (design 0037 Decision 6) it stamps with the difficulty and clock the daemon
/// gave and retries once, as the front does. Only split-token calls that cost work ever get a 428.
fn request(addr: &str, method: &str, path: &str, token: &str, body: &str) -> (u16, String) {
    let (code, answer) = request_with(addr, method, path, token, "", body);
    if code != 428 {
        return (code, answer);
    }
    let v: Value = serde_json::from_str(&answer).unwrap();
    let (bits, now) = (v["pow_bits"].as_u64().unwrap(), v["now"].as_u64().unwrap());
    let stamp = pow::mine(method, path, body.as_bytes(), now, bits as u32);
    request_with(
        addr,
        method,
        path,
        token,
        &format!("X-Split-Pow: {stamp}\r\n"),
        body,
    )
}

fn request_with(
    addr: &str,
    method: &str,
    path: &str,
    token: &str,
    extra: &str,
    body: &str,
) -> (u16, String) {
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n{extra}\
         Content-Length: {len}\r\nConnection: close\r\n\r\n{body}",
        len = body.len(),
    );
    sock.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(45);
    while Instant::now() < deadline {
        match sock.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (
        status,
        text.split("\r\n\r\n").nth(1).unwrap_or("").to_owned(),
    )
}

#[test]
fn split_build_sign_submit_through_the_daemon() {
    const FORK: u32 = 110;
    let Some(pair) = ForkedPair::start(FORK) else {
        return;
    };
    let btc = &pair.btc;
    let xbtc = &pair.xbtc;

    // The engine needs a relay; the split path needs the fee address + fork-height settings. The fee
    // address is a plain regtest address we control (not silent-payment, which /split/build refuses).
    let relay = RelayServer::new(RelayConfig::default())
        .spawn("127.0.0.1:0")
        .unwrap();
    let fee_addr = xbtc.new_bech32_address();
    let dir = std::env::temp_dir().join(format!(
        "sovswap-split-dae-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let settings = format!(
        r#"{{"btc_node":"http://127.0.0.1:{bp}","xbtc_node":"http://127.0.0.1:{xp}","relays":["{relay}"],
            "signer":"hot","btc_conf":1,"xbtc_conf":1,"margin_blocks":2,
            "btc_rpc_user":"u","btc_rpc_pass":"p","xbtc_rpc_user":"u","xbtc_rpc_pass":"p",
            "fee_enabled":true,"fee_xbtc_address":"{fee_addr}","split_fork_height":{FORK}}}"#,
        bp = btc.rpc_port,
        xp = xbtc.rpc_port,
    );
    std::fs::write(dir.join("settings.json"), settings).unwrap();
    let (addr, token) = Daemon::open(&dir).unwrap().spawn().unwrap();
    let (_, status) = request(&addr, "GET", "/status", &token, "");
    assert!(
        status.contains("\"engine\":true"),
        "engine did not start: {status}"
    );

    // Fund the daemon's swap funding wallet (reused for markers) with a Blake2b-Coin: a coinbase mined
    // to it is post-fork, so Blake2b-only; mature it. The /split/build auto-scan then finds it.
    let swap_wallet_name = xbtc
        .call("listwallets", json!([]))
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w.as_str())
        .find(|w| w.starts_with("swap-") && !w.ends_with("-watch"))
        .expect("daemon created a swap wallet")
        .to_owned();
    let marker_addr = xbtc
        .rpc
        .wallet(&swap_wallet_name)
        .call("getnewaddress", json!(["", "bech32"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();
    xbtc.call("generatetoaddress", json!([1, marker_addr.clone()]));
    let coinbase = xbtc.coinbase_txid(xbtc.height());
    // Mature the coinbase. Design 0035: the pool takes only marker-sized coins, so split a 300-sat
    // marker off it (the rest returns to the swap wallet as change, too big to be a marker).
    xbtc.mine(101);
    let swap = xbtc.rpc.wallet(&swap_wallet_name);
    xbtc.split_off_marker(&swap, &coinbase, &marker_addr, 300);

    // #312: the funding-view replay pre-check over the daemon's own (hot) Blake2b funding wallet. Its
    // UTXOs (the marker and the change) descend only from the post-fork Blake2b coinbase above, which
    // does NOT exist on the BTC node, so they are safe and nothing is flagged. This also proves the handler checks the xbtc wallet against the
    // OTHER chain (btc): were it checked against xbtc itself, that coin would read as unspent/replayable.
    let (code, body) = request(
        &addr,
        "POST",
        "/funding/survey",
        &token,
        r#"{"chain":"xbtc"}"#,
    );
    assert_eq!(code, 200, "funding survey failed: {body}");
    let fv: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        fv["unverified"],
        json!(false),
        "both nodes reachable: {body}"
    );
    assert_eq!(
        fv["output_only"],
        json!(false),
        "hot funding has a wallet: {body}"
    );
    assert!(
        fv["replayable"].as_array().unwrap().is_empty(),
        "a post-fork Blake2b coin is not cross-chain replayable: {body}"
    );
    assert!(
        fv["safe_sat"].as_u64().unwrap() > 0,
        "the matured marker coinbase is safe funds: {body}"
    );

    let sha = pair.knots_sha_coin_txid(); // the user's pre-fork SHA-Coin (fixture 'w' wallet)
    let dest = xbtc.new_bech32_address();

    // 0) /split/scan resolves the coin's ADDRESS to its coins, each classified. The coin's address holds
    // only pre-fork coinbases here, so every coin should come back needs_split=true.
    let coin_addr = xbtc.call("getrawtransaction", json!([sha, true]))["vout"][0]["scriptPubKey"]
        ["address"]
        .as_str()
        .unwrap()
        .to_owned();
    let (code, body) = request(
        &addr,
        "POST",
        "/split/scan",
        &token,
        &format!(r#"{{"address":"{coin_addr}"}}"#),
    );
    assert_eq!(code, 202, "scan start failed: {body}");
    let started: Value = serde_json::from_str(&body).unwrap();
    let scan_id = started["scan_id"].as_str().unwrap().to_owned();
    // The scan runs async on a background thread (#206); poll GET /split/scan/{id} until it is done.
    let scanned = {
        let mut out = None;
        for _ in 0..120 {
            std::thread::sleep(Duration::from_millis(500));
            let (code, body) = request(&addr, "GET", &format!("/split/scan/{scan_id}"), &token, "");
            assert_eq!(code, 200, "scan poll failed: {body}");
            let v: Value = serde_json::from_str(&body).unwrap();
            match v["status"].as_str() {
                Some("done") => {
                    out = Some(v);
                    break;
                }
                Some("error") => panic!("scan errored: {}", v["error"]),
                _ => {}
            }
        }
        out.expect("scan did not finish within the poll window")
    };
    let scoins = scanned["coins"].as_array().unwrap();
    assert!(!scoins.is_empty(), "scan found the address's coins");
    assert!(
        scoins.iter().all(|c| c["needs_split"] == json!(true)),
        "pre-fork coins at this address need protecting"
    );
    assert!(
        scoins.iter().any(|c| c["txid"] == json!(sha)),
        "the known coin is in the scan"
    );

    // 0b) /split/classify checks the coin itself and returns its value.
    let (code, body) = classify(&addr, &token, &format!(r#"{{"txid":"{sha}","vout":0}}"#));
    assert_eq!(code, 200, "classify failed: {body}");
    let c: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(c["needs_split"], json!(true), "{body}");
    assert!(c["value_sat"].as_u64().unwrap() > 0, "{body}");
    // It also says the smallest coin the service can separate (dust, 2026-12-04): a block reward clears
    // it, and the minimum is at least where the 0.5% fee output reaches the 294-sat segwit dust limit.
    assert!(c["min_value_sat"].as_u64().unwrap() >= 58_601, "{body}");
    assert_eq!(c["too_small"], json!(false), "{body}");

    // 0b2) The Split tab's field check: a valid address passes, a typo or the service's own fee address
    // as the destination is refused with a reason.
    let check = |address: &str, role: &str| -> Value {
        let (code, body) = request(
            &addr,
            "POST",
            "/split/check-address",
            &token,
            &format!(r#"{{"address":"{address}","role":"{role}"}}"#),
        );
        assert_eq!(code, 200, "check-address failed: {body}");
        serde_json::from_str(&body).unwrap()
    };
    assert_eq!(check(&dest, "dest")["valid"], json!(true));
    let last = if dest.ends_with('q') { 'p' } else { 'q' };
    let typo = format!("{}{last}", &dest[..dest.len() - 1]);
    let r = check(&typo, "dest");
    assert_eq!(r["valid"], json!(false), "{r}");
    let r = check(&fee_addr, "dest");
    assert_eq!(r["valid"], json!(false), "{r}");
    assert!(r["reason"].as_str().unwrap().contains("fee address"), "{r}");
    assert_eq!(check(&fee_addr, "source")["valid"], json!(true));
    // The marker scan returns the pool's counts.
    let (code, body) = request(&addr, "POST", "/split/markers", &token, "");
    assert_eq!(code, 200, "markers failed: {body}");
    let m: Value = serde_json::from_str(&body).unwrap();
    assert!(m["available"].as_u64().unwrap() >= 1, "{m}");

    // 0b3) /status carries both chains from the daemon's chain watcher (first read at startup).
    let (code, body) = request(&addr, "GET", "/status", &token, "");
    assert_eq!(code, 200, "status failed: {body}");
    let chains = serde_json::from_str::<Value>(&body).unwrap()["chains"].clone();
    for chain in ["btc", "xbtc"] {
        assert!(chains[chain]["height"].as_u64().unwrap() > 0, "{chains}");
        assert!(chains[chain]["mempool_txs"].is_u64(), "{chains}");
    }

    // 0c) An unsent build does not hold its marker for the full hour (2026-12-04 end-user test): a new
    // build from the same session replaces it, and Cancel frees it at once. /status shows the counts.
    let markers = |addr: &str, token: &str| -> Value {
        let (code, body) = request(addr, "GET", "/status", token, "");
        assert_eq!(code, 200, "status failed: {body}");
        serde_json::from_str::<Value>(&body).unwrap()["markers"].clone()
    };
    let build_body = format!(r#"{{"sha_coins":[{{"txid":"{sha}","vout":0}}],"dest":"{dest}"}}"#);
    let (code, body) = request(&addr, "POST", "/split/build", &token, &build_body);
    assert_eq!(code, 200, "build failed: {body}");
    let first: Value = serde_json::from_str(&body).unwrap();
    let first_id = first["job_id"].as_str().unwrap().to_owned();
    let m = markers(&addr, &token);
    assert_eq!(m["reserved"], json!(1), "{m}");
    let lendable = m["available"].as_u64().unwrap() + 1;
    let replacing = format!(
        r#"{{"sha_coins":[{{"txid":"{sha}","vout":0}}],"dest":"{dest}","replaces":"{first_id}"}}"#
    );
    let (code, body) = request(&addr, "POST", "/split/build", &token, &replacing);
    assert_eq!(code, 200, "replacing build failed: {body}");
    let second: Value = serde_json::from_str(&body).unwrap();
    let second_id = second["job_id"].as_str().unwrap().to_owned();
    let m = markers(&addr, &token);
    assert_eq!(
        m["reserved"],
        json!(1),
        "the replaced job's marker is free again: {m}"
    );
    let cancel = |id: &str| {
        request(
            &addr,
            "POST",
            "/split/cancel",
            &token,
            &format!(r#"{{"job_id":"{id}"}}"#),
        )
    };
    assert_eq!(cancel(&first_id).0, 404, "the replaced job is gone");
    let (code, body) = cancel(&second_id);
    assert_eq!(code, 200, "cancel failed: {body}");
    let m = markers(&addr, &token);
    assert_eq!(m["reserved"], json!(0), "{m}");
    assert_eq!(m["available"].as_u64().unwrap(), lendable, "{m}");
    assert_eq!(
        cancel(&second_id).0,
        404,
        "a cancelled job cannot be cancelled again"
    );

    // 1) build the unsigned split
    let (code, body) = request(
        &addr,
        "POST",
        "/split/build",
        &token,
        &format!(r#"{{"sha_coins":[{{"txid":"{sha}","vout":0}}],"dest":"{dest}"}}"#),
    );
    assert_eq!(code, 200, "build failed: {body}");
    let built: Value = serde_json::from_str(&body).unwrap();
    let job_id = built["job_id"].as_str().unwrap();
    let psbt = built["psbt"].as_str().unwrap();

    // 2) the user signs their SHA-Coin input ('w' owns it; it does not own the marker). Core finalizes
    // the input it can satisfy, so this input arrives finalized; /split/submit accepts that.
    let signed = xbtc
        .wallet()
        .call("walletprocesspsbt", json!([psbt]))
        .unwrap();
    let signed_psbt = signed["psbt"].as_str().unwrap();

    // 3) submit: the daemon validates, co-signs the marker, finalizes and broadcasts
    let (code, body) = request(
        &addr,
        "POST",
        "/split/submit",
        &token,
        &format!(r#"{{"job_id":"{job_id}","psbt":"{signed_psbt}"}}"#),
    );
    assert_eq!(code, 200, "submit failed: {body}");
    let out: Value = serde_json::from_str(&body).unwrap();
    let txid = out["txid"].as_str().unwrap();
    // Design 0035: the marker is consumed, nothing is tainted (there is no marker change).
    let m = markers(&addr, &token);
    assert_eq!(m["tainted"], json!(0), "{m}");
    assert_eq!(m["reserved"], json!(0), "{m}");
    assert_eq!(m["available"].as_u64().unwrap() + 1, lendable, "{m}");
    // Two outputs: the separated value and the service fee. The marker pays the network fee first;
    // the user pays only the rest, as Build reported.
    let split = xbtc.call("getrawtransaction", json!([txid, true]));
    assert_eq!(split["vout"].as_array().unwrap().len(), 2, "{split}");
    let built_marker_fee = built["marker_fee_sat"].as_u64().unwrap();
    assert_eq!(built_marker_fee, 300, "{built}");
    let user_fee = built["network_fee_sat"].as_u64().unwrap();
    let sha_value = (xbtc.call("getrawtransaction", json!([sha, true]))["vout"][0]["value"]
        .as_f64()
        .unwrap()
        * 1e8)
        .round() as u64;
    let out_sum: u64 = split["vout"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| (o["value"].as_f64().unwrap() * 1e8).round() as u64)
        .sum();
    // The transaction's fee is the whole marker plus the user's share; nothing else leaves the outputs.
    assert_eq!(
        sha_value + built_marker_fee - out_sum,
        built_marker_fee + user_fee,
        "the network fee is the marker plus the user's share: {built}"
    );

    // The move is live on Blake2b; on SHA256 it is rejected for missing inputs (the marker is absent).
    let hex = xbtc.call("getrawtransaction", json!([txid]));
    let hex = hex.as_str().expect("split tx is on the Blake2b node");
    let reject = btc.call("testmempoolaccept", json!([[hex]]));
    assert_eq!(reject[0]["allowed"], json!(false), "SHA256 must reject it");
    let reason = reject[0]["reject-reason"].as_str().unwrap_or("");
    assert!(
        reason.contains("missing") || reason.contains("inputs-missingorspent"),
        "SHA256 reject reason should be missing inputs, got: {reason}"
    );

    // Regression (2026-12-04 end-user test): Check and Build judged the coin's transaction, not the
    // coin. A coin already separated, or a txid with the wrong or a missing vout, was reported as
    // "needs protecting", and the job failed only at submit after a marker had been held for an hour.
    let (code, body) = classify(&addr, &token, &format!(r#"{{"txid":"{sha}","vout":0}}"#));
    assert_eq!(
        code, 422,
        "an already separated coin must be refused: {body}"
    );
    assert!(body.contains("already spent"), "{body}");
    let (code, body) = classify(&addr, &token, &format!(r#"{{"txid":"{sha}","vout":9}}"#));
    assert_eq!(
        code, 422,
        "an output that does not exist must be refused: {body}"
    );
    assert!(body.contains("has no output 9"), "{body}");
    let (code, body) = classify(&addr, &token, &format!(r#"{{"txid":"{sha}"}}"#));
    assert_eq!(code, 422, "a txid without its vout must be refused: {body}");
    assert!(body.contains("vout required"), "{body}");
    let (code, body) = request(
        &addr,
        "POST",
        "/split/build",
        &token,
        &format!(r#"{{"sha_coins":[{{"txid":"{sha}","vout":0}}],"dest":"{dest}"}}"#),
    );
    assert_eq!(
        code, 422,
        "build must refuse an already separated coin: {body}"
    );
    assert!(body.contains("already spent"), "{body}");

    // Regression (2026-12-06, release test on the live node): a marker spent outside a split (the
    // operator swept the funding wallet) stayed in the saved pool, so /split/markers and /status kept
    // counting it. A marker scan now drops every pool marker the wallet no longer lists.
    let fresh = swap
        .call("getnewaddress", json!(["", "bech32"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();
    xbtc.call("generatetoaddress", json!([1, fresh.clone()]));
    let fresh_coinbase = xbtc.coinbase_txid(xbtc.height());
    xbtc.mine(101);
    xbtc.split_off_marker(&swap, &fresh_coinbase, &fresh, 300);
    let (code, body) = request(&addr, "POST", "/split/markers", &token, "");
    assert_eq!(code, 200, "markers failed: {body}");
    let before: Value = serde_json::from_str(&body).unwrap();
    assert!(before["available"].as_u64().unwrap() >= 1, "{before}");
    xbtc.call("createwallet", json!(["sweep-target"]));
    let outside = xbtc
        .rpc
        .wallet("sweep-target")
        .call("getnewaddress", json!(["", "bech32"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();
    swap.call("sendall", json!([[outside.clone()]]))
        .expect("sweep the funding wallet");
    xbtc.call("generatetoaddress", json!([1, outside]));
    let (code, body) = request(&addr, "POST", "/split/markers", &token, "");
    assert_eq!(code, 200, "markers failed: {body}");
    let after: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        after["available"],
        json!(0),
        "swept markers must leave the pool: before {before}, after {after}"
    );
}

fn classify(addr: &str, token: &str, body: &str) -> (u16, String) {
    request(addr, "POST", "/split/classify", token, body)
}

/// #314: a pre-fork SHA-Coin held in the DAEMON's own hot funding wallet (not the user's) is split with
/// the daemon signing the coin itself. The user cannot sign it (the key is on the engine host), so the
/// build reports `daemon_signed`, the unsigned PSBT is submitted straight through, and the daemon
/// `walletprocesspsbt` signs both the coin and the marker. The daemon also picks the destination itself
/// (a funding-wallet address), so there is no path to move a hot coin to an arbitrary address.
#[test]
fn split_signs_a_coin_held_in_the_daemon_hot_funding_wallet() {
    const FORK: u32 = 110;
    let Some(pair) = ForkedPair::start(FORK) else {
        return;
    };
    let btc = &pair.btc;
    let xbtc = &pair.xbtc;

    let relay = RelayServer::new(RelayConfig::default())
        .spawn("127.0.0.1:0")
        .unwrap();
    let fee_addr = xbtc.new_bech32_address();
    let dir = std::env::temp_dir().join(format!(
        "sovswap-split-hot-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let settings = format!(
        r#"{{"btc_node":"http://127.0.0.1:{bp}","xbtc_node":"http://127.0.0.1:{xp}","relays":["{relay}"],
            "signer":"hot","btc_conf":1,"xbtc_conf":1,"margin_blocks":2,
            "btc_rpc_user":"u","btc_rpc_pass":"p","xbtc_rpc_user":"u","xbtc_rpc_pass":"p",
            "fee_enabled":true,"fee_xbtc_address":"{fee_addr}","split_fork_height":{FORK}}}"#,
        bp = btc.rpc_port,
        xp = xbtc.rpc_port,
    );
    std::fs::write(dir.join("settings.json"), settings).unwrap();
    let (addr, token) = Daemon::open(&dir).unwrap().spawn().unwrap();
    let (_, status) = request(&addr, "GET", "/status", &token, "");
    assert!(
        status.contains("\"engine\":true"),
        "engine did not start: {status}"
    );

    let swap_wallet_name = xbtc
        .call("listwallets", json!([]))
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w.as_str())
        .find(|w| w.starts_with("swap-") && !w.ends_with("-watch"))
        .expect("daemon created a swap wallet")
        .to_owned();
    let swap = xbtc.rpc.wallet(&swap_wallet_name);

    // A matured post-fork Blake2b-Coin in the swap wallet, and a 300-sat marker split off it (design
    // 0035: the pool takes only marker-sized coins).
    let marker_addr = swap
        .call("getnewaddress", json!(["", "bech32"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();
    xbtc.call("generatetoaddress", json!([1, marker_addr.clone()]));
    let coinbase = xbtc.coinbase_txid(xbtc.height());
    xbtc.mine(101);
    xbtc.split_off_marker(&swap, &coinbase, &marker_addr, 300);

    // Make the DAEMON's hot funding wallet own the pre-fork SHA-Coin: import the mining wallet's PRIVATE
    // descriptors into it at timestamp 0 so it rescans and can sign the existing block-60 coinbase, without
    // any on-chain move (which would itself separate the coin and defeat the test).
    let descs = xbtc
        .wallet()
        .call("listdescriptors", json!([true]))
        .unwrap();
    let to_import: Vec<Value> = descs["descriptors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            let mut e = json!({"desc": d["desc"], "timestamp": 0, "active": false});
            if !d["range"].is_null() {
                e["range"] = d["range"].clone();
            }
            e
        })
        .collect();
    let res = swap.call("importdescriptors", json!([to_import])).unwrap();
    assert!(
        res.as_array()
            .unwrap()
            .iter()
            .all(|r| r["success"] == json!(true)),
        "importing the coin's descriptors into the funding wallet failed: {res}"
    );

    let sha = pair.knots_sha_coin_txid();
    let owned = swap.call("listunspent", json!([1])).unwrap();
    assert!(
        owned
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["txid"] == json!(sha)),
        "the funding wallet now holds the pre-fork coin to split: {owned}"
    );
    assert!(
        !xbtc.call("gettxout", json!([sha, 0])).is_null(),
        "the coin is unspent before the split"
    );

    // #314 drain guard: a daemon-signed job must NOT honor a caller-supplied external destination,
    // otherwise /split/build + /split/submit would move a hot-wallet coin anywhere. The address must come
    // from a FRESH wallet: importing the coin's descriptors above made every 'w' address ismine on the
    // funding wallet, so an external address has to be one the funding wallet does not know.
    xbtc.call("createwallet", json!(["external314"]));
    let external = xbtc
        .rpc
        .wallet("external314")
        .call("getnewaddress", json!(["", "bech32"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();
    let (code, body) = request(
        &addr,
        "POST",
        "/split/build",
        &token,
        &format!(r#"{{"sha_coins":[{{"txid":"{sha}","vout":0}}],"dest":"{external}"}}"#),
    );
    assert_eq!(code, 200, "build with an external dest failed: {body}");
    let built_ext: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        built_ext["daemon_signed"],
        json!(true),
        "a hot funding-wallet coin is still daemon-signed when an external dest is supplied: {body}"
    );
    let decoded = xbtc.call("decodepsbt", json!([built_ext["psbt"].as_str().unwrap()]));
    let vouts = decoded["tx"]["vout"].as_array().unwrap();
    assert!(
        vouts
            .iter()
            .all(|o| o["scriptPubKey"]["address"].as_str() != Some(external.as_str())),
        "the daemon must ignore a caller-supplied external dest for a daemon-signed split: {decoded}"
    );
    let out0 = vouts[0]["scriptPubKey"]["address"].as_str().unwrap();
    assert!(
        swap.call("getaddressinfo", json!([out0])).unwrap()["ismine"]
            .as_bool()
            .unwrap_or(false),
        "the separated value must return to the funding wallet (output 0 ismine), got {out0}"
    );

    // Build with NO dest: for a daemon-owned coin the daemon must pick a funding-wallet address itself.
    // It replaces the job above, as the web app does, so the single marker is free again.
    let first = built_ext["job_id"].as_str().unwrap();
    let (code, body) = request(
        &addr,
        "POST",
        "/split/build",
        &token,
        &format!(r#"{{"sha_coins":[{{"txid":"{sha}","vout":0}}],"replaces":"{first}"}}"#),
    );
    assert_eq!(code, 200, "build failed: {body}");
    let built: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        built["daemon_signed"],
        json!(true),
        "a hot funding-wallet coin must be flagged daemon_signed: {body}"
    );
    let job_id = built["job_id"].as_str().unwrap();
    let psbt = built["psbt"].as_str().unwrap();

    // Submit the UNSIGNED PSBT straight through: the daemon signs both the coin and the marker.
    let (code, body) = request(
        &addr,
        "POST",
        "/split/submit",
        &token,
        &format!(r#"{{"job_id":"{job_id}","psbt":"{psbt}"}}"#),
    );
    assert_eq!(code, 200, "submit failed: {body}");
    let out: Value = serde_json::from_str(&body).unwrap();
    let txid = out["txid"].as_str().unwrap();

    // The daemon actually spent the coin the user could not sign.
    assert!(
        xbtc.call("gettxout", json!([sha, 0])).is_null(),
        "the pre-fork coin must be spent by the split the daemon signed"
    );
    // And the move is non-replayable: SHA256 rejects it for the missing marker input.
    let hex = xbtc.call("getrawtransaction", json!([txid]));
    let hex = hex.as_str().expect("split tx is on the Blake2b node");
    let reject = btc.call("testmempoolaccept", json!([[hex]]));
    assert_eq!(
        reject[0]["allowed"],
        json!(false),
        "SHA256 must reject the daemon-signed split (missing marker input)"
    );
}

/// Pick the wpkh receive + change public descriptors from a `listdescriptors` result.
fn wpkh_descriptors(listed: &Value) -> (String, String) {
    let mut receive = None;
    let mut change = None;
    for d in listed["descriptors"].as_array().unwrap() {
        let desc = d["desc"].as_str().unwrap_or("");
        if desc.starts_with("wpkh(") {
            if d["internal"].as_bool().unwrap_or(false) {
                change = Some(desc.to_owned());
            } else {
                receive = Some(desc.to_owned());
            }
        }
    }
    (
        receive.expect("a wpkh receive descriptor"),
        change.expect("a wpkh change descriptor"),
    )
}

/// #310: a split in cold / descriptor-backed (watch-only) Blake2b funding. The daemon signs NOTHING; the
/// user's own wallet signs every input, including the lent marker, and the daemon only builds, validates,
/// finalizes and broadcasts. Proven through the real routes with an Interactive descriptor-backed funding
/// wallet (watch-only, no external signer), which exercises the same `xbtc_keyed = false` path as Cold.
#[test]
fn split_in_descriptor_backed_cold_funding_is_user_signed() {
    const FORK: u32 = 110;
    let Some(pair) = ForkedPair::start(FORK) else {
        return;
    };
    let btc = &pair.btc;
    let xbtc = &pair.xbtc;

    let relay = RelayServer::new(RelayConfig::default())
        .spawn("127.0.0.1:0")
        .unwrap();
    let fee_addr = xbtc.new_bech32_address();

    // 'w' on xbtc is the USER's wallet: it holds the private keys and the pre-fork coin. The daemon's
    // Blake2b funding is configured WATCH-ONLY from 'w's public descriptors (birthday 0 so it rescans and
    // sees the existing coins), so the funding wallet watches 'w's coins but cannot sign them.
    let listed = xbtc
        .rpc
        .wallet("w")
        .call("listdescriptors", json!([]))
        .unwrap();
    let (recv, chg) = wpkh_descriptors(&listed);

    let dir = std::env::temp_dir().join(format!(
        "sovswap-split-cold-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let settings = format!(
        r#"{{"btc_node":"http://127.0.0.1:{bp}","xbtc_node":"http://127.0.0.1:{xp}","relays":["{relay}"],
            "signer":"hot","btc_conf":1,"xbtc_conf":1,"margin_blocks":2,
            "btc_rpc_user":"u","btc_rpc_pass":"p","xbtc_rpc_user":"u","xbtc_rpc_pass":"p",
            "fee_enabled":true,"fee_xbtc_address":"{fee_addr}","split_fork_height":{FORK},
            "xbtc_funding":{{"mode":"interactive","descriptor_receive":"{recv}","descriptor_change":"{chg}","funding_birthday":0}}}}"#,
        bp = btc.rpc_port,
        xp = xbtc.rpc_port,
    );
    std::fs::write(dir.join("settings.json"), settings).unwrap();
    let (addr, token) = Daemon::open(&dir).unwrap().spawn().unwrap();
    let (_, status) = request(&addr, "GET", "/status", &token, "");
    assert!(
        status.contains("\"engine\":true"),
        "engine with cold (descriptor-backed) Blake2b funding did not start: {status}"
    );

    // Design 0035: a 300-sat marker split off a post-fork coinbase of 'w' (the watched wallet). And a
    // smaller marker-sized coin paid to the FEE address, which 'w' also owns: the pool uses the
    // smallest marker, so only the scan's fee-address skip keeps a service fee output out of the pool.
    let (marker_txid, _) = xbtc.split_off_marker(
        &xbtc.wallet(),
        &pair.blake2b_coin_txid(),
        &xbtc.new_bech32_address(),
        300,
    );
    let (fee_coin_txid, _) = xbtc.split_off_marker(
        &xbtc.wallet(),
        &xbtc.coinbase_txid(FORK as u64 + 1),
        &fee_addr,
        294,
    );

    let sha = pair.knots_sha_coin_txid();
    // Cold funding needs a user-chosen destination (the daemon signs nothing and picks nothing).
    let dest = xbtc.new_bech32_address();
    let (code, body) = request(
        &addr,
        "POST",
        "/split/build",
        &token,
        &format!(r#"{{"sha_coins":[{{"txid":"{sha}","vout":0}}],"dest":"{dest}"}}"#),
    );
    assert_eq!(code, 200, "cold build failed: {body}");
    let built: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        built["daemon_signed"],
        json!(false),
        "cold / descriptor-backed funding is user-signed, not daemon-signed: {body}"
    );
    let job_id = built["job_id"].as_str().unwrap();
    let psbt = built["psbt"].as_str().unwrap();

    // #310: the cold build must add BIP32 derivations so a derivation-path signer (SeedSigner, hardware)
    // can find its keys; the direct PSBT build carries none. Core's walletprocesspsbt signs by script and
    // would pass without them, so assert them here. Both the marker and the coin input must carry one.
    let decoded = xbtc.call("decodepsbt", json!([psbt]));
    assert_eq!(
        built["marker"]["txid"].as_str(),
        Some(marker_txid.as_str()),
        "the coin paid to the fee address ({fee_coin_txid}) must never be a marker: {body}"
    );
    let marker_txid = built["marker"]["txid"].as_str().unwrap();
    let marker_vout = built["marker"]["vout"].as_u64().unwrap();
    let inputs = decoded["tx"]["vin"].as_array().unwrap();
    for (i, vin) in inputs.iter().enumerate() {
        let derivs = decoded["inputs"][i]["bip32_derivs"].as_array();
        assert!(
            derivs.is_some_and(|d| !d.is_empty()),
            "input {i} ({}:{}) must carry a BIP32 derivation for an air-gapped signer: {}",
            vin["txid"].as_str().unwrap_or(""),
            vin["vout"],
            decoded["inputs"][i]
        );
    }
    assert!(
        inputs
            .iter()
            .any(|v| v["txid"].as_str() == Some(marker_txid)
                && v["vout"].as_u64() == Some(marker_vout)),
        "the lent marker is an input of the built split"
    );

    // The user ('w') signs EVERY input, including the lent marker (the funding wallet cannot).
    let signed = xbtc
        .rpc
        .wallet("w")
        .call("walletprocesspsbt", json!([psbt]))
        .unwrap();
    assert_eq!(
        signed["complete"],
        json!(true),
        "the user's wallet fully signs the cold split, marker included: {signed}"
    );
    let signed_psbt = signed["psbt"].as_str().unwrap();

    let (code, body) = request(
        &addr,
        "POST",
        "/split/submit",
        &token,
        &format!(r#"{{"job_id":"{job_id}","psbt":"{signed_psbt}"}}"#),
    );
    assert_eq!(code, 200, "cold submit failed: {body}");
    let out: Value = serde_json::from_str(&body).unwrap();
    let txid = out["txid"].as_str().unwrap();

    // The user-signed split spent the coin and is non-replayable: SHA256 rejects it (missing marker).
    assert!(
        xbtc.call("gettxout", json!([sha, 0])).is_null(),
        "the pre-fork coin must be spent by the user-signed split"
    );
    let hex = xbtc.call("getrawtransaction", json!([txid]));
    let hex = hex.as_str().expect("split tx is on the Blake2b node");
    let reject = btc.call("testmempoolaccept", json!([[hex]]));
    assert_eq!(
        reject[0]["allowed"],
        json!(false),
        "SHA256 must reject the cold split (missing marker input)"
    );
}

/// Design 0034: several coins in one job, through the daemon. A three-coin job to one destination
/// (N:1) and a two-coin job to two destinations (N:N, paired in order) are built, signed by the user's
/// wallet, co-signed and broadcast; each is rejected on SHA256 for the missing marker. Also the refusals
/// that need no node work: more than 20 coins, a coin listed twice, a destination with no coins.
#[test]
fn split_several_coins_per_job_through_the_daemon() {
    const FORK: u32 = 110;
    let Some(pair) = ForkedPair::start(FORK) else {
        return;
    };
    let btc = &pair.btc;
    let xbtc = &pair.xbtc;
    let relay = RelayServer::new(RelayConfig::default())
        .spawn("127.0.0.1:0")
        .unwrap();
    let fee_addr = xbtc.new_bech32_address();
    let dir = std::env::temp_dir().join(format!(
        "sovswap-split-multi-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let settings = format!(
        r#"{{"btc_node":"http://127.0.0.1:{bp}","xbtc_node":"http://127.0.0.1:{xp}","relays":["{relay}"],
            "signer":"hot","btc_conf":1,"xbtc_conf":1,"margin_blocks":2,
            "btc_rpc_user":"u","btc_rpc_pass":"p","xbtc_rpc_user":"u","xbtc_rpc_pass":"p",
            "fee_enabled":true,"fee_xbtc_address":"{fee_addr}","split_fork_height":{FORK}}}"#,
        bp = btc.rpc_port,
        xp = xbtc.rpc_port,
    );
    std::fs::write(dir.join("settings.json"), settings).unwrap();
    let (addr, token) = Daemon::open(&dir).unwrap().spawn().unwrap();

    // Two 300-sat markers in the daemon's funding wallet, one per job.
    let swap_wallet_name = xbtc
        .call("listwallets", json!([]))
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w.as_str())
        .find(|w| w.starts_with("swap-") && !w.ends_with("-watch"))
        .expect("daemon created a swap wallet")
        .to_owned();
    let swap = xbtc.rpc.wallet(&swap_wallet_name);
    let swap_addr = || {
        swap.call("getnewaddress", json!(["", "bech32"]))
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned()
    };
    let mut coinbases = Vec::new();
    for _ in 0..2 {
        xbtc.call("generatetoaddress", json!([1, swap_addr()]));
        coinbases.push(xbtc.coinbase_txid(xbtc.height()));
    }
    xbtc.mine(101);
    for cb in &coinbases {
        xbtc.split_off_marker(&swap, cb, &swap_addr(), 300);
    }

    // Refusals before any node work.
    let many: Vec<String> = (0..21)
        .map(|i| format!(r#"{{"txid":"{i:064x}","vout":0}}"#))
        .collect();
    let (code, body) = request(
        &addr,
        "POST",
        "/split/build",
        &token,
        &format!(
            r#"{{"sha_coins":[{}],"dest":"{fee_addr}"}}"#,
            many.join(",")
        ),
    );
    assert_eq!(code, 422, "{body}");
    assert!(body.contains("at most 20 coins"), "{body}");
    let one = pair.xbtc.coinbase_txid(70);
    let (code, body) = request(
        &addr,
        "POST",
        "/split/build",
        &token,
        &format!(
            r#"{{"groups":[{{"coins":[{{"txid":"{one}","vout":0}}],"dest":"{fee_addr}"}},{{"coins":[{{"txid":"{one}","vout":0}}],"dest":"{fee_addr}"}}]}}"#
        ),
    );
    assert_eq!(code, 422, "{body}");
    assert!(body.contains("listed twice"), "{body}");
    let (code, body) = request(
        &addr,
        "POST",
        "/split/build",
        &token,
        &format!(
            r#"{{"groups":[{{"coins":[{{"txid":"{one}","vout":0}}],"dest":"{fee_addr}"}},{{"coins":[],"dest":"{fee_addr}"}}]}}"#
        ),
    );
    assert_eq!(code, 422, "{body}");
    assert!(body.contains("at least one coin"), "{body}");

    // Build, user-sign, submit; return the broadcast transaction.
    let run = |build_body: String| -> (Value, Value) {
        let (code, body) = request(&addr, "POST", "/split/build", &token, &build_body);
        assert_eq!(code, 200, "build failed: {body}");
        let built: Value = serde_json::from_str(&body).unwrap();
        let signed = xbtc
            .wallet()
            .call("walletprocesspsbt", json!([built["psbt"]]))
            .unwrap();
        let (code, body) = request(
            &addr,
            "POST",
            "/split/submit",
            &token,
            &format!(
                r#"{{"job_id":"{}","psbt":"{}"}}"#,
                built["job_id"].as_str().unwrap(),
                signed["psbt"].as_str().unwrap()
            ),
        );
        assert_eq!(code, 200, "submit failed: {body}");
        let txid = serde_json::from_str::<Value>(&body).unwrap()["txid"]
            .as_str()
            .unwrap()
            .to_owned();
        let tx = xbtc.call("getrawtransaction", json!([txid, true]));
        let hex = tx["hex"].as_str().unwrap();
        let reject = btc.call("testmempoolaccept", json!([[hex]]));
        assert_eq!(reject[0]["allowed"], json!(false), "SHA256 must reject it");
        let reason = reject[0]["reject-reason"].as_str().unwrap_or("");
        assert!(
            reason.contains("missing") || reason.contains("inputs-missingorspent"),
            "SHA256 reject reason should be missing inputs, got: {reason}"
        );
        (built, tx)
    };
    let sats = |v: &Value| (v.as_f64().unwrap() * 1e8).round() as u64;
    let coin = |h: u64| format!(r#"{{"txid":"{}","vout":0}}"#, xbtc.coinbase_txid(h));
    let value = |h: u64| {
        sats(
            &xbtc.call("getrawtransaction", json!([xbtc.coinbase_txid(h), true]))["vout"][0]
                ["value"],
        )
    };

    // N:1: three coins, one destination. Two outputs.
    let (v70, v71, v72) = (value(70), value(71), value(72));
    let dest = xbtc.new_bech32_address();
    let (built, tx) = run(format!(
        r#"{{"sha_coins":[{},{},{}],"dest":"{dest}"}}"#,
        coin(70),
        coin(71),
        coin(72)
    ));
    let vout = tx["vout"].as_array().unwrap();
    assert_eq!(tx["vin"].as_array().unwrap().len(), 4, "{tx}");
    assert_eq!(vout.len(), 2, "{tx}");
    assert_eq!(vout[0]["scriptPubKey"]["address"], json!(dest));
    assert_eq!(
        sats(&vout[0]["value"]),
        built["outputs"][0]["value_sat"].as_u64().unwrap()
    );
    let total = v70 + v71 + v72;
    assert_eq!(
        sats(&vout[0]["value"])
            + built["fee_sat"].as_u64().unwrap()
            + built["network_fee_sat"].as_u64().unwrap(),
        total,
        "{built}"
    );

    // N:N: coin 73 to the first destination, coin 74 to the second, in order. Three outputs.
    let (d1, d2) = (xbtc.new_bech32_address(), xbtc.new_bech32_address());
    let (built, tx) = run(format!(
        r#"{{"groups":[{{"coins":[{}],"dest":"{d1}"}},{{"coins":[{}],"dest":"{d2}"}}]}}"#,
        coin(73),
        coin(74)
    ));
    let vout = tx["vout"].as_array().unwrap();
    assert_eq!(vout.len(), 3, "{tx}");
    assert_eq!(vout[0]["scriptPubKey"]["address"], json!(d1));
    assert_eq!(vout[1]["scriptPubKey"]["address"], json!(d2));
    assert_eq!(vout[2]["scriptPubKey"]["address"], json!(fee_addr));
    for (i, h) in [(0usize, 73u64), (1, 74)] {
        let o = &built["outputs"][i];
        assert_eq!(sats(&vout[i]["value"]), o["value_sat"].as_u64().unwrap());
        assert_eq!(
            o["value_sat"].as_u64().unwrap()
                + o["fee_share_sat"].as_u64().unwrap()
                + o["network_fee_share_sat"].as_u64().unwrap(),
            value(h),
            "each destination pays only its own share: {built}"
        );
    }
    // The job's history entry lists both destinations.
    let (code, body) = request(&addr, "GET", "/history", &token, "");
    assert_eq!(code, 200, "{body}");
    assert!(body.contains(&format!("{d1}, {d2}")), "{body}");
}

/// A canned Electrum server: every connection gets `listunspent` as the answer to each request line.
/// Stands in for Shulcrum, which the forked regtest pair needs (stock Fulcrum refuses the Blake2b
/// headers) and CI does not have (design 0033, test plan). It speaks TLS with the minted `cert`, as a
/// StartOS Shulcrum does only TLS. Returns the port.
fn canned_electrum(cert: &tls_fixtures::Minted, listunspent: Value) -> u16 {
    use std::io::BufRead;
    use std::sync::Arc;
    let config = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert.chain.clone(), cert.key.clone_key())
            .unwrap(),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let reply = listunspent.clone();
            let config = Arc::clone(&config);
            std::thread::spawn(move || {
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = std::io::BufReader::new(rustls::StreamOwned::new(conn, stream));
                loop {
                    let mut line = String::new();
                    if tls.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let Ok(req) = serde_json::from_str::<Value>(&line) else {
                        break;
                    };
                    let result = match req["method"].as_str() {
                        Some("blockchain.scripthash.listunspent") => reply.clone(),
                        _ => Value::Null,
                    };
                    let out = json!({"id": req["id"], "result": result}).to_string() + "\n";
                    let w = tls.get_mut();
                    if w.write_all(out.as_bytes())
                        .and_then(|()| w.flush())
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// Design 0033: with a BTC (Blake2b) Electrum server set, `/split/scan` answers at once (no job). Every
/// coin the server names is checked again on the node: the pre-fork coin needs protecting, a post-fork
/// coin at the same address does not, and an invented coin or one paying another address is dropped,
/// so a lying server can hide a coin but never add one.
#[test]
fn an_address_is_looked_up_through_electrum() {
    const FORK: u32 = 110;
    let Some(pair) = ForkedPair::start(FORK) else {
        return;
    };
    let (btc, xbtc) = (&pair.btc, &pair.xbtc);
    let sha = pair.knots_sha_coin_txid();
    let coin_addr = xbtc.call("getrawtransaction", json!([sha, true]))["vout"][0]["scriptPubKey"]
        ["address"]
        .as_str()
        .unwrap()
        .to_owned();
    // A post-fork coin at the same address: a coinbase mined to it after the fork, so Blake2b-only
    // (a coin sent there from the wallet would descend from pre-fork coins and be a SHA-Coin itself).
    xbtc.call("generatetoaddress", json!([1, coin_addr]));
    let post = xbtc.coinbase_txid(xbtc.height());
    let elsewhere = xbtc
        .call("sendtoaddress", json!([xbtc.new_bech32_address(), 0.001]))
        .as_str()
        .unwrap()
        .to_owned();
    xbtc.mine(1);
    let elsewhere_vout = xbtc.call("getrawtransaction", json!([elsewhere, true]))["vout"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["value"].as_f64() == Some(0.001))
        .map(|o| o["n"].as_u64().unwrap())
        .unwrap();
    let cert = tls_fixtures::mint();
    let port = canned_electrum(
        &cert,
        json!([
            {"tx_hash": sha, "tx_pos": 0, "value": 1, "height": 1},
            {"tx_hash": post, "tx_pos": 0, "value": 1, "height": 200},
            {"tx_hash": "ab".repeat(32), "tx_pos": 0, "value": 50_000, "height": 150},
            {"tx_hash": elsewhere, "tx_pos": elsewhere_vout, "value": 100_000, "height": 200}
        ]),
    );

    let relay = RelayServer::new(RelayConfig::default())
        .spawn("127.0.0.1:0")
        .unwrap();
    let fee_addr = xbtc.new_bech32_address();
    let dir = std::env::temp_dir().join(format!(
        "sovswap-split-electrum-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // The split-only setting: the lookup uses the canned server while the swap engine keeps reading
    // from the node (xbtc_electrum stays empty). Over ssl://, verified against the node's Root CA
    // setting; the regtest node itself is plain http, so the CA serves only the lookup here.
    let settings = format!(
        r#"{{"btc_node":"http://127.0.0.1:{bp}","xbtc_node":"http://127.0.0.1:{xp}","relays":["{relay}"],
            "signer":"hot","btc_conf":1,"xbtc_conf":1,"margin_blocks":2,
            "btc_rpc_user":"u","btc_rpc_pass":"p","xbtc_rpc_user":"u","xbtc_rpc_pass":"p",
            "fee_enabled":true,"fee_xbtc_address":"{fee_addr}","split_fork_height":{FORK},
            "split_electrum":"ssl://127.0.0.1:{port}","xbtc_rpc_ca":{ca}}}"#,
        bp = btc.rpc_port,
        xp = xbtc.rpc_port,
        ca = json!(cert.ca_pem),
    );
    std::fs::write(dir.join("settings.json"), settings).unwrap();
    let token_file = dir.join("split_token");
    let (addr, token) = Daemon::open_with(&dir, Some(&token_file))
        .unwrap()
        .spawn()
        .unwrap();
    let public = std::fs::read_to_string(&token_file).unwrap();

    // Design 0037 Decision 5: the split token gets the same Electrum lookup, and the daemon says so.
    let lookup = |token: &str| {
        request(
            &addr,
            "POST",
            "/split/scan",
            token,
            &format!(r#"{{"address":"{coin_addr}"}}"#),
        )
    };
    let (code, status) = request(&addr, "GET", "/split/status", &public, "");
    assert_eq!(code, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&status).unwrap()["electrum_lookup"],
        json!(true)
    );
    let (code, public_body) = lookup(&public);
    assert_eq!(code, 200, "a public lookup over Electrum: {public_body}");

    let started = Instant::now();
    let (code, body) = lookup(&token);
    assert_eq!(code, 200, "an Electrum lookup answers at once: {body}");
    assert_eq!(public_body, body, "both scopes get the same answer");
    assert!(started.elapsed() < Duration::from_secs(10));
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"], json!("done"));
    assert_eq!(v["via"], json!("electrum"));
    let coins = v["coins"].as_array().unwrap();
    assert_eq!(
        coins.len(),
        2,
        "the invented coin and the other address's coin are dropped: {v}"
    );
    let of = |txid: &str| coins.iter().find(|c| c["txid"] == json!(txid)).unwrap();
    assert_eq!(
        of(&sha)["needs_split"],
        json!(true),
        "the pre-fork coin: {v}"
    );
    assert!(
        of(&sha)["value_sat"].as_u64().unwrap() > 1,
        "the value comes from the node, not the server: {v}"
    );
    assert_eq!(
        of(&post)["needs_split"],
        json!(false),
        "the post-fork coin: {v}"
    );
    assert_eq!(of(&post)["kind"], json!("blake2b_coin"), "{v}");
}

/// Design 0037 Decision 4, through the daemon against a forked pair: with four markers, Builds under
/// the split token stop at two (half the pool) with a "busy" answer, the operator still builds, a
/// public cancel frees a public slot, and a failed public Submit keeps its reservation.
#[test]
fn public_builds_are_capped_and_the_operator_still_builds() {
    const FORK: u32 = 110;
    let Some(pair) = ForkedPair::start(FORK) else {
        return;
    };
    let btc = &pair.btc;
    let xbtc = &pair.xbtc;
    let relay = RelayServer::new(RelayConfig::default())
        .spawn("127.0.0.1:0")
        .unwrap();
    let fee_addr = xbtc.new_bech32_address();
    let dir = std::env::temp_dir().join(format!(
        "sovswap-split-cap-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let settings = format!(
        r#"{{"btc_node":"http://127.0.0.1:{bp}","xbtc_node":"http://127.0.0.1:{xp}","relays":["{relay}"],
            "signer":"hot","btc_conf":1,"xbtc_conf":1,"margin_blocks":2,
            "btc_rpc_user":"u","btc_rpc_pass":"p","xbtc_rpc_user":"u","xbtc_rpc_pass":"p",
            "fee_enabled":true,"fee_xbtc_address":"{fee_addr}","split_fork_height":{FORK}}}"#,
        bp = btc.rpc_port,
        xp = xbtc.rpc_port,
    );
    std::fs::write(dir.join("settings.json"), settings).unwrap();
    let token_file = dir.join("split_token");
    let (addr, operator) = Daemon::open_with(&dir, Some(&token_file))
        .unwrap()
        .spawn()
        .unwrap();
    let public = std::fs::read_to_string(&token_file).unwrap();

    // Four 300-sat markers in the daemon's funding wallet: the public cap is two.
    let swap_wallet_name = xbtc
        .call("listwallets", json!([]))
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w.as_str())
        .find(|w| w.starts_with("swap-") && !w.ends_with("-watch"))
        .expect("daemon created a swap wallet")
        .to_owned();
    let swap = xbtc.rpc.wallet(&swap_wallet_name);
    let swap_addr = || {
        swap.call("getnewaddress", json!(["", "bech32"]))
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned()
    };
    let mut coinbases = Vec::new();
    for _ in 0..4 {
        xbtc.call("generatetoaddress", json!([1, swap_addr()]));
        coinbases.push(xbtc.coinbase_txid(xbtc.height()));
    }
    xbtc.mine(101);
    for cb in &coinbases {
        xbtc.split_off_marker(&swap, cb, &swap_addr(), 300);
    }

    // A Build of one pre-fork Knots coinbase (each height its own coin) under `token`.
    let build = |token: &str, h: u64| {
        let dest = xbtc.new_bech32_address();
        request(
            &addr,
            "POST",
            "/split/build",
            token,
            &format!(
                r#"{{"sha_coins":[{{"txid":"{}","vout":0}}],"dest":"{dest}"}}"#,
                xbtc.coinbase_txid(h)
            ),
        )
    };
    let job_of = |body: &str| {
        serde_json::from_str::<Value>(body).unwrap()["job_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let reserved = || {
        let (_, s) = request(&addr, "GET", "/status", &operator, "");
        serde_json::from_str::<Value>(&s).unwrap()["markers"]["reserved"]
            .as_u64()
            .unwrap()
    };
    let public_room = || {
        let (code, s) = request(&addr, "GET", "/split/status", &public, "");
        assert_eq!(code, 200, "{s}");
        serde_json::from_str::<Value>(&s).unwrap()["markers_available"]
            .as_u64()
            .unwrap()
    };
    // Design 0037 Decision 6: the stamp's difficulty rises one bit per quarter of the public cap in
    // use (cap two here: one public reservation is half the cap, two bits).
    let pow_bits = || {
        let (_, s) = request(&addr, "GET", "/split/status", &public, "");
        serde_json::from_str::<Value>(&s).unwrap()["pow_bits"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(pow_bits(), 16);

    let (code, body) = build(&public, 75);
    assert_eq!(code, 200, "first public build: {body}");
    let first = job_of(&body);
    assert_eq!(public_room(), 1);
    assert_eq!(pow_bits(), 18);
    let (code, body) = build(&public, 76);
    assert_eq!(code, 200, "second public build: {body}");
    assert_eq!(public_room(), 0, "half the pool is the public cap");
    assert_eq!(pow_bits(), 20);
    let (code, body) = build(&public, 77);
    assert_eq!(code, 503, "{body}");
    assert!(body.contains("busy, try again"), "{body}");
    assert!(
        !body.contains("fund the swap wallet"),
        "no operator detail: {body}"
    );
    let (code, body) = build(&operator, 77);
    assert_eq!(code, 200, "the operator still builds: {body}");
    assert_eq!(reserved(), 3);

    // A failed public Submit keeps the reservation, so the user can paste the right PSBT.
    let (code, body) = request(
        &addr,
        "POST",
        "/split/submit",
        &public,
        &format!(r#"{{"job_id":"{first}","psbt":"cHNidP8="}}"#),
    );
    assert!(code != 200 && code != 410, "{code} {body}");
    assert_eq!(reserved(), 3, "kept after a failed submit");

    // Cancelling its own job frees a public slot.
    let (code, body) = request(
        &addr,
        "POST",
        "/split/cancel",
        &public,
        &format!(r#"{{"job_id":"{first}"}}"#),
    );
    assert_eq!(code, 200, "{body}");
    assert_eq!(reserved(), 2);
    assert_eq!(public_room(), 1);
    assert_eq!(pow_bits(), 18);
    let (code, body) = build(&public, 78);
    assert_eq!(code, 200, "a freed slot is usable: {body}");
}

/// Design 0037 Decision 7: a public caller names only its own pre-fork coins. A marker (in any scope),
/// a coin the funding wallet holds, and a post-fork coin are refused with one answer and with no marker
/// reserved; the operator still splits a hot-wallet SHA-Coin (#314).
#[test]
fn public_callers_cannot_name_the_operators_coins() {
    const FORK: u32 = 110;
    let Some(pair) = ForkedPair::start(FORK) else {
        return;
    };
    let btc = &pair.btc;
    let xbtc = &pair.xbtc;
    let relay = RelayServer::new(RelayConfig::default())
        .spawn("127.0.0.1:0")
        .unwrap();
    let fee_addr = xbtc.new_bech32_address();
    let dir = std::env::temp_dir().join(format!(
        "sovswap-split-coins-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let settings = format!(
        r#"{{"btc_node":"http://127.0.0.1:{bp}","xbtc_node":"http://127.0.0.1:{xp}","relays":["{relay}"],
            "signer":"hot","btc_conf":1,"xbtc_conf":1,"margin_blocks":2,
            "btc_rpc_user":"u","btc_rpc_pass":"p","xbtc_rpc_user":"u","xbtc_rpc_pass":"p",
            "fee_enabled":true,"fee_xbtc_address":"{fee_addr}","split_fork_height":{FORK}}}"#,
        bp = btc.rpc_port,
        xp = xbtc.rpc_port,
    );
    std::fs::write(dir.join("settings.json"), settings).unwrap();
    let token_file = dir.join("split_token");
    let (addr, operator) = Daemon::open_with(&dir, Some(&token_file))
        .unwrap()
        .spawn()
        .unwrap();
    let public = std::fs::read_to_string(&token_file).unwrap();

    let swap_wallet_name = xbtc
        .call("listwallets", json!([]))
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w.as_str())
        .find(|w| w.starts_with("swap-") && !w.ends_with("-watch"))
        .expect("daemon created a swap wallet")
        .to_owned();
    let swap = xbtc.rpc.wallet(&swap_wallet_name);
    let swap_addr = || {
        swap.call("getnewaddress", json!(["", "bech32"]))
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned()
    };
    // Four 300-sat markers: the public cap is two.
    let mut coinbases = Vec::new();
    for _ in 0..4 {
        xbtc.call("generatetoaddress", json!([1, swap_addr()]));
        coinbases.push(xbtc.coinbase_txid(xbtc.height()));
    }
    // A post-fork coin of someone else's (not the funding wallet's).
    xbtc.call("generatetoaddress", json!([1, xbtc.new_bech32_address()]));
    let post = (xbtc.coinbase_txid(xbtc.height()), 0);
    xbtc.mine(101);
    let markers: Vec<(String, u32)> = coinbases
        .iter()
        .map(|cb| xbtc.split_off_marker(&swap, cb, &swap_addr(), 300))
        .collect();

    let build = |token: &str, coin: &(String, u32), dest: bool| {
        let dest = if dest {
            format!(r#","dest":"{}""#, xbtc.new_bech32_address())
        } else {
            String::new()
        };
        request(
            &addr,
            "POST",
            "/split/build",
            token,
            &format!(
                r#"{{"sha_coins":[{{"txid":"{}","vout":{}}}]{dest}}}"#,
                coin.0, coin.1
            ),
        )
    };
    let reserved = || {
        let (_, s) = request(&addr, "GET", "/status", &operator, "");
        serde_json::from_str::<Value>(&s).unwrap()["markers"]["reserved"]
            .as_u64()
            .unwrap()
    };
    let refused = |what: &str, (code, body): (u16, String), coin: &(String, u32)| {
        assert_eq!(code, 422, "{what}: {body}");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["error"],
            json!(format!(
                "input {}:{}: this coin cannot be split by this service",
                coin.0, coin.1
            )),
            "{what}: one answer for every refused coin"
        );
    };

    // A stranger's own pre-fork coin builds.
    let (code, body) = build(&public, &(xbtc.coinbase_txid(75), 0), true);
    assert_eq!(code, 200, "a public build of a user coin: {body}");
    let job: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(reserved(), 1);

    // The marker reserved for that job, named by someone else, in either scope.
    let decoded = xbtc.call("decodepsbt", json!([job["psbt"].as_str().unwrap()]));
    let lent = decoded["tx"]["vin"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["txid"].as_str().unwrap().to_owned(),
                i["vout"].as_u64().unwrap() as u32,
            )
        })
        .find(|i| markers.contains(i))
        .expect("the job holds one of the markers");
    refused(
        "public, a reserved marker",
        build(&public, &lent, true),
        &lent,
    );
    refused(
        "operator, a reserved marker",
        build(&operator, &lent, true),
        &lent,
    );
    // A marker still in the pool.
    let free = markers.iter().find(|m| **m != lent).unwrap();
    refused("public, a pool marker", build(&public, free, true), free);
    refused(
        "public, a post-fork coin",
        build(&public, &post, true),
        &post,
    );
    assert_eq!(reserved(), 1, "no refused build reserved a marker");

    // Make the funding wallet hold the pre-fork coin (as in the #314 test above).
    let descs = xbtc
        .wallet()
        .call("listdescriptors", json!([true]))
        .unwrap();
    let to_import: Vec<Value> = descs["descriptors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            let mut e = json!({"desc": d["desc"], "timestamp": 0, "active": false});
            if !d["range"].is_null() {
                e["range"] = d["range"].clone();
            }
            e
        })
        .collect();
    swap.call("importdescriptors", json!([to_import])).unwrap();
    let sha = (pair.knots_sha_coin_txid(), 0);
    refused(
        "public, a hot-wallet coin, with a dest",
        build(&public, &sha, true),
        &sha,
    );
    refused(
        "public, a hot-wallet coin, no dest",
        build(&public, &sha, false),
        &sha,
    );
    assert_eq!(reserved(), 1, "no refused build reserved a marker");

    // The operator still splits its own hot-wallet SHA-Coin, signed by the daemon.
    let (code, body) = build(&operator, &sha, false);
    assert_eq!(code, 200, "the operator path of #314: {body}");
    let op_job: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(op_job["daemon_signed"], json!(true), "{body}");

    // And a public caller cannot submit the operator's job: it is not theirs to see.
    let (code, body) = request(
        &addr,
        "POST",
        "/split/submit",
        &public,
        &format!(
            r#"{{"job_id":"{}","psbt":"{}"}}"#,
            op_job["job_id"].as_str().unwrap(),
            op_job["psbt"].as_str().unwrap()
        ),
    );
    assert_eq!(code, 410, "{body}");
    assert!(
        !xbtc.call("gettxout", json!([sha.0, 0])).is_null(),
        "the operator's coin is unspent"
    );
}
