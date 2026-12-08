//! Design 0037 change 1: the split token reaches the split surface and nothing else, `GET /split/status`
//! answers both scopes, and a public caller cannot see or touch the operator's split jobs.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sovereign_swap::daemon::Daemon;

static NEXT: AtomicU32 = AtomicU32::new(0);

fn fresh_dir() -> PathBuf {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("sovswap-splittok-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A daemon with a split token; returns (addr, operator token, split token).
fn daemon_in(dir: &std::path::Path) -> (String, String, String) {
    let file = dir.join("split_token");
    let (addr, operator) = Daemon::open_with(dir, Some(&file))
        .unwrap()
        .spawn()
        .unwrap();
    let split = std::fs::read_to_string(&file).unwrap();
    (addr, operator, split)
}

fn request(addr: &str, method: &str, path: &str, auth: Option<&str>, body: &str) -> (u16, String) {
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(800))).ok();
    let auth_line = match auth {
        Some(t) => format!("Authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\n{auth_line}Content-Length: {len}\r\n\
         Connection: close\r\n\r\n{body}",
        len = body.len(),
    );
    sock.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_millis(1500);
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
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_owned();
    (status, body)
}

/// Every route outside the split surface, including those served before the API router.
const OFF_SURFACE: &[(&str, &str)] = &[
    ("GET", "/"),
    ("GET", "/index.html"),
    ("GET", "/app.css"),
    ("GET", "/app.js"),
    ("GET", "/qrcode.js"),
    ("GET", "/jsQR.js"),
    ("GET", "/events"),
    ("GET", "/status"),
    ("GET", "/reference-rate"),
    ("GET", "/offers"),
    ("POST", "/offers"),
    ("GET", "/my-offers"),
    ("GET", "/swaps"),
    ("GET", "/history"),
    ("GET", "/commitments"),
    ("POST", "/commitments"),
    ("POST", "/funding/survey"),
    ("POST", "/split/markers"),
    ("POST", "/offers/abc/take"),
    ("POST", "/offers/abc/withdraw"),
    ("POST", "/swaps/abc/abort"),
    ("POST", "/swaps/abc/signed-psbt"),
    ("GET", "/swaps/abc"),
    ("GET", "/nope"),
    ("PUT", "/split/build"),
    ("GET", "/split/build"),
    ("POST", "/split/scan/abc"),
    ("POST", "/split/status"),
    ("POST", "/split/buildx"),
];

#[test]
fn the_split_token_is_refused_everywhere_off_the_split_surface() {
    let dir = fresh_dir();
    let (addr, operator, split) = daemon_in(&dir);
    for (method, path) in OFF_SURFACE {
        assert_eq!(
            request(&addr, method, path, Some(&split), "{}").0,
            403,
            "{method} {path}"
        );
    }
    // The operator token keeps what it had: the page (no Basic auth set here), /status, the router.
    assert_eq!(request(&addr, "GET", "/", None, "").0, 200);
    assert_eq!(request(&addr, "GET", "/status", Some(&operator), "").0, 200);
    let offers = request(&addr, "GET", "/offers", Some(&operator), "").0;
    assert!(
        offers != 401 && offers != 403,
        "operator reaches the router: {offers}"
    );
    // No token and a wrong one stay 401, not 403.
    assert_eq!(request(&addr, "GET", "/split/status", None, "").0, 401);
    assert_eq!(
        request(&addr, "GET", "/status", Some("deadbeef"), "").0,
        401
    );
    assert_eq!(request(&addr, "GET", "/split/status", Some(""), "").0, 401);
}

#[test]
fn the_split_token_reaches_the_split_surface() {
    let dir = fresh_dir();
    let (addr, operator, split) = daemon_in(&dir);
    // Body validation runs before any node I/O, so these answer without a node: not 401, not 403.
    for path in [
        "/split/classify",
        "/split/scan",
        "/split/check-address",
        "/split/build",
        "/split/submit",
        "/split/cancel",
        "/split/verify",
        "/psbt/ur",
        "/psbt/from-ur",
    ] {
        for token in [&split, &operator] {
            assert_eq!(
                request(&addr, "POST", path, Some(token), "not json").0,
                400,
                "{path}"
            );
        }
    }
    for method in ["GET", "DELETE"] {
        assert_eq!(
            request(&addr, method, "/split/scan/abc", Some(&split), "").0,
            404
        );
    }
}

#[test]
fn split_status_answers_both_scopes_with_only_its_fields() {
    let dir = fresh_dir();
    let (addr, operator, split) = daemon_in(&dir);
    for token in [&split, &operator] {
        let (code, body) = request(&addr, "GET", "/split/status", Some(token), "");
        assert_eq!(code, 200);
        let v: Value = serde_json::from_str(&body).unwrap();
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["chains", "electrum_lookup", "markers_available"]);
        assert_eq!(v["markers_available"], 0);
        assert_eq!(v["electrum_lookup"], false);
        // No node in this test, so neither chain answers.
        assert_eq!(
            v["chains"]["btc"],
            json!({"answers": false, "height": null})
        );
        assert_eq!(
            v["chains"]["xbtc"],
            json!({"answers": false, "height": null})
        );
    }
}

#[test]
fn without_the_setting_there_is_no_split_token() {
    let dir = fresh_dir();
    let (addr, operator) = Daemon::open_with(&dir, None).unwrap().spawn().unwrap();
    assert!(!dir.join("split_token").exists());
    assert_eq!(
        request(&addr, "GET", "/split/status", Some(&operator), "").0,
        200
    );
    assert_eq!(request(&addr, "GET", "/split/status", Some(""), "").0, 401);
}

#[test]
fn a_split_token_equal_to_the_api_token_stops_the_daemon() {
    let dir = fresh_dir();
    let (_, operator) = Daemon::open_with(&dir, None).unwrap().spawn().unwrap();
    // A second daemon on the same dir would hit the state lock, so use a copy of the token.
    let other = fresh_dir();
    std::fs::write(other.join("token"), &operator).unwrap();
    std::fs::write(other.join("split_token"), &operator).unwrap();
    let err = Daemon::open_with(&other, Some(&other.join("split_token")))
        .err()
        .expect("refused");
    assert!(err.to_string().contains("equals the API token"), "{err}");
    // A weak split token is refused too.
    std::fs::write(other.join("split_token"), "short").unwrap();
    assert!(Daemon::open_with(&other, Some(&other.join("split_token"))).is_err());
}

/// An operator job, with its marker reserved, written to split.json before the daemon opens: the
/// split token must get exactly the answer an unknown job gets, and the job must survive.
#[test]
fn the_split_token_cannot_see_or_end_an_operator_job() {
    let dir = fresh_dir();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let t = "ab".repeat(32);
    std::fs::write(
        dir.join("split.json"),
        json!({
            "pool": {
                "available": [],
                "reserved": {"opjob": [{"txid": t, "vout": 0, "value_sat": 1000}, now]},
                "tainted": []
            },
            "jobs": {"opjob": "00"},
            "meta": {}
        })
        .to_string(),
    )
    .unwrap();
    let (addr, operator, split) = daemon_in(&dir);
    for path in ["/split/cancel", "/split/submit"] {
        let body = |id: &str| json!({"job_id": id, "psbt": "cHNidP8="}).to_string();
        let theirs = request(&addr, "POST", path, Some(&split), &body("opjob"));
        let unknown = request(&addr, "POST", path, Some(&split), &body("nosuch"));
        assert_eq!(theirs, unknown, "{path}: an operator job must look unknown");
        assert!(theirs.0 == 404 || theirs.0 == 410, "{path}: {theirs:?}");
    }
    // The job is untouched: still reserved, and the operator still reaches it (its submit gets past
    // the job lookup and fails on the PSBT instead).
    let (_, status) = request(&addr, "GET", "/status", Some(&operator), "");
    let v: Value = serde_json::from_str(&status).unwrap();
    assert_eq!(v["markers"]["reserved"], 1);
    let (code, _) = request(
        &addr,
        "POST",
        "/split/submit",
        Some(&operator),
        &json!({"job_id": "opjob", "psbt": "cHNidP8="}).to_string(),
    );
    assert_ne!(code, 410, "the operator sees its own job");
}

/// A stand-in BTC (Blake2b) node that records each JSON-RPC method it is asked and answers just enough
/// for an address lookup to reach its scan: a regtest chain, a synced txindex, no coins.
fn recording_node() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(mut sock) = sock else { continue };
            sock.set_read_timeout(Some(Duration::from_secs(2))).ok();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            // Read the head, then the body by its Content-Length.
            let body = loop {
                match sock.read(&mut chunk) {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => raw.extend_from_slice(&chunk[..n]),
                }
                let text = String::from_utf8_lossy(&raw).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    if body.len() >= len {
                        break Some(body.to_owned());
                    }
                }
            };
            let Some(body) = body else { continue };
            let req: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let method = req["method"].as_str().unwrap_or("").to_owned();
            log.lock().unwrap().push(method.clone());
            let result = match method.as_str() {
                "getblockchaininfo" => json!({"chain": "regtest", "blocks": 0}),
                "getindexinfo" => json!({"txindex": {"synced": true, "best_block_height": 0}}),
                "scantxoutset" => json!({"success": true, "unspents": []}),
                _ => Value::Null,
            };
            let reply = json!({"result": result, "error": null, "id": req["id"]}).to_string();
            let _ = sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{reply}",
                    reply.len()
                )
                .as_bytes(),
            );
        }
    });
    (port, seen)
}

/// Design 0037 Decision 5: with no Electrum server set, a lookup under the split token is refused with a
/// way forward and never reaches the node, so it cannot start a node-wide `scantxoutset`. The operator's
/// lookup still scans on the same node, which shows the setting is live and the test is not vacuous.
#[test]
fn a_public_lookup_without_electrum_never_reaches_the_node() {
    let dir = fresh_dir();
    let (port, seen) = recording_node();
    // A complete settings file: a missing required field would load as the defaults. The SHA256 node is
    // a closed port; only the BTC (Blake2b) node is the recorder.
    std::fs::write(
        dir.join("settings.json"),
        json!({"btc_node": "http://127.0.0.1:1", "xbtc_node": format!("http://127.0.0.1:{port}"),
               "relays": [], "signer": "hot", "btc_conf": 1, "xbtc_conf": 1, "margin_blocks": 2,
               "btc_rpc_user": "u", "btc_rpc_pass": "p", "xbtc_rpc_user": "u", "xbtc_rpc_pass": "p"})
        .to_string(),
    )
    .unwrap();
    let (addr, operator, split) = daemon_in(&dir);
    let body = json!({"address": "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"}).to_string();

    // A background poller may ask the node for `getblockchaininfo` at any time, so the check is on the
    // lookup's own calls: `getindexinfo` (on this node only the lookup asks it) and `scantxoutset`.
    let lookup_calls = || {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|m| *m == "getindexinfo" || *m == "scantxoutset")
            .cloned()
            .collect::<Vec<_>>()
    };
    let (code, answer) = request(&addr, "POST", "/split/scan", Some(&split), &body);
    assert_eq!(code, 503, "{answer}");
    let v: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(
        v["error"],
        json!("lookup unavailable, enter your coins as txid:vout")
    );
    assert!(
        lookup_calls().is_empty(),
        "the public lookup reached the node: {:?}",
        lookup_calls()
    );
    let (_, status) = request(&addr, "GET", "/split/status", Some(&split), "");
    assert_eq!(
        serde_json::from_str::<Value>(&status).unwrap()["electrum_lookup"],
        false
    );

    let (code, answer) = request(&addr, "POST", "/split/scan", Some(&operator), &body);
    assert_eq!(code, 202, "the operator still scans on the node: {answer}");
    let deadline = Instant::now() + Duration::from_secs(10);
    while lookup_calls() != ["getindexinfo", "scantxoutset"] {
        assert!(
            Instant::now() < deadline,
            "the operator scan reached the node: {:?}",
            lookup_calls()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}
