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
