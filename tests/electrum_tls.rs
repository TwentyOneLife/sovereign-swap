//! Transport tests for the Electrum client over TLS (design 0016, Transport): an `ssl://` server
//! verified against a Root CA, a wrong CA refused, a LAN `ssl://` with no CA refused at open, an onion
//! over SOCKS5 with no CA accepted, and plain TCP unchanged. Certificates are minted in-process.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::thread;

use serde_json::json;
use sovereign_swap::electrum::{parse_endpoint, ElectrumClient};
use sovereign_swap::node::NodeError;
use sovereign_swap::rpc::RpcError;

mod tls_fixtures;
use tls_fixtures::{mint, socks_proxy, tls_server};

/// The reply line a one-shot server sends to the client's first call (id 1).
fn reply(result: serde_json::Value) -> Vec<u8> {
    format!("{}\n", json!({"jsonrpc": "2.0", "id": 1, "result": result})).into_bytes()
}

fn version_call(client: &ElectrumClient) -> Result<serde_json::Value, NodeError> {
    client.call("server.version", json!(["test", "1.4"]))
}

#[test]
fn ssl_with_the_matching_ca_succeeds() {
    let m = mint();
    let port = tls_server(&m, reply(json!(["Shulcrum", "1.4"])), false);
    let ep = parse_endpoint(&format!("ssl://127.0.0.1:{port}")).unwrap();
    let client = ElectrumClient::open(&ep, "127.0.0.1:9", Some(&m.ca_pem)).unwrap();
    assert_eq!(version_call(&client).unwrap(), json!(["Shulcrum", "1.4"]));
}

#[test]
fn ssl_with_a_wrong_ca_is_refused() {
    let server = mint();
    let other = mint();
    let port = tls_server(&server, reply(json!(1)), false);
    let ep = parse_endpoint(&format!("ssl://127.0.0.1:{port}")).unwrap();
    let client = ElectrumClient::open(&ep, "127.0.0.1:9", Some(&other.ca_pem)).unwrap();
    let err = version_call(&client).unwrap_err();
    assert!(
        format!("{err:?}").contains("invalid peer certificate"),
        "expected a certificate error, got {err:?}"
    );
}

#[test]
fn ssl_on_the_lan_without_a_ca_is_refused_at_open() {
    let ep = parse_endpoint("ssl://127.0.0.1:50002").unwrap();
    for ca in [None, Some(""), Some("  \n")] {
        match ElectrumClient::open(&ep, "127.0.0.1:9", ca) {
            Err(NodeError::Rpc(RpcError::Config(e))) => assert!(e.contains("Root CA"), "{e}"),
            Err(other) => panic!("expected a config refusal, got {other:?}"),
            Ok(_) => panic!("a LAN ssl:// with no CA must not open"),
        }
    }
}

/// The Tor path: the onion name goes to the proxy (remote DNS), and with no CA the certificate is
/// accepted while the handshake signature is still checked, as for the node RPC.
#[test]
fn ssl_onion_over_socks_with_no_ca_is_accepted() {
    let m = mint();
    let backend = tls_server(&m, reply(json!("via-tor")), false);
    let proxy = format!("127.0.0.1:{}", socks_proxy(b"shulcrum.onion", backend));
    let ep = parse_endpoint("ssl://shulcrum.onion:50002").unwrap();
    let client = ElectrumClient::open(&ep, &proxy, None).unwrap();
    assert_eq!(version_call(&client).unwrap(), json!("via-tor"));
}

/// A bare `host:port` stays plain TCP, so existing settings and a CA that happens to be set change
/// nothing for it.
#[test]
fn a_bare_endpoint_stays_plain_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(tcp.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        (&tcp).write_all(&reply(json!("plain"))).unwrap();
    });
    let ep = parse_endpoint(&format!("127.0.0.1:{port}")).unwrap();
    assert!(!ep.tls);
    let client = ElectrumClient::open(&ep, "127.0.0.1:9", Some("unused")).unwrap();
    assert_eq!(version_call(&client).unwrap(), json!("plain"));
}

#[test]
fn endpoints_parse_by_scheme() {
    let e = parse_endpoint(" ssl://Shulcrum.ONION.:50002/ ").unwrap();
    assert_eq!(
        (e.host.as_str(), e.port, e.tls, e.is_onion()),
        ("shulcrum.onion", 50002, true, true)
    );
    let e = parse_endpoint("tcp://electrum.example:50001").unwrap();
    assert_eq!(
        (e.host.as_str(), e.port, e.tls),
        ("electrum.example", 50001, false)
    );
    for bad in [
        "",
        "host",
        "ssl://host",
        "host:0",
        "host:99999",
        ":50001",
        "ssl://a/b:1",
    ] {
        assert!(parse_endpoint(bad).is_err(), "{bad:?} should not parse");
    }
}
