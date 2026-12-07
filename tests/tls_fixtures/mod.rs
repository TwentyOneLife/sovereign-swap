//! Test fixtures shared by the TLS transport tests (node RPC and Electrum): a CA and a `127.0.0.1` leaf
//! minted in-process with `rcgen`, a one-shot TLS server, and a one-shot SOCKS5 proxy. Nothing is
//! committed: every certificate and key is made fresh per test.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

/// A minted CA (as PEM) plus the leaf chain and key a test server presents.
pub struct Minted {
    pub ca_pem: String,
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

/// Mints a self-signed CA and a `127.0.0.1` leaf (IP SAN) signed by it, mirroring the StartOS shape
/// (a self-signed Root CA and a leaf with an IP SAN) the client must trust on the LAN.
pub fn mint() -> Minted {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();

    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    // A string that parses as an IP becomes an IP SAN in rcgen, matching the live cert.
    let leaf_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    Minted {
        ca_pem: ca.pem(),
        chain: vec![leaf.der().clone()],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    }
}

/// Spawns a one-shot TLS server on 127.0.0.1 that completes the handshake, reads the request, writes
/// `response` verbatim, and if `abrupt` drops the TCP socket without a TLS `close_notify`. Returns the
/// bound port.
pub fn tls_server(minted: &Minted, response: Vec<u8>, abrupt: bool) -> u16 {
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(minted.chain.clone(), minted.key.clone_key())
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(config).unwrap();
        let mut stream = StreamOwned::new(conn, tcp);
        // Read the request head (up to the blank line) so the client's write completes.
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        let _ = stream.write_all(&response);
        let _ = stream.flush();
        if abrupt {
            let _ = stream.sock.shutdown(Shutdown::Both);
        }
    });
    port
}

/// A one-shot SOCKS5 proxy on 127.0.0.1 that asserts the client sent a *domain* address (ATYP 0x03,
/// i.e. it asked the proxy to resolve the name, socks5h) equal to `expect_host`, then relays raw
/// bytes to `backend_port`. Used for both the plaintext and the TLS-over-Tor cases. Returns the port.
pub fn socks_proxy(expect_host: &'static [u8], backend_port: u16) -> u16 {
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = proxy.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut c, _) = proxy.accept().unwrap();
        let mut greet = [0u8; 3];
        c.read_exact(&mut greet).unwrap();
        assert_eq!(greet, [0x05, 0x01, 0x00]);
        c.write_all(&[0x05, 0x00]).unwrap();
        let mut head = [0u8; 4];
        c.read_exact(&mut head).unwrap();
        assert_eq!(head[3], 0x03, "client must send a domain (remote DNS)");
        let mut len = [0u8; 1];
        c.read_exact(&mut len).unwrap();
        let mut host = vec![0u8; len[0] as usize];
        c.read_exact(&mut host).unwrap();
        assert_eq!(host, expect_host, "proxy saw the wrong host");
        let mut discard_port = [0u8; 2];
        c.read_exact(&mut discard_port).unwrap();
        c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut back = TcpStream::connect(("127.0.0.1", backend_port)).unwrap();
        let mut c2 = c.try_clone().unwrap();
        let mut b2 = back.try_clone().unwrap();
        let up = thread::spawn(move || std::io::copy(&mut c, &mut back));
        let _ = std::io::copy(&mut b2, &mut c2);
        let _ = up.join();
    });
    port
}
