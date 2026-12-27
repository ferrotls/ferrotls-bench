use crate::{Lib, Peer, Pki, Suite};
use rustls::crypto::ring;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::io::{Read, Write};
use std::sync::Arc;

struct R {
    cc: Arc<ClientConfig>,
    sc: Arc<ServerConfig>,
    suite: Suite,
}

struct C(ClientConnection);
struct S(ServerConnection);

macro_rules! peer {
    ($t:ty) => {
        impl Peer for $t {
            fn feed(&mut self, data: &[u8]) {
                let mut rd = data;
                while !rd.is_empty() {
                    self.0.read_tls(&mut rd).unwrap();
                    self.0.process_new_packets().unwrap();
                }
            }
            fn out(&mut self) -> Vec<u8> {
                let mut wire = Vec::new();
                while self.0.wants_write() {
                    self.0.write_tls(&mut wire).unwrap();
                }
                wire
            }
            fn done(&self) -> bool {
                !self.0.is_handshaking()
            }
            fn send(&mut self, data: &[u8]) {
                self.0.writer().write_all(data).unwrap();
            }
            fn recv(&mut self) -> usize {
                let mut n = 0;
                let mut buf = [0u8; 16384];
                loop {
                    match self.0.reader().read(&mut buf) {
                        Ok(0) => break,
                        Ok(k) => n += k,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => panic!("{e}"),
                    }
                }
                n
            }
            fn resumed(&self) -> bool {
                self.0.handshake_kind() == Some(rustls::HandshakeKind::Resumed)
            }
        }
    };
}
peer!(C);
peer!(S);

impl Lib for R {
    fn name(&self) -> String {
        format!("rustls {} (ring provider, TLS 1.3, X25519, {})", env!("RUSTLS_VERSION"), self.suite.name())
    }
    fn client(&self) -> Box<dyn Peer> {
        Box::new(C(ClientConnection::new(self.cc.clone(), ServerName::try_from("localhost").unwrap()).unwrap()))
    }
    fn server(&self) -> Box<dyn Peer> {
        Box::new(S(ServerConnection::new(self.sc.clone()).unwrap()))
    }
}

pub fn make(p: &Pki, suite: Suite, resumption: bool) -> Box<dyn Lib> {
    let cs = match suite {
        Suite::Aes128 => ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        Suite::ChaCha => ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    };
    let provider = Arc::new(CryptoProvider { cipher_suites: vec![cs], kx_groups: vec![ring::kx_group::X25519], ..ring::default_provider() });
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(p.ca_pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(p.cert_pem.as_bytes()).map(|c| c.unwrap()).collect();
    let key = PrivateKeyDer::from_pem_slice(p.key_pem.as_bytes()).unwrap();
    let mut cc = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut sc = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    if resumption {
        sc.ticketer = ring::Ticketer::new().unwrap();
    } else {
        sc.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        cc.resumption = rustls::client::Resumption::disabled();
    }
    Box::new(R { cc: Arc::new(cc), sc: Arc::new(sc), suite })
}
