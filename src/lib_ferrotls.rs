use crate::{Lib, Peer, Pki, Suite};
use ferrotls::api::{pem_load, ClientConfig, ClientSession, KeyExchangeGroup, PeerName, ServerConfig, ServerSession, Session, Tls13Suite, TrustRoots};
use std::io::{Read, Write};
use std::ops::DerefMut;
use std::sync::Arc;

struct F {
    cc: Arc<ClientConfig>,
    sc: Arc<ServerConfig>,
    suite: Suite,
}

struct P<S: DerefMut<Target = Session>> {
    s: S,
}

impl<S: DerefMut<Target = Session>> Peer for P<S> {
    fn feed(&mut self, data: &[u8]) {
        let mut rd = data;
        while !rd.is_empty() {
            self.s.recv_from(&mut rd).unwrap();
            self.s.advance().unwrap();
        }
    }
    fn out(&mut self) -> Vec<u8> {
        self.s.advance().unwrap();
        let mut wire = Vec::new();
        while self.s.has_output() {
            self.s.send_to(&mut wire).unwrap();
        }
        wire
    }
    fn done(&self) -> bool {
        !self.s.is_handshaking()
    }
    fn send(&mut self, data: &[u8]) {
        self.s.writer().write_all(data).unwrap();
    }
    fn recv(&mut self) -> usize {
        let mut n = 0;
        let mut buf = [0u8; 16384];
        let mut r = self.s.reader();
        loop {
            match r.read(&mut buf) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        n
    }
    fn resumed(&self) -> bool {
        // the Session-level query lives on the client and server types; both Deref to Session
        self.s.resumed() == Some(true)
    }
}

impl Lib for F {
    fn name(&self) -> String {
        format!("FerroTLS 0.1.0-alpha.1 (TLS 1.3, X25519, {})", self.suite.name())
    }
    fn client(&self) -> Box<dyn Peer> {
        Box::new(P { s: ClientSession::new(self.cc.clone(), PeerName::try_from("localhost").map(|n| n.to_owned()).unwrap()).unwrap() })
    }
    fn server(&self) -> Box<dyn Peer> {
        Box::new(P { s: ServerSession::new(self.sc.clone()).unwrap() })
    }
}

pub fn make(p: &Pki, suite: Suite, resumption: bool) -> Box<dyn Lib> {
    let suites = [match suite {
        Suite::Aes128 => Tls13Suite::Aes128GcmSha256,
        Suite::ChaCha => Tls13Suite::ChaCha20Poly1305Sha256,
    }];
    let mut roots = TrustRoots::empty();
    roots.add_parsable_certificates(pem_load::certs(&p.ca_pem).unwrap());
    let cc = ClientConfig::new(&roots).unwrap().tls13_only().with_groups(&[KeyExchangeGroup::X25519]).unwrap().with_tls13_suites(&suites).unwrap();
    let mut sc = ServerConfig::new(pem_load::certs(&p.cert_pem).unwrap(), pem_load::private_key(&p.key_pem).unwrap().unwrap())
        .unwrap()
        .tls13_only()
        .with_groups(&[KeyExchangeGroup::X25519])
        .unwrap()
        .with_tls13_suites(&suites)
        .unwrap();
    if resumption {
        sc = sc.with_session_tickets(None).unwrap();
    }
    Box::new(F { cc: Arc::new(cc), sc: Arc::new(sc), suite })
}
