use crate::{Lib, Peer, Pki, Suite};
use openssl::pkey::PKey;
use openssl::ssl::{ErrorCode, Ssl, SslContext, SslMethod, SslOptions, SslSession, SslSessionCacheMode, SslStream, SslVerifyMode, SslVersion};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::X509;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Mem {
    rx: VecDeque<u8>,
    tx: Vec<u8>,
}
impl Read for Mem {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.rx.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let (a, _) = self.rx.as_slices();
        let n = a.len().min(buf.len());
        buf[..n].copy_from_slice(&a[..n]);
        self.rx.drain(..n);
        Ok(n)
    }
}
impl Write for Mem {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tx.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct O {
    s: SslStream<Mem>,
    client: bool,
    started: bool,
    done: bool,
    pending: usize,
}

impl O {
    fn drive(&mut self) {
        if !self.done {
            let r = if !self.started {
                self.started = true;
                if self.client { self.s.connect() } else { self.s.accept() }
            } else {
                self.s.do_handshake()
            };
            match r {
                Ok(()) => self.done = true,
                Err(e) if e.code() == ErrorCode::WANT_READ || e.code() == ErrorCode::WANT_WRITE => {}
                Err(e) => panic!("openssl handshake: {e}"),
            }
        }
        if self.done {
            // process post-handshake messages (TLS 1.3 session tickets) and any application data
            let mut sink = [0u8; 16384];
            loop {
                match self.s.ssl_read(&mut sink) {
                    Ok(0) => break,
                    Ok(k) => { self.pending += k; continue }
                    Err(e) if e.code() == ErrorCode::WANT_READ => break,
                    Err(e) => panic!("openssl read: {e}"),
                }
            }
        }
    }
}

impl Drop for O {
    fn drop(&mut self) {
        // OpenSSL marks a session as not resumable when its connection is freed without a close_notify having been sent
        let _ = self.s.shutdown();
    }
}

impl Peer for O {
    fn feed(&mut self, data: &[u8]) {
        self.s.get_mut().rx.extend(data.iter());
        self.drive();
    }
    fn out(&mut self) -> Vec<u8> {
        if !self.started {
            self.drive();
        }
        std::mem::take(&mut self.s.get_mut().tx)
    }
    fn done(&self) -> bool {
        self.done
    }
    fn send(&mut self, data: &[u8]) {
        self.s.write_all(data).unwrap();
    }
    fn recv(&mut self) -> usize {
        let mut n = std::mem::take(&mut self.pending);
        let mut buf = [0u8; 16384];
        loop {
            match self.s.ssl_read(&mut buf) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.code() == ErrorCode::WANT_READ => break,
                Err(e) => panic!("openssl read: {e}"),
            }
        }
        n
    }
    fn resumed(&self) -> bool {
        self.s.ssl().session_reused()
    }
}

struct L {
    cctx: SslContext,
    sctx: SslContext,
    ticket: Arc<Mutex<Option<SslSession>>>,
    resumption: bool,
    suite: Suite,
}

impl Lib for L {
    fn name(&self) -> String {
        format!("{} (TLS 1.3, X25519, {})", openssl::version::version(), self.suite.name())
    }
    fn client(&self) -> Box<dyn Peer> {
        let mut ssl = Ssl::new(&self.cctx).unwrap();
        ssl.set_hostname("localhost").unwrap();
        ssl.param_mut().set_host("localhost").unwrap();
        if self.resumption {
            if let Some(sess) = self.ticket.lock().unwrap().clone() {
                unsafe { ssl.set_session(&sess).unwrap() };
            }
        }
        Box::new(O { s: SslStream::new(ssl, Mem::default()).unwrap(), client: true, started: false, done: false, pending: 0 })
    }
    fn server(&self) -> Box<dyn Peer> {
        let ssl = Ssl::new(&self.sctx).unwrap();
        Box::new(O { s: SslStream::new(ssl, Mem::default()).unwrap(), client: false, started: false, done: false, pending: 0 })
    }
}

pub fn make(p: &Pki, suite: Suite, resumption: bool) -> Box<dyn Lib> {
    let ticket: Arc<Mutex<Option<SslSession>>> = Arc::new(Mutex::new(None));
    let mut sb = SslContext::builder(SslMethod::tls_server()).unwrap();
    sb.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    sb.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    sb.set_ciphersuites(suite.name()).unwrap();
    sb.set_groups_list("X25519").unwrap();
    let chain = X509::stack_from_pem(p.cert_pem.as_bytes()).unwrap();
    sb.set_certificate(&chain[0]).unwrap();
    sb.set_private_key(&PKey::private_key_from_pem(p.key_pem.as_bytes()).unwrap()).unwrap();
    sb.set_session_id_context(b"bench").unwrap();
    if resumption {
        sb.set_num_tickets(1).unwrap();
        sb.set_session_cache_mode(SslSessionCacheMode::SERVER);
    } else {
        sb.set_options(SslOptions::NO_TICKET);
        sb.set_session_cache_mode(SslSessionCacheMode::OFF);
        sb.set_num_tickets(0).unwrap();
    }
    let mut cb = SslContext::builder(SslMethod::tls_client()).unwrap();
    cb.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    cb.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    cb.set_ciphersuites(suite.name()).unwrap();
    cb.set_groups_list("X25519").unwrap();
    let mut store = X509StoreBuilder::new().unwrap();
    store.add_cert(X509::from_pem(p.ca_pem.as_bytes()).unwrap()).unwrap();
    cb.set_cert_store(store.build());
    cb.set_verify(SslVerifyMode::PEER);
    if resumption {
        cb.set_session_cache_mode(SslSessionCacheMode::CLIENT);
        let slot = ticket.clone();
        cb.set_new_session_callback(move |_, sess| {
                        *slot.lock().unwrap() = Some(sess);
        });
    } else {
        cb.set_session_cache_mode(SslSessionCacheMode::OFF);
    }
    Box::new(L { cctx: cb.build(), sctx: sb.build(), ticket, resumption, suite })
}
