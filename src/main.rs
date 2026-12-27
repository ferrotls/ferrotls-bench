//! Same-machine, in-memory comparison of FerroTLS, rustls (ring provider) and OpenSSL, in the style of rustls.dev/perf:
//! full handshakes, resumed handshakes, bulk data sent and received. No sockets: every library talks to its peer through byte buffers, so the
//! numbers are the library's CPU cost, not the kernel's. Each side's calls are timed separately ("per core": what one core could do for that side).
//! TLS 1.3, X25519, ECDSA P-256 certificate (chain verified, name checked), one thread.
//!
//!   ferrotls-bench [runs] [seconds-per-run] [bulk-MiB]      defaults 5 1.5 128
use ferrocrypto::encoding::x509_build::{CaParams, CertificateAuthority, LeafParams};
use std::time::{Duration, Instant};

mod lib_ferrotls;
mod lib_openssl;
mod lib_rustls;

pub trait Peer {
    /// Hand received TLS bytes to the library and let it process them (handshake, decryption).
    fn feed(&mut self, data: &[u8]);
    /// Take the TLS bytes the library wants to send.
    fn out(&mut self) -> Vec<u8>;
    fn done(&self) -> bool;
    /// Encrypt application data (queued as TLS bytes for `out`).
    fn send(&mut self, data: &[u8]);
    /// Drain decrypted application data; returns how many bytes.
    fn recv(&mut self) -> usize;
    fn resumed(&self) -> bool;
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Suite {
    Aes128,
    ChaCha,
}
impl Suite {
    fn name(self) -> &'static str {
        match self {
            Suite::Aes128 => "TLS_AES_128_GCM_SHA256",
            Suite::ChaCha => "TLS_CHACHA20_POLY1305_SHA256",
        }
    }
}

pub struct Pki {
    pub ca_pem: String,
    pub cert_pem: String,
    pub key_pem: String,
}

pub trait Lib {
    fn name(&self) -> String;
    fn client(&self) -> Box<dyn Peer>;
    fn server(&self) -> Box<dyn Peer>;
}

pub type Factory = fn(&Pki, Suite, bool) -> Box<dyn Lib>; // (pki, suite, resumption on)

struct Timed {
    c: Duration,
    s: Duration,
}

fn time<R>(acc: &mut Duration, f: impl FnOnce() -> R) -> R {
    let t = Instant::now();
    let r = f();
    *acc += t.elapsed();
    r
}

/// One handshake (plus the post-handshake tickets). Adds each side's CPU time to `t`.
fn handshake(c: &mut dyn Peer, s: &mut dyn Peer, t: &mut Timed) {
    // the client speaks first: a first call to `out` makes it produce its ClientHello
    for _ in 0..30 {
        let a = time(&mut t.c, || c.out());
        if !a.is_empty() {
            time(&mut t.s, || s.feed(&a));
        }
        let b = time(&mut t.s, || s.out());
        if !b.is_empty() {
            time(&mut t.c, || c.feed(&b));
        }
        if a.is_empty() && b.is_empty() {
            assert!(c.done() && s.done(), "handshake stalled");
            return;
        }
    }
    panic!("handshake did not finish");
}

fn median(v: &mut Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

#[derive(Default, Clone)]
struct Stat {
    runs: Vec<f64>,
}
impl Stat {
    fn push(&mut self, x: f64) {
        self.runs.push(x);
    }
    fn med(&self) -> f64 {
        median(&mut self.runs.clone())
    }
    fn min(&self) -> f64 {
        self.runs.iter().cloned().fold(f64::MAX, f64::min)
    }
    fn max(&self) -> f64 {
        self.runs.iter().cloned().fold(0.0, f64::max)
    }
}

#[derive(Default, Clone)]
struct Result {
    full_srv: Stat,
    full_cli: Stat,
    res_srv: Stat,
    res_cli: Stat,
    send: Stat,
    recv: Stat,
}

fn run_handshakes(lib: &dyn Lib, secs: f64, resumed: bool) -> (f64, f64) {
    let mut t = Timed { c: Duration::ZERO, s: Duration::ZERO };
    let mut n = 0u64;
    if resumed {
        // warm up: one full handshake so the client holds a ticket
        let (mut c, mut s) = (lib.client(), lib.server());
        let mut w = Timed { c: Duration::ZERO, s: Duration::ZERO };
        handshake(&mut *c, &mut *s, &mut w);
    }
    let start = Instant::now();
    while start.elapsed().as_secs_f64() < secs {
        let (mut c, mut s) = (lib.client(), lib.server());
        handshake(&mut *c, &mut *s, &mut t);
        if resumed {
            assert!(c.resumed() && s.resumed(), "{}: handshake was not a resumption (client {}, server {})", lib.name(), c.resumed(), s.resumed());
        } else {
            assert!(!c.resumed(), "{}: unexpected resumption", lib.name());
        }
        n += 1;
    }
    (n as f64 / t.s.as_secs_f64(), n as f64 / t.c.as_secs_f64())
}

fn run_bulk(lib: &dyn Lib, mib: usize) -> (f64, f64) {
    let (mut c, mut s) = (lib.client(), lib.server());
    let mut w = Timed { c: Duration::ZERO, s: Duration::ZERO };
    handshake(&mut *c, &mut *s, &mut w);
    let chunk = vec![0x5au8; 16 * 1024];
    let total = mib * 1024 * 1024;
    let (mut send_t, mut recv_t) = (Duration::ZERO, Duration::ZERO);
    let (mut sent, mut got) = (0usize, 0usize);
    while sent < total {
        let wire = {
            let t = Instant::now();
            c.send(&chunk);
            let o = c.out();
            send_t += t.elapsed();
            o
        };
        sent += chunk.len();
        let t = Instant::now();
        s.feed(&wire);
        got += s.recv();
        recv_t += t.elapsed();
    }
    assert_eq!(got, sent, "{}: received byte count differs", lib.name());
    let mb = total as f64 / 1e6;
    (mb / send_t.as_secs_f64(), mb / recv_t.as_secs_f64())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let runs: usize = args.get(1).and_then(|a| a.parse().ok()).unwrap_or(5);
    let secs: f64 = args.get(2).and_then(|a| a.parse().ok()).unwrap_or(1.5);
    let bulk: usize = args.get(3).and_then(|a| a.parse().ok()).unwrap_or(128);

    let ca = CertificateAuthority::create(CaParams::new("bench CA", 30)).unwrap();
    let leaf = ca.issue_leaf(&LeafParams::for_names(&["localhost"], 3).unwrap()).unwrap();
    let pki = Pki { ca_pem: ca.cert_pem(), cert_pem: leaf.cert_pem(), key_pem: String::from_utf8(leaf.key_pkcs8_pem().unwrap().expose().to_vec()).unwrap() };

    let factories: Vec<(&str, Factory)> = vec![
        ("FerroTLS", lib_ferrotls::make),
        ("rustls", lib_rustls::make),
        ("OpenSSL", lib_openssl::make),
    ];
    println!("# runs={runs} seconds/run={secs} bulk={bulk} MiB, single thread, in memory, TLS 1.3, X25519, ECDSA P-256 certificate");
    let mut results: Vec<(String, Suite, Result)> = Vec::new();
    for suite in [Suite::Aes128, Suite::ChaCha] {
        for (label, f) in &factories {
            let full = f(&pki, suite, false);
            let res = f(&pki, suite, true);
            let mut r = Result::default();
            // interleave the libraries across runs elsewhere? one library at a time keeps caches warm; runs are repeated and the spread is reported
            for _ in 0..runs {
                let (s, c) = run_handshakes(&*full, secs, false);
                r.full_srv.push(s);
                r.full_cli.push(c);
                let (s, c) = run_handshakes(&*res, secs, true);
                r.res_srv.push(s);
                r.res_cli.push(c);
                let (snd, rcv) = run_bulk(&*full, bulk);
                r.send.push(snd);
                r.recv.push(rcv);
            }
            println!("{label} {:?}: done ({})", suite, full.name());
            results.push((format!("{} [{}]", label, full.name()), suite, r));
        }
    }
    println!("\nsuite,library,metric,median,min,max");
    for (label, suite, r) in &results {
        for (m, s) in [
            ("full_handshakes_per_s_server", &r.full_srv),
            ("full_handshakes_per_s_client", &r.full_cli),
            ("resumed_handshakes_per_s_server", &r.res_srv),
            ("resumed_handshakes_per_s_client", &r.res_cli),
            ("send_MB_per_s", &r.send),
            ("receive_MB_per_s", &r.recv),
        ] {
            println!("{},{},{},{:.1},{:.1},{:.1}", suite.name(), label, m, s.med(), s.min(), s.max());
        }
    }
}
