# FerroTLS Bench

FerroTLS Bench is a development benchmarking project designed to evaluate FerroTLS alongside established TLS implementations, including rustls and OpenSSL, under a consistent in-memory workload.

The project focuses on measuring TLS library processing performance without introducing network transport overhead. TLS communication takes place through in-memory byte buffers, allowing client-side and server-side processing costs to be measured separately.

## Compared Implementations

- **FerroTLS** — The Rust-based TLS implementation developed within the Ferro ecosystem.
- **rustls** — A Rust-based TLS implementation using the ring cryptographic provider.
- **OpenSSL** — A widely used TLS and cryptographic library.

## Benchmark Configuration

The benchmark uses a consistent configuration across the compared implementations:

- TLS 1.3
- X25519 key exchange
- ECDSA P-256 certificates
- Certificate-chain verification
- Hostname verification
- AES-128-GCM-SHA256
- CHACHA20-POLY1305-SHA256
- Single-threaded execution
- Full TLS handshakes
- Resumed TLS handshakes
- Bulk application-data encryption and decryption

## Benchmark Metrics

FerroTLS Bench measures the following operations:

| Metric | Description |
|---|---|
| Full Handshake (Client) | Client-side full handshake processing rate |
| Full Handshake (Server) | Server-side full handshake processing rate |
| Resumed Handshake (Client) | Client-side resumed handshake processing rate |
| Resumed Handshake (Server) | Server-side resumed handshake processing rate |
| Send Throughput | Application-data encryption and sending throughput |
| Receive Throughput | Application-data receiving and decryption throughput |

Handshake rates are calculated using accumulated CPU time for the relevant side. They do not represent end-to-end network connection rates.

## Requirements

- Rust toolchain
- Cargo
- OpenSSL development libraries
- FerroTLS source tree
- FerroCrypto source tree

**Dependency note:** The current Cargo manifest uses local path dependencies for FerroTLS and FerroCrypto. Their sibling source directories must be available at the paths specified in `Cargo.toml`.

This repository is therefore not currently a standalone build.

## Running the Benchmark

Run the benchmark from the repository directory:

```bash
cargo run --release
```

### Command-Line Arguments

```text
ferrotls-bench [runs] [seconds-per-run] [bulk-MiB]
```

Default configuration:

```text
5 1.5 128
```

Example:

```bash
cargo run --release -- 5 1.5 128
```

The benchmark prints its results in CSV format to standard output.

## Recorded Results

The repository includes:

`results-2026-12-26.csv`

This file contains a recorded benchmark result set from December 26, 2026.

Benchmark results are specific to the hardware, operating system, Rust compiler, dependency versions, and build configuration used during execution.

They should not be interpreted as universal performance rankings or guarantees.

## Benchmark Methodology

- All TLS communication takes place in memory.
- No network sockets are used.
- Client and server processing are measured separately.
- Each implementation is benchmarked in repeated runs.
- Median, minimum, and maximum measurements are reported.
- Bulk throughput is measured after handshake completion.
- The benchmark executes in a single-threaded configuration.

## Scope and Limitations

FerroTLS Bench is intended for development, engineering analysis, and comparative performance measurement.

It is not a general-purpose TLS benchmarking suite and does not measure network latency, real-world connection establishment, or production deployment performance.

Comparisons should be made using the same machine, operating system, compiler configuration, and workload.

## Project Status

FerroTLS Bench is a development benchmarking tool within the FerroTLS ecosystem.

It is separate from the published FerroTLS library and is not intended to be published as a standalone Cargo package.

## Licensing

No repository-level license has been declared for FerroTLS Bench.

The licensing terms of FerroTLS, FerroCrypto, and all third-party dependencies should be reviewed independently.

## Repository

Source code and benchmark development:

https://github.com/ferrotls/ferrotls-bench
