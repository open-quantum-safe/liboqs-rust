# Bindings to Open-Quantum-Safe's [liboqs][]

[![crates.io](https://img.shields.io/crates/v/oqs)](https://crates.io/crates/oqs)
[![crates.io/docs](https://img.shields.io/docsrs/oqs)](https://docs.rs/oqs/latest/oqs/)

This crate provides safe Rust wrappers around [liboqs][].
For the raw `ffi` bindings, see `oqs-sys`. For platform build prerequisites, OpenSSL setup, and
security notes, see the [repository README][root-readme].

[liboqs]: https://github.com/Open-Quantum-Safe/liboqs
[root-readme]: https://github.com/open-quantum-safe/liboqs-rust/blob/main/README.md

## Quick start

> **Note:** This README documents the current development branch (`main`). The published `0.11.0`
> crate on crates.io has a different feature set and bundles an older `liboqs` version (see
> [#320](https://github.com/open-quantum-safe/liboqs-rust/issues/320)). To use the feature list and
> examples documented here directly, run them from a checkout of `main` or depend on the Git
> repository; if you depend on `0.11.0` from crates.io, check that release's documentation for its
> supported features and algorithms.

Add `oqs` to your `Cargo.toml` (for example, using the latest published release on crates.io):

```toml
[dependencies]
oqs = "0.11.0"
```

Call `oqs::init()` before using any cryptographic operations. With the default `std` feature
enabled, `oqs::init()` is thread-safe and safe to call more than once.

```rust
use oqs::kem::{Algorithm, Kem};

fn main() -> oqs::Result<()> {
    oqs::init();
    let kem = Kem::new(Algorithm::MlKem768)?;
    let (pk, sk) = kem.keypair()?;
    let (ct, ss_sender) = kem.encapsulate(&pk)?;
    let ss_receiver = kem.decapsulate(&sk, &ct)?;
    assert_eq!(ss_sender, ss_receiver);
    Ok(())
}
```

### Runnable examples

Standalone examples for ML-KEM and ML-DSA are included in `examples/`:

```bash
cargo run -p oqs --example ml_kem
cargo run -p oqs --example ml_dsa
```

## Features

Default features enable `oqs-sys/openssl`, `kems`, `sigs`, and `std`.

- `std` (default): Build with `std` support, adding `std::error::Error` for `oqs::Error`,
  `Display` implementations for algorithm enums, and thread-safe `oqs::init()`. For `#![no_std]`
  usage, set `default-features = false` (which also disables `oqs-sys/openssl`) and re-enable the
  algorithms you need.
- `serde`: Enable `serde` serialization and deserialization support for `oqs` types.
- `rustcrypto`: Enable `signature` crate (`Signer` and `Verifier`) trait integration.
- `non_portable`: Disable runtime CPU feature detection and optimize for the host CPU
  (`OQS_DIST_BUILD=No`).
- `vendored`: Force building the bundled `liboqs` source via `oqs-sys/vendored` instead of probing
  for a compatible system `liboqs` first.
- `vendored_openssl`: Build and link a vendored OpenSSL via `oqs-sys/vendored_openssl` (implies
  `vendored`).
- `kems` (default): Compile with all supported KEMs enabled:
  - `bike` (enabled automatically with `kems` when building on non-Windows, non-32-bit ARM hosts;
    because the current build-script checks are host-based, behavior may differ when
    cross-compiling)
  - `classic_mceliece`
  - `frodokem`
  - `hqc`
  - `kyber`
  - `ml_kem`
  - `ntruprime`
- `sigs` (default): Compile with all supported signature schemes enabled:
  - `cross`
  - `falcon`
  - `mayo`
  - `ml_dsa`
  - `slh_dsa`: SLH-DSA (FIPS 205, based on SPHINCS+)
  - `uov`