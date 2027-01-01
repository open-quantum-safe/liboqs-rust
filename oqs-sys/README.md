# FFI Rust binding to [Open Quantum Safe][oqs]'s [liboqs][]

[![crates.io](https://img.shields.io/crates/v/oqs-sys)](https://crates.io/crates/oqs-sys)
[![crates.io/docs](https://img.shields.io/docsrs/oqs-sys)](https://docs.rs/oqs/latest/oqs-sys/)

This crate provides the unsafe `ffi` bindings to [liboqs][].

## Features

* `vendored` (default): Compile the included version of liboqs instead of linking to the system version.
* `openssl` (default): Compile with OpenSSL features (mostly symmetric cryptography)
* `non_portable`: Don't build a portable library.
* `kems` (default): Compile with all KEMs enabled
    * `bike`  (only on non-Windows)
    * `classic_mceliece`
    * `frodokem`
    * `hqc`
    * `kyber`
    * `ml_kem`
    * `ntruprime`
* `sigs` (default): Compile with all signature schemes enabled
    * `cross`
    * `dilithium`
    * `falcon`
    * `mayo`
    * `ml_dsa`
    * `slh_dsa`: SPHINCS+
    * `uov`

[oqs]: https://openquantumsafe.org
[liboqs]: https://github.com/Open-Quantum-Safe/liboqs

## Reproducible builds

Set `OQS_REPRODUCIBLE_BUILD=1` to enable reproducibility settings
when building the vendored liboqs library.

Leave the variable unset or set it to `0` for default build behavior.
Other values and unsupported targets produce a warning.

On macOS, this sets `ZERO_AR_DATE=1` for the native CMake build and
enables C compiler source-path remapping. On Linux, it enables
C compiler source-path remapping.

Checkout paths containing spaces are supported. Paths containing
characters that cannot be safely represented in the compiler flag
are rejected with an explicit diagnostic.

The setting does not configure Rust compiler path remapping.
For a fresh repository checkout, initialize the submodule and
generate a dependency lockfile from the workspace root:

    git submodule update --init --recursive
    cargo generate-lockfile

Reuse the same `Cargo.lock` in each independent checkout rather than
resolving dependencies separately for each build.

Configure Rust path remapping separately:

    export OQS_REPRODUCIBLE_BUILD=1
    export CARGO_INCREMENTAL=0
    export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$(pwd -P)=/src"

    cargo build --release --locked -p oqs --features vendored

`CARGO_ENCODED_RUSTFLAGS` preserves individual compiler arguments,
including paths containing spaces.

When using a `CARGO_TARGET_DIR` outside the checkout, remap that
directory as well because generated Rust bindings reside in the
build output directory:

    export CARGO_TARGET_DIR=/absolute/path/to/build-output
    mkdir -p "$CARGO_TARGET_DIR"
    export CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd -P)"

    export CARGO_ENCODED_RUSTFLAGS="$(
        printf '%s\037%s' \
            "--remap-path-prefix=$(pwd -P)=/src" \
            "--remap-path-prefix=$CARGO_TARGET_DIR=/target"
    )"

    cargo build --release --locked -p oqs --features vendored

Use a separate target directory for each independent build.
Preserve any additional required Rust compiler flags consistently
across both builds.

Use identical Rust and native toolchains, dependency versions,
features, SDKs, external libraries, and build profiles.

This option applies only when building the vendored liboqs source.
It does not affect an installed system liboqs library.

When using `oqs-sys` as a dependency, enable the environment
variable in the consuming project's build environment and reuse
the consuming project's lockfile. Rust path remapping may also
need to cover dependency sources under `CARGO_HOME` and any
separately configured build directories. Reproducibility across
different Cargo registry locations has not yet been verified.

Reproducibility has been verified on macOS ARM64 using independent
source directories, including paths containing spaces, and
independent external target directories. Linux x86_64
reproducibility was also reported for the original implementation;
the revised path handling still requires Linux validation.

Reproducibility across different platforms or toolchain versions
is not guaranteed.
