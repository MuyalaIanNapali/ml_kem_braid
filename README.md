# ML-KEM-BRAID

A Rust implementation of an ML-KEM-768-based asynchronous key-establishment and ratcheting protocol.

ML-KEM-BRAID uses the incremental ML-KEM-768 API to exchange cryptographic material over multiple messages. Its protocol state machine coordinates the exchange, while chunk encoding and decoding allow larger values to be transported in smaller pieces with parity-based recovery.

## Features

- **ML-KEM-768** — built on the incremental ML-KEM-768 implementation provided by `libcrux-ml-kem`.
- **State-based protocol flow** — models the sending and receiving sides as explicit protocol states.
- **Chunked transport** — splits protocol data into fixed-size chunks.
- **Parity-based recovery** — uses arithmetic over GF(2¹⁶) to reconstruct data when enough chunks are available.
- **Message authentication** — derives authentication keys and verifies protocol data using HMAC-SHA-256.
- **Epoch tracking** — associates protocol messages and derived secrets with an epoch.

## Requirements

- Rust toolchain with **Rust 2024 edition** support
- Cargo

## Getting started

Clone the repository and build the project:

```bash
git clone <repository-url>
cd ml_kem_braid
cargo build
```

Run the available tests with:

```bash
cargo test
```

## Project structure

```text
.
├── Cargo.toml
├── Cargo.lock
├── LICENSE
└── src/
    ├── lib.rs
    └── ml_kem_braid/
        ├── states.rs        # Protocol state machine
        ├── send.rs          # Sending transitions
        ├── receive.rs       # Receiving transitions
        ├── kem.rs           # ML-KEM-768 operations
        ├── encoder.rs       # Chunk encoding and parity generation
        ├── decoder.rs       # Chunk collection and reconstruction
        ├── gf16.rs          # GF(2¹⁶) arithmetic
        ├── matrix_utils.rs  # Matrix operations for parity coding
        ├── authenticator.rs # Message authentication
        ├── kdf.rs           # Key derivation
        └── util.rs          # Shared utilities
```

## Dependencies

The main cryptographic and supporting dependencies include:

- [`libcrux-ml-kem`](https://crates.io/crates/libcrux-ml-kem) — ML-KEM-768 implementation
- [`sha2`](https://crates.io/crates/sha2) and [`sha3`](https://crates.io/crates/sha3) — hash functions
- [`hkdf`](https://crates.io/crates/hkdf) — key derivation
- [`libcrux-hmac`](https://crates.io/crates/libcrux-hmac) — HMAC
- [`subtle`](https://crates.io/crates/subtle) — constant-time utilities
- [`rand`](https://crates.io/crates/rand) — system randomness
- [`thiserror`](https://crates.io/crates/thiserror) — error types

## Project status

This repository is an implementation in progress. The public API and protocol behavior may change. Review the source and validate the implementation for your intended use before integrating it into another system.

**Security notice:** This project has not been established as independently audited or production-ready. Do not rely on it for protecting sensitive data without a thorough security review and testing.

## License

This project is licensed under the [MIT License](LICENSE).
