# Contributing to CAPLOCK

Thank you for your interest in contributing to **CAPLOCK** — the cross-OS cryptographic agentic authority, taint IFC, and keyless inference mesh.

## Non-Negotiable Architectural Invariants

Every pull request MUST preserve CAPLOCK's four core Trusted Computing Base (TCB) laws:

1. **Zero Runtime LLMs in the Enforcement Path:** No probabilistic model inference, prompt classifier, or neural judge may ever sit inside the authorization, revocation, taint, or proxy enforcement loop.
2. **Zero Kernel Drivers / Pure Cross-OS User-Space Rust:** CAPLOCK must build and pass tests natively on Linux, macOS, and Windows without Ring-0 drivers or OS-specific kernel modules. (Linux eBPF enforcement is bridged out-of-process via the open 16-byte `X-Caplock-Lineage` and `KillSignal/v1` protocols.)
3. **Memory Safety & Minimal TCB (`#![forbid(unsafe_code)]`):** All 6 workspace crates (`intentseal-verify`, `caplock-token`, `caplock-taint`, `caplock-epoch`, `caplock-proxy`, and `caplock-cli`) enforce `#![forbid(unsafe_code)]`. Any dependency introduced must pass `cargo deny check` and use pure-Rust cryptography (`rustls`, `ed25519-dalek`, `blake3`, `sha2`) with zero OpenSSL linking.
4. **`#![no_std]` Compatibility for `intentseal-verify`:** Because `intentseal-verify` is shared across `CAPLOCK`, `IRONFORGE`, WASI sandboxes, and embedded verifiers, it must always compile cleanly with `--no-default-features` (`core` + `alloc` only).

## Development Workflow

### Prerequisites

- Rust stable toolchain (`rustc 1.85+`, tested on `1.96.0`) with `rustfmt` and `clippy`
- Optional: `cargo-audit` and `cargo-deny` for security/license compliance checks
- Optional: Docker 24+ for local container testing

### Local Verification Checklist

Before opening a pull request, run the full local gate:

```bash
make fmt          # Check formatting (rustfmt.toml)
make lint         # cargo clippy --workspace --all-targets -- -D warnings
make test-nostd   # Verify intentseal-verify compiles under #![no_std] + alloc
make test         # Run full workspace unit & integration tests
```

### Commit & Pull Request Conventions

- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat(token): ...`, `fix(epoch): ...`, `sec(taint): ...`, `docs(protocol): ...`).
- Keep PRs scoped to one crate or one wire-protocol change.
- Any modification to `IntentSeal/v1`, `EBDP/v1`, `X-Caplock-Lineage`, `EpochRevocationFrame/v1`, `KillSignal/v1`, or `ContainmentTrigger/v1` MUST update [`docs/protocols/EBDP_AND_TAINT.md`](docs/protocols/EBDP_AND_TAINT.md) and include deterministic golden test vectors.
- All code contributions are licensed under the [Apache License 2.0](LICENSE).

## Reporting Security Issues

Do **not** open a public GitHub issue for suspected cryptographic, authorization-bypass, taint-laundering, or revocation bugs. Follow [SECURITY.md](SECURITY.md) for coordinated disclosure.
