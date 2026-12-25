## Summary

<!-- Describe what this PR changes, which crate(s) are affected, and why. -->

## Related Issues / Protocols

- Closes #
- Wire protocol spec updated (if applicable): `docs/protocols/EBDP_AND_TAINT.md`

## TCB & Security Checklist

- [ ] **Zero Runtime LLMs:** No probabilistic model inference sits inside any blocking enforcement path.
- [ ] **Zero Kernel Drivers:** Compiles and passes cleanly as cross-OS user-space Rust (Linux/macOS/Windows).
- [ ] **Memory Safety:** `#![forbid(unsafe_code)]` preserved across all 6 workspace crates (`intentseal-verify`, `caplock-token`, `caplock-taint`, `caplock-epoch`, `caplock-proxy`, and `caplock-cli`).
- [ ] **`no_std` Intact:** `cargo check -p intentseal-verify --no-default-features` passes cleanly.
- [ ] **Zero Warnings:** `cargo clippy --workspace --all-targets -- -D warnings` and `cargo fmt --all -- --check` pass cleanly.
- [ ] **Deterministic Tests:** Unit/property/wire-vector tests added or updated and passing (`cargo test --workspace`).
