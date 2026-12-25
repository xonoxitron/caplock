# Changelog

All notable changes to **CAPLOCK** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initialized standalone enterprise Git repository and cross-OS pure-Rust workspace (`edition = 2021`).
- Created custom Obsidian-Cyan visual brand identity (`docs/assets/logo.svg`) and comprehensive documentation (`README.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `docs/GETTING_STARTED.md`, `docs/protocols/EBDP_AND_TAINT.md`).
- Scaffolded 6 workspace crates compiling cleanly with zero warnings:
  - `intentseal-verify` (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`)
  - `caplock-token` (capability tokens, `agent_checksum`, `EBDP/v1`)
  - `caplock-taint` (`FIDES` `(C,I)` lattice, Hard Context Split, 16-byte `X-Caplock-Lineage`)
  - `caplock-epoch` (Sparse Epoch-Tree `<50 ms` revocation, 92-byte frame, Tiered CAP Lease)
  - `caplock-proxy` (L7 MCP/HTTP2 proxy, Keyless LLM Broker, 200-LoC `CHeaT` canary tripwire)
  - `caplock-cli` (`caplock` binary entrypoint)
- Added cross-OS CI matrix (Linux/macOS/Windows), security audit workflow (`cargo-audit` + `cargo-deny`), release workflow, multi-stage `Dockerfile`, `docker-compose.yml`, and developer `Makefile`.
