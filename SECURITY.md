# Security Policy

## Supported Versions

CAPLOCK is currently in pre-1.0 active development (`0.1.x`). Security fixes are backported to the active `main` branch and the latest tagged minor release.

| Version | Supported |
| --- | :---: |
| `main` (`0.1.x`) | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, report vulnerabilities privately through one of the following channels:

1. **GitHub Private Vulnerability Reporting** *(preferred)*: Submit a private advisory directly at [https://github.com/xonoxitron/caplock/security/advisories/new](https://github.com/xonoxitron/caplock/security/advisories/new) (or via the repository's **Security -> Advisories -> Report a vulnerability** workflow).
2. **Direct Maintainer Contact:** Contact [`@xonoxitron`](https://github.com/xonoxitron) privately via GitHub.

Please include:

- Affected crate(s) (`intentseal-verify`, `caplock-token`, `caplock-taint`, `caplock-epoch`, `caplock-proxy`, `caplock-cli`) and commit SHA or release version
- Wire protocol or invariant violated (e.g., `IntentSeal/v1` canonicalization ambiguity, Biscuit attenuation bypass, `EBDP/v1` replay/substitution, `(C,I)` context-split escape, `X-Caplock-Lineage` MAC forgery, or Epoch CAP lease bypass)
- Minimal deterministic proof-of-concept test or golden vector

## Response SLA

- **Acknowledgement:** Within **24 hours** of receipt
- **Triage & Severity Classification (CVSS 4.0 + TCB impact):** Within **72 hours**
- **Remediation Target:**
  - **Critical (authz bypass, signature forgery, taint escape, revocation bypass):** Patch & advisory within **7 days**
  - **High:** Within **14 days**
  - **Medium / Low:** Next scheduled minor release

## Security Scope & Out-of-Band Trust Assumptions

CAPLOCK assumes that all LLMs, prompt contexts, external RAG/MCP content, and untrusted agent workers are **100% adversarial**. Vulnerabilities that break deterministic enforcement inside CAPLOCK's Rust TCB are strictly **in scope**, including:

- RFC 8785 JCS canonicalization discrepancies or signature malleability in `intentseal-verify` or `EBDP/v1`
- Non-monotonic capability attenuation, `agent_checksum` mismatch acceptance, or replay-ring bypass in `caplock-token`
- Violations of the Hard Context Split invariant (`C=SECRET && I=UNTRUSTED` coexisting in one window) or unauthorized sink transitions in `caplock-taint`
- Prefix-matching errors, Epoch rollback, or Tier-0 fail-open behavior beyond the `2.0 s` lease threshold in `caplock-epoch`
- Upstream API key leakage, USD/token circuit-breaker bypass, or `CHeaT` canary false-negative/state-mutation bugs in `caplock-proxy`

See [THREAT_MODEL.md](THREAT_MODEL.md) for the complete C1–C10 adversarial hardening matrix and explicitly documented residual risk boundaries.
