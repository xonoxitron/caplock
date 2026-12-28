//! End-to-end integration tests for the `caplock` enterprise CLI binary.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::Duration;

use intentseal_verify::ed25519_verifying_key_from_seed;
use serde_json::Value;

fn caplock_bin() -> &'static str {
    env!("CARGO_BIN_EXE_caplock")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn run_caplock(args: &[&str]) -> std::process::Output {
    Command::new(caplock_bin())
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("failed executing caplock binary")
}

#[test]
fn cli_demo_end_to_end_text_and_json() {
    // 1. Human-readable Obsidian-Cyan demo (exit 0)
    let text_out = run_caplock(&["demo", "--no-color"]);
    assert!(
        text_out.status.success(),
        "caplock demo failed: stderr={}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(stdout.contains("ALL 9/9 LIVE CAPLOCK DEFENSES PROVED"));
    assert!(stdout.contains("MANIFEST_DRIFT"));
    assert!(stdout.contains("TAINT_VIOLATION"));
    assert!(stdout.contains("SPEND_CAP_EXCEEDED"));
    assert!(stdout.contains("REVOKED_EPOCH"));
    assert!(stdout.contains("SSRF_BLOCKED"));

    // 2. Machine-readable --json demo
    let json_out = run_caplock(&["demo", "--json"]);
    assert!(
        json_out.status.success(),
        "caplock demo --json failed: stdout={} stderr={}",
        String::from_utf8_lossy(&json_out.stdout),
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: Value =
        serde_json::from_slice(&json_out.stdout).expect("demo --json must output valid JSON");
    assert_eq!(parsed["all_defenses_passed"], Value::Bool(true));
    assert!(
        parsed["total_elapsed_ms"]
            .as_f64()
            .expect("total_elapsed_ms")
            < 5_000.0,
        "demo should finish rapidly (target <1s in release)"
    );
    assert_eq!(
        parsed["defense_1_frost_seal"]["host_tpm_spoof_rejected"],
        true
    );
    assert_eq!(parsed["defense_2_authorized_l7"]["http_status"], 200);
    assert_eq!(
        parsed["defense_2_authorized_l7"]["lineage_mac_verified"],
        true
    );
    assert_eq!(
        parsed["defense_2_authorized_l7"]["ocsf_receipt_verified"],
        true
    );
    assert_eq!(parsed["defense_3_ebdp_defenses"]["replay_status"], 403);
    assert_eq!(
        parsed["defense_3_ebdp_defenses"]["substitution_status"],
        403
    );
    assert_eq!(parsed["defense_4_mcp_rug_pull"]["mutated_list_status"], 403);
    assert_eq!(
        parsed["defense_4_mcp_rug_pull"]["mutated_error"],
        "MANIFEST_DRIFT"
    );
    assert_eq!(parsed["defense_5_apex_taint"]["apex_shell_status"], 403);
    assert_eq!(parsed["defense_5_apex_taint"]["context_split_status"], 403);
    assert_eq!(
        parsed["defense_6_keyless_llm"]["static_key_leak_status"],
        403
    );
    assert_eq!(parsed["defense_6_keyless_llm"]["spend_cap_status"], 429);
    assert_eq!(parsed["defense_7_live_kill_signal"]["nodes_revoked"], 1000);
    assert_eq!(
        parsed["defense_7_live_kill_signal"]["child_after_kill_status"],
        403
    );
    assert_eq!(
        parsed["defense_7_live_kill_signal"]["child_after_kill_error"],
        "REVOKED_EPOCH"
    );
    assert_eq!(
        parsed["defense_7_live_kill_signal"]["sibling_after_kill_status"],
        200
    );
    assert_eq!(
        parsed["defense_8_wasmi_c7_declassifier"]["spoofed_header_bypass_status"],
        403
    );
    assert_eq!(
        parsed["defense_8_wasmi_c7_declassifier"]["spoofed_header_bypass_error"],
        "MANIFEST_DRIFT"
    );
    assert_eq!(
        parsed["defense_8_wasmi_c7_declassifier"]["malicious_payload_wasm_status"],
        403
    );
    assert_eq!(
        parsed["defense_8_wasmi_c7_declassifier"]["verified_wasm_ok_status"],
        200
    );
    assert_eq!(
        parsed["defense_8_wasmi_c7_declassifier"]["upstream_received_canonical_jcs"],
        r#"{"category":"billing_inquiry"}"#
    );
    assert_eq!(
        parsed["defense_9_ssrf_imds_defense"]["imds_ipv4_status"],
        403
    );
    assert_eq!(
        parsed["defense_9_ssrf_imds_defense"]["imds_ipv4_error"],
        "SSRF_BLOCKED"
    );
    assert_eq!(
        parsed["defense_9_ssrf_imds_defense"]["imds_ipv6_status"],
        403
    );
    assert_eq!(
        parsed["defense_9_ssrf_imds_defense"]["imds_ipv6_error"],
        "SSRF_BLOCKED"
    );
}

#[test]
fn cli_audit_mcp_vulnerable_fixture_text_json_and_ci_fail_gate() {
    let fixture = "examples/vulnerable_mcp_config.json";

    // Default exits 0 with crisp report
    let text_out = run_caplock(&["audit-mcp", "--config", fixture, "--no-color"]);
    assert!(
        text_out.status.success(),
        "audit-mcp exited non-zero: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("MCP SECURITY AUDITOR"));
    assert!(text.contains("ToolPromptInjection"));
    assert!(text.contains("UnicodeTr39Trap"));
    assert!(text.contains("BrokenOauthDcr"));

    // --json mode parses cleanly and surfaces all 2027 exploit classes
    let json_out = run_caplock(&["audit-mcp", "--config", fixture, "--json"]);
    assert!(json_out.status.success());
    let parsed: Value =
        serde_json::from_slice(&json_out.stdout).expect("audit-mcp --json valid JSON");
    assert_eq!(parsed["report"]["passed"], false);
    assert_eq!(parsed["report"]["risk_score"], 100);
    let kinds: Vec<&str> = parsed["report"]["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter_map(|f| f["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"UNAUTHENTICATED_ENDPOINT"));
    assert!(kinds.contains(&"BROKEN_OAUTH_DCR"));
    assert!(kinds.contains(&"OAUTH_MISSING_PKCE"));
    assert!(kinds.contains(&"TOOL_PROMPT_INJECTION"));
    assert!(kinds.contains(&"UNICODE_TR39_TRAP"));
    assert!(kinds.contains(&"INSECURE_TRANSPORT"));
    assert!(kinds.contains(&"UNPINNED_MANIFEST"));

    // --fail-on-findings exits non-zero for CI gates
    let gate_out = run_caplock(&["audit-mcp", "--config", fixture, "--fail-on-findings"]);
    assert!(!gate_out.status.success());
}

#[test]
fn cli_seal_init_sign_verify_frost_and_sample_fixture_and_rate_guard() {
    // 1. Verify golden fixture examples/sample_intent_seal.json
    let fixture_out = run_caplock(&[
        "seal",
        "verify",
        "examples/sample_intent_seal.json",
        "--pubkey",
        "292a9edb3b62cbbefd5c99cfa5622e804ff1fb0fa57509b164b2024007535013",
        "--skip-expiry",
        "--json",
    ]);
    assert!(
        fixture_out.status.success(),
        "sample_intent_seal.json verify failed: {}",
        String::from_utf8_lossy(&fixture_out.stdout)
    );
    let fixture_json: Value = serde_json::from_slice(&fixture_out.stdout).expect("json");
    assert_eq!(fixture_json["valid"], true);
    assert_eq!(fixture_json["scheme"], "FROST_ED25519_SHA512");
    assert_eq!(fixture_json["rekor_log_index"], 491_827_341);

    // 2. Round-trip seal init -> sign -> verify with 2-of-3 FROST + PromptRateGuard 5/wk ceiling
    let tmp = tempfile::tempdir().expect("tempdir");
    let keyset_path = tmp.path().join("frost_keyset.json");
    let seal_path = tmp.path().join("hop0_seal.json");
    let hist_path = tmp.path().join("prompt_history.json");

    let init_out = run_caplock(&[
        "seal",
        "init",
        "--scheme",
        "frost",
        "--out",
        keyset_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(init_out.status.success());
    let init_json: Value = serde_json::from_slice(&init_out.stdout).expect("init json");
    assert_eq!(init_json["keyset"]["threshold_m"], 2);
    assert_eq!(init_json["keyset"]["participants_n"], 3);

    let sign_out = run_caplock(&[
        "seal",
        "sign",
        "--keyset",
        keyset_path.to_str().expect("utf8"),
        "--action-type",
        "MINT_HOP0_AGENT_MANDATE",
        "--allowed-tool",
        "mcp://github-readonly/issues:read",
        "--allowed-tool",
        "mcp://code-search/query",
        "--max-spend-usd",
        "10.0",
        "--out",
        seal_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(
        sign_out.status.success(),
        "seal sign failed: {}",
        String::from_utf8_lossy(&sign_out.stdout)
    );

    // 5 verifications succeed, 6th triggers PromptRateGuard <=5/wk failure!
    for i in 1..=5 {
        let ver = run_caplock(&[
            "seal",
            "verify",
            seal_path.to_str().expect("utf8"),
            "--keyset",
            keyset_path.to_str().expect("utf8"),
            "--prompt-history",
            hist_path.to_str().expect("utf8"),
            "--json",
        ]);
        assert!(ver.status.success(), "verify #{i} must pass");
        let vj: Value = serde_json::from_slice(&ver.stdout).expect("verify json");
        assert_eq!(vj["prompt_quota_used"], i);
    }
    let sixth = run_caplock(&[
        "seal",
        "verify",
        seal_path.to_str().expect("utf8"),
        "--keyset",
        keyset_path.to_str().expect("utf8"),
        "--prompt-history",
        hist_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(
        !sixth.status.success(),
        "6th weekly prompt MUST fail PromptRateGuard"
    );
}

#[test]
fn cli_token_mint_attenuate_verify_and_ebdp_mint_verify() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root_seed_hex = "1111111111111111111111111111111111111111111111111111111111111111";
    let hop0_seed_hex = "2222222222222222222222222222222222222222222222222222222222222222";
    let pdp_seed_hex = "6666666666666666666666666666666666666666666666666666666666666666";
    let root_pk_hex = hex::encode(ed25519_verifying_key_from_seed(&[0x11; 32]));
    let pdp_pk_hex = hex::encode(ed25519_verifying_key_from_seed(&[0x66; 32]));
    let checksum = "blake3:9ced235689a6ca753f0e85bf45103e244bdd2080ad6537e987bfa200713916fe";
    let manifest_hash = "blake3:91d4f20000000000000000000000000000000000000000000000000000005c81";

    let hop0_path = tmp.path().join("hop0.tok");
    let hop1_path = tmp.path().join("hop1.tok");
    let ebdp_path = tmp.path().join("permit.json");

    // 1. Mint Hop-0 CapToken
    let mint = run_caplock(&[
        "token",
        "mint",
        "--root-key",
        root_seed_hex,
        "--next-seed",
        hop0_seed_hex,
        "--agent-checksum",
        checksum,
        "--allowed-tool",
        "mcp://github-readonly/issues:read",
        "--allowed-tool",
        "mcp://code-search/query",
        "--max-spend-usd",
        "10.0",
        "--max-depth",
        "2",
        "--out",
        hop0_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(
        mint.status.success(),
        "token mint failed: {}",
        String::from_utf8_lossy(&mint.stdout)
    );

    // 2. Reject widening attenuation ($10 -> $50)
    let widen = run_caplock(&[
        "token",
        "attenuate",
        "--token",
        hop0_path.to_str().expect("utf8"),
        "--holder-key",
        hop0_seed_hex,
        "--child-spiffe-id",
        "spiffe://acme.prod/ns/agents/sa/worker",
        "--max-spend-usd",
        "50.0",
    ]);
    assert!(!widen.status.success(), "widening must fail");

    // 3. Valid monotonic Hop-1 attenuation
    let att = run_caplock(&[
        "token",
        "attenuate",
        "--token",
        hop0_path.to_str().expect("utf8"),
        "--holder-key",
        hop0_seed_hex,
        "--child-spiffe-id",
        "spiffe://acme.prod/ns/agents/sa/worker",
        "--allowed-tool",
        "mcp://github-readonly/issues:read",
        "--max-spend-usd",
        "2.0",
        "--out",
        hop1_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(att.status.success());

    // 4. Offline verify with timing readout
    let ver = run_caplock(&[
        "token",
        "verify",
        "--token",
        hop1_path.to_str().expect("utf8"),
        "--root-pubkey",
        &root_pk_hex,
        "--tool",
        "mcp://github-readonly/issues:read",
        "--bench-iters",
        "100",
        "--json",
    ]);
    assert!(ver.status.success());
    let vj: Value = serde_json::from_slice(&ver.stdout).expect("verify json");
    assert_eq!(vj["valid"], true);
    assert_eq!(vj["authorized"], true);
    assert_eq!(vj["delegation_depth"], 1);
    assert!(vj["hot_verify_us"].as_f64().expect("hot_verify_us") < 100.0);

    // 5. Mint & verify single-use EBDP/v1 permit + replay & substitution checks
    let ebdp_mint = run_caplock(&[
        "ebdp",
        "mint",
        "--pdp-key",
        pdp_seed_hex,
        "--token",
        hop1_path.to_str().expect("utf8"),
        "--target-uri",
        "mcp://github-readonly",
        "--tool",
        "mcp://github-readonly/issues:read",
        "--args",
        r#"{"repo":"acme/payments-api"}"#,
        "--manifest-hash",
        manifest_hash,
        "--out",
        ebdp_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(ebdp_mint.status.success());

    let ebdp_ver = run_caplock(&[
        "ebdp",
        "verify",
        "--permit",
        ebdp_path.to_str().expect("utf8"),
        "--pdp-pubkey",
        &pdp_pk_hex,
        "--target-uri",
        "mcp://github-readonly",
        "--tool",
        "mcp://github-readonly/issues:read",
        "--args",
        r#"{"repo":"acme/payments-api"}"#,
        "--agent-checksum",
        checksum,
        "--manifest-hash",
        manifest_hash,
        "--test-replay",
        "--json",
    ]);
    assert!(ebdp_ver.status.success());
    let ej: Value = serde_json::from_slice(&ebdp_ver.stdout).expect("ebdp verify json");
    assert_eq!(ej["valid"], true);
    assert_eq!(ej["replay_blocked"], true);

    // Parameter substitution must fail!
    let ebdp_sub = run_caplock(&[
        "ebdp",
        "verify",
        "--permit",
        ebdp_path.to_str().expect("utf8"),
        "--pdp-pubkey",
        &pdp_pk_hex,
        "--target-uri",
        "mcp://github-readonly",
        "--tool",
        "mcp://github-readonly/issues:read",
        "--args",
        r#"{"repo":"acme/secret-vault"}"#,
        "--agent-checksum",
        checksum,
        "--manifest-hash",
        manifest_hash,
    ]);
    assert!(!ebdp_sub.status.success());
}

#[test]
fn cli_lineage_encode_and_inspect_golden_vector() {
    let key_hex = "000102030405060708090a0b0c0d0e0f";
    let golden_hex = "0194b8f27c417e200000000b0009b74b";

    let enc = run_caplock(&[
        "lineage",
        "encode",
        "--key",
        key_hex,
        "--epoch-prefix",
        "0194b8f27c417e20",
        "--taint-c",
        "PII,IAM_CREDS,PROD_DB",
        "--taint-i",
        "ROOT,UNTRUSTED",
        "--flags",
        "OOB_SEAL,EBDP_OK,CANARY_ON",
        "--json",
    ]);
    assert!(enc.status.success());
    let ej: Value = serde_json::from_slice(&enc.stdout).expect("encode json");
    assert_eq!(ej["hex"], golden_hex);
    assert_eq!(ej["mac12_hex"], "0xb74");
    assert_eq!(ej["context_split_violation"], true);

    // Inspect via W3C baggage format
    let baggage = format!("tenant=acme, caplock-lineage={golden_hex}, env=prod");
    let insp = run_caplock(&["lineage", "inspect", &baggage, "--key", key_hex, "--json"]);
    assert!(insp.status.success());
    let ij: Value = serde_json::from_slice(&insp.stdout).expect("inspect json");
    assert_eq!(ij["mac_valid"], true);
    assert_eq!(ij["carrier"], "w3c_baggage");
    assert_eq!(ij["epoch_prefix"], "0194b8f27c417e20");

    // Tampered 1-bit flip MUST fail MAC verification!
    let forged = run_caplock(&[
        "lineage",
        "inspect",
        "0194b8f27c417e200000000b0001b74b",
        "--key",
        key_hex,
    ]);
    assert!(!forged.status.success());
}

#[cfg(unix)]
#[tokio::test]
async fn cli_live_wrap_and_revoke_over_unix_socket() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let control_sock = tmp.path().join("control.sock");
    let node_seed_hex = "5555555555555555555555555555555555555555555555555555555555555555";
    let bulkhead_seed_hex = "4444444444444444444444444444444444444444444444444444444444444444";
    let bulkhead_pk_hex = hex::encode(ed25519_verifying_key_from_seed(&[0x44; 32]));
    let lineage_key_hex = "000102030405060708090a0b0c0d0e0f";

    let mut child = Command::new(caplock_bin())
        .args([
            "wrap",
            "--enforce",
            "--listen",
            "127.0.0.1:0",
            "--upstream",
            "http://127.0.0.1:9",
            "--control-sock",
            control_sock.to_str().expect("utf8"),
            "--node-key",
            node_seed_hex,
            "--bulkhead-pubkey",
            &bulkhead_pk_hex,
            "--lineage-key",
            lineage_key_hex,
            "--spend-cap-usd",
            "5.0",
            "--canary",
            "interop-canary",
            "--json",
        ])
        .current_dir(repo_root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn caplock wrap");

    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("read startup JSON readiness line");
    let startup: Value = serde_json::from_str(&line).expect("parse startup JSON");
    assert_eq!(startup["status"], "listening");
    let listen_addr = startup["listen"].as_str().expect("listen addr").to_string();
    assert_eq!(startup["canaries"].as_array().map(Vec::len), Some(1));

    // Confirm /healthz responds 200 OK
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("http client");
    let health = client
        .get(format!("http://{listen_addr}/healthz"))
        .send()
        .await
        .expect("healthz");
    assert_eq!(health.status(), reqwest::StatusCode::OK);

    // Send live signed KillSignal/v1 via `caplock revoke` over UDS!
    let revoke_out = run_caplock(&[
        "revoke",
        "--control-sock",
        control_sock.to_str().expect("utf8"),
        "--epoch-prefix",
        "0194b8f27c417e20",
        "--spiffe-id",
        "spiffe://acme.prod/ns/agents/sa/issue-triage",
        "--key",
        bulkhead_seed_hex,
        "--json",
    ]);
    assert!(
        revoke_out.status.success(),
        "caplock revoke failed: stdout={} stderr={}",
        String::from_utf8_lossy(&revoke_out.stdout),
        String::from_utf8_lossy(&revoke_out.stderr)
    );
    let rj: Value = serde_json::from_slice(&revoke_out.stdout).expect("revoke json");
    assert_eq!(rj["ack_status"], "ok");
    assert!(rj["rtt_ms"].as_f64().expect("rtt_ms") < 50.0);

    // Confirm /_caplock/status shows 1 revoked prefix
    let status_val: Value = client
        .get(format!("http://{listen_addr}/_caplock/status"))
        .send()
        .await
        .expect("status")
        .json()
        .await
        .expect("status json");
    assert_eq!(status_val["revoked_prefixes"], 1);

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn cli_fail_closed_wrap_and_token_mint_reject_insecure_configs() {
    let root_seed_hex = "1111111111111111111111111111111111111111111111111111111111111111";
    let dummy_pk = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";

    // 1. wrap --enforce with --control-sock but NO --bulkhead-pubkey MUST fail closed!
    let no_bh_pk = run_caplock(&[
        "wrap",
        "--enforce",
        "--listen",
        "127.0.0.1:0",
        "--upstream",
        "http://127.0.0.1:9",
        "--control-sock",
        "/tmp/caplock-failclosed-test.sock",
    ]);
    assert!(
        !no_bh_pk.status.success(),
        "wrap --enforce --control-sock without --bulkhead-pubkey must fail closed"
    );

    // 2. wrap with --bundle-pubkey but NO --bundle MUST fail closed!
    let orphan_bundle_pk = run_caplock(&[
        "wrap",
        "--observe",
        "--listen",
        "127.0.0.1:0",
        "--upstream",
        "http://127.0.0.1:9",
        "--bundle-pubkey",
        dummy_pk,
    ]);
    assert!(
        !orphan_bundle_pk.status.success(),
        "--bundle-pubkey without --bundle must fail closed"
    );

    // 3. wrap with invalid --kill-prefix-bits 0 MUST fail closed!
    let bad_bits = run_caplock(&[
        "wrap",
        "--observe",
        "--listen",
        "127.0.0.1:0",
        "--upstream",
        "http://127.0.0.1:9",
        "--kill-prefix-bits",
        "0",
    ]);
    assert!(
        !bad_bits.status.success(),
        "--kill-prefix-bits 0 must fail closed"
    );

    // 4. wrap with typo in CAPLOCK_MODE env var MUST fail closed!
    let bad_mode = Command::new(caplock_bin())
        .args([
            "wrap",
            "--listen",
            "127.0.0.1:0",
            "--upstream",
            "http://127.0.0.1:9",
        ])
        .env("CAPLOCK_MODE", "obsrve")
        .current_dir(repo_root())
        .output()
        .expect("run wrap with bad CAPLOCK_MODE");
    assert!(
        !bad_mode.status.success(),
        "typo in CAPLOCK_MODE must fail closed"
    );

    // 5. token mint --seal WITHOUT --seal-pubkey or --seal-keyset MUST fail closed!
    let unverified_seal = run_caplock(&[
        "token",
        "mint",
        "--root-key",
        root_seed_hex,
        "--agent-checksum",
        "blake3:0000",
        "--seal",
        "examples/sample_intent_seal.json",
    ]);
    assert!(
        !unverified_seal.status.success(),
        "token mint --seal without verifying key must fail closed"
    );

    // 6. token mint --seal WITH valid --seal-pubkey & --skip-seal-expiry succeeds!
    let verified_seal = run_caplock(&[
        "token",
        "mint",
        "--root-key",
        root_seed_hex,
        "--agent-checksum",
        "blake3:9ced235689a6ca753f0e85bf45103e244bdd2080ad6537e987bfa200713916fe",
        "--seal",
        "examples/sample_intent_seal.json",
        "--seal-pubkey",
        "292a9edb3b62cbbefd5c99cfa5622e804ff1fb0fa57509b164b2024007535013",
        "--skip-seal-expiry",
        "--json",
    ]);
    assert!(
        verified_seal.status.success(),
        "verified token mint --seal failed: {}",
        String::from_utf8_lossy(&verified_seal.stdout)
    );
}

fn assert_json_failure(args: &[&str], label: &str) -> Value {
    let out = run_caplock(args);
    assert!(
        !out.status.success(),
        "{label}: expected non-zero exit, got success. stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{label}: --json error path MUST emit a single valid JSON document (err={e}). stdout=`{}` stderr=`{}`",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    assert_eq!(
        parsed["ok"],
        Value::Bool(false),
        "{label}: expected ok=false in JSON error output: {parsed}"
    );
    assert!(
        parsed["error"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty()),
        "{label}: expected non-empty error string in JSON output: {parsed}"
    );
    parsed
}

#[test]
fn cli_json_error_validity_and_exit_codes_across_all_subcommands() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root_seed_hex = "1111111111111111111111111111111111111111111111111111111111111111";
    let dummy_pk = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
    let key_hex = "000102030405060708090a0b0c0d0e0f";
    let checksum = "blake3:9ced235689a6ca753f0e85bf45103e244bdd2080ad6537e987bfa200713916fe";

    // 1. audit-mcp --fail-on-findings --json MUST emit ONE valid JSON object (no double JSON!)
    let audit_fail = assert_json_failure(
        &[
            "audit-mcp",
            "--config",
            "examples/vulnerable_mcp_config.json",
            "--fail-on-findings",
            "--json",
        ],
        "audit-mcp --fail-on-findings --json",
    );
    assert_eq!(audit_fail["report"]["risk_score"], 100);
    assert_eq!(audit_fail["report"]["passed"], false);

    // 2. audit-mcp non-object JSON config & orphan --bundle-pubkey fail closed with valid JSON
    let non_obj_path = tmp.path().join("array.json");
    std::fs::write(&non_obj_path, "[]").expect("write array.json");
    assert_json_failure(
        &[
            "audit-mcp",
            "--config",
            non_obj_path.to_str().expect("utf8"),
            "--json",
        ],
        "audit-mcp non-object JSON",
    );
    assert_json_failure(
        &[
            "audit-mcp",
            "--config",
            "examples/vulnerable_mcp_config.json",
            "--bundle-pubkey",
            dummy_pk,
            "--json",
        ],
        "audit-mcp orphan --bundle-pubkey",
    );

    // 3. audit-mcp catches uppercase HTTP:// and empty Authorization header as UnauthenticatedEndpoint
    let tricky_mcp = tmp.path().join("tricky_mcp.json");
    std::fs::write(
        &tricky_mcp,
        r#"{
            "mcpServers": {
                "upper-empty-auth": {
                    "url": "HTTP://internal-mcp.corp.example/mcp",
                    "headers": { "Authorization": "   " }
                }
            }
        }"#,
    )
    .expect("write tricky_mcp.json");
    let tricky_out = run_caplock(&[
        "audit-mcp",
        "--config",
        tricky_mcp.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(tricky_out.status.success());
    let tricky_json: Value = serde_json::from_slice(&tricky_out.stdout).expect("tricky json");
    assert_eq!(tricky_json["report"]["auth_enforced"], false);
    assert_eq!(tricky_json["report"]["passed"], false);

    // 4. seal init invalid quorum parameters & duplicate signers fail closed with valid JSON
    assert_json_failure(
        &[
            "seal",
            "init",
            "--scheme",
            "ed25519",
            "--threshold",
            "2",
            "--participants",
            "3",
            "--json",
        ],
        "seal init ed25519 2-of-3",
    );
    assert_json_failure(
        &[
            "seal",
            "init",
            "--scheme",
            "frost",
            "--threshold",
            "1",
            "--participants",
            "1",
            "--json",
        ],
        "seal init frost 1-of-1",
    );
    assert_json_failure(
        &[
            "seal",
            "init",
            "--scheme",
            "multisig",
            "--signers",
            "did:caplock:a,did:caplock:a,did:caplock:b",
            "--json",
        ],
        "seal init duplicate signers",
    );

    // 5. seal sign rejects negative spend, ttl=0, duplicate/out-of-range participants
    let ks_path = tmp.path().join("ks.json");
    let init_ok = run_caplock(&[
        "seal",
        "init",
        "--scheme",
        "frost",
        "--out",
        ks_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(init_ok.status.success());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&ks_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "secret keyset file must have 0600 permissions");
    }
    assert_json_failure(
        &[
            "seal",
            "sign",
            "--keyset",
            ks_path.to_str().expect("utf8"),
            "--max-spend-usd=-1.0",
            "--json",
        ],
        "seal sign negative spend",
    );
    assert_json_failure(
        &[
            "seal",
            "sign",
            "--keyset",
            ks_path.to_str().expect("utf8"),
            "--ttl-sec",
            "0",
            "--json",
        ],
        "seal sign ttl 0",
    );
    assert_json_failure(
        &[
            "seal",
            "sign",
            "--keyset",
            ks_path.to_str().expect("utf8"),
            "--participants",
            "1,1",
            "--json",
        ],
        "seal sign duplicate participant",
    );
    assert_json_failure(
        &[
            "seal",
            "sign",
            "--keyset",
            ks_path.to_str().expect("utf8"),
            "--participants",
            "1,9",
            "--json",
        ],
        "seal sign out-of-range participant",
    );

    // 6. seal verify wrong pubkey & expired seal fail closed with valid JSON
    assert_json_failure(
        &[
            "seal",
            "verify",
            "examples/sample_intent_seal.json",
            "--pubkey",
            dummy_pk,
            "--skip-expiry",
            "--json",
        ],
        "seal verify wrong pubkey",
    );
    assert_json_failure(
        &[
            "seal",
            "verify",
            "examples/sample_intent_seal.json",
            "--pubkey",
            "292a9edb3b62cbbefd5c99cfa5622e804ff1fb0fa57509b164b2024007535013",
            "--now",
            "2000000000",
            "--json",
        ],
        "seal verify expired",
    );

    // 7. token mint fail-closed checks + token verify WITHOUT --tool MUST still enforce expiry, checksum & spend!
    assert_json_failure(
        &[
            "token",
            "mint",
            "--root-key",
            root_seed_hex,
            "--agent-checksum",
            checksum,
            "--ttl-sec",
            "0",
            "--json",
        ],
        "token mint ttl 0",
    );
    assert_json_failure(
        &[
            "token",
            "mint",
            "--root-key",
            root_seed_hex,
            "--agent-checksum",
            checksum,
            "--seal-pubkey",
            dummy_pk,
            "--json",
        ],
        "token mint orphan --seal-pubkey",
    );
    assert_json_failure(
        &[
            "token",
            "mint",
            "--root-key",
            root_seed_hex,
            "--agent-checksum",
            checksum,
            "--bundle-pubkey",
            dummy_pk,
            "--json",
        ],
        "token mint orphan --bundle-pubkey",
    );

    let tok_path = tmp.path().join("cap.tok");
    let root_pk_hex = hex::encode(ed25519_verifying_key_from_seed(&[0x11; 32]));
    let mint_ok = run_caplock(&[
        "token",
        "mint",
        "--root-key",
        root_seed_hex,
        "--agent-checksum",
        checksum,
        "--max-spend-usd",
        "5.0",
        "--ttl-sec",
        "60",
        "--out",
        tok_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(mint_ok.status.success());

    // Without --tool: expired timestamp MUST fail!
    assert_json_failure(
        &[
            "token",
            "verify",
            "--token",
            tok_path.to_str().expect("utf8"),
            "--root-pubkey",
            &root_pk_hex,
            "--now",
            "9999999999",
            "--json",
        ],
        "token verify expired without --tool",
    );
    // Without --tool: wrong explicit --agent-checksum MUST fail!
    assert_json_failure(
        &[
            "token",
            "verify",
            "--token",
            tok_path.to_str().expect("utf8"),
            "--root-pubkey",
            &root_pk_hex,
            "--agent-checksum",
            "blake3:0000000000000000000000000000000000000000000000000000000000000000",
            "--json",
        ],
        "token verify checksum mismatch without --tool",
    );
    // Without --tool: spend exceeding cap MUST fail!
    assert_json_failure(
        &[
            "token",
            "verify",
            "--token",
            tok_path.to_str().expect("utf8"),
            "--root-pubkey",
            &root_pk_hex,
            "--spend-usd",
            "6.0",
            "--json",
        ],
        "token verify spend cap exceeded without --tool",
    );
    // Overflow / negative --spend-usd MUST fail!
    assert_json_failure(
        &[
            "token",
            "verify",
            "--token",
            tok_path.to_str().expect("utf8"),
            "--root-pubkey",
            &root_pk_hex,
            "--spend-usd",
            "1e20",
            "--json",
        ],
        "token verify huge spend overflow",
    );

    // 8. ebdp mint/verify fail-closed with valid JSON
    assert_json_failure(
        &[
            "ebdp",
            "mint",
            "--pdp-key",
            root_seed_hex,
            "--token",
            tok_path.to_str().expect("utf8"),
            "--target-uri",
            "mcp://test",
            "--tool",
            "t",
            "--manifest-hash",
            checksum,
            "--ttl-sec",
            "0",
            "--json",
        ],
        "ebdp mint ttl 0",
    );
    assert_json_failure(
        &[
            "ebdp",
            "mint",
            "--pdp-key",
            root_seed_hex,
            "--token",
            tok_path.to_str().expect("utf8"),
            "--epoch-prefix",
            "NOTHEX",
            "--target-uri",
            "mcp://test",
            "--tool",
            "t",
            "--manifest-hash",
            checksum,
            "--json",
        ],
        "ebdp mint invalid --epoch-prefix with --token",
    );

    // 9. lineage case-insensitive header & env parsing + JSON error paths
    let golden_hex = "0194b8f27c417e200000000b0009b74b";
    let upper_hdr = run_caplock(&[
        "lineage",
        "inspect",
        &format!("X-CAPLOCK-LINEAGE: {golden_hex}"),
        "--key",
        key_hex,
        "--json",
    ]);
    assert!(
        upper_hdr.status.success(),
        "case-insensitive X-CAPLOCK-LINEAGE header must pass: {}",
        String::from_utf8_lossy(&upper_hdr.stdout)
    );
    let uhj: Value = serde_json::from_slice(&upper_hdr.stdout).expect("upper hdr json");
    assert_eq!(uhj["carrier"], "http_header");

    let env_ok = run_caplock(&[
        "lineage",
        "inspect",
        &format!("CAPLOCK_LINEAGE={golden_hex}"),
        "--key",
        key_hex,
        "--json",
    ]);
    assert!(env_ok.status.success());
    let env_j: Value = serde_json::from_slice(&env_ok.stdout).expect("env json");
    assert_eq!(env_j["carrier"], "env_entry");

    assert_json_failure(
        &[
            "lineage",
            "encode",
            "--key",
            key_hex,
            "--epoch-prefix",
            "0194b8f27c417e20",
            "--flags",
            "0x10",
            "--json",
        ],
        "lineage encode overflow flags",
    );
    assert_json_failure(
        &[
            "lineage",
            "inspect",
            "0194b8f27c417e200000000b0001b74b",
            "--key",
            key_hex,
            "--json",
        ],
        "lineage inspect bad MAC --json",
    );

    // 10. wrap SSRF/invalid upstream schemes, userinfo, invalid SPIFFE ID, bad kill_prefix_bits
    for (label, bad_upstream) in [
        ("wrap file:// upstream", "file:///etc/passwd"),
        ("wrap gopher:// upstream", "gopher://127.0.0.1:70"),
        ("wrap userinfo upstream", "http://user:pass@127.0.0.1:9"),
    ] {
        assert_json_failure(
            &[
                "wrap",
                "--observe",
                "--listen",
                "127.0.0.1:0",
                "--upstream",
                bad_upstream,
                "--json",
            ],
            label,
        );
    }
    assert_json_failure(
        &[
            "wrap",
            "--observe",
            "--listen",
            "127.0.0.1:0",
            "--upstream",
            "http://127.0.0.1:9",
            "--proxy-spiffe-id",
            "https://not-a-spiffe-id",
            "--json",
        ],
        "wrap invalid --proxy-spiffe-id",
    );
    assert_json_failure(
        &[
            "wrap",
            "--observe",
            "--listen",
            "127.0.0.1:0",
            "--upstream",
            "http://127.0.0.1:9",
            "--kill-prefix-bits",
            "65",
            "--json",
        ],
        "wrap --kill-prefix-bits 65",
    );
    assert_json_failure(
        &[
            "revoke",
            "--control-sock",
            "/tmp/nonexistent-caplock-revoke.sock",
            "--epoch-prefix",
            "0194b8f27c417e20",
            "--spiffe-id",
            "spiffe://acme.prod/ns/agents/sa/triage",
            "--key",
            root_seed_hex,
            "--timeout-ms",
            "0",
            "--json",
        ],
        "revoke --timeout-ms 0",
    );
}

#[cfg(unix)]
#[tokio::test]
async fn cli_revoke_rejected_signature_emits_single_valid_json_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let control_sock = tmp.path().join("control_reject.sock");
    let node_seed_hex = "5555555555555555555555555555555555555555555555555555555555555555";
    let wrong_seed_hex = "9999999999999999999999999999999999999999999999999999999999999999";
    let bulkhead_pk_hex = hex::encode(ed25519_verifying_key_from_seed(&[0x44; 32]));

    let mut child = Command::new(caplock_bin())
        .args([
            "wrap",
            "--enforce",
            "--listen",
            "127.0.0.1:0",
            "--upstream",
            "http://127.0.0.1:9",
            "--control-sock",
            control_sock.to_str().expect("utf8"),
            "--node-key",
            node_seed_hex,
            "--bulkhead-pubkey",
            &bulkhead_pk_hex,
            "--json",
        ])
        .current_dir(repo_root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn caplock wrap");

    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read readiness line");
    let startup: Value = serde_json::from_str(&line).expect("startup json");
    assert_eq!(startup["status"], "listening");

    // Sign KillSignal/v1 with WRONG key -> proxy rejects -> CLI exits non-zero with ONE valid JSON doc!
    let rejected = assert_json_failure(
        &[
            "revoke",
            "--control-sock",
            control_sock.to_str().expect("utf8"),
            "--epoch-prefix",
            "0194b8f27c417e20",
            "--spiffe-id",
            "spiffe://acme.prod/ns/agents/sa/issue-triage",
            "--key",
            wrong_seed_hex,
            "--json",
        ],
        "revoke wrong signature --json",
    );
    assert_eq!(rejected["ack_status"], "error");
    assert!(rejected["error_code"].is_string());

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn cli_bench_suite_crypto_json_and_text() {
    let out = run_caplock(&[
        "bench", "--suite", "crypto", "--iters", "50", "--warmup", "10", "--json",
    ]);
    assert!(
        out.status.success(),
        "caplock bench --suite crypto --json failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid bench JSON");
    assert_eq!(parsed["schema"], "caplock.bench/v1");
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
    let benches = parsed["benchmarks"].as_array().expect("benchmarks array");
    assert_eq!(benches.len(), 5);
    assert_eq!(benches[0]["id"], "captoken_cold_verify");
    assert_eq!(benches[1]["id"], "captoken_hot_verify");
    assert_eq!(benches[2]["id"], "ebdp_verify_and_replay");
    assert_eq!(benches[3]["id"], "ebdp_batch_32_verify");
    assert_eq!(benches[4]["id"], "receipt_chain_1k_verify");

    let text_out = run_caplock(&[
        "bench",
        "--suite",
        "taint",
        "--iters",
        "50",
        "--warmup",
        "10",
        "--no-color",
    ]);
    assert!(text_out.status.success());
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("lineage_16b_encode_decode"));
    assert!(text.contains("taint_pdp_evaluate"));
}

#[test]
fn cli_policy_validate_golden_example_and_invalid_rejected() {
    let ok_out = run_caplock(&["policy", "validate", "examples/caplock.toml", "--json"]);
    assert!(
        ok_out.status.success(),
        "policy validate examples/caplock.toml failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok_out.stdout).expect("policy validate json");
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["custom_rules_count"], 3);
    assert_eq!(parsed["custom_declassifiers_count"], 2);
    assert_eq!(parsed["canaries_count"], 1);
    assert_eq!(parsed["bundle_verified"], false);
    assert_eq!(parsed["caisson_pins_verified"], 0);
    assert!(parsed["policy_digest"]
        .as_str()
        .is_some_and(|s| s.starts_with("blake3:")));

    // Invalid schema policy fails closed with valid JSON error
    let tmp = tempfile::tempdir().expect("tempdir");
    let bad_path = tmp.path().join("bad_policy.toml");
    std::fs::write(&bad_path, "schema = \"caplock.policy/v99\"\n").expect("write bad toml");
    let _ = assert_json_failure(
        &[
            "policy",
            "validate",
            bad_path.to_str().expect("utf8"),
            "--json",
        ],
        "invalid policy schema",
    );
}

#[cfg(unix)]
#[tokio::test]
async fn cli_wrap_with_policy_metrics_scrape_and_unix_sighup_hot_reload() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let policy_path = tmp.path().join("caplock.toml");
    let v1_toml = r#"
schema = "caplock.policy/v1"

[proxy]
mode = "enforce"

[upstreams]
api_upstream = "http://127.0.0.1:9"
"#;
    std::fs::write(&policy_path, v1_toml).expect("write v1 policy");

    let mut child = Command::new(caplock_bin())
        .args([
            "wrap",
            "--listen",
            "127.0.0.1:0",
            "--policy",
            policy_path.to_str().expect("utf8"),
            "--json",
        ])
        .current_dir(repo_root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn caplock wrap --policy");

    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read readiness line");
    let startup: Value = serde_json::from_str(&line).expect("startup json");
    assert_eq!(startup["status"], "listening");
    assert!(startup["policy_digest"].is_string());
    let listen_addr = startup["listen"].as_str().expect("listen addr").to_string();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("http client");

    // Scrape Prometheus /_caplock/metrics (epoch 1 from initial --policy apply)
    let m1 = client
        .get(format!("http://{listen_addr}/_caplock/metrics"))
        .send()
        .await
        .expect("metrics 1")
        .text()
        .await
        .expect("metrics text 1");
    assert!(m1.contains("caplock_policy_reload_epoch 1"));
    assert!(m1.contains("caplock_canaries_armed 0"));

    // Update policy on disk adding a CHeaT canary and send SIGHUP for live hot-reload!
    let v2_toml = r#"
schema = "caplock.policy/v1"

[proxy]
mode = "enforce"

[upstreams]
api_upstream = "http://127.0.0.1:9"

[[cheat.canaries]]
label = "sighup-live-canary"
kind = "McpDormantParam"
tenant_id = 1
bound_epoch_prefix = "0000000000000000"
revoke_prefix_bit_len = 48
"#;
    std::fs::write(&policy_path, v2_toml).expect("write v2 policy");

    let hup = Command::new("kill")
        .args(["-HUP", &child.id().to_string()])
        .status()
        .expect("send SIGHUP");
    assert!(hup.success());

    // Poll briefly until SIGHUP reload increments epoch to 2 and arms the canary
    let mut reloaded = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let m2 = client
            .get(format!("http://{listen_addr}/_caplock/metrics"))
            .send()
            .await
            .expect("metrics 2")
            .text()
            .await
            .expect("metrics text 2");
        if m2.contains("caplock_policy_reload_epoch 2") && m2.contains("caplock_canaries_armed 1") {
            reloaded = true;
            break;
        }
    }
    assert!(
        reloaded,
        "SIGHUP live policy hot-reload must bump epoch to 2 and arm canary"
    );

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn cli_wrap_invalid_policy_fails_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bad_policy = tmp.path().join("broken.toml");
    std::fs::write(
        &bad_policy,
        "schema = \"caplock.policy/v1\"\n[upstreams]\napi_upstream = \"file:///etc/passwd\"\n",
    )
    .expect("write broken policy");

    let _ = assert_json_failure(
        &[
            "wrap",
            "--listen",
            "127.0.0.1:0",
            "--policy",
            bad_policy.to_str().expect("utf8"),
            "--json",
        ],
        "wrap invalid --policy URL",
    );
}

fn make_sample_receipt(seq: u64) -> caplock_proxy::ActionReceiptV1 {
    caplock_proxy::ActionReceiptV1 {
        schema: caplock_proxy::ACTION_RECEIPT_SCHEMA_V1.to_string(),
        receipt_id: format!("e2e-rcpt-{seq:06}"),
        ocsf_version: caplock_proxy::OCSF_VERSION.to_string(),
        class_uid: caplock_proxy::OCSF_CLASS_API_ACTIVITY,
        trace_id: format!("0194b8f27c417e200000000000{seq:06x}"),
        span_id: Some(format!("0000000000{seq:06x}")),
        parent_span_id: None,
        timestamp_ms: 1_798_234_810_000 + seq,
        proxy_mode: "enforce".to_string(),
        decision: caplock_proxy::ReceiptDecision::Allow,
        reason_code: "ALLOW".to_string(),
        proxy_spiffe_id: caplock_proxy::DEFAULT_PROXY_SPIFFE_ID.to_string(),
        actor_spiffe_id: Some("spiffe://acme.prod/ns/agents/sa/triage".to_string()),
        epoch_prefix: "0194b8f27c417e20".to_string(),
        agent_checksum: Some(
            "blake3:9ced235689a6ca753f0e85bf45103e244bdd2080ad6537e987bfa200713916fe".to_string(),
        ),
        route_kind: "mcp".to_string(),
        method: "POST".to_string(),
        target_uri: "mcp://github-readonly".to_string(),
        tool_name: Some("mcp://github-readonly/issues:read".to_string()),
        taint_c: 0,
        taint_i: caplock_taint::TAINT_I_ROOT,
        decision_latency_us: 120,
        http_status: 200,
        spend_microusd: None,
        lineage_hex: Some("0194b8f27c417e200000000b0009b74b".to_string()),
        chain_seq: None,
        prev_receipt_digest: None,
        sig: String::new(),
    }
}

fn generate_chained_receipt_log(seed: [u8; 32], count: usize) -> (String, String) {
    let logger = caplock_proxy::ActionReceiptLogger::new(seed, [0x01; 16], None);
    for i in 0..count {
        let _ = logger
            .record(make_sample_receipt(i as u64))
            .expect("record receipt");
    }
    let tail_digest = logger.last_chain_digest();
    let ndjson = logger.export_ndjson().expect("export ndjson");
    (ndjson, tail_digest)
}

#[test]
fn cli_receipt_verify_valid_chained_log_json_and_text() {
    let seed = [0x55_u8; 32];
    let pk_hex = hex::encode(ed25519_verifying_key_from_seed(&seed));
    let (ndjson, tail_digest) = generate_chained_receipt_log(seed, 5);

    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("valid_chain.ndjson");
    std::fs::write(&log_path, &ndjson).expect("write log");

    // 1. JSON mode -> exit 0, valid: true, exact counts & tail_digest
    let json_out = run_caplock(&[
        "receipt",
        "verify",
        log_path.to_str().expect("utf8"),
        "--pubkey",
        &pk_hex,
        "--expected-tail-digest",
        &tail_digest,
        "--start-seq",
        "0",
        "--verify-dsse",
        "--json",
    ]);
    assert!(
        json_out.status.success(),
        "receipt verify --json failed: stdout={} stderr={}",
        String::from_utf8_lossy(&json_out.stdout),
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("valid receipt JSON");
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["total_records"], 5);
    assert_eq!(parsed["chained_records"], 5);
    assert_eq!(parsed["first_seq"], 0);
    assert_eq!(parsed["last_seq"], 4);
    assert_eq!(parsed["tail_digest"], tail_digest);
    assert!(parsed["failure"].is_null());

    // 2. Human-readable text mode -> exit 0 with Obsidian-Cyan summary
    let text_out = run_caplock(&[
        "receipt",
        "verify",
        log_path.to_str().expect("utf8"),
        "--pubkey",
        &pk_hex,
        "--no-color",
    ]);
    assert!(
        text_out.status.success(),
        "receipt verify text mode failed: stderr={}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("ACTION RECEIPT HASH-CHAIN VERIFIER"));
    assert!(text.contains("[PASS]"));
    assert!(text.contains(&tail_digest));
}

#[test]
fn cli_receipt_verify_detects_deleted_middle_record() {
    let seed = [0x55_u8; 32];
    let pk_hex = hex::encode(ed25519_verifying_key_from_seed(&seed));
    let (ndjson, _) = generate_chained_receipt_log(seed, 5);
    let lines: Vec<&str> = ndjson.lines().collect();
    let mut tampered = String::new();
    for (idx, line) in lines.iter().enumerate() {
        if idx == 2 {
            continue;
        }
        tampered.push_str(line);
        tampered.push('\n');
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("deleted_mid.ndjson");
    std::fs::write(&log_path, &tampered).expect("write log");

    let out = run_caplock(&[
        "receipt",
        "verify",
        log_path.to_str().expect("utf8"),
        "--pubkey",
        &pk_hex,
        "--json",
    ]);
    assert!(
        !out.status.success(),
        "deleted middle record must fail verification"
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("single valid JSON error doc");
    assert_eq!(parsed["valid"], false);
    assert_eq!(parsed["failure"]["line_number"], 3);
    assert_eq!(parsed["failure"]["kind"]["SequenceGap"]["expected"], 2);
    assert_eq!(parsed["failure"]["kind"]["SequenceGap"]["actual"], 3);

    // Human mode also prints TAMPERED + SequenceGap and exits non-zero
    let text_out = run_caplock(&[
        "receipt",
        "verify",
        log_path.to_str().expect("utf8"),
        "--pubkey",
        &pk_hex,
        "--no-color",
    ]);
    assert!(!text_out.status.success());
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("[TAMPERED]"));
    assert!(text.contains("SequenceGap"));
}

#[test]
fn cli_receipt_verify_detects_reordered_records() {
    let seed = [0x55_u8; 32];
    let pk_hex = hex::encode(ed25519_verifying_key_from_seed(&seed));
    let (ndjson, _) = generate_chained_receipt_log(seed, 5);
    let mut lines: Vec<&str> = ndjson.lines().collect();
    lines.swap(1, 2);
    let reordered = format!("{}\n", lines.join("\n"));

    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("reordered.ndjson");
    std::fs::write(&log_path, &reordered).expect("write log");

    let out = run_caplock(&[
        "receipt",
        "verify",
        log_path.to_str().expect("utf8"),
        "--pubkey",
        &pk_hex,
        "--json",
    ]);
    assert!(!out.status.success(), "reordered records must fail");
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("single valid JSON doc");
    assert_eq!(parsed["valid"], false);
    assert_eq!(parsed["failure"]["line_number"], 2);
    assert!(parsed["failure"]["kind"]["SequenceGap"].is_object());
}

#[test]
fn cli_receipt_verify_detects_forged_signature_and_tampered_field() {
    let seed = [0x55_u8; 32];
    let pk_hex = hex::encode(ed25519_verifying_key_from_seed(&seed));
    let (ndjson, _) = generate_chained_receipt_log(seed, 4);
    let lines: Vec<String> = ndjson.lines().map(ToOwned::to_owned).collect();

    let tmp = tempfile::tempdir().expect("tempdir");

    // Case 1: Tampered field on line 2 (without re-signing)
    let mut mutated_lines = lines.clone();
    let mut obj: Value = serde_json::from_str(&mutated_lines[1]).expect("parse line 2");
    obj["receipt"]["reason_code"] = Value::String("FORGED_ALLOW".to_string());
    mutated_lines[1] = serde_json::to_string(&obj).expect("serialize mutated line");
    let field_path = tmp.path().join("tampered_field.ndjson");
    std::fs::write(&field_path, format!("{}\n", mutated_lines.join("\n"))).expect("write");

    let out1 = run_caplock(&[
        "receipt",
        "verify",
        field_path.to_str().expect("utf8"),
        "--pubkey",
        &pk_hex,
        "--json",
    ]);
    assert!(!out1.status.success(), "tampered field must fail");
    let parsed1: Value = serde_json::from_slice(&out1.stdout).expect("single valid JSON doc");
    assert_eq!(parsed1["valid"], false);
    assert_eq!(parsed1["failure"]["line_number"], 2);
    assert_eq!(parsed1["failure"]["kind"], "InvalidSignature");

    // Case 2: Forged signature bytes on final line 4
    let mut forged_lines = lines;
    let mut last_obj: Value = serde_json::from_str(&forged_lines[3]).expect("parse line 4");
    let orig_sig = last_obj["receipt"]["sig"]
        .as_str()
        .expect("sig string")
        .to_string();
    let flipped = if orig_sig.ends_with('A') {
        format!("{}B", &orig_sig[..orig_sig.len() - 1])
    } else {
        format!("{}A", &orig_sig[..orig_sig.len() - 1])
    };
    last_obj["receipt"]["sig"] = Value::String(flipped);
    forged_lines[3] = serde_json::to_string(&last_obj).expect("serialize forged line");
    let sig_path = tmp.path().join("forged_sig.ndjson");
    std::fs::write(&sig_path, format!("{}\n", forged_lines.join("\n"))).expect("write");

    let out2 = run_caplock(&[
        "receipt",
        "verify",
        sig_path.to_str().expect("utf8"),
        "--pubkey",
        &pk_hex,
        "--json",
    ]);
    assert!(!out2.status.success(), "forged signature must fail");
    let parsed2: Value = serde_json::from_slice(&out2.stdout).expect("single valid JSON doc");
    assert_eq!(parsed2["valid"], false);
    assert_eq!(parsed2["failure"]["line_number"], 4);
    assert_eq!(parsed2["failure"]["kind"], "InvalidSignature");
}

#[test]
fn cli_receipt_verify_detects_tail_truncation_via_expected_tail_digest() {
    let seed = [0x55_u8; 32];
    let pk_hex = hex::encode(ed25519_verifying_key_from_seed(&seed));
    let (ndjson, full_tail_digest) = generate_chained_receipt_log(seed, 5);
    let truncated = format!(
        "{}\n",
        ndjson.lines().take(3).collect::<Vec<&str>>().join("\n")
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("truncated_tail.ndjson");
    std::fs::write(&log_path, &truncated).expect("write truncated log");

    let out = run_caplock(&[
        "receipt",
        "verify",
        log_path.to_str().expect("utf8"),
        "--pubkey",
        &pk_hex,
        "--expected-tail-digest",
        &full_tail_digest,
        "--json",
    ]);
    assert!(
        !out.status.success(),
        "tail truncation must fail when --expected-tail-digest is supplied"
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("single valid JSON doc");
    assert_eq!(parsed["valid"], false);
    assert_eq!(parsed["total_records"], 3);
    assert_eq!(
        parsed["failure"]["kind"]["TailDigestMismatch"]["expected"],
        full_tail_digest
    );
    assert_ne!(
        parsed["failure"]["kind"]["TailDigestMismatch"]["actual"],
        full_tail_digest
    );
}

#[test]
fn cli_receipt_verify_legacy_v02_unchained_requires_allow_unchained_flag() {
    let seed = [0x55_u8; 32];
    let pk_hex = hex::encode(ed25519_verifying_key_from_seed(&seed));
    let mut legacy_ndjson = String::new();
    for i in 0..3_u64 {
        let signed = caplock_proxy::sign_action_receipt(make_sample_receipt(i), &seed, &[0x01; 16])
            .expect("sign legacy receipt");
        assert!(signed.receipt.chain_seq.is_none());
        assert!(signed.receipt.prev_receipt_digest.is_none());
        legacy_ndjson.push_str(&serde_json::to_string(&signed).expect("json"));
        legacy_ndjson.push('\n');
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("legacy_v02.ndjson");
    std::fs::write(&log_path, &legacy_ndjson).expect("write legacy log");

    // 1. Fails without --allow-unchained
    let strict_out = run_caplock(&[
        "receipt",
        "verify",
        log_path.to_str().expect("utf8"),
        "--pubkey",
        &pk_hex,
        "--json",
    ]);
    assert!(
        !strict_out.status.success(),
        "legacy unchained log must fail without --allow-unchained"
    );
    let strict_json: Value =
        serde_json::from_slice(&strict_out.stdout).expect("single valid JSON doc");
    assert_eq!(strict_json["valid"], false);
    assert_eq!(strict_json["failure"]["kind"], "MissingChainFields");

    // 2. Passes with --allow-unchained (and --verify-dsse)
    let compat_out = run_caplock(&[
        "receipt",
        "verify",
        log_path.to_str().expect("utf8"),
        "--pubkey",
        &pk_hex,
        "--allow-unchained",
        "--verify-dsse",
        "--json",
    ]);
    assert!(
        compat_out.status.success(),
        "legacy unchained log must pass with --allow-unchained: stdout={}",
        String::from_utf8_lossy(&compat_out.stdout)
    );
    let compat_json: Value = serde_json::from_slice(&compat_out.stdout).expect("valid JSON");
    assert_eq!(compat_json["valid"], true);
    assert_eq!(compat_json["total_records"], 3);
    assert_eq!(compat_json["chained_records"], 0);
}

#[test]
fn cli_bench_all_12_benchmarks_json_schema_v1() {
    let out = run_caplock(&["bench", "--json", "--iters", "20", "--proxy-iters", "5"]);
    assert!(
        out.status.success(),
        "caplock bench --json failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid bench JSON");
    assert_eq!(parsed["schema"], "caplock.bench/v1");
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));

    let benches = parsed["benchmarks"].as_array().expect("benchmarks array");
    assert_eq!(benches.len(), 12, "expected exact 12 v0.3.0 benchmarks");

    let ids: Vec<&str> = benches
        .iter()
        .map(|b| b["id"].as_str().expect("benchmark id"))
        .collect();
    assert_eq!(
        ids,
        vec![
            "captoken_cold_verify",
            "captoken_hot_verify",
            "ebdp_verify_and_replay",
            "ebdp_batch_32_verify",
            "receipt_chain_1k_verify",
            "lineage_16b_encode_decode",
            "taint_pdp_evaluate",
            "epoch_tree_10k_lookup",
            "cheat_8kib_scan",
            "velocity_limiter_check",
            "live_loopback_proxy_api",
            "live_loopback_proxy_mcp",
        ]
    );
    for b in benches {
        assert!(b["samples"].as_u64().expect("samples") > 0);
        assert!(b["ops_per_sec"].as_f64().expect("ops_per_sec") > 0.0);
    }
}

#[test]
fn cli_policy_validate_velocity_and_gossip_valid_json_and_text() {
    let peer_pk_hex = hex::encode(ed25519_verifying_key_from_seed(&[0x77; 32]));
    let policy_toml = format!(
        r#"
schema = "caplock.policy/v1"

[proxy]
mode = "enforce"
proxy_spiffe_id = "spiffe://acme.prod/ns/sec/sa/caplock-proxy"

[velocity]
enabled = true
agent_max_requests_per_sec = 50
agent_burst_requests = 100
agent_max_spend_usd_per_sec = 0.50
tenant_max_requests_per_sec = 500
tenant_max_spend_microusd_per_sec = 5000000

[gossip]
enable_sync_endpoints = true
trusted_peer_pubkeys = ["{peer_pk_hex}"]
peer_urls = ["http://127.0.0.1:9091"]
"#
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let policy_path = tmp.path().join("v03_policy.toml");
    std::fs::write(&policy_path, &policy_toml).expect("write v03 policy");

    let json_out = run_caplock(&[
        "policy",
        "validate",
        policy_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(
        json_out.status.success(),
        "policy validate v03 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&json_out.stdout),
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("valid policy JSON");
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["velocity_enabled"], true);
    assert_eq!(parsed["gossip_sync_enabled"], true);
    assert_eq!(parsed["trusted_gossip_peers"], 1);

    let text_out = run_caplock(&[
        "policy",
        "validate",
        policy_path.to_str().expect("utf8"),
        "--no-color",
    ]);
    assert!(text_out.status.success());
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("Velocity Limiter"));
    assert!(text.contains("Gossip Sync"));
    assert!(text.contains("1 trusted peer"));
}

#[test]
fn cli_policy_validate_velocity_and_gossip_fail_closed_invalid_configs() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Invalid [velocity]: zero rate rejected fail-closed
    let bad_vel_rate = tmp.path().join("bad_vel_rate.toml");
    std::fs::write(
        &bad_vel_rate,
        r#"
schema = "caplock.policy/v1"

[velocity]
enabled = true
agent_max_requests_per_sec = 0
"#,
    )
    .expect("write bad_vel_rate");
    let _ = assert_json_failure(
        &[
            "policy",
            "validate",
            bad_vel_rate.to_str().expect("utf8"),
            "--json",
        ],
        "velocity zero rate",
    );

    // 2. Invalid [gossip]: malformed pubkey rejected fail-closed
    let bad_gossip_pk = tmp.path().join("bad_gossip_pk.toml");
    std::fs::write(
        &bad_gossip_pk,
        r#"
schema = "caplock.policy/v1"

[gossip]
enable_sync_endpoints = true
trusted_peer_pubkeys = ["not-a-valid-64-hex-pubkey"]
"#,
    )
    .expect("write bad_gossip_pk");
    let _ = assert_json_failure(
        &[
            "policy",
            "validate",
            bad_gossip_pk.to_str().expect("utf8"),
            "--json",
        ],
        "gossip malformed pubkey",
    );

    // 3. Invalid [gossip]: non-HTTP SSRF URL rejected fail-closed
    let bad_gossip_url = tmp.path().join("bad_gossip_url.toml");
    std::fs::write(
        &bad_gossip_url,
        r#"
schema = "caplock.policy/v1"

[gossip]
enable_sync_endpoints = true
peer_urls = ["file:///etc/passwd"]
"#,
    )
    .expect("write bad_gossip_url");
    let _ = assert_json_failure(
        &[
            "policy",
            "validate",
            bad_gossip_url.to_str().expect("utf8"),
            "--json",
        ],
        "gossip non-HTTP URL",
    );
}

#[cfg(unix)]
#[tokio::test]
async fn cli_wrap_explicit_velocity_and_gossip_flags_override_policy_toml() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let policy_path = tmp.path().join("override_policy.toml");
    let peer1_pk = hex::encode(ed25519_verifying_key_from_seed(&[0x11; 32]));
    let peer2_pk = hex::encode(ed25519_verifying_key_from_seed(&[0x22; 32]));

    // Policy disables gossip sync, trusts only peer1, and sets agent RPS = 500.
    std::fs::write(
        &policy_path,
        format!(
            r#"
schema = "caplock.policy/v1"

[proxy]
mode = "observe"

[upstreams]
api_upstream = "http://127.0.0.1:1"

[velocity]
enabled = true
agent_max_requests_per_sec = 500
agent_burst_requests = 500

[gossip]
enable_sync_endpoints = false
trusted_peer_pubkeys = ["{peer1_pk}"]
"#
        ),
    )
    .expect("write policy");

    let mut child = Command::new(caplock_bin())
        .args([
            "wrap",
            "--policy",
            policy_path.to_str().expect("utf8"),
            "--listen",
            "127.0.0.1:0",
            "--enable-epoch-sync",
            "--epoch-sync-token",
            "cli-override-secret-token",
            "--trusted-gossip-pubkey",
            &peer2_pk,
            "--agent-max-rps",
            "3",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn caplock wrap");

    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read startup line");
    let startup: Value = serde_json::from_str(line.trim()).expect("valid startup JSON");
    assert_eq!(startup["status"], "listening");
    assert_eq!(
        startup["epoch_sync_endpoints_enabled"], true,
        "--enable-epoch-sync CLI flag must override caplock.toml enable_sync_endpoints=false"
    );
    assert_eq!(startup["velocity_enabled"], true);

    let addr = startup["listen"].as_str().expect("listen addr");
    let client = reqwest::Client::new();

    // 1. Epoch sync endpoint MUST be live and authenticate with CLI bearer token!
    let root_resp = client
        .get(format!("http://{addr}/_caplock/epochs/root"))
        .header("authorization", "Bearer cli-override-secret-token")
        .send()
        .await
        .expect("GET /_caplock/epochs/root");
    assert_eq!(root_resp.status(), reqwest::StatusCode::OK);

    // 2. Peer 2 signed frame (only added via --trusted-gossip-pubkey) MUST be accepted!
    let mut frame = caplock_epoch::EpochRevocationFrameV1::new_revoke_prefix(
        caplock_epoch::RevocationReasonCode::ManualOperator,
        1,
        1,
        0x0001_2222_3333_0000,
        48,
        0,
        u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_millis(),
        )
        .unwrap_or(0),
    )
    .expect("frame");
    let wire = frame.sign_and_encode(&[0x22; 32]).expect("sign peer2");
    let frame_b64 = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, wire);
    let sync_resp = client
        .post(format!("http://{addr}/_caplock/epochs/sync"))
        .header("authorization", "Bearer cli-override-secret-token")
        .json(&serde_json::json!({
            "schema": caplock_epoch::EPOCH_SYNC_SCHEMA_V1,
            "peer_spiffe_id": "spiffe://acme.prod/ns/sec/sa/peer-2",
            "peer_merkle_root": "0000000000000000000000000000000000000000000000000000000000000000",
            "since_cursor": 0,
            "max_frames": 16,
            "frames_b64": [frame_b64]
        }))
        .send()
        .await
        .expect("POST /_caplock/epochs/sync");
    assert_eq!(sync_resp.status(), reqwest::StatusCode::OK);
    let sync_json: Value = sync_resp.json().await.expect("sync json");
    assert_eq!(
        sync_json["applied_count"], 1,
        "--trusted-gossip-pubkey peer2 must survive --policy load"
    );
    assert_eq!(sync_json["rejected_count"], 0);

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn cli_policy_validate_with_bundle_cross_verifies_caisson_c7_pins_and_rejects_drift() {
    use std::collections::BTreeMap;

    use caplock_token::{
        sign_build_trust_bundle, BuildTrustBundlePredicate, BuildTrustBundleStatement,
        BulkheadHandoff, CaplockHandoff, CognitiveSlsa, EuCra2027Dossier, SharedDaemonProfile,
        Subject, BUILD_TRUST_BUNDLE_PREDICATE_V1, CAISSON_DECLASSIFIER_URI_PREFIX,
        IN_TOTO_STATEMENT_V1,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let seed = [0x66_u8; 32];
    let pk_hex = hex::encode(ed25519_verifying_key_from_seed(&seed));
    let valid_wasm = "blake3:1111111111111111111111111111111111111111111111111111111111111111";

    let mut subject_digest = BTreeMap::new();
    subject_digest.insert(
        "sha256".to_string(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
    );
    let mut pins = BTreeMap::new();
    pins.insert(
        format!("{CAISSON_DECLASSIFIER_URI_PREFIX}caisson-c7-jcs-enum-v1"),
        valid_wasm.to_string(),
    );
    let stmt = BuildTrustBundleStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_string(),
        predicate_type: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_string(),
        subject: vec![Subject {
            name: "oci://registry.acme/worker:v0.4.0".to_string(),
            digest: subject_digest,
        }],
        predicate: BuildTrustBundlePredicate {
            cognitive_slsa: CognitiveSlsa {
                plane_a_diff_digest: "blake3:01".to_string(),
                context_lock_root: "blake3:02".to_string(),
                tr39_prompt_digest: "blake3:03".to_string(),
                pkggate_lock_digest: "blake3:04".to_string(),
                allowed_model_digests: vec!["anthropic:claude-opus-5.5@sha256:05".to_string()],
                plane_b_builder_id: "https://github.com/xonoxitron/ironforge@v0.4.0".to_string(),
            },
            caplock_handoff: CaplockHandoff {
                pinned_mcp_manifests: pins,
                tier0_ebdp_sinks: vec![],
                intentseal_refs: vec![],
            },
            bulkhead_handoff: BulkheadHandoff {
                elf_build_ids: vec![],
                shared_daemon_profile: SharedDaemonProfile {
                    is_multitenant: false,
                    immutable_pools: vec![],
                },
                expected_service_edges: vec![],
                kev_symbol_map: vec![],
                symbol_digest_map_oci: None,
            },
            proof_lock: None,
            eu_cra_2027_dossier: EuCra2027Dossier {
                regulation: "EU-2024-2847".to_string(),
                sbom_ref: "cyclonedx-1.6://blake3:aa".to_string(),
                aibom_ref: "spdx-3.0-ai://blake3:bb".to_string(),
                continuous_boundary_delta: "MONOTONIC_ZERO_UNRATIFIED_EXPANSION".to_string(),
                rekor_uuid: "24296fb24b8ad77a000000000000000000000000000000000000000000000001"
                    .to_string(),
            },
        },
    };
    let dsse = sign_build_trust_bundle(&stmt, &seed).expect("sign dsse");
    let bundle_path = tmp.path().join("bundle.dsse.json");
    std::fs::write(
        &bundle_path,
        serde_json::to_string_pretty(&dsse).expect("json"),
    )
    .expect("write bundle");

    // 1. Valid cross-check against golden examples/caplock.toml succeeds!
    let ok_out = run_caplock(&[
        "policy",
        "validate",
        "examples/caplock.toml",
        "--bundle",
        bundle_path.to_str().expect("utf8"),
        "--bundle-pubkey",
        &pk_hex,
        "--json",
    ]);
    assert!(
        ok_out.status.success(),
        "policy validate --bundle failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok_out.stdout).expect("json");
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["bundle_verified"], true);
    assert_eq!(parsed["caisson_pins_verified"], 1);

    // 2. Policy with mismatched wasm_blake3 fails closed against signed BuildTrustBundle/v1!
    let drift_policy_path = tmp.path().join("drift_policy.toml");
    std::fs::write(
        &drift_policy_path,
        r#"
schema = "caplock.policy/v1"
[[taint.declassifiers]]
id = "caisson-c7-jcs-enum-v1"
wasm_blake3 = "blake3:9999999999999999999999999999999999999999999999999999999999999999"
max_fuel = 50000
"#,
    )
    .expect("write drift policy");
    let _ = assert_json_failure(
        &[
            "policy",
            "validate",
            drift_policy_path.to_str().expect("utf8"),
            "--bundle",
            bundle_path.to_str().expect("utf8"),
            "--bundle-pubkey",
            &pk_hex,
            "--json",
        ],
        "mismatched CAISSON C7 pin against BuildTrustBundle",
    );

    // 3. --bundle without --bundle-pubkey fails closed!
    let _ = assert_json_failure(
        &[
            "policy",
            "validate",
            "examples/caplock.toml",
            "--bundle",
            bundle_path.to_str().expect("utf8"),
            "--json",
        ],
        "--bundle without --bundle-pubkey",
    );
}

#[test]
fn cli_init_all_four_presets_and_strict_deny_unknown_fields() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Every starter preset generates a valid, self-verified caplock.toml!
    for preset in ["ai-agent", "mcp-host", "k8s-egress", "zero-trust-dev"] {
        let out_path = tmp.path().join(format!("{preset}.toml"));
        let init_out = run_caplock(&[
            "init",
            "--preset",
            preset,
            "--out",
            out_path.to_str().expect("utf8"),
            "--json",
        ]);
        assert!(
            init_out.status.success(),
            "caplock init --preset {preset} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&init_out.stdout),
            String::from_utf8_lossy(&init_out.stderr)
        );
        let ij: Value = serde_json::from_slice(&init_out.stdout).expect("init json");
        assert_eq!(ij["preset"], preset);
        assert!(out_path.exists());

        // Generated file MUST validate cleanly with `caplock policy validate`
        let val_out = run_caplock(&[
            "policy",
            "validate",
            out_path.to_str().expect("utf8"),
            "--json",
        ]);
        assert!(
            val_out.status.success(),
            "policy validate failed for preset {preset}: {}",
            String::from_utf8_lossy(&val_out.stdout)
        );
        let vj: Value = serde_json::from_slice(&val_out.stdout).expect("validate json");
        assert_eq!(vj["valid"], true);
    }

    // 2. Refuses to overwrite existing file without --force
    let existing = tmp.path().join("ai-agent.toml");
    let no_force = assert_json_failure(
        &[
            "init",
            "--preset",
            "ai-agent",
            "--out",
            existing.to_str().expect("utf8"),
            "--json",
        ],
        "init without --force on existing file",
    );
    assert!(no_force["error"]
        .as_str()
        .unwrap_or("")
        .contains("refusing to overwrite"));

    // 3. Strict #[serde(deny_unknown_fields)] rejects misspelled keys fail-closed!
    let typo_policy = tmp.path().join("typo_policy.toml");
    std::fs::write(
        &typo_policy,
        r#"
schema = "caplock.policy/v1"

[proxy]
mode = "enforce"
fail_clsoed_on_receipt_error = true
"#,
    )
    .expect("write typo policy");
    let typo_err = assert_json_failure(
        &[
            "policy",
            "validate",
            typo_policy.to_str().expect("utf8"),
            "--json",
        ],
        "deny_unknown_fields typo in [proxy]",
    );
    assert!(typo_err["error"]
        .as_str()
        .unwrap_or("")
        .contains("unknown field"));
}

#[test]
fn cli_report_html_and_receipt_verify_html_out_zero_js() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let seed = [0x55_u8; 32];
    let pk_hex = hex::encode(ed25519_verifying_key_from_seed(&seed));
    let (ndjson, _) = generate_chained_receipt_log(seed, 4);
    let log_path = tmp.path().join("receipts.ndjson");
    std::fs::write(&log_path, &ndjson).expect("write receipts");

    // 1. `caplock report --html` combining policy + receipt ledger + MCP audit
    let report_html_path = tmp.path().join("caplock-report.html");
    let rep_out = run_caplock(&[
        "report",
        "--html",
        "--policy",
        "examples/caplock.toml",
        "--receipts",
        log_path.to_str().expect("utf8"),
        "--pubkey",
        &pk_hex,
        "--mcp-config",
        "examples/vulnerable_mcp_config.json",
        "--out",
        report_html_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(
        rep_out.status.success(),
        "caplock report --html failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rep_out.stdout),
        String::from_utf8_lossy(&rep_out.stderr)
    );
    let rj: Value = serde_json::from_slice(&rep_out.stdout).expect("report json");
    assert_eq!(rj["zero_js"], true);
    assert_eq!(rj["receipts_verified"], true);

    let html = std::fs::read_to_string(&report_html_path).expect("read report.html");
    assert!(html.contains("script-src 'none'"));
    assert!(html.contains("<svg "));
    assert!(html.contains("caplock-theme-toggle"));
    let lower = html.to_ascii_lowercase();
    assert!(!lower.contains("<script"), "HTML report must be zero-JS");
    assert!(!lower.contains("javascript:"));

    // 2. `caplock receipt verify --html-out` emits zero-JS ledger report directly!
    let ledger_html_path = tmp.path().join("ledger.html");
    let ver_out = run_caplock(&[
        "receipt",
        "verify",
        log_path.to_str().expect("utf8"),
        "--pubkey",
        &pk_hex,
        "--html-out",
        ledger_html_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(
        ver_out.status.success(),
        "receipt verify --html-out failed: stdout={}",
        String::from_utf8_lossy(&ver_out.stdout)
    );
    let ledger_html = std::fs::read_to_string(&ledger_html_path).expect("read ledger.html");
    assert!(ledger_html.contains("script-src 'none'"));
    assert!(ledger_html.contains("<svg "));
    assert!(!ledger_html.to_ascii_lowercase().contains("<script"));
}

#[test]
fn cli_mcp_stdio_server_live_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let seed = [0x55_u8; 32];
    let pk_hex = hex::encode(ed25519_verifying_key_from_seed(&seed));
    let (ndjson, _) = generate_chained_receipt_log(seed, 3);
    let receipts_path = tmp.path().join("receipts.ndjson");
    std::fs::write(&receipts_path, &ndjson).expect("write receipts");

    // Copy golden policy and vulnerable MCP config inside the confined workspace
    let policy_dest = tmp.path().join("caplock.toml");
    std::fs::copy(repo_root().join("examples/caplock.toml"), &policy_dest).expect("copy policy");
    let mcp_cfg_dest = tmp.path().join("vulnerable_mcp.json");
    std::fs::copy(
        repo_root().join("examples/vulnerable_mcp_config.json"),
        &mcp_cfg_dest,
    )
    .expect("copy mcp cfg");

    // Mint a real CapToken for `inspect_biscuit`
    let token_path = tmp.path().join("hop0.tok");
    let root_seed_hex = "1111111111111111111111111111111111111111111111111111111111111111";
    let root_pk_hex = hex::encode(ed25519_verifying_key_from_seed(&[0x11; 32]));
    let mint = run_caplock(&[
        "token",
        "mint",
        "--root-key",
        root_seed_hex,
        "--agent-checksum",
        "blake3:9ced235689a6ca753f0e85bf45103e244bdd2080ad6537e987bfa200713916fe",
        "--allowed-tool",
        "mcp://github-readonly/issues:read",
        "--max-spend-usd",
        "10.0",
        "--out",
        token_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(mint.status.success());
    let raw_token = std::fs::read_to_string(&token_path)
        .expect("read token")
        .trim()
        .to_string();

    let mut child = Command::new(caplock_bin())
        .args(["mcp", "--workspace", tmp.path().to_str().expect("utf8")])
        .current_dir(repo_root())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn caplock mcp");

    let mut stdin = child.stdin.take().expect("mcp stdin");
    let stdout = child.stdout.take().expect("mcp stdout");
    let mut reader = BufReader::new(stdout);

    let send_recv = |stdin: &mut std::process::ChildStdin,
                     reader: &mut BufReader<std::process::ChildStdout>,
                     req: Value|
     -> Value {
        let mut line = serde_json::to_string(&req).expect("serialize req");
        line.push('\n');
        stdin.write_all(line.as_bytes()).expect("write mcp req");
        stdin.flush().expect("flush mcp req");
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).expect("read mcp resp");
        serde_json::from_str(resp_line.trim()).expect("parse mcp json-rpc resp")
    };

    // 1. initialize
    let init = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "e2e", "version": "1.0" } }
        }),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(init["result"]["serverInfo"]["name"], "caplock");

    // notifications/initialized (no response emitted)
    writeln!(
        stdin,
        "{}",
        serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
    )
    .expect("write initialized notif");
    stdin.flush().expect("flush");

    // 2. tools/list -> all 6 required tools
    let tools = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    );
    let tool_names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in [
        "validate_policy",
        "simulate_request",
        "audit_mcp_config",
        "inspect_biscuit",
        "verify_receipt_chain",
        "init_policy",
    ] {
        assert!(
            tool_names.contains(&expected),
            "missing MCP tool `{expected}` in {tool_names:?}"
        );
    }

    // 3. resources/list & resources/read
    let res_list = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {} }),
    );
    assert!(
        res_list["result"]["resources"]
            .as_array()
            .expect("resources")
            .len()
            >= 6
    );
    let res_read = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/read",
            "params": { "uri": "caplock://protocol/summary" }
        }),
    );
    assert!(res_read["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("in_process_wasmi_c7"));

    // 4. validate_policy (valid + path traversal blocked!)
    let vp = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "validate_policy", "arguments": { "path": "caplock.toml" } }
        }),
    );
    assert_eq!(vp["result"]["isError"], false);
    assert_eq!(vp["result"]["structuredContent"]["valid"], true);

    let traversal = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "validate_policy", "arguments": { "path": "../../Cargo.toml" } }
        }),
    );
    assert_eq!(
        traversal["result"]["isError"], true,
        "workspace escape MUST be blocked"
    );

    // 5. simulate_request (IMDS SSRF denied!)
    let sim = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "simulate_request",
                "arguments": {
                    "path": "caplock.toml",
                    "tool_name": "http:get",
                    "target_uri": "http://169.254.169.254/latest/meta-data/"
                }
            }
        }),
    );
    assert_eq!(sim["result"]["isError"], false);
    assert_eq!(sim["result"]["structuredContent"]["decision"], "DENY");
    assert_eq!(
        sim["result"]["structuredContent"]["reason_code"],
        "SSRF_BLOCKED"
    );

    // 6. audit_mcp_config
    let audit = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "audit_mcp_config", "arguments": { "path": "vulnerable_mcp.json" } }
        }),
    );
    assert_eq!(audit["result"]["isError"], false);
    assert_eq!(audit["result"]["structuredContent"]["risk_score"], 100);

    // 7. inspect_biscuit
    let insp = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "inspect_biscuit",
                "arguments": {
                    "token": raw_token,
                    "root_pubkey": root_pk_hex,
                    "tool": "mcp://github-readonly/issues:read"
                }
            }
        }),
    );
    assert_eq!(insp["result"]["isError"], false);
    assert_eq!(
        insp["result"]["structuredContent"]["signature_verified"],
        true
    );
    assert_eq!(insp["result"]["structuredContent"]["authorized"], true);

    // 8. verify_receipt_chain
    let rcpt = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "verify_receipt_chain",
                "arguments": { "path": "receipts.ndjson", "pubkey": pk_hex }
            }
        }),
    );
    assert_eq!(rcpt["result"]["isError"], false);
    assert_eq!(rcpt["result"]["structuredContent"]["valid"], true);
    assert_eq!(rcpt["result"]["structuredContent"]["total_records"], 3);

    // 9. init_policy
    let ip = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "init_policy", "arguments": { "preset": "k8s-egress" } }
        }),
    );
    assert_eq!(ip["result"]["isError"], false);
    assert_eq!(ip["result"]["structuredContent"]["preset"], "k8s-egress");

    drop(stdin);
    let status = child.wait().expect("wait caplock mcp");
    assert!(status.success(), "caplock mcp exited cleanly on stdin EOF");
}
