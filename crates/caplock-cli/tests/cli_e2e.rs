//! End-to-end integration tests for the `caplock` enterprise CLI binary.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

#[cfg(unix)]
use std::io::{BufRead as _, BufReader};
use std::path::PathBuf;
use std::process::Command;
#[cfg(unix)]
use std::process::Stdio;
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
    assert!(stdout.contains("ALL 7/7 LIVE CAPLOCK DEFENSES PROVED"));
    assert!(stdout.contains("MANIFEST_DRIFT"));
    assert!(stdout.contains("TAINT_VIOLATION"));
    assert!(stdout.contains("SPEND_CAP_EXCEEDED"));
    assert!(stdout.contains("REVOKED_EPOCH"));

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
    assert_eq!(benches.len(), 3);
    assert_eq!(benches[0]["id"], "captoken_cold_verify");
    assert_eq!(benches[1]["id"], "captoken_hot_verify");
    assert_eq!(benches[2]["id"], "ebdp_verify_and_replay");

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
    assert_eq!(parsed["custom_rules_count"], 2);
    assert_eq!(parsed["custom_declassifiers_count"], 1);
    assert_eq!(parsed["canaries_count"], 1);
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
