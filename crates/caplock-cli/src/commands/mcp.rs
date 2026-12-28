//! `caplock mcp` - Native zero-dependency stdio JSON-RPC 2.0 MCP server (`#![forbid(unsafe_code)]`).
//!
//! Security & hardening invariants:
//! - Bounded line reads (`MAX_MCP_LINE_BYTES = 1 MiB`) via `fill_buf`/`consume` (zero unbounded reads).
//! - Rejects NUL bytes and oversized frames cleanly with JSON-RPC error responses.
//! - Strict workspace path confinement (`--workspace`, default cwd): rejects `..` escapes,
//!   out-of-workspace symlinks, and non-regular files.
//! - Supports MCP protocol versions `"2025-11-25"` and `"2025-06-18"`.
//! - Exposes 6 deterministic tools (`validate_policy`, `simulate_request`, `audit_mcp_config`,
//!   `inspect_biscuit`, `verify_receipt_chain`, `init_policy`) and 6 `caplock://` resources.

use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context as _, Result};
use caplock_epoch::format_epoch_prefix;
use caplock_proxy::{
    blocked_ssrf_ip_reason, is_cloud_imds_host, parse_and_compile_policy_toml,
    parse_and_compile_policy_toml_with_base_dir, protocol_summary, strip_ipv6_brackets,
    verify_receipt_chain_file, EgressMode, EgressPolicy, ReceiptChainVerifyOptions,
};
use caplock_taint::{
    TaintLabel, ToolInvocationRequest, TAINT_C_CLEAN, TAINT_C_FIN_LEDGER, TAINT_C_HEALTH_PHI,
    TAINT_C_IAM_CREDS, TAINT_C_KMS_KEYS, TAINT_C_PII, TAINT_C_PROD_DB, TAINT_C_PROPRIETARY_SRC,
    TAINT_C_SSH_KEYS, TAINT_I_INTERNAL_DB, TAINT_I_ROOT, TAINT_I_SIGNED, TAINT_I_UNTRUSTED,
};
use caplock_token::{AuthorizationQuery, CapToken, ContextClass};
use serde_json::{json, Value};

use crate::cli::McpArgs;
use crate::commands::audit_mcp::{audit_config_file, audit_config_value};
use crate::commands::init::{
    parse_preset_name, preset_slug, render_preset_toml, PRESET_AI_AGENT, PRESET_K8S_EGRESS,
    PRESET_MCP_HOST, PRESET_ZERO_TRUST_DEV,
};
use crate::crypto::load_pubkey_32;

/// Maximum single stdio JSON-RPC 2.0 line accepted by `caplock mcp` (`1 MiB`).
pub const MAX_MCP_LINE_BYTES: usize = 1_048_576;

/// Supported MCP protocol versions (negotiated during `initialize`).
pub const MCP_PROTOCOL_LATEST: &str = "2025-11-25";
/// Previous supported MCP protocol version.
pub const MCP_PROTOCOL_2025_06: &str = "2025-06-18";

/// Runs the native stdio JSON-RPC 2.0 MCP server until EOF on stdin.
///
/// # Errors
/// Returns an error if the workspace root cannot be resolved or stdio I/O fails fatally.
pub fn run(args: &McpArgs) -> Result<()> {
    let raw_root = match args.workspace {
        Some(ref w) => w.clone(),
        None => std::env::current_dir().context("failed determining current working directory")?,
    };
    let workspace_root = std::fs::canonicalize(&raw_root).with_context(|| {
        format!(
            "failed canonicalizing --workspace directory `{}`",
            raw_root.display()
        )
    })?;
    if !workspace_root.is_dir() {
        bail!(
            "--workspace `{}` must be an existing directory",
            workspace_root.display()
        );
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    serve_mcp_stdio(&mut reader, &mut writer, &workspace_root)
}

/// Core testable stdio MCP server loop accepting arbitrary `BufRead` / `Write` streams.
///
/// # Errors
/// Returns an error only on fatal underlying stream I/O failures.
pub fn serve_mcp_stdio<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    workspace_root: &Path,
) -> Result<()> {
    let mut line_buf = Vec::with_capacity(4_096);
    loop {
        match read_bounded_stdio_line(reader, &mut line_buf, MAX_MCP_LINE_BYTES)? {
            LineRead::Eof => break,
            LineRead::TooLarge => {
                let err_resp = json_rpc_error(
                    &Value::Null,
                    -32600,
                    &format!("JSON-RPC frame exceeded {MAX_MCP_LINE_BYTES}-byte limit"),
                );
                write_json_line(writer, &err_resp)?;
                continue;
            }
            LineRead::Line => {}
        }

        if line_buf.contains(&0) {
            let err_resp =
                json_rpc_error(&Value::Null, -32700, "NUL bytes are forbidden in JSON-RPC");
            write_json_line(writer, &err_resp)?;
            continue;
        }
        let Ok(raw_str) = core::str::from_utf8(&line_buf) else {
            let err_resp =
                json_rpc_error(&Value::Null, -32700, "invalid UTF-8 in JSON-RPC request");
            write_json_line(writer, &err_resp)?;
            continue;
        };
        let trimmed = raw_str.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(resp) = handle_mcp_message(trimmed, workspace_root) {
            write_json_line(writer, &resp)?;
        }
    }
    Ok(())
}

enum LineRead {
    Eof,
    Line,
    TooLarge,
}

fn read_bounded_stdio_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<LineRead> {
    out.clear();
    let mut read_any = false;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(if read_any {
                LineRead::Line
            } else {
                LineRead::Eof
            });
        }
        read_any = true;
        if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
            if out.len().saturating_add(nl) > max_bytes {
                reader.consume(nl + 1);
                out.clear();
                return Ok(LineRead::TooLarge);
            }
            out.extend_from_slice(&chunk[..nl]);
            reader.consume(nl + 1);
            return Ok(LineRead::Line);
        }
        let chunk_len = chunk.len();
        if out.len().saturating_add(chunk_len) > max_bytes {
            reader.consume(chunk_len);
            // Drain remainder of oversized line until newline or EOF.
            loop {
                let rem = reader.fill_buf()?;
                if rem.is_empty() {
                    break;
                }
                if let Some(nl) = rem.iter().position(|&b| b == b'\n') {
                    reader.consume(nl + 1);
                    break;
                }
                let n = rem.len();
                reader.consume(n);
            }
            out.clear();
            return Ok(LineRead::TooLarge);
        }
        out.extend_from_slice(chunk);
        reader.consume(chunk_len);
    }
}

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    let serialized =
        serde_json::to_string(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    writer.write_all(serialized.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
}

/// Processes a single JSON-RPC 2.0 MCP message and returns an optional JSON-RPC response
/// (`None` for notifications such as `notifications/initialized`).
#[must_use]
pub fn handle_mcp_message(raw_json: &str, workspace_root: &Path) -> Option<Value> {
    let req: Value = match serde_json::from_str(raw_json) {
        Ok(v) => v,
        Err(e) => {
            return Some(json_rpc_error(
                &Value::Null,
                -32700,
                &format!("parse error: {e}"),
            ));
        }
    };
    let Some(obj) = req.as_object() else {
        return Some(json_rpc_error(
            &Value::Null,
            -32600,
            "JSON-RPC request must be an object",
        ));
    };
    let id = obj.get("id").cloned();
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        let err_id = id.unwrap_or(Value::Null);
        return Some(json_rpc_error(
            &err_id,
            -32600,
            "jsonrpc must equal \"2.0\"",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        let err_id = id.unwrap_or(Value::Null);
        return Some(json_rpc_error(&err_id, -32600, "missing method"));
    };
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications (no id or notifications/*) produce no response per JSON-RPC 2.0.
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let req_id = id.unwrap_or(Value::Null);

    let result = match method {
        "initialize" => Ok(handle_initialize(&params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(handle_tools_list()),
        "tools/call" => handle_tools_call(&params, workspace_root),
        "resources/list" => Ok(handle_resources_list()),
        "resources/read" => handle_resources_read(&params),
        other => Err((-32601, format!("method not found: `{other}`"))),
    };

    Some(match result {
        Ok(res) => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": res
        }),
        Err((code, msg)) => json_rpc_error(&req_id, code, &msg),
    })
}

fn json_rpc_error(id: &Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn handle_initialize(params: &Value) -> Value {
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(MCP_PROTOCOL_LATEST);
    let negotiated = if requested == MCP_PROTOCOL_2025_06 {
        MCP_PROTOCOL_2025_06
    } else {
        MCP_PROTOCOL_LATEST
    };
    json!({
        "protocolVersion": negotiated,
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": false }
        },
        "serverInfo": {
            "name": "caplock",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

#[allow(clippy::too_many_lines)]
fn handle_tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "validate_policy",
                "description": "Strictly validate a declarative caplock.toml policy (enforcing deny_unknown_fields, SSRF/IMDS egress rules, FIDES taint rules, and CAISSON C7 Wasm pins).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "policy_toml": { "type": "string", "description": "Inline caplock.toml text to validate." },
                        "path": { "type": "string", "description": "Workspace-confined relative path to a caplock.toml file." }
                    },
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false }
            },
            {
                "name": "simulate_request",
                "description": "Deterministically simulate an L7 agent invocation against caplock.toml SSRF/egress policy, FIDES (C,I) taint lattice, Hard Context Split, and Progent PDP rules without making any network calls.",
                "inputSchema": {
                    "type": "object",
                    "required": ["tool_name", "target_uri"],
                    "properties": {
                        "policy_toml": { "type": "string", "description": "Inline caplock.toml policy (defaults to ai-agent preset if omitted)." },
                        "path": { "type": "string", "description": "Workspace-confined path to caplock.toml." },
                        "tool_name": { "type": "string", "description": "Canonical tool name (e.g., shell:exec, mcp://github-readonly/issues:read)." },
                        "target_uri": { "type": "string", "description": "Target URI or URL (e.g., http://169.254.169.254/latest/meta-data/ or mcp://github-readonly)." },
                        "taint_c": { "type": "string", "description": "Confidentiality mask (e.g., CLEAN, PII, IAM_CREDS, or 0x00000002)." },
                        "taint_i": { "type": "string", "description": "Integrity level (ROOT, SIGNED, INT_DB, or UNTRUSTED)." },
                        "payload_bytes": { "type": "integer", "minimum": 0 },
                        "declassifier_id": { "type": "string" },
                        "has_valid_intent_seal": { "type": "boolean" }
                    },
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false }
            },
            {
                "name": "audit_mcp_config",
                "description": "Audit a local MCP configuration JSON (inline object or workspace-confined file) for zero-auth endpoints, broken OAuth DCR, missing PKCE, tool prompt injections, Unicode TR39 traps, and static API key leaks.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_json": { "type": "object", "description": "Inline MCP config JSON object (mcpServers or tools/list)." },
                        "path": { "type": "string", "description": "Workspace-confined path to MCP JSON config file." }
                    },
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false }
            },
            {
                "name": "inspect_biscuit",
                "description": "Decode a CAPLOCK Biscuit-style CapToken (and optionally verify its cryptographic Ed25519 signature chain and caveats against a 64-hex root verifying key).",
                "inputSchema": {
                    "type": "object",
                    "required": ["token"],
                    "properties": {
                        "token": { "type": "string", "description": "Unpadded base64url CapToken string." },
                        "root_pubkey": { "type": "string", "description": "Optional 64-hex Ed25519 root verifying key for cryptographic verification." },
                        "tool": { "type": "string", "description": "Optional tool name to test against effective caveats." },
                        "target_uri": { "type": "string", "description": "Optional target URI for caveat check." },
                        "now": { "type": "integer", "minimum": 0, "description": "Optional Unix timestamp override (seconds)." }
                    },
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false }
            },
            {
                "name": "verify_receipt_chain",
                "description": "Forensically verify Ed25519 signatures and BLAKE3 hash-chain continuity of a workspace-confined ActionReceipt/v1 NDJSON audit log.",
                "inputSchema": {
                    "type": "object",
                    "required": ["path", "pubkey"],
                    "properties": {
                        "path": { "type": "string", "description": "Workspace-confined path to ActionReceipt/v1 NDJSON log." },
                        "pubkey": { "type": "string", "description": "64-hex Ed25519 verifying key authenticating the receipts." },
                        "verify_dsse": { "type": "boolean" },
                        "allow_unchained": { "type": "boolean" },
                        "expected_tail_digest": { "type": "string" }
                    },
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false }
            },
            {
                "name": "init_policy",
                "description": "Generate a battle-tested starter caplock.toml policy for a named preset (ai-agent, mcp-host, k8s-egress, or zero-trust-dev) without mutating disk.",
                "inputSchema": {
                    "type": "object",
                    "required": ["preset"],
                    "properties": {
                        "preset": {
                            "type": "string",
                            "enum": ["ai-agent", "mcp-host", "k8s-egress", "zero-trust-dev"],
                            "description": "Starter policy preset name."
                        }
                    },
                    "additionalProperties": false
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false }
            }
        ]
    })
}

fn handle_resources_list() -> Value {
    json!({
        "resources": [
            {
                "uri": "caplock://protocol/summary",
                "name": "CAPLOCK Wire Protocol Summary",
                "description": "Canonical schema identifiers and TCB invariants for CAPLOCK v0.5.0.",
                "mimeType": "application/json"
            },
            {
                "uri": "caplock://schema/policy-v1",
                "name": "caplock.policy/v1 Strict Schema Reference",
                "description": "Complete caplock.toml schema reference including [egress], CAISSON C7 Wasm pins, and deny_unknown_fields rules.",
                "mimeType": "application/json"
            },
            {
                "uri": "caplock://presets/ai-agent",
                "name": "Preset: ai-agent caplock.toml",
                "description": "Strict autonomous AI coding-agent policy with IMDS/RFC1918 egress guards and FIDES taint rules.",
                "mimeType": "application/toml"
            },
            {
                "uri": "caplock://presets/mcp-host",
                "name": "Preset: mcp-host caplock.toml",
                "description": "Hardened MCP gateway policy with manifest pinning and CHeaT canary tripwire.",
                "mimeType": "application/toml"
            },
            {
                "uri": "caplock://presets/k8s-egress",
                "name": "Preset: k8s-egress caplock.toml",
                "description": "Kubernetes sidecar egress policy with IMDSv4/v6 CIDRs, GCRA velocity, and gossip sync.",
                "mimeType": "application/toml"
            },
            {
                "uri": "caplock://presets/zero-trust-dev",
                "name": "Preset: zero-trust-dev caplock.toml",
                "description": "Air-gapped local workstation policy with airgapped_deny_all egress.",
                "mimeType": "application/toml"
            }
        ]
    })
}

fn handle_resources_read(params: &Value) -> Result<Value, (i32, String)> {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return Err((-32602, "missing `uri` parameter".to_string()));
    };
    let (mime, text) = match uri {
        "caplock://protocol/summary" => {
            let s = protocol_summary();
            let doc = json!({
                "service": "caplock",
                "version": env!("CARGO_PKG_VERSION"),
                "intent_seal_schema": s.intent_seal_schema,
                "ebdp_schema": s.ebdp_schema,
                "lineage_header": s.lineage_header,
                "revocation_frame_bytes": s.revocation_frame_bytes,
                "policy_schema": caplock_proxy::POLICY_SCHEMA_V1,
                "c7_manifest_schema": caplock_proxy::CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1,
                "invariants": {
                    "forbid_unsafe_code": true,
                    "zero_kernel_drivers": true,
                    "zero_runtime_llms": true,
                    "deny_unknown_policy_fields": true,
                    "in_process_wasmi_c7": true,
                    "dns_rebinding_pinned_ssrf_guard": true
                }
            });
            (
                "application/json",
                serde_json::to_string_pretty(&doc).unwrap_or_default(),
            )
        }
        "caplock://schema/policy-v1" => {
            let schema_doc = json!({
                "schema": caplock_proxy::POLICY_SCHEMA_V1,
                "deny_unknown_fields": true,
                "sections": [
                    "proxy",
                    "egress",
                    "lease",
                    "spend",
                    "upstreams",
                    "taint",
                    "cheat",
                    "velocity",
                    "gossip"
                ],
                "egress_fields": {
                    "mode": ["strict_allowlist", "airgapped_deny_all", "public_only"],
                    "block_imds_ipv4": "bool | string[] (CIDRs)",
                    "block_imds_ipv6": "bool | string[] (CIDRs)",
                    "block_private_rfc1918_from_agents": "bool",
                    "allow_domains": "string[]"
                },
                "c7_declassifier_fields": [
                    "id",
                    "wasm_blake3",
                    "caisson_manifest_digest",
                    "max_fuel",
                    "wasm_path",
                    "caisson_manifest_path",
                    "caisson_manifest_pubkey"
                ]
            });
            (
                "application/json",
                serde_json::to_string_pretty(&schema_doc).unwrap_or_default(),
            )
        }
        "caplock://presets/ai-agent" => ("application/toml", PRESET_AI_AGENT.to_string()),
        "caplock://presets/mcp-host" => ("application/toml", PRESET_MCP_HOST.to_string()),
        "caplock://presets/k8s-egress" => ("application/toml", PRESET_K8S_EGRESS.to_string()),
        "caplock://presets/zero-trust-dev" => {
            ("application/toml", PRESET_ZERO_TRUST_DEV.to_string())
        }
        other => return Err((-32602, format!("unknown resource URI `{other}`"))),
    };

    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": mime,
            "text": text
        }]
    }))
}

fn handle_tools_call(params: &Value, workspace_root: &Path) -> Result<Value, (i32, String)> {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return Err((-32602, "missing `name` in tools/call params".to_string()));
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let outcome = match name {
        "validate_policy" => tool_validate_policy(&args, workspace_root),
        "simulate_request" => tool_simulate_request(&args, workspace_root),
        "audit_mcp_config" => tool_audit_mcp_config(&args, workspace_root),
        "inspect_biscuit" => tool_inspect_biscuit(&args),
        "verify_receipt_chain" => tool_verify_receipt_chain(&args, workspace_root),
        "init_policy" => tool_init_policy(&args),
        other => return Err((-32602, format!("unknown tool `{other}`"))),
    };

    match outcome {
        Ok(payload) => Ok(tool_success(&payload)),
        Err(msg) => Ok(tool_error(&msg)),
    }
}

fn tool_success(payload: &Value) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": false
    })
}

fn tool_error(message: &str) -> Value {
    let payload = json!({ "ok": false, "error": message });
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| message.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": true
    })
}

/// Confines a user-supplied relative or absolute path strictly inside `workspace_root`,
/// rejecting NUL bytes, `..` traversal escapes, symlinks escaping `workspace_root`, and non-files.
fn confine_workspace_file(workspace_root: &Path, user_path: &str) -> Result<PathBuf, String> {
    if user_path.trim().is_empty() || user_path.contains('\0') {
        return Err("path must be non-empty and contain no NUL bytes".to_string());
    }
    let raw = Path::new(user_path);
    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        workspace_root.join(raw)
    };
    let canonical = std::fs::canonicalize(&candidate)
        .map_err(|e| format!("failed resolving path `{user_path}`: {e}"))?;
    if !canonical.starts_with(workspace_root) {
        return Err(format!(
            "path confinement violation: `{user_path}` escapes workspace root"
        ));
    }
    let meta = std::fs::metadata(&canonical)
        .map_err(|e| format!("failed inspecting `{user_path}`: {e}"))?;
    if !meta.is_file() {
        return Err(format!("path `{user_path}` must be a regular file"));
    }
    if meta.len() > 8 * 1024 * 1024 {
        return Err(format!("file `{user_path}` exceeds 8 MiB MCP read bound"));
    }
    Ok(canonical)
}

fn tool_validate_policy(args: &Value, workspace_root: &Path) -> Result<Value, String> {
    let (raw_toml, base_dir) = if let Some(inline) = args.get("policy_toml").and_then(Value::as_str)
    {
        (inline.to_string(), None)
    } else if let Some(path_str) = args.get("path").and_then(Value::as_str) {
        let confined = confine_workspace_file(workspace_root, path_str)?;
        let text = std::fs::read_to_string(&confined)
            .map_err(|e| format!("failed reading policy `{path_str}`: {e}"))?;
        let parent = confined.parent().map(Path::to_path_buf);
        (text, parent)
    } else {
        return Err("provide either `policy_toml` or `path`".to_string());
    };

    match parse_and_compile_policy_toml_with_base_dir(&raw_toml, base_dir.as_deref()) {
        Ok(compiled) => Ok(json!({
            "valid": true,
            "policy_digest": compiled.raw_digest,
            "mode": compiled.mode.map(|m| m.as_str().to_string()),
            "egress_mode": compiled.egress_policy.as_ref().map(|e| e.mode.as_str().to_string()),
            "custom_rules_count": compiled.custom_rules_count,
            "custom_declassifiers_count": compiled.custom_declassifiers_count,
            "c7_wasm_loaded_count": compiled.compiled_c7_declassifiers.len(),
            "canaries_count": compiled.canaries.len(),
            "velocity_enabled": compiled.velocity_policy.as_ref().is_some_and(|v| v.enabled),
            "fail_closed_on_receipt_error": compiled.fail_closed_on_receipt_error.unwrap_or(false)
        })),
        Err(err) => Ok(json!({
            "valid": false,
            "error": err.to_string()
        })),
    }
}

#[allow(clippy::too_many_lines)]
fn tool_simulate_request(args: &Value, workspace_root: &Path) -> Result<Value, String> {
    let (raw_toml, base_dir) = if let Some(inline) = args.get("policy_toml").and_then(Value::as_str)
    {
        (inline.to_string(), None)
    } else if let Some(path_str) = args.get("path").and_then(Value::as_str) {
        let confined = confine_workspace_file(workspace_root, path_str)?;
        let text = std::fs::read_to_string(&confined)
            .map_err(|e| format!("failed reading policy `{path_str}`: {e}"))?;
        let parent = confined.parent().map(Path::to_path_buf);
        (text, parent)
    } else {
        (PRESET_AI_AGENT.to_string(), None)
    };

    let compiled = parse_and_compile_policy_toml_with_base_dir(&raw_toml, base_dir.as_deref())
        .map_err(|e| format!("invalid policy: {e}"))?;

    let tool_name = args
        .get("tool_name")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing `tool_name`".to_string())?;
    let target_uri = args
        .get("target_uri")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing `target_uri`".to_string())?;
    let taint_c = parse_sim_taint_c(
        args.get("taint_c")
            .and_then(Value::as_str)
            .unwrap_or("CLEAN"),
    )?;
    let taint_i = parse_sim_taint_i(
        args.get("taint_i")
            .and_then(Value::as_str)
            .unwrap_or("SIGNED"),
    )?;
    let payload_bytes = args
        .get("payload_bytes")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(128);
    let declassifier_id = args.get("declassifier_id").and_then(Value::as_str);
    let has_valid_intent_seal = args
        .get("has_valid_intent_seal")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    // 1. Offline SSRF & Egress Policy Check (for http:// and https:// targets)
    let egress = compiled.egress_policy.unwrap_or_else(EgressPolicy::default);
    if target_uri.starts_with("http://") || target_uri.starts_with("https://") {
        if let Ok(parsed) = reqwest::Url::parse(target_uri) {
            if let Some(raw_host) = parsed.host_str() {
                let host = strip_ipv6_brackets(raw_host);
                if is_cloud_imds_host(host, &egress) {
                    return Ok(json!({
                        "allowed": false,
                        "decision": "DENY",
                        "reason_code": "SSRF_BLOCKED",
                        "detail": format!("target `{host}` matches Cloud IMDS / link-local metadata denylist")
                    }));
                }
                if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                    if let Some(reason) =
                        blocked_ssrf_ip_reason(ip, &egress, egress.allows_literal_ip(ip))
                    {
                        return Ok(json!({
                            "allowed": false,
                            "decision": "DENY",
                            "reason_code": "SSRF_BLOCKED",
                            "detail": format!("literal IP `{ip}` blocked ({reason})")
                        }));
                    }
                }
                if egress.explicit_egress_section {
                    match egress.mode {
                        EgressMode::AirgappedDenyAll => {
                            return Ok(json!({
                                "allowed": false,
                                "decision": "DENY",
                                "reason_code": "SSRF_BLOCKED",
                                "detail": format!("egress mode `airgapped_deny_all` blocks `{host}`")
                            }));
                        }
                        EgressMode::StrictAllowlist if !egress.host_matches_allow_domains(host) => {
                            return Ok(json!({
                                "allowed": false,
                                "decision": "DENY",
                                "reason_code": "SSRF_BLOCKED",
                                "detail": format!("target host `{host}` is not in `[egress].allow_domains`")
                            }));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // 2. Hard Context Split + FIDES (C,I) Progent TaintPdp evaluation
    let context_label = TaintLabel::new(taint_c, taint_i);
    if context_label.violates_context_split() {
        return Ok(json!({
            "allowed": false,
            "decision": "DENY",
            "reason_code": "TAINT_VIOLATION",
            "detail": format!(
                "Hard Context Split violation: C=0x{taint_c:08x} (SECRET) cannot coexist with I=0x{taint_i:04x} (UNTRUSTED)"
            )
        }));
    }

    let mut pdp = compiled.taint_pdp;
    // Check pinned C7 Wasm enforcement if declassifier_id is pinned without loaded Wasm
    if let Some(decl_id) = declassifier_id {
        if let Some(rule) = pdp.declassifier_rule(decl_id) {
            if rule.wasm_blake3.is_some()
                && !compiled.compiled_c7_declassifiers.contains_key(decl_id)
            {
                return Ok(json!({
                    "allowed": false,
                    "decision": "DENY",
                    "reason_code": "MANIFEST_DRIFT",
                    "detail": format!("pinned CAISSON C7 declassifier `{decl_id}` requires loaded verified .wasm binary")
                }));
            }
        }
    }

    let req = ToolInvocationRequest {
        session_id: "mcp-simulation",
        context_label,
        arg_labels: &[],
        tool_name,
        sink_uri: target_uri,
        payload_bytes,
        declassifier_id,
        has_valid_intent_seal,
    };
    match pdp.evaluate_invocation(&req) {
        Ok(dec) => Ok(json!({
            "allowed": true,
            "decision": "ALLOW",
            "reason_code": "ALLOW",
            "matched_rule": dec.matched_rule,
            "sink_class": format!("{:?}", dec.sink_class),
            "requires_ebdp": dec.requires_ebdp,
            "effective_taint_c": format!("0x{:08x}", dec.effective_label.taint_c),
            "effective_taint_i": format!("0x{:04x}", dec.effective_label.taint_i),
            "used_declassifier": dec.used_declassifier
        })),
        Err(err) => Ok(json!({
            "allowed": false,
            "decision": "DENY",
            "reason_code": "TAINT_VIOLATION",
            "detail": err.to_string()
        })),
    }
}

fn tool_audit_mcp_config(args: &Value, workspace_root: &Path) -> Result<Value, String> {
    let report = if let Some(cfg_val) = args.get("config_json") {
        audit_config_value("<inline-mcp-config>", cfg_val, None)
            .map_err(|e| format!("MCP audit failed: {e}"))?
    } else if let Some(path_str) = args.get("path").and_then(Value::as_str) {
        let confined = confine_workspace_file(workspace_root, path_str)?;
        audit_config_file(&confined, None).map_err(|e| format!("MCP audit failed: {e}"))?
    } else {
        return Err("provide either `config_json` or `path`".to_string());
    };
    serde_json::to_value(&report).map_err(|e| format!("serialization failed: {e}"))
}

fn tool_inspect_biscuit(args: &Value) -> Result<Value, String> {
    let raw_token = args
        .get("token")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing `token`".to_string())?;
    let tok = CapToken::decode_base64url(raw_token.trim())
        .map_err(|e| format!("invalid CapToken: {e}"))?;

    let mut signature_verified = false;
    let mut authorized = None;
    let mut auth_error = None;

    if let Some(pk_spec) = args.get("root_pubkey").and_then(Value::as_str) {
        let pk = load_pubkey_32(pk_spec).map_err(|e| format!("invalid root_pubkey: {e}"))?;
        let now_sec = args.get("now").and_then(Value::as_u64).unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        });
        match tok.verify_and_compile(&pk) {
            Ok(compiled) => {
                signature_verified = true;
                if let Some(tool_name) = args.get("tool").and_then(Value::as_str) {
                    let target_uri = args
                        .get("target_uri")
                        .and_then(Value::as_str)
                        .unwrap_or("mcp://default");
                    let q = AuthorizationQuery {
                        tool_name,
                        target_uri,
                        requested_spend_microusd: 0,
                        now_unix_sec: now_sec,
                        active_agent_checksum: compiled.active_agent_checksum.as_ref(),
                        active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
                    };
                    match compiled.authorize(&q) {
                        Ok(_) => authorized = Some(true),
                        Err(e) => {
                            authorized = Some(false);
                            auth_error = Some(e.to_string());
                        }
                    }
                }
            }
            Err(e) => {
                auth_error = Some(e.to_string());
            }
        }
    }

    Ok(json!({
        "token_id": tok.authority.token_id,
        "sub": tok.authority.sub,
        "root_seal_id": tok.authority.root_seal_id,
        "epoch_prefix": format_epoch_prefix(tok.authority.epoch_prefix),
        "actor_spiffe_id": tok.authority.actor_spiffe_id.as_str(),
        "agent_checksum": tok.authority.agent_checksum,
        "delegation_depth": tok.blocks.len(),
        "iat": tok.authority.iat,
        "exp": tok.authority.exp,
        "authority_caveats": tok.authority.caveats.len(),
        "ibct_digest": tok.ibct_digest(),
        "signature_verified": signature_verified,
        "authorized": authorized,
        "auth_error": auth_error
    }))
}

fn tool_verify_receipt_chain(args: &Value, workspace_root: &Path) -> Result<Value, String> {
    let path_str = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing `path`".to_string())?;
    let pk_spec = args
        .get("pubkey")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing `pubkey`".to_string())?;
    let confined = confine_workspace_file(workspace_root, path_str)?;
    let pubkey = load_pubkey_32(pk_spec).map_err(|e| format!("invalid pubkey: {e}"))?;
    let opts = ReceiptChainVerifyOptions {
        expected_tail_digest: args
            .get("expected_tail_digest")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        allow_unchained: args
            .get("allow_unchained")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        verify_dsse: args
            .get("verify_dsse")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        ..ReceiptChainVerifyOptions::default()
    };
    let report = verify_receipt_chain_file(&confined, &pubkey, &opts)
        .map_err(|e| format!("receipt chain verification error: {e}"))?;
    serde_json::to_value(&report).map_err(|e| format!("serialization failed: {e}"))
}

fn tool_init_policy(args: &Value) -> Result<Value, String> {
    let preset_raw = args
        .get("preset")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing `preset`".to_string())?;
    let preset = parse_preset_name(preset_raw).ok_or_else(|| {
        format!("unknown preset `{preset_raw}`; expected ai-agent, mcp-host, k8s-egress, or zero-trust-dev")
    })?;
    let toml_text = render_preset_toml(preset);
    let compiled =
        parse_and_compile_policy_toml(toml_text).map_err(|e| format!("preset error: {e}"))?;
    Ok(json!({
        "preset": preset_slug(preset),
        "policy_digest": compiled.raw_digest,
        "egress_mode": compiled.egress_policy.as_ref().map(|e| e.mode.as_str()),
        "policy_toml": toml_text
    }))
}

fn parse_sim_taint_c(raw: &str) -> Result<u32, String> {
    let t = raw.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("CLEAN") {
        return Ok(TAINT_C_CLEAN);
    }
    if let Some(hex_part) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u32::from_str_radix(hex_part, 16).map_err(|e| format!("invalid hex taint_c: {e}"));
    }
    if let Ok(n) = t.parse::<u32>() {
        return Ok(n);
    }
    let mut mask = TAINT_C_CLEAN;
    for part in t.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match part.to_ascii_uppercase().as_str() {
            "CLEAN" => {}
            "PII" => mask |= TAINT_C_PII,
            "IAM_CREDS" | "IAM" => mask |= TAINT_C_IAM_CREDS,
            "KMS_KEYS" | "KMS" => mask |= TAINT_C_KMS_KEYS,
            "PROD_DB" => mask |= TAINT_C_PROD_DB,
            "SSH_KEYS" | "SSH" => mask |= TAINT_C_SSH_KEYS,
            "FIN_LEDGER" | "FIN" => mask |= TAINT_C_FIN_LEDGER,
            "PROPRIETARY_SRC" | "SOURCE" => mask |= TAINT_C_PROPRIETARY_SRC,
            "HEALTH_PHI" | "PHI" => mask |= TAINT_C_HEALTH_PHI,
            other => return Err(format!("unknown taint_c compartment `{other}`")),
        }
    }
    Ok(mask)
}

fn parse_sim_taint_i(raw: &str) -> Result<u16, String> {
    let t = raw.trim();
    if let Some(hex_part) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u16::from_str_radix(hex_part, 16).map_err(|e| format!("invalid hex taint_i: {e}"));
    }
    if let Ok(n) = t.parse::<u16>() {
        return Ok(n);
    }
    match t.to_ascii_uppercase().as_str() {
        "ROOT" => Ok(TAINT_I_ROOT),
        "SIGNED" => Ok(TAINT_I_SIGNED),
        "INT_DB" | "INTERNAL_DB" => Ok(TAINT_I_INTERNAL_DB),
        "UNTRUSTED" => Ok(TAINT_I_UNTRUSTED),
        other => Err(format!("unknown taint_i level `{other}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn mcp_stdio_initialize_tools_resources_simulation_and_path_confinement() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canon");

        let input_lines = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":3,"method":"resources/list"}),
            json!({"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"caplock://protocol/summary"}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"init_policy","arguments":{"preset":"ai-agent"}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"simulate_request","arguments":{"tool_name":"http:get","target_uri":"http://169.254.169.254/latest/meta-data/"}}}),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"simulate_request","arguments":{"tool_name":"shell:exec","target_uri":"mcp://local","taint_c":"IAM_CREDS","taint_i":"UNTRUSTED"}}}),
            // Path traversal escape attempt MUST be blocked!
            json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"validate_policy","arguments":{"path":"../../etc/passwd"}}}),
        ];
        let mut raw_in = String::new();
        for msg in &input_lines {
            raw_in.push_str(&serde_json::to_string(msg).expect("json"));
            raw_in.push('\n');
        }
        let mut reader = Cursor::new(raw_in.as_bytes());
        let mut out_buf = Vec::new();
        serve_mcp_stdio(&mut reader, &mut out_buf, &root).expect("serve mcp");

        let out_str = String::from_utf8(out_buf).expect("utf8");
        let responses: Vec<Value> = out_str
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json response"))
            .collect();
        // 8 requests + 1 notification (no response) = 8 responses
        assert_eq!(responses.len(), 8);
        assert_eq!(responses[0]["result"]["protocolVersion"], "2025-11-25");
        assert_eq!(
            responses[1]["result"]["tools"]
                .as_array()
                .expect("tools")
                .len(),
            6
        );
        assert_eq!(
            responses[2]["result"]["resources"]
                .as_array()
                .expect("resources")
                .len(),
            6
        );
        assert!(responses[3]["result"]["contents"][0]["text"]
            .as_str()
            .expect("text")
            .contains("in_process_wasmi_c7"));
        assert_eq!(responses[4]["result"]["isError"], false);
        assert_eq!(
            responses[5]["result"]["structuredContent"]["reason_code"],
            "SSRF_BLOCKED"
        );
        assert_eq!(
            responses[6]["result"]["structuredContent"]["reason_code"],
            "TAINT_VIOLATION"
        );
        assert_eq!(responses[7]["result"]["isError"], true);
    }
}
