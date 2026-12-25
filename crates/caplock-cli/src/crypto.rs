//! Zero-panic cryptographic key loaders, bitmask parsers, and file I/O helpers for `caplock-cli`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context as _, Result};
use caplock_taint::{
    taint_c_org_bit, FLAG_CANARY_ON, FLAG_EBDP_OK, FLAG_OOB_SEAL, FLAG_SANDBOXED, TAINT_C_CLEAN,
    TAINT_C_FIN_LEDGER, TAINT_C_HEALTH_PHI, TAINT_C_IAM_CREDS, TAINT_C_KMS_KEYS, TAINT_C_PII,
    TAINT_C_PROD_DB, TAINT_C_PROPRIETARY_SRC, TAINT_C_SSH_KEYS, TAINT_I_INTERNAL_DB, TAINT_I_ROOT,
    TAINT_I_SIGNED, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};
use caplock_token::{
    compute_keyid, verify_build_trust_bundle, CapToken, ContextClass, DsseEnvelope,
    VerifiedTrustBundle,
};
use serde_json::Value;

/// Returns current Unix timestamp in seconds.
#[must_use]
pub fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Returns current Unix timestamp in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Strips common prefixes (`0x`, `ed25519:`, `blake3:`, `sha256:`) and surrounding whitespace.
fn clean_hex_str(raw: &str) -> &str {
    let s = raw.trim();
    let s = s
        .strip_prefix("ed25519:")
        .or_else(|| s.strip_prefix("blake3:"))
        .or_else(|| s.strip_prefix("sha256:"))
        .unwrap_or(s);
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

/// Decodes an exact 32-byte hex string into `[u8; 32]`.
///
/// # Errors
/// Returns an error if the string is not 64 valid hex chars.
pub fn decode_hex_32(raw: &str) -> Result<[u8; 32]> {
    let cleaned = clean_hex_str(raw);
    if cleaned.len() != 64 {
        bail!(
            "expected 64 hex chars (32 bytes), got {} chars",
            cleaned.len()
        );
    }
    let mut out = [0_u8; 32];
    hex::decode_to_slice(cleaned, &mut out).context("invalid 32-byte hex key")?;
    Ok(out)
}

/// Decodes an exact 16-byte hex string into `[u8; 16]`.
///
/// # Errors
/// Returns an error if the string is not 32 valid hex chars.
pub fn decode_hex_16(raw: &str) -> Result<[u8; 16]> {
    let cleaned = clean_hex_str(raw);
    if cleaned.len() != 32 {
        bail!(
            "expected 32 hex chars (16 bytes), got {} chars",
            cleaned.len()
        );
    }
    let mut out = [0_u8; 16];
    hex::decode_to_slice(cleaned, &mut out).context("invalid 16-byte hex key")?;
    Ok(out)
}

/// Loads a 32-byte Ed25519 signing seed from either a 64-hex string or a file (raw hex or JSON).
///
/// # Errors
/// Returns an error if the input is neither valid 64-hex nor a readable key file.
pub fn load_seed_32(input: &str) -> Result<[u8; 32]> {
    if let Ok(bytes) = decode_hex_32(input) {
        return Ok(bytes);
    }
    let path = Path::new(input);
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed reading 32-byte signing key from `{input}`"))?;
    if let Ok(val) = serde_json::from_str::<Value>(&content) {
        for field in ["seed_hex", "signing_seed_hex", "private_key_hex"] {
            if let Some(hex_str) = val.get(field).and_then(Value::as_str) {
                return decode_hex_32(hex_str)
                    .with_context(|| format!("invalid `{field}` in `{input}`"));
            }
        }
        if let Some(arr) = val.get("signers").and_then(Value::as_array) {
            if let Some(first_seed) = arr
                .first()
                .and_then(|entry| entry.get("seed_hex"))
                .and_then(Value::as_str)
            {
                return decode_hex_32(first_seed)
                    .with_context(|| format!("invalid `signers[0].seed_hex` in `{input}`"));
            }
        }
    }
    decode_hex_32(&content)
        .with_context(|| format!("file `{input}` did not contain a valid 64-hex signing seed"))
}

/// Loads a 32-byte Ed25519 verifying key from either a 64-hex string or a file (raw hex or JSON).
///
/// # Errors
/// Returns an error if the input is neither valid 64-hex nor a readable key file.
pub fn load_pubkey_32(input: &str) -> Result<[u8; 32]> {
    if let Ok(bytes) = decode_hex_32(input) {
        return Ok(bytes);
    }
    let path = Path::new(input);
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed reading 32-byte verifying key from `{input}`"))?;
    if let Ok(val) = serde_json::from_str::<Value>(&content) {
        for field in [
            "verifying_key_hex",
            "group_verifying_key_hex",
            "pubkey_hex",
            "public_key_hex",
        ] {
            if let Some(hex_str) = val.get(field).and_then(Value::as_str) {
                return decode_hex_32(hex_str)
                    .with_context(|| format!("invalid `{field}` in `{input}`"));
            }
        }
        if let Some(arr) = val.get("signers").and_then(Value::as_array) {
            if let Some(first_pk) = arr
                .first()
                .and_then(|entry| entry.get("verifying_key_hex"))
                .and_then(Value::as_str)
            {
                return decode_hex_32(first_pk).with_context(|| {
                    format!("invalid `signers[0].verifying_key_hex` in `{input}`")
                });
            }
        }
    }
    decode_hex_32(&content)
        .with_context(|| format!("file `{input}` did not contain a valid 64-hex verifying key"))
}

/// Loads a 16-byte SipHash-2-4 lineage session key from either a 32-hex string or a file.
///
/// # Errors
/// Returns an error if the input is neither valid 32-hex nor a readable key file.
pub fn load_key_16(input: &str) -> Result<[u8; 16]> {
    if let Ok(bytes) = decode_hex_16(input) {
        return Ok(bytes);
    }
    let content = fs::read_to_string(input)
        .with_context(|| format!("failed reading 16-byte lineage key from `{input}`"))?;
    decode_hex_16(&content)
        .with_context(|| format!("file `{input}` did not contain a valid 32-hex lineage key"))
}

/// Loads and strictly verifies a `BuildTrustBundle/v1` DSSE v1.0 JSON file using `bundle_pubkey`.
///
/// # Errors
/// Returns an error if the file cannot be parsed or DSSE `verify_strict` fails.
pub fn load_verified_trust_bundle(
    bundle_path: &Path,
    bundle_pubkey_arg: &str,
) -> Result<VerifiedTrustBundle> {
    let raw = fs::read_to_string(bundle_path)
        .with_context(|| format!("failed reading trust bundle `{}`", bundle_path.display()))?;
    let envelope: DsseEnvelope = serde_json::from_str(&raw).with_context(|| {
        format!(
            "failed parsing DSSE BuildTrustBundle/v1 JSON from `{}`",
            bundle_path.display()
        )
    })?;
    let pubkey = load_pubkey_32(bundle_pubkey_arg)?;
    let keyid = compute_keyid(&pubkey);
    let mut trusted = BTreeMap::new();
    trusted.insert(keyid, pubkey);
    verify_build_trust_bundle(&envelope, &trusted)
        .map_err(|e| anyhow!("BuildTrustBundle/v1 DSSE verification failed: {e}"))
}

/// Loads a [`CapToken`] from a raw base64url string, a file containing base64url, or JSON.
///
/// # Errors
/// Returns an error if the token cannot be read or decoded.
pub fn load_captoken_arg(input: &str) -> Result<CapToken> {
    if let Ok(tok) = CapToken::decode_base64url(input.trim()) {
        return Ok(tok);
    }
    let path = Path::new(input);
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed reading CapToken from `{input}`"))?;
    let trimmed = content.trim();
    if let Ok(tok) = CapToken::decode_base64url(trimmed) {
        return Ok(tok);
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        if let Some(b64) = val.get("token_b64").and_then(Value::as_str) {
            return CapToken::decode_base64url(b64)
                .map_err(|e| anyhow!("invalid `token_b64` in `{input}`: {e}"));
        }
        if let Ok(tok) = serde_json::from_value::<CapToken>(val) {
            return Ok(tok);
        }
    }
    bail!("input `{input}` is not a valid base64url or JSON CapToken")
}

/// Parses inline JSON or `@path/to/file.json` into a [`serde_json::Value`].
///
/// # Errors
/// Returns an error if the file cannot be read or JSON is malformed.
pub fn load_json_arg(input: &str) -> Result<Value> {
    if let Some(file_path) = input.strip_prefix('@') {
        let raw = fs::read_to_string(file_path)
            .with_context(|| format!("failed reading JSON file `{file_path}`"))?;
        serde_json::from_str(&raw).with_context(|| format!("invalid JSON in `{file_path}`"))
    } else {
        serde_json::from_str(input).context("invalid inline JSON argument")
    }
}

/// Parses a `ContextClass` string (`privileged` / `untrusted` or canonical wire enum strings).
///
/// # Errors
/// Returns an error for unrecognized context class names.
pub fn parse_context_class(raw: &str) -> Result<ContextClass> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "privileged" | "planner" | "privileged_planner_clean_only" => {
            Ok(ContextClass::PrivilegedPlannerCleanOnly)
        }
        "untrusted" | "worker" | "untrusted_worker_zero_secret" => {
            Ok(ContextClass::UntrustedWorkerZeroSecret)
        }
        other => bail!("unknown context class `{other}`; expected `privileged` or `untrusted`"),
    }
}

/// Parses a `taint_c` confidentiality mask from hex (`0x0000000b`), decimal, or comma-separated names.
///
/// # Errors
/// Returns an error if any token is unrecognized.
pub fn parse_taint_c(raw: &str) -> Result<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("clean") || trimmed == "0" {
        return Ok(TAINT_C_CLEAN);
    }
    if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex_part, 16)
            .with_context(|| format!("invalid hex taint_c `{trimmed}`"));
    }
    if let Ok(num) = trimmed.parse::<u32>() {
        return Ok(num);
    }
    let mut mask = 0_u32;
    for part in trimmed.split(',') {
        let p = part.trim().to_ascii_uppercase();
        if p.is_empty() || p == "CLEAN" {
            continue;
        }
        let bit = match p.as_str() {
            "PII" | "TAINT_C_PII" => TAINT_C_PII,
            "IAM_CREDS" | "TAINT_C_IAM_CREDS" => TAINT_C_IAM_CREDS,
            "KMS_KEYS" | "TAINT_C_KMS_KEYS" => TAINT_C_KMS_KEYS,
            "PROD_DB" | "TAINT_C_PROD_DB" => TAINT_C_PROD_DB,
            "FIN_LEDGER" | "TAINT_C_FIN_LEDGER" => TAINT_C_FIN_LEDGER,
            "HEALTH_PHI" | "TAINT_C_HEALTH_PHI" => TAINT_C_HEALTH_PHI,
            "PROPRIETARY_SRC" | "TAINT_C_PROPRIETARY_SRC" => TAINT_C_PROPRIETARY_SRC,
            "SSH_KEYS" | "TAINT_C_SSH_KEYS" => TAINT_C_SSH_KEYS,
            other => {
                if let Some(idx_str) = other.strip_prefix("ORG_") {
                    let idx: u8 = idx_str
                        .parse()
                        .with_context(|| format!("invalid org taint bit `{other}`"))?;
                    taint_c_org_bit(idx)
                        .ok_or_else(|| anyhow!("org taint bit `{idx}` must be in 8..=31"))?
                } else {
                    bail!("unknown confidentiality compartment `{other}`");
                }
            }
        };
        mask |= bit;
    }
    Ok(mask)
}

/// Parses a `taint_i` integrity mask from hex (`0x0009`), decimal, or comma-separated names.
///
/// # Errors
/// Returns an error if any token is unrecognized.
pub fn parse_taint_i(raw: &str) -> Result<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "0" {
        return Ok(0);
    }
    if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u16::from_str_radix(hex_part, 16)
            .with_context(|| format!("invalid hex taint_i `{trimmed}`"));
    }
    if let Ok(num) = trimmed.parse::<u16>() {
        return Ok(num);
    }
    let mut mask = 0_u16;
    for part in trimmed.split(',') {
        let p = part.trim().to_ascii_uppercase();
        if p.is_empty() {
            continue;
        }
        let bit = match p.as_str() {
            "ROOT" | "I_ROOT" | "TAINT_I_ROOT" => TAINT_I_ROOT,
            "SIGNED" | "I_SIGNED" | "TAINT_I_SIGNED" => TAINT_I_SIGNED,
            "INTERNAL_DB" | "I_INTERNAL_DB" | "TAINT_I_INTERNAL_DB" => TAINT_I_INTERNAL_DB,
            "UNTRUSTED" | "I_UNTRUSTED" | "TAINT_I_UNTRUSTED" => TAINT_I_UNTRUSTED,
            "VIOLATION" | "I_VIOLATION" | "TAINT_I_VIOLATION" => TAINT_I_VIOLATION,
            other => bail!("unknown integrity level `{other}`"),
        };
        mask |= bit;
    }
    Ok(mask)
}

/// Parses 4-bit lineage capability flags from hex (`0x0b`), decimal, or comma-separated names.
///
/// # Errors
/// Returns an error if a value exceeds `0x0F` or contains unknown flag names.
pub fn parse_cap_flags(raw: &str) -> Result<u8> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") || trimmed == "0" {
        return Ok(0);
    }
    if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        let val = u8::from_str_radix(hex_part, 16)
            .with_context(|| format!("invalid hex flags `{trimmed}`"))?;
        if val > 0x0F {
            bail!("capability flags must fit in low 4 bits (0x00..=0x0f), got 0x{val:02x}");
        }
        return Ok(val);
    }
    if let Ok(val) = trimmed.parse::<u8>() {
        if val > 0x0F {
            bail!("capability flags must fit in low 4 bits (0..=15), got {val}");
        }
        return Ok(val);
    }
    let mut mask = 0_u8;
    for part in trimmed.split(',') {
        let p = part.trim().to_ascii_uppercase();
        if p.is_empty() || p == "NONE" {
            continue;
        }
        let bit = match p.as_str() {
            "OOB_SEAL" | "FLAG_OOB_SEAL" => FLAG_OOB_SEAL,
            "EBDP_OK" | "FLAG_EBDP_OK" => FLAG_EBDP_OK,
            "SANDBOXED" | "FLAG_SANDBOXED" => FLAG_SANDBOXED,
            "CANARY_ON" | "FLAG_CANARY_ON" => FLAG_CANARY_ON,
            other => bail!("unknown lineage capability flag `{other}`"),
        };
        mask |= bit;
    }
    Ok(mask)
}

/// Decodes human-readable confidentiality compartment labels from a `taint_c` bitmask.
#[must_use]
pub fn describe_taint_c(mask: u32) -> Vec<String> {
    if mask == TAINT_C_CLEAN {
        return vec!["CLEAN".to_string()];
    }
    let mut labels = Vec::new();
    let known: &[(u32, &str)] = &[
        (TAINT_C_PII, "PII"),
        (TAINT_C_IAM_CREDS, "IAM_CREDS"),
        (TAINT_C_KMS_KEYS, "KMS_KEYS"),
        (TAINT_C_PROD_DB, "PROD_DB"),
        (TAINT_C_FIN_LEDGER, "FIN_LEDGER"),
        (TAINT_C_HEALTH_PHI, "HEALTH_PHI"),
        (TAINT_C_PROPRIETARY_SRC, "PROPRIETARY_SRC"),
        (TAINT_C_SSH_KEYS, "SSH_KEYS"),
    ];
    for &(bit, name) in known {
        if (mask & bit) != 0 {
            labels.push(name.to_string());
        }
    }
    for bit_idx in 8..32_u8 {
        if let Some(bit) = taint_c_org_bit(bit_idx) {
            if (mask & bit) != 0 {
                labels.push(format!("ORG_{bit_idx}"));
            }
        }
    }
    labels
}

/// Decodes human-readable integrity labels from a `taint_i` bitmask.
#[must_use]
pub fn describe_taint_i(mask: u16) -> Vec<String> {
    let mut labels = Vec::new();
    let known: &[(u16, &str)] = &[
        (TAINT_I_ROOT, "I_ROOT"),
        (TAINT_I_SIGNED, "I_SIGNED"),
        (TAINT_I_INTERNAL_DB, "I_INTERNAL_DB"),
        (TAINT_I_UNTRUSTED, "I_UNTRUSTED"),
        (TAINT_I_VIOLATION, "I_VIOLATION"),
    ];
    let mut known_mask = 0_u16;
    for &(bit, name) in known {
        known_mask |= bit;
        if (mask & bit) != 0 {
            labels.push(name.to_string());
        }
    }
    let unknown = mask & !known_mask;
    if unknown != 0 {
        labels.push(format!("UNKNOWN(0x{unknown:04x})"));
    }
    if labels.is_empty() {
        labels.push("NONE".to_string());
    }
    labels
}

/// Decodes human-readable capability flag labels from the 4-bit `cap_bits` mask.
#[must_use]
pub fn describe_cap_flags(cap_bits: u8) -> Vec<String> {
    let mut labels = Vec::new();
    let known: &[(u8, &str)] = &[
        (FLAG_OOB_SEAL, "FLAG_OOB_SEAL"),
        (FLAG_EBDP_OK, "FLAG_EBDP_OK"),
        (FLAG_SANDBOXED, "FLAG_SANDBOXED"),
        (FLAG_CANARY_ON, "FLAG_CANARY_ON"),
    ];
    for &(bit, name) in known {
        if (cap_bits & bit) != 0 {
            labels.push(name.to_string());
        }
    }
    if labels.is_empty() {
        labels.push("NONE".to_string());
    }
    labels
}

/// Writes sensitive key material to `path`, creating it atomically with mode `0600` on Unix.
///
/// # Errors
/// Returns an error if parent directories or the output file cannot be written.
pub fn write_secret_file(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed creating directory `{}`", parent.display()))?;
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed creating secret file `{}`", path.display()))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed setting 0600 permissions on `{}`", path.display()))?;
        file.write_all(contents.as_bytes())
            .with_context(|| format!("failed writing `{}`", path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed syncing `{}`", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)
            .with_context(|| format!("failed writing `{}`", path.display()))?;
    }
    Ok(())
}

/// Writes a regular non-secret output file, creating parent directories if necessary.
///
/// # Errors
/// Returns an error if writing fails.
pub fn write_output_file(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed creating directory `{}`", parent.display()))?;
        }
    }
    fs::write(path, contents).with_context(|| format!("failed writing `{}`", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_decoders_strip_prefixes_and_reject_wrong_lengths() {
        let h64 = "11".repeat(32);
        assert_eq!(
            decode_hex_32(&format!("ed25519:{h64}")).unwrap(),
            [0x11; 32]
        );
        assert_eq!(
            decode_hex_32(&format!("blake3:0x{h64}")).unwrap(),
            [0x11; 32]
        );
        assert_eq!(decode_hex_32(&format!("sha256:{h64}")).unwrap(), [0x11; 32]);
        assert!(decode_hex_32(&"11".repeat(31)).is_err());
        assert!(decode_hex_32(&"11".repeat(33)).is_err());
        assert!(decode_hex_32(&"zz".repeat(32)).is_err());

        let h32 = "ab".repeat(16);
        assert_eq!(decode_hex_16(&format!("0X{h32}")).unwrap(), [0xab; 16]);
        assert!(decode_hex_16(&"ab".repeat(15)).is_err());
        assert!(decode_hex_16(&"ab".repeat(17)).is_err());
    }

    #[test]
    fn taint_and_flag_parsers_handle_edges_and_unknown_bits() {
        assert_eq!(parse_taint_c("clean").unwrap(), TAINT_C_CLEAN);
        assert_eq!(
            parse_taint_c("PII,ORG_8,ORG_31").unwrap(),
            TAINT_C_PII | (1 << 8) | (1 << 31)
        );
        assert!(parse_taint_c("ORG_7").is_err());
        assert!(parse_taint_c("ORG_32").is_err());
        assert!(parse_taint_c("BOGUS").is_err());

        assert_eq!(
            parse_taint_i("ROOT,UNTRUSTED").unwrap(),
            TAINT_I_ROOT | TAINT_I_UNTRUSTED
        );
        assert!(parse_taint_i("NOPE").is_err());

        assert_eq!(parse_cap_flags("0x0f").unwrap(), 0x0f);
        assert_eq!(
            parse_cap_flags("OOB_SEAL,CANARY_ON").unwrap(),
            FLAG_OOB_SEAL | FLAG_CANARY_ON
        );
        assert!(parse_cap_flags("0x10").is_err());
        assert!(parse_cap_flags("16").is_err());
        assert!(parse_cap_flags("UNKNOWN_FLAG").is_err());

        assert_eq!(
            describe_taint_i(0x0010),
            vec!["UNKNOWN(0x0010)".to_string()]
        );
        assert_eq!(
            describe_taint_i(TAINT_I_ROOT | 0x0040),
            vec!["I_ROOT".to_string(), "UNKNOWN(0x0040)".to_string()]
        );
        assert_eq!(describe_taint_i(0), vec!["NONE".to_string()]);
    }

    #[test]
    fn context_class_parser_rejects_unknown_values() {
        assert_eq!(
            parse_context_class("PRIVILEGED").unwrap(),
            ContextClass::PrivilegedPlannerCleanOnly
        );
        assert_eq!(
            parse_context_class("untrusted_worker_zero_secret").unwrap(),
            ContextClass::UntrustedWorkerZeroSecret
        );
        assert!(parse_context_class("admin").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn write_secret_file_sets_0600_even_on_existing_world_readable_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("secret.json");
        fs::write(&p, "old").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();

        write_secret_file(&p, "top-secret").unwrap();
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read_to_string(&p).unwrap(), "top-secret");
    }
}
