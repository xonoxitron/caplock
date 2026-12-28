//! `caplock lineage encode|inspect` - 16-byte `X-Caplock-Lineage` (`LineageTaint/v1`) codec.

use anyhow::{anyhow, Context as _, Result};
use caplock_epoch::{format_epoch_prefix, parse_epoch_prefix_hex};
use caplock_taint::{
    parse_env_entry, parse_http_header, parse_w3c_baggage, LineageTaintV1, LINEAGE_BAGGAGE_KEY,
    LINEAGE_ENV_VAR, LINEAGE_HEADER_NAME,
};
use serde::Serialize;

use crate::cli::{LineageCommand, LineageEncodeArgs, LineageInspectArgs};
use crate::crypto::{
    describe_cap_flags, describe_taint_c, describe_taint_i, load_key_16, parse_cap_flags,
    parse_taint_c, parse_taint_i,
};
use crate::theme::Theme;

/// Dispatches `caplock lineage encode|inspect`.
///
/// # Errors
/// Returns an error if hex decoding, bitmask parsing, or 12-bit SipHash-2-4 MAC verification fails.
pub fn run(cmd: LineageCommand, theme: Theme) -> Result<()> {
    match cmd {
        LineageCommand::Encode(args) => run_encode(&args, theme),
        LineageCommand::Inspect(args) => run_inspect(&args, theme),
    }
}

fn run_encode(args: &LineageEncodeArgs, theme: Theme) -> Result<()> {
    let key = load_key_16(&args.key).context("invalid --key (expected 32 hex chars / 16 bytes)")?;
    let epoch_prefix = parse_epoch_prefix_hex(&args.epoch_prefix)
        .map_err(|e| anyhow!("invalid --epoch-prefix: {e}"))?;
    let taint_c = parse_taint_c(&args.taint_c)?;
    let taint_i = parse_taint_i(&args.taint_i)?;
    let cap_bits = parse_cap_flags(&args.flags)?;

    let lineage = LineageTaintV1 {
        epoch_prefix,
        taint_c,
        taint_i,
        cap_bits,
    };
    let mac12 = lineage.compute_mac12(&key);
    let flags_u16 = (mac12 << 4) | u16::from(cap_bits & 0x0F);
    let hex_tag = lineage.encode_hex(&key);
    let http_header = lineage.format_http_header(&key);
    let w3c_baggage = lineage.format_w3c_baggage_member(&key);
    let env_entry = lineage.format_env_entry(&key);
    let context_split_violation = lineage.taint_label().violates_context_split();

    if theme.json {
        #[derive(Serialize)]
        struct EncodeOut {
            hex: String,
            http_header: String,
            w3c_baggage: String,
            env_entry: String,
            epoch_prefix: String,
            taint_c_hex: String,
            taint_c_labels: Vec<String>,
            taint_i_hex: String,
            taint_i_labels: Vec<String>,
            cap_bits_hex: String,
            cap_flags: Vec<String>,
            mac12_hex: String,
            flags_u16_hex: String,
            context_split_violation: bool,
        }
        theme.print_json(&EncodeOut {
            hex: hex_tag,
            http_header,
            w3c_baggage,
            env_entry,
            epoch_prefix: format_epoch_prefix(epoch_prefix),
            taint_c_hex: format!("0x{taint_c:08x}"),
            taint_c_labels: describe_taint_c(taint_c),
            taint_i_hex: format!("0x{taint_i:04x}"),
            taint_i_labels: describe_taint_i(taint_i),
            cap_bits_hex: format!("0x{cap_bits:02x}"),
            cap_flags: describe_cap_flags(cap_bits),
            mac12_hex: format!("0x{mac12:03x}"),
            flags_u16_hex: format!("0x{flags_u16:04x}"),
            context_split_violation,
        })?;
        return Ok(());
    }

    theme.banner(
        "LINEAGETAINT/V1 16-BYTE ENCODER",
        "Big-endian wire tag with 12-bit truncated SipHash-2-4 MAC",
    );
    theme.kv_cyan("32-Hex Tag", &hex_tag);
    theme.kv_cyan("HTTP Header", &http_header);
    theme.kv_cyan("W3C Baggage", &w3c_baggage);
    theme.kv_cyan("Subprocess Env", &env_entry);
    theme.kv("Epoch Prefix", &format_epoch_prefix(epoch_prefix));
    theme.kv(
        "taint_C (32-bit)",
        &format!("0x{taint_c:08x} [{}]", describe_taint_c(taint_c).join(", ")),
    );
    theme.kv(
        "taint_I (16-bit)",
        &format!("0x{taint_i:04x} [{}]", describe_taint_i(taint_i).join(", ")),
    );
    theme.kv(
        "Flags + MAC12",
        &format!(
            "0x{flags_u16:04x} (mac12=0x{mac12:03x}, cap=[{}])",
            describe_cap_flags(cap_bits).join(", ")
        ),
    );
    if context_split_violation {
        theme.warn_line(
            "SPLIT VIOLATION",
            "C=SECRET and I=UNTRUSTED co-occur - Hard Context Split PDP will DENY",
        );
    } else {
        theme.pass("Hard Context Split invariant satisfied");
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run_inspect(args: &LineageInspectArgs, theme: Theme) -> Result<()> {
    let key = load_key_16(&args.key).context("invalid --key (expected 32 hex chars / 16 bytes)")?;
    let raw = args.value.trim();

    let (carrier, lineage, flags_u16) = if let Some((hdr_name, rest)) = raw.split_once(':') {
        if hdr_name.trim().eq_ignore_ascii_case(LINEAGE_HEADER_NAME) {
            let (l, f) = parse_http_header(rest.trim(), &key)
                .map_err(|e| anyhow!("X-Caplock-Lineage verification FAILED: {e}"))?;
            ("http_header", l, f)
        } else if raw.contains(LINEAGE_BAGGAGE_KEY) {
            let (l, f) = parse_w3c_baggage(raw, &key)
                .map_err(|e| anyhow!("W3C baggage verification FAILED: {e}"))?;
            ("w3c_baggage", l, f)
        } else {
            let (l, f) = parse_http_header(raw, &key)
                .map_err(|e| anyhow!("LineageTaint/v1 MAC verification FAILED: {e}"))?;
            ("raw_hex", l, f)
        }
    } else if raw.starts_with(&format!("{LINEAGE_ENV_VAR}=")) {
        let (l, f) = parse_env_entry(raw, &key)
            .map_err(|e| anyhow!("CAPLOCK_LINEAGE env verification FAILED: {e}"))?;
        ("env_entry", l, f)
    } else if raw.contains(LINEAGE_BAGGAGE_KEY) {
        let (l, f) = parse_w3c_baggage(raw, &key)
            .map_err(|e| anyhow!("W3C baggage verification FAILED: {e}"))?;
        ("w3c_baggage", l, f)
    } else {
        let (l, f) = parse_http_header(raw, &key)
            .map_err(|e| anyhow!("LineageTaint/v1 MAC verification FAILED: {e}"))?;
        ("raw_hex", l, f)
    };

    let mac12 = flags_u16 >> 4;
    let tenant16 = (lineage.epoch_prefix >> 48) as u16;
    let mandate32 = ((lineage.epoch_prefix >> 16) & 0xFFFF_FFFF) as u32;
    let branch16 = (lineage.epoch_prefix & 0xFFFF) as u16;
    let context_split_violation = lineage.taint_label().violates_context_split();

    if theme.json {
        #[derive(Serialize)]
        struct InspectOut {
            mac_valid: bool,
            carrier: &'static str,
            hex: String,
            epoch_prefix: String,
            tenant16: u16,
            mandate32_hex: String,
            branch16_hex: String,
            taint_c_hex: String,
            taint_c_labels: Vec<String>,
            taint_i_hex: String,
            taint_i_labels: Vec<String>,
            cap_bits_hex: String,
            cap_flags: Vec<String>,
            mac12_hex: String,
            flags_u16_hex: String,
            context_split_violation: bool,
        }
        theme.print_json(&InspectOut {
            mac_valid: true,
            carrier,
            hex: lineage.encode_hex(&key),
            epoch_prefix: format_epoch_prefix(lineage.epoch_prefix),
            tenant16,
            mandate32_hex: format!("0x{mandate32:08x}"),
            branch16_hex: format!("0x{branch16:04x}"),
            taint_c_hex: format!("0x{:08x}", lineage.taint_c),
            taint_c_labels: describe_taint_c(lineage.taint_c),
            taint_i_hex: format!("0x{:04x}", lineage.taint_i),
            taint_i_labels: describe_taint_i(lineage.taint_i),
            cap_bits_hex: format!("0x{:02x}", lineage.cap_bits),
            cap_flags: describe_cap_flags(lineage.cap_bits),
            mac12_hex: format!("0x{mac12:03x}"),
            flags_u16_hex: format!("0x{flags_u16:04x}"),
            context_split_violation,
        })?;
        return Ok(());
    }

    theme.banner(
        "LINEAGETAINT/V1 INSPECTOR",
        "12-bit SipHash-2-4 MAC verification & bitfield decode",
    );
    theme.pass(&format!(
        "12-bit SipHash-2-4 MAC VALID (mac12=0x{mac12:03x}, carrier={carrier})"
    ));
    theme.kv_cyan("Epoch Prefix", &format_epoch_prefix(lineage.epoch_prefix));
    theme.kv(
        "Epoch Breakdown",
        &format!("tenant16=0x{tenant16:04x} ({tenant16}) | mandate32=0x{mandate32:08x} | branch16=0x{branch16:04x}"),
    );
    theme.kv(
        "taint_C (32-bit)",
        &format!(
            "0x{:08x} [{}]",
            lineage.taint_c,
            describe_taint_c(lineage.taint_c).join(", ")
        ),
    );
    theme.kv(
        "taint_I (16-bit)",
        &format!(
            "0x{:04x} [{}]",
            lineage.taint_i,
            describe_taint_i(lineage.taint_i).join(", ")
        ),
    );
    theme.kv(
        "Capability Flags",
        &format!(
            "0x{:02x} [{}] (raw flags=0x{flags_u16:04x})",
            lineage.cap_bits,
            describe_cap_flags(lineage.cap_bits).join(", ")
        ),
    );
    if context_split_violation {
        theme.block(
            "SPLIT VIOLATION",
            "C=SECRET and I=UNTRUSTED co-occur inside single lineage tag!",
        );
    } else {
        theme.pass("Hard Context Split invariant satisfied");
    }
    Ok(())
}
