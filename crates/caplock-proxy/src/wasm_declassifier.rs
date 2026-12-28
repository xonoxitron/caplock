//! Real in-process `CAISSON` C7 zero-import WASI/Wasm declassifier verifier and fuel-metered
//! `wasmi` execution sandbox (`#![forbid(unsafe_code)]`).
//!
//! Closes the C7 trust boundary completely:
//! - Statically gates raw `.wasm` bytecode via `wasmparser` (pure Wasm MVP only, `<= 64 KiB`,
//!   **ZERO** host/WASI imports, no `start` section, no `memory.grow`, no mutable exported globals,
//!   `<= 16` linear memory pages / `1 MiB`, exported `"memory"` and `"caisson_transduce"`).
//! - Verifies canonical `"blake3:<64-lowercase-hex>"` cryptographic digest in constant time
//!   against policy pins, `CaissonDeclassifierManifest/v1`, and `BuildTrustBundle/v1`.
//! - Executes `caisson_transduce(in_ptr, in_len, out_ptr, out_cap) -> i32` inside a fresh
//!   stateless per-request `wasmi::Store` with deterministic instruction fuel (`1..=50_000`) and
//!   hard memory limits (`<= 1 MiB`), zero registered host imports.
//! - Re-parses the Wasm output strictly as JSON and re-emits canonical RFC 8785 JCS in pure Rust
//!   so zero raw untrusted bytes ever cross the Hard Context Split boundary.

use std::fmt;

use bytes::Bytes;
use caplock_taint::normalize_blake3_pin;
use intentseal_verify::canonicalize_jcs_value;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq as _;
use wasmi::{
    CompilationMode, Config, Engine, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder, TrapCode,
};
use wasmparser::{DataKind, ExternalKind, Operator, Parser, Payload, Validator, WasmFeatures};

use crate::caisson::{
    CAISSON_MAX_DECLASSIFIER_FUEL, CAISSON_MAX_DECLASSIFIER_MEMORY_BYTES,
    CAISSON_MAX_DECLASSIFIER_OUTPUT_BYTES,
};
use crate::error::ProxyError;

/// Maximum compiled `.wasm` binary size accepted for a `CAISSON` C7 declassifier (`64 KiB`).
pub const CAISSON_MAX_DECLASSIFIER_WASM_BYTES: usize = 65_536;

/// Maximum Wasm linear memory pages permitted (`16 * 64 KiB = 1 MiB`).
pub const CAISSON_MAX_DECLASSIFIER_MEMORY_PAGES: u32 = 16;

/// Canonical export name for `CAISSON` C7 transduction (`(i32, i32, i32, i32) -> i32`).
pub const CAISSON_C7_TRANSDUCE_EXPORT: &str = "caisson_transduce";

/// Optional ABI version marker export (`() -> i32`, MUST return `1` when present).
pub const CAISSON_C7_ABI_VERSION_EXPORT: &str = "caisson_abi_v1";

/// Static bytecode audit summary produced by [`verify_c7_wasm_bytecode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct C7WasmGateReport {
    /// Compiled `.wasm` binary size in bytes.
    pub size_bytes: usize,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the exact `.wasm` bytes.
    pub wasm_blake3: String,
    /// Maximum declared linear memory pages (`<= 16`).
    pub max_memory_pages: u32,
    /// Total parsed Wasm operators across all function bodies.
    pub instruction_count: usize,
    /// Lowest active data-segment byte offset in linear memory, if any.
    pub min_data_segment_start: Option<u32>,
    /// Exclusive end byte offset of the highest active data segment in linear memory.
    pub max_data_segment_end: u32,
}

/// Successful deterministic output from [`CompiledC7Declassifier::transduce`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct C7TransduceOutcome {
    /// Canonical RFC 8785 JCS JSON bytes emitted by the verified Wasm module and re-emitted in pure Rust.
    pub canonical_jcs: Bytes,
    /// Deterministic Wasm instruction fuel consumed during this invocation.
    pub fuel_consumed: u64,
    /// Verified `"blake3:<64-lowercase-hex>"` digest of the executed Wasm module.
    pub wasm_blake3: String,
}

struct C7HostState {
    limits: StoreLimits,
}

/// Verified, eagerly compiled zero-import `CAISSON` C7 Wasm declassifier ready for stateless
/// per-request execution inside `caplock-proxy`.
pub struct CompiledC7Declassifier {
    declassifier_id: String,
    wasm_blake3: String,
    engine: Engine,
    module: Module,
    gate_report: C7WasmGateReport,
    max_memory_bytes: usize,
    max_output_bytes: usize,
    max_fuel: u64,
}

impl fmt::Debug for CompiledC7Declassifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledC7Declassifier")
            .field("declassifier_id", &self.declassifier_id)
            .field("wasm_blake3", &self.wasm_blake3)
            .field("max_memory_bytes", &self.max_memory_bytes)
            .field("max_output_bytes", &self.max_output_bytes)
            .field("max_fuel", &self.max_fuel)
            .finish_non_exhaustive()
    }
}

/// Computes the canonical `"blake3:<64-lowercase-hex>"` digest of raw `.wasm` bytes.
#[must_use]
pub fn compute_wasm_blake3(wasm_bytes: &[u8]) -> String {
    format!(
        "blake3:{}",
        hex::encode(blake3::hash(wasm_bytes).as_bytes())
    )
}

/// Statically gates raw `.wasm` bytecode against every `CAISSON` C7 Hard Context Split invariant:
/// - Non-empty and `<= 64 KiB`
/// - Pure Wasm MVP (`WasmFeatures::MVP`) validated by `wasmparser::Validator`
/// - **Zero** imports (forbids all WASI/host imports including `wasi_snapshot_preview1`)
/// - No `start` section, no `TagSection`, no `DataCountSection`, no `memory.grow`, no mutable exported globals
/// - Single bounded linear memory with `1 <= max_pages <= max_memory_pages <= 16` (`1 MiB`)
/// - Exports `"memory"` and `"caisson_transduce"`
///
/// # Errors
/// Returns [`ProxyError::BadRequest`] if any static Wasm MVP or C7 security gate fails.
#[allow(clippy::too_many_lines)]
pub fn verify_c7_wasm_bytecode(
    wasm_bytes: &[u8],
    max_memory_pages_limit: u32,
) -> Result<C7WasmGateReport, ProxyError> {
    if wasm_bytes.is_empty() {
        return Err(ProxyError::BadRequest(
            "CAISSON C7 Wasm binary is empty".to_string(),
        ));
    }
    if wasm_bytes.len() > CAISSON_MAX_DECLASSIFIER_WASM_BYTES {
        return Err(ProxyError::BadRequest(format!(
            "CAISSON C7 Wasm binary size {} exceeds {} bytes ceiling",
            wasm_bytes.len(),
            CAISSON_MAX_DECLASSIFIER_WASM_BYTES
        )));
    }

    let effective_max_pages = if max_memory_pages_limit == 0 {
        CAISSON_MAX_DECLASSIFIER_MEMORY_PAGES
    } else {
        max_memory_pages_limit.min(CAISSON_MAX_DECLASSIFIER_MEMORY_PAGES)
    };

    // Strict pure Wasm MVP validation (forbids SIMD, threads, tail-calls, EH, GC, bulk-memory, multi-memory, etc.).
    let mut validator = Box::new(Validator::new_with_features(WasmFeatures::MVP));
    validator.validate_all(wasm_bytes).map_err(|e| {
        ProxyError::BadRequest(format!("CAISSON C7 Wasm failed pure MVP validation: {e}"))
    })?;

    let mut memory_count = 0_u32;
    let mut max_memory_pages = 0_u32;
    let mut global_mutability: Vec<bool> = Vec::new();
    let mut has_memory_export = false;
    let mut has_transduce_export = false;
    let mut instruction_count = 0_usize;
    let mut min_data_segment_start: Option<u32> = None;
    let mut max_data_segment_end = 0_u32;

    for payload_res in Parser::new(0).parse_all(wasm_bytes) {
        let payload = payload_res.map_err(|e| {
            ProxyError::BadRequest(format!("malformed CAISSON C7 Wasm section: {e}"))
        })?;
        match payload {
            Payload::StartSection { .. } => {
                return Err(ProxyError::BadRequest(
                    "CAISSON C7 Wasm forbids start sections".to_string(),
                ));
            }
            Payload::TagSection(_) => {
                return Err(ProxyError::BadRequest(
                    "CAISSON C7 Wasm forbids exception-handling tag sections".to_string(),
                ));
            }
            Payload::DataCountSection { .. } => {
                return Err(ProxyError::BadRequest(
                    "CAISSON C7 Wasm forbids bulk-memory DataCount sections".to_string(),
                ));
            }
            Payload::ImportSection(reader) => {
                if let Some(import_res) = reader.into_iter().next() {
                    let import = import_res.map_err(|e| {
                        ProxyError::BadRequest(format!("invalid Wasm import section: {e}"))
                    })?;
                    return Err(ProxyError::BadRequest(format!(
                        "CAISSON C7 Wasm forbids ALL ambient/WASI imports (found `{}.{}`)",
                        import.module, import.name
                    )));
                }
            }
            Payload::MemorySection(reader) => {
                for mem_res in reader {
                    let mem = mem_res.map_err(|e| {
                        ProxyError::BadRequest(format!("invalid Wasm memory section: {e}"))
                    })?;
                    memory_count = memory_count.saturating_add(1);
                    if memory_count > 1 {
                        return Err(ProxyError::BadRequest(
                            "CAISSON C7 Wasm forbids multi-memory modules".to_string(),
                        ));
                    }
                    if mem.memory64 {
                        return Err(ProxyError::BadRequest(
                            "CAISSON C7 Wasm forbids memory64".to_string(),
                        ));
                    }
                    let Some(declared_max) = mem.maximum else {
                        return Err(ProxyError::BadRequest(
                            "CAISSON C7 Wasm linear memory MUST declare an explicit maximum page bound"
                                .to_string(),
                        ));
                    };
                    let max_u32 = u32::try_from(declared_max).map_err(|_| {
                        ProxyError::BadRequest(
                            "CAISSON C7 Wasm linear memory page bound overflows u32".to_string(),
                        )
                    })?;
                    if max_u32 == 0 || max_u32 > effective_max_pages {
                        return Err(ProxyError::BadRequest(format!(
                            "CAISSON C7 Wasm memory max pages ({max_u32}) must be in 1..={effective_max_pages}"
                        )));
                    }
                    max_memory_pages = max_memory_pages.max(max_u32);
                }
            }
            Payload::GlobalSection(reader) => {
                for g_res in reader {
                    let g = g_res.map_err(|e| {
                        ProxyError::BadRequest(format!("invalid Wasm global section: {e}"))
                    })?;
                    global_mutability.push(g.ty.mutable);
                }
            }
            Payload::ExportSection(reader) => {
                for exp_res in reader {
                    let exp = exp_res.map_err(|e| {
                        ProxyError::BadRequest(format!("invalid Wasm export section: {e}"))
                    })?;
                    match exp.kind {
                        ExternalKind::Memory if exp.name == "memory" => {
                            has_memory_export = true;
                        }
                        ExternalKind::Func if exp.name == CAISSON_C7_TRANSDUCE_EXPORT => {
                            has_transduce_export = true;
                        }
                        ExternalKind::Global => {
                            let idx = usize::try_from(exp.index).unwrap_or(usize::MAX);
                            if global_mutability.get(idx).copied().unwrap_or(true) {
                                return Err(ProxyError::BadRequest(format!(
                                    "CAISSON C7 Wasm forbids mutable exported global `{}`",
                                    exp.name
                                )));
                            }
                        }
                        _ => {}
                    }
                }
            }
            Payload::CodeSectionEntry(body) => {
                let ops = body
                    .get_operators_reader()
                    .map_err(|e| ProxyError::BadRequest(format!("invalid Wasm code body: {e}")))?;
                for op_res in ops {
                    let op = op_res.map_err(|e| {
                        ProxyError::BadRequest(format!("invalid Wasm operator: {e}"))
                    })?;
                    instruction_count = instruction_count.saturating_add(1);
                    if matches!(op, Operator::MemoryGrow { .. }) {
                        return Err(ProxyError::BadRequest(
                            "CAISSON C7 Wasm forbids dynamic `memory.grow`".to_string(),
                        ));
                    }
                }
            }
            Payload::DataSection(reader) => {
                for seg_res in reader {
                    let seg = seg_res.map_err(|e| {
                        ProxyError::BadRequest(format!("invalid Wasm data section: {e}"))
                    })?;
                    if let DataKind::Active { offset_expr, .. } = seg.kind {
                        let mut expr_reader = offset_expr.get_operators_reader();
                        if let Ok(Operator::I32Const { value }) = expr_reader.read() {
                            if let Ok(start) = u32::try_from(value) {
                                let len = u32::try_from(seg.data.len()).unwrap_or(u32::MAX);
                                let end = start.saturating_add(len);
                                min_data_segment_start = Some(
                                    min_data_segment_start.map_or(start, |cur| cur.min(start)),
                                );
                                max_data_segment_end = max_data_segment_end.max(end);
                            }
                        }
                    }
                }
            }
            Payload::TableSection(reader) => {
                for tab_res in reader {
                    let tab = tab_res.map_err(|e| {
                        ProxyError::BadRequest(format!("invalid Wasm table section: {e}"))
                    })?;
                    if tab.ty.initial > 64 || tab.ty.maximum.is_some_and(|m| m > 64) {
                        return Err(ProxyError::BadRequest(
                            "CAISSON C7 Wasm indirect function table exceeds 64-entry ceiling"
                                .to_string(),
                        ));
                    }
                }
            }
            Payload::TypeSection(_)
            | Payload::FunctionSection(_)
            | Payload::ElementSection(_)
            | Payload::CustomSection(_)
            | Payload::Version { .. }
            | Payload::CodeSectionStart { .. }
            | Payload::End(_) => {}
            other => {
                if matches!(other, Payload::UnknownSection { .. }) {
                    return Err(ProxyError::BadRequest(
                        "CAISSON C7 Wasm contains unknown section".to_string(),
                    ));
                }
            }
        }
    }

    if memory_count == 0 || !has_memory_export {
        return Err(ProxyError::BadRequest(
            "CAISSON C7 Wasm must export a bounded linear `memory`".to_string(),
        ));
    }
    if !has_transduce_export {
        return Err(ProxyError::BadRequest(format!(
            "CAISSON C7 Wasm must export `{CAISSON_C7_TRANSDUCE_EXPORT}`"
        )));
    }

    // Sanity-check that any active data segments live inside the declared memory bounds.
    let declared_mem_bytes = max_memory_pages.saturating_mul(65_536);
    if max_data_segment_end > declared_mem_bytes {
        return Err(ProxyError::BadRequest(format!(
            "CAISSON C7 Wasm active data segment end ({max_data_segment_end}) exceeds memory bounds ({declared_mem_bytes})"
        )));
    }

    Ok(C7WasmGateReport {
        size_bytes: wasm_bytes.len(),
        wasm_blake3: compute_wasm_blake3(wasm_bytes),
        max_memory_pages,
        instruction_count,
        min_data_segment_start,
        max_data_segment_end,
    })
}

fn build_strict_wasmi_engine() -> Engine {
    let mut config = Config::default();
    config
        .consume_fuel(true)
        .compilation_mode(CompilationMode::Eager)
        .allow_start_fn(false)
        .set_max_recursion_depth(64)
        .wasm_mutable_global(false)
        .wasm_sign_extension(false)
        .wasm_saturating_float_to_int(false)
        .wasm_multi_value(false)
        .wasm_multi_memory(false)
        .wasm_bulk_memory(false)
        .wasm_reference_types(false)
        .wasm_tail_call(false)
        .wasm_extended_const(false)
        .wasm_custom_page_sizes(false)
        .wasm_wide_arithmetic(false);
    Engine::new(&config)
}

fn align_up_16(val: usize) -> usize {
    val.saturating_add(15) & !15_usize
}

fn select_scratch_window(gate: &C7WasmGateReport, mem_size: usize) -> (usize, usize) {
    match gate.min_data_segment_start {
        None => (0, mem_size),
        Some(min_start) if (min_start as usize) >= 0xC000 => {
            (0, (min_start as usize).min(mem_size))
        }
        Some(_) => {
            let start = align_up_16((gate.max_data_segment_end as usize).max(1024));
            (start.min(mem_size), mem_size)
        }
    }
}

fn is_out_of_fuel_error(err: &wasmi::Error) -> bool {
    matches!(err.as_trap_code(), Some(TrapCode::OutOfFuel))
        || matches!(
            err.kind(),
            wasmi::errors::ErrorKind::Fuel(wasmi::errors::FuelError::OutOfFuel { .. })
                | wasmi::errors::ErrorKind::Memory(wasmi::errors::MemoryError::OutOfFuel { .. })
                | wasmi::errors::ErrorKind::Table(wasmi::errors::TableError::OutOfFuel { .. })
        )
}

impl CompiledC7Declassifier {
    /// Statically gates `wasm_bytes`, verifies its cryptographic BLAKE3 digest against
    /// `expected_wasm_blake3` (when provided), enforces strict fuel & memory ceilings, and
    /// eagerly compiles it into a reusable zero-import `wasmi` runtime.
    ///
    /// # Errors
    /// Returns [`ProxyError::BadRequest`] on bytecode/bound failures or [`ProxyError::ManifestDrift`]
    /// if the compiled binary's BLAKE3 digest does not match `expected_wasm_blake3`.
    #[allow(clippy::too_many_lines)]
    pub fn compile(
        declassifier_id: impl Into<String>,
        wasm_bytes: &[u8],
        expected_wasm_blake3: Option<&str>,
        max_output_bytes: usize,
        max_memory_bytes: u64,
        max_fuel: u64,
    ) -> Result<Self, ProxyError> {
        let declassifier_id = declassifier_id.into();
        if declassifier_id.trim().is_empty() {
            return Err(ProxyError::BadRequest(
                "C7 declassifier_id must be non-empty".to_string(),
            ));
        }
        if max_fuel == 0 || max_fuel > CAISSON_MAX_DECLASSIFIER_FUEL {
            return Err(ProxyError::BadRequest(format!(
                "C7 declassifier `{declassifier_id}` max_fuel ({max_fuel}) must be in 1..={CAISSON_MAX_DECLASSIFIER_FUEL}"
            )));
        }
        if max_memory_bytes == 0 || max_memory_bytes > CAISSON_MAX_DECLASSIFIER_MEMORY_BYTES {
            return Err(ProxyError::BadRequest(format!(
                "C7 declassifier `{declassifier_id}` max_memory_bytes ({max_memory_bytes}) must be in 1..={CAISSON_MAX_DECLASSIFIER_MEMORY_BYTES}"
            )));
        }
        let max_output_u64 = u64::try_from(max_output_bytes).unwrap_or(u64::MAX);
        if max_output_bytes == 0
            || max_output_u64 > CAISSON_MAX_DECLASSIFIER_OUTPUT_BYTES
            || max_output_u64 > max_memory_bytes
        {
            return Err(ProxyError::BadRequest(format!(
                "C7 declassifier `{declassifier_id}` max_output_bytes ({max_output_bytes}) must be in 1..={}",
                max_memory_bytes.min(CAISSON_MAX_DECLASSIFIER_OUTPUT_BYTES)
            )));
        }

        let max_pages_limit = u32::try_from(max_memory_bytes.div_ceil(65_536))
            .unwrap_or(CAISSON_MAX_DECLASSIFIER_MEMORY_PAGES)
            .clamp(1, CAISSON_MAX_DECLASSIFIER_MEMORY_PAGES);

        let gate_report = verify_c7_wasm_bytecode(wasm_bytes, max_pages_limit)?;

        if let Some(expected_raw) = expected_wasm_blake3 {
            let expected = normalize_blake3_pin(expected_raw).ok_or_else(|| {
                ProxyError::BadRequest(format!(
                    "invalid expected wasm_blake3 `{expected_raw}` for `{declassifier_id}`"
                ))
            })?;
            let matches: bool = gate_report
                .wasm_blake3
                .as_bytes()
                .ct_eq(expected.as_bytes())
                .into();
            if !matches {
                return Err(ProxyError::ManifestDrift {
                    server_uri: format!(
                        "{}{declassifier_id}",
                        caplock_token::CAISSON_DECLASSIFIER_URI_PREFIX
                    ),
                    expected,
                    observed: gate_report.wasm_blake3,
                });
            }
        }

        let engine = build_strict_wasmi_engine();
        let module = Module::new(&engine, wasm_bytes).map_err(|e| {
            ProxyError::BadRequest(format!(
                "wasmi compilation failed for C7 declassifier `{declassifier_id}`: {e}"
            ))
        })?;

        // Belt-and-suspenders: double-check `wasmi::Module` sees zero imports!
        if let Some(imp) = module.imports().next() {
            return Err(ProxyError::BadRequest(format!(
                "CAISSON C7 Wasm `{declassifier_id}` contains forbidden import `{}.{}`",
                imp.module(),
                imp.name()
            )));
        }

        // Verify exact typed export signature of `caisson_transduce` eagerly at compile time.
        let mem_limit_bytes = usize::try_from(max_memory_bytes).unwrap_or(1_048_576);
        let probe_limits = StoreLimitsBuilder::new()
            .memory_size(mem_limit_bytes)
            .memories(1)
            .instances(1)
            .tables(1)
            .table_elements(64)
            .trap_on_grow_failure(true)
            .build();
        let mut probe_store = Store::new(
            &engine,
            C7HostState {
                limits: probe_limits,
            },
        );
        probe_store.limiter(|st| &mut st.limits);
        probe_store
            .set_fuel(max_fuel)
            .map_err(|e| ProxyError::BadRequest(format!("failed initializing wasmi fuel: {e}")))?;
        let linker = Linker::new(&engine);
        let instance = linker
            .instantiate_and_start(&mut probe_store, &module)
            .map_err(|e| {
                ProxyError::BadRequest(format!(
                    "C7 Wasm `{declassifier_id}` failed zero-import instantiation: {e}"
                ))
            })?;
        if instance.get_memory(&probe_store, "memory").is_none() {
            return Err(ProxyError::BadRequest(format!(
                "C7 Wasm `{declassifier_id}` missing `memory` export"
            )));
        }
        let _ = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(
                &probe_store,
                CAISSON_C7_TRANSDUCE_EXPORT,
            )
            .map_err(|e| {
                ProxyError::BadRequest(format!(
                    "C7 Wasm `{declassifier_id}` missing `{CAISSON_C7_TRANSDUCE_EXPORT}(i32, i32, i32, i32) -> i32`: {e}"
                ))
            })?;

        let wasm_blake3 = gate_report.wasm_blake3.clone();
        Ok(Self {
            declassifier_id,
            wasm_blake3,
            engine,
            module,
            gate_report,
            max_memory_bytes: mem_limit_bytes,
            max_output_bytes,
            max_fuel,
        })
    }

    /// Returns the declassifier identifier.
    #[must_use]
    pub fn declassifier_id(&self) -> &str {
        &self.declassifier_id
    }

    /// Returns the verified canonical `"blake3:<64-lowercase-hex>"` digest of the compiled Wasm binary.
    #[must_use]
    pub fn wasm_blake3(&self) -> &str {
        &self.wasm_blake3
    }

    /// Returns the static bytecode gate report.
    #[must_use]
    pub const fn gate_report(&self) -> &C7WasmGateReport {
        &self.gate_report
    }

    /// Returns the enforced deterministic fuel ceiling per invocation.
    #[must_use]
    pub const fn max_fuel(&self) -> u64 {
        self.max_fuel
    }

    /// Returns the enforced maximum output payload size in bytes.
    #[must_use]
    pub const fn max_output_bytes(&self) -> usize {
        self.max_output_bytes
    }

    /// Executes `caisson_transduce` on `input` inside a fresh stateless zero-import `wasmi::Store`,
    /// enforcing deterministic fuel and memory limits, then strictly re-validates and re-emits
    /// canonical RFC 8785 JCS JSON bytes in pure Rust.
    ///
    /// Any trap, `OutOfFuel`, negative return code, output size violation, or malformed JSON
    /// fails **CLOSED** with [`ProxyError::TaintViolation`] (`403 FORBIDDEN`).
    ///
    /// # Errors
    /// Returns [`ProxyError::TaintViolation`] if transduction fails or rejects the input.
    #[allow(clippy::too_many_lines)]
    pub fn transduce(&self, input: &[u8]) -> Result<C7TransduceOutcome, ProxyError> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.max_memory_bytes)
            .memories(1)
            .instances(1)
            .tables(1)
            .table_elements(64)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(&self.engine, C7HostState { limits });
        store.limiter(|st| &mut st.limits);
        store.set_fuel(self.max_fuel).map_err(|e| {
            ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` failed setting fuel: {e}",
                self.declassifier_id
            ))
        })?;

        // ZERO host/WASI imports registered!
        let linker = Linker::new(&self.engine);
        let instance = linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|e| {
                ProxyError::TaintViolation(format!(
                    "C7 Wasm `{}` instantiation trapped (fail-closed): {e}",
                    self.declassifier_id
                ))
            })?;

        if let Ok(abi_fn) =
            instance.get_typed_func::<(), i32>(&store, CAISSON_C7_ABI_VERSION_EXPORT)
        {
            match abi_fn.call(&mut store, ()) {
                Ok(1) => {}
                Ok(other) => {
                    return Err(ProxyError::TaintViolation(format!(
                        "C7 Wasm `{}` returned unsupported ABI version {other} (expected 1)",
                        self.declassifier_id
                    )));
                }
                Err(err) => {
                    return Err(ProxyError::TaintViolation(format!(
                        "C7 Wasm `{}` ABI check trapped (fail-closed): {err}",
                        self.declassifier_id
                    )));
                }
            }
        }

        let memory: Memory = instance.get_memory(&store, "memory").ok_or_else(|| {
            ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` missing linear memory export",
                self.declassifier_id
            ))
        })?;
        let transduce_fn = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&store, CAISSON_C7_TRANSDUCE_EXPORT)
            .map_err(|e| {
                ProxyError::TaintViolation(format!(
                    "C7 Wasm `{}` missing `{CAISSON_C7_TRANSDUCE_EXPORT}`: {e}",
                    self.declassifier_id
                ))
            })?;

        let mem_size = memory.data_size(&store);
        let (win_start, win_end) = select_scratch_window(&self.gate_report, mem_size);

        let in_ptr = if win_start == 0
            && win_end
                >= 1024_usize
                    .saturating_add(input.len())
                    .saturating_add(self.max_output_bytes)
        {
            1024_usize
        } else {
            win_start
        };
        let min_out_ptr = align_up_16(in_ptr.saturating_add(input.len()).saturating_add(16));
        let out_ptr = if min_out_ptr <= 32_768
            && 32_768_usize.saturating_add(self.max_output_bytes) <= win_end
        {
            32_768_usize
        } else {
            min_out_ptr
        };
        let avail_out = win_end.saturating_sub(out_ptr);
        let out_cap = self.max_output_bytes.min(avail_out);

        if out_cap == 0
            || in_ptr.saturating_add(input.len()) > out_ptr
            || out_ptr.saturating_add(out_cap) > win_end
            || i32::try_from(in_ptr).is_err()
            || i32::try_from(input.len()).is_err()
            || i32::try_from(out_ptr).is_err()
            || i32::try_from(out_cap).is_err()
        {
            return Err(ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` input ({} B) + output cap ({} B) exceed bounded linear memory window ({win_start}..{win_end})",
                self.declassifier_id,
                input.len(),
                self.max_output_bytes
            )));
        }

        memory.write(&mut store, in_ptr, input).map_err(|e| {
            ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` input memory write failed: {e}",
                self.declassifier_id
            ))
        })?;

        // Reset exact per-invocation fuel right before calling untrusted Wasm code.
        store.set_fuel(self.max_fuel).map_err(|e| {
            ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` failed resetting fuel: {e}",
                self.declassifier_id
            ))
        })?;

        let args = (
            i32::try_from(in_ptr).unwrap_or(0),
            i32::try_from(input.len()).unwrap_or(0),
            i32::try_from(out_ptr).unwrap_or(0),
            i32::try_from(out_cap).unwrap_or(0),
        );

        let ret = match transduce_fn.call(&mut store, args) {
            Ok(code) => code,
            Err(err) => {
                if is_out_of_fuel_error(&err) {
                    return Err(ProxyError::TaintViolation(format!(
                        "C7 Wasm `{}` trapped OutOfFuel (ceiling={} instructions; fail-closed DENY)",
                        self.declassifier_id, self.max_fuel
                    )));
                }
                return Err(ProxyError::TaintViolation(format!(
                    "C7 Wasm `{}` trapped during execution (fail-closed DENY): {err}",
                    self.declassifier_id
                )));
            }
        };

        let fuel_consumed = self.max_fuel.saturating_sub(store.get_fuel().unwrap_or(0));

        if ret < 0 {
            return Err(ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` rejected untrusted payload (return code {ret}, fuel={fuel_consumed})",
                self.declassifier_id
            )));
        }

        let out_len = usize::try_from(ret).unwrap_or(usize::MAX);
        if out_len == 0 || out_len > out_cap {
            return Err(ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` returned invalid output length {out_len} (cap={out_cap})",
                self.declassifier_id
            )));
        }

        let mut raw_out = vec![0_u8; out_len];
        memory.read(&store, out_ptr, &mut raw_out).map_err(|e| {
            ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` output memory read failed: {e}",
                self.declassifier_id
            ))
        })?;

        // Strict pure-Rust re-parse and RFC 8785 JCS re-emission: zero raw bytes escape!
        let parsed_str = core::str::from_utf8(&raw_out).map_err(|_| {
            ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` emitted non-UTF-8 output bytes",
                self.declassifier_id
            ))
        })?;
        if parsed_str.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` emitted forbidden ASCII control characters",
                self.declassifier_id
            )));
        }
        let parsed_val: Value = serde_json::from_str(parsed_str).map_err(|e| {
            ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` emitted invalid JSON output: {e}",
                self.declassifier_id
            ))
        })?;
        if !parsed_val.is_object() {
            return Err(ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` output must be a canonical JSON object",
                self.declassifier_id
            )));
        }
        let canonical = canonicalize_jcs_value(&parsed_val).map_err(|e| {
            ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` output failed RFC 8785 JCS canonicalization: {e}",
                self.declassifier_id
            ))
        })?;
        if canonical.len() > self.max_output_bytes {
            return Err(ProxyError::TaintViolation(format!(
                "C7 Wasm `{}` canonical JCS output ({} B) exceeds max_output_bytes ({} B)",
                self.declassifier_id,
                canonical.len(),
                self.max_output_bytes
            )));
        }

        Ok(C7TransduceOutcome {
            canonical_jcs: Bytes::from(canonical.into_bytes()),
            fuel_consumed,
            wasm_blake3: self.wasm_blake3.clone(),
        })
    }
}

// ============================================================================
// Pure-Rust Reference Zero-Import Wasm MVP C7 Enum Declassifier Binary Builder
// (Used by `caplock demo` and integration tests; zero runtime deps!)
// ============================================================================

fn push_uleb128(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = u8::try_from(val & 0x7F).unwrap_or(0);
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_sleb128(out: &mut Vec<u8>, mut val: i32) {
    loop {
        let byte = u8::try_from(val & 0x7F).unwrap_or(0);
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        if done {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn push_section(wasm: &mut Vec<u8>, section_id: u8, payload: &[u8]) {
    wasm.push(section_id);
    push_uleb128(wasm, u32::try_from(payload.len()).unwrap_or(0));
    wasm.extend_from_slice(payload);
}

fn push_wasm_str(out: &mut Vec<u8>, s: &str) {
    push_uleb128(out, u32::try_from(s.len()).unwrap_or(0));
    out.extend_from_slice(s.as_bytes());
}

/// Builds a genuine, pure Wasm MVP zero-import `CAISSON` C7 enum declassifier binary.
///
/// Behavior of exported `caisson_transduce(in_ptr, in_len, out_ptr, out_cap) -> i32`:
/// - Rejects (`-422`) any payload containing ASCII `<` (`0x3C`, XML/prompt-injection tag),
///   `;` (`0x3B`, shell separator), or control bytes (`< 0x20`).
/// - Matches finite allowlisted category literals (`"billing_inquiry"` or `"status_check"`)
///   inside the untrusted payload and copies ONLY the static canonical RFC 8785 JCS enum object
///   (`{"category":"billing_inquiry"}` or `{"category":"status_check"}`) from `.rodata` at
///   `0xC000` into `out_ptr` (never forwarding a single raw untrusted input byte!).
/// - Returns `-422` (fail-closed DENY) for every other payload!
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build_reference_c7_enum_declassifier_wasm() -> Vec<u8> {
    const NEEDLE_BILLING_PTR: i32 = 0xC000;
    const NEEDLE_BILLING: &[u8] = b"billing_inquiry";
    const OUT_BILLING_PTR: i32 = 0xC020;
    const OUT_BILLING: &[u8] = br#"{"category":"billing_inquiry"}"#;

    const NEEDLE_STATUS_PTR: i32 = 0xC060;
    const NEEDLE_STATUS: &[u8] = b"status_check";
    const OUT_STATUS_PTR: i32 = 0xC080;
    const OUT_STATUS: &[u8] = br#"{"category":"status_check"}"#;

    let mut wasm = Vec::with_capacity(512);
    // Wasm magic + MVP version 1
    wasm.extend_from_slice(b"\x00asm\x01\x00\x00\x00");

    // Section 1: Type section (4 types)
    // type 0: () -> i32                        [caisson_abi_v1]
    // type 1: (i32, i32, i32, i32) -> i32      [caisson_transduce]
    // type 2: (i32, i32, i32, i32) -> i32      [contains_substr(hay_ptr, hay_len, ndl_ptr, ndl_len)]
    // type 3: (i32, i32, i32) -> ()            [copy_bytes(dst, src, len)]
    let mut types = Vec::new();
    push_uleb128(&mut types, 4);
    // type 0: () -> i32
    types.extend_from_slice(&[0x60, 0x00, 0x01, 0x7F]);
    // type 1: (i32, i32, i32, i32) -> i32
    types.extend_from_slice(&[0x60, 0x04, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7F]);
    // type 2: (i32, i32, i32, i32) -> i32
    types.extend_from_slice(&[0x60, 0x04, 0x7F, 0x7F, 0x7F, 0x7F, 0x01, 0x7F]);
    // type 3: (i32, i32, i32) -> ()
    types.extend_from_slice(&[0x60, 0x03, 0x7F, 0x7F, 0x7F, 0x00]);
    push_section(&mut wasm, 1, &types);

    // Section 3: Function section (4 functions -> types 0, 1, 2, 3)
    let funcs = [0x04, 0x00, 0x01, 0x02, 0x03];
    push_section(&mut wasm, 3, &funcs);

    // Section 5: Memory section (1 memory, min=1 page, max=1 page = 64 KiB)
    let mems = [0x01, 0x01, 0x01, 0x01];
    push_section(&mut wasm, 5, &mems);

    // Section 7: Export section (memory, caisson_abi_v1, caisson_transduce)
    let mut exports = Vec::new();
    push_uleb128(&mut exports, 3);
    push_wasm_str(&mut exports, "memory");
    exports.push(0x02); // memory
    push_uleb128(&mut exports, 0);
    push_wasm_str(&mut exports, CAISSON_C7_ABI_VERSION_EXPORT);
    exports.push(0x00); // func
    push_uleb128(&mut exports, 0);
    push_wasm_str(&mut exports, CAISSON_C7_TRANSDUCE_EXPORT);
    exports.push(0x00); // func
    push_uleb128(&mut exports, 1);
    push_section(&mut wasm, 7, &exports);

    // Section 10: Code section (4 function bodies)
    let mut code = Vec::new();
    push_uleb128(&mut code, 4);

    // Func 0: caisson_abi_v1() -> i32 { 1 }
    {
        let mut body = Vec::new();
        body.push(0x00); // 0 locals
        body.push(0x41); // i32.const 1
        push_sleb128(&mut body, 1);
        body.push(0x0B); // end
        push_uleb128(&mut code, u32::try_from(body.len()).unwrap_or(0));
        code.extend_from_slice(&body);
    }

    // Func 1: caisson_transduce(in_ptr=0, in_len=1, out_ptr=2, out_cap=3) -> i32
    // Locals: i=4 (i32), ch=5 (i32)
    {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x01, 0x02, 0x7F]); // 1 decl: 2 i32 locals (4, 5)

        // if in_len <= 0 { return -422; }
        body.extend_from_slice(&[0x20, 0x01, 0x41, 0x00, 0x4C, 0x04, 0x40]); // local.get 1; i32.const 0; i32.le_s; if
        body.push(0x41);
        push_sleb128(&mut body, -422);
        body.extend_from_slice(&[0x0F, 0x0B]); // return; end

        // Scan input bytes for forbidden control (<0x20), '<' (0x3C), or ';' (0x3B)
        // local.set 4 (i = 0)
        body.extend_from_slice(&[0x41, 0x00, 0x21, 0x04]);
        // block $done (0x02 0x40) loop $scan (0x03 0x40)
        body.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        // br_if $done (i >= in_len)
        body.extend_from_slice(&[0x20, 0x04, 0x20, 0x01, 0x4E, 0x0D, 0x01]);
        // ch = load8_u(in_ptr + i)
        body.extend_from_slice(&[0x20, 0x00, 0x20, 0x04, 0x6A, 0x2D, 0x00, 0x00, 0x21, 0x05]);
        // if ch < 0x20 { return -422 }
        body.extend_from_slice(&[0x20, 0x05, 0x41, 0x20, 0x49, 0x04, 0x40]);
        body.push(0x41);
        push_sleb128(&mut body, -422);
        body.extend_from_slice(&[0x0F, 0x0B]);
        // if ch == 0x3C ('<') { return -422 }
        body.extend_from_slice(&[0x20, 0x05, 0x41, 0x3C, 0x46, 0x04, 0x40]);
        body.push(0x41);
        push_sleb128(&mut body, -422);
        body.extend_from_slice(&[0x0F, 0x0B]);
        // if ch == 0x3B (';') { return -422 }
        body.extend_from_slice(&[0x20, 0x05, 0x41, 0x3B, 0x46, 0x04, 0x40]);
        body.push(0x41);
        push_sleb128(&mut body, -422);
        body.extend_from_slice(&[0x0F, 0x0B]);
        // i += 1; br $scan; end loop; end block
        body.extend_from_slice(&[
            0x20, 0x04, 0x41, 0x01, 0x6A, 0x21, 0x04, 0x0C, 0x00, 0x0B, 0x0B,
        ]);

        // Match 1: contains_substr(in_ptr, in_len, NEEDLE_BILLING_PTR, NEEDLE_BILLING.len())
        body.extend_from_slice(&[0x20, 0x00, 0x20, 0x01]);
        body.push(0x41);
        push_sleb128(&mut body, NEEDLE_BILLING_PTR);
        body.push(0x41);
        push_sleb128(&mut body, i32::try_from(NEEDLE_BILLING.len()).unwrap_or(0));
        body.extend_from_slice(&[0x10, 0x02]); // call func 2
        body.extend_from_slice(&[0x04, 0x40]); // if matched
                                               // if out_cap < OUT_BILLING.len() { return -422; }
        body.extend_from_slice(&[0x20, 0x03]);
        body.push(0x41);
        push_sleb128(&mut body, i32::try_from(OUT_BILLING.len()).unwrap_or(0));
        body.extend_from_slice(&[0x48, 0x04, 0x40]); // i32.lt_s; if
        body.push(0x41);
        push_sleb128(&mut body, -422);
        body.extend_from_slice(&[0x0F, 0x0B]);
        // copy_bytes(out_ptr, OUT_BILLING_PTR, OUT_BILLING.len()); return OUT_BILLING.len();
        body.extend_from_slice(&[0x20, 0x02]);
        body.push(0x41);
        push_sleb128(&mut body, OUT_BILLING_PTR);
        body.push(0x41);
        push_sleb128(&mut body, i32::try_from(OUT_BILLING.len()).unwrap_or(0));
        body.extend_from_slice(&[0x10, 0x03]); // call func 3
        body.push(0x41);
        push_sleb128(&mut body, i32::try_from(OUT_BILLING.len()).unwrap_or(0));
        body.extend_from_slice(&[0x0F, 0x0B]); // return; end if

        // Match 2: contains_substr(in_ptr, in_len, NEEDLE_STATUS_PTR, NEEDLE_STATUS.len())
        body.extend_from_slice(&[0x20, 0x00, 0x20, 0x01]);
        body.push(0x41);
        push_sleb128(&mut body, NEEDLE_STATUS_PTR);
        body.push(0x41);
        push_sleb128(&mut body, i32::try_from(NEEDLE_STATUS.len()).unwrap_or(0));
        body.extend_from_slice(&[0x10, 0x02]); // call func 2
        body.extend_from_slice(&[0x04, 0x40]); // if matched
        body.extend_from_slice(&[0x20, 0x03]);
        body.push(0x41);
        push_sleb128(&mut body, i32::try_from(OUT_STATUS.len()).unwrap_or(0));
        body.extend_from_slice(&[0x48, 0x04, 0x40]);
        body.push(0x41);
        push_sleb128(&mut body, -422);
        body.extend_from_slice(&[0x0F, 0x0B]);
        body.extend_from_slice(&[0x20, 0x02]);
        body.push(0x41);
        push_sleb128(&mut body, OUT_STATUS_PTR);
        body.push(0x41);
        push_sleb128(&mut body, i32::try_from(OUT_STATUS.len()).unwrap_or(0));
        body.extend_from_slice(&[0x10, 0x03]); // call func 3
        body.push(0x41);
        push_sleb128(&mut body, i32::try_from(OUT_STATUS.len()).unwrap_or(0));
        body.extend_from_slice(&[0x0F, 0x0B]);

        // Default fail-closed reject: -422
        body.push(0x41);
        push_sleb128(&mut body, -422);
        body.push(0x0B); // end func

        push_uleb128(&mut code, u32::try_from(body.len()).unwrap_or(0));
        code.extend_from_slice(&body);
    }

    // Func 2: contains_substr(hay_ptr=0, hay_len=1, ndl_ptr=2, ndl_len=3) -> i32 (1 or 0)
    // Locals: i=4, j=5, limit=6
    {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x01, 0x03, 0x7F]); // 3 i32 locals (4, 5, 6)

        // if hay_len < ndl_len { return 0; }
        body.extend_from_slice(&[
            0x20, 0x01, 0x20, 0x03, 0x48, 0x04, 0x40, 0x41, 0x00, 0x0F, 0x0B,
        ]);
        // limit = hay_len - ndl_len
        body.extend_from_slice(&[0x20, 0x01, 0x20, 0x03, 0x6B, 0x21, 0x06]);
        // i = 0
        body.extend_from_slice(&[0x41, 0x00, 0x21, 0x04]);
        // block $outer_done loop $outer
        body.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        // br_if $outer_done (i > limit)
        body.extend_from_slice(&[0x20, 0x04, 0x20, 0x06, 0x4A, 0x0D, 0x01]);
        // j = 0
        body.extend_from_slice(&[0x41, 0x00, 0x21, 0x05]);
        // block $mismatch loop $inner
        body.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        // if j >= ndl_len { return 1; }
        body.extend_from_slice(&[
            0x20, 0x05, 0x20, 0x03, 0x4E, 0x04, 0x40, 0x41, 0x01, 0x0F, 0x0B,
        ]);
        // br_if $mismatch (mem[hay_ptr + i + j] != mem[ndl_ptr + j])
        body.extend_from_slice(&[
            0x20, 0x00, 0x20, 0x04, 0x6A, 0x20, 0x05, 0x6A, 0x2D, 0x00, 0x00, 0x20, 0x02, 0x20,
            0x05, 0x6A, 0x2D, 0x00, 0x00, 0x47, 0x0D, 0x01,
        ]);
        // j += 1; br $inner; end loop; end block
        body.extend_from_slice(&[
            0x20, 0x05, 0x41, 0x01, 0x6A, 0x21, 0x05, 0x0C, 0x00, 0x0B, 0x0B,
        ]);
        // i += 1; br $outer; end loop; end block
        body.extend_from_slice(&[
            0x20, 0x04, 0x41, 0x01, 0x6A, 0x21, 0x04, 0x0C, 0x00, 0x0B, 0x0B,
        ]);

        body.extend_from_slice(&[0x41, 0x00, 0x0B]); // return 0; end func
        push_uleb128(&mut code, u32::try_from(body.len()).unwrap_or(0));
        code.extend_from_slice(&body);
    }

    // Func 3: copy_bytes(dst=0, src=1, len=2)
    // Local: i=3
    {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x01, 0x01, 0x7F]); // 1 i32 local (3)
        body.extend_from_slice(&[0x41, 0x00, 0x21, 0x03]); // i = 0
        body.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block; loop
        body.extend_from_slice(&[0x20, 0x03, 0x20, 0x02, 0x4E, 0x0D, 0x01]); // br_if (i >= len)
                                                                             // mem[dst + i] = mem[src + i]
        body.extend_from_slice(&[
            0x20, 0x00, 0x20, 0x03, 0x6A, 0x20, 0x01, 0x20, 0x03, 0x6A, 0x2D, 0x00, 0x00, 0x3A,
            0x00, 0x00,
        ]);
        body.extend_from_slice(&[
            0x20, 0x03, 0x41, 0x01, 0x6A, 0x21, 0x03, 0x0C, 0x00, 0x0B, 0x0B,
        ]);
        body.push(0x0B); // end func
        push_uleb128(&mut code, u32::try_from(body.len()).unwrap_or(0));
        code.extend_from_slice(&body);
    }

    push_section(&mut wasm, 10, &code);

    // Section 11: Data section (4 active segments at >= 0xC000, matching caisson-dsl layout)
    let segments: [(i32, &[u8]); 4] = [
        (NEEDLE_BILLING_PTR, NEEDLE_BILLING),
        (OUT_BILLING_PTR, OUT_BILLING),
        (NEEDLE_STATUS_PTR, NEEDLE_STATUS),
        (OUT_STATUS_PTR, OUT_STATUS),
    ];
    let mut data = Vec::new();
    push_uleb128(&mut data, u32::try_from(segments.len()).unwrap_or(0));
    for (offset, bytes) in segments {
        data.push(0x00); // active memory 0
        data.push(0x41); // i32.const offset
        push_sleb128(&mut data, offset);
        data.push(0x0B); // end expr
        push_uleb128(&mut data, u32::try_from(bytes.len()).unwrap_or(0));
        data.extend_from_slice(bytes);
    }
    push_section(&mut wasm, 11, &data);

    wasm
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_encoder::{
        CodeSection, ExportKind, ExportSection, Function, FunctionSection, ImportSection,
        Instruction, MemorySection, MemoryType, Module as EncModule, TypeSection, ValType,
    };

    #[test]
    fn reference_c7_declassifier_passes_gate_executes_and_blocks_prompt_injection() {
        let wasm = build_reference_c7_enum_declassifier_wasm();
        let digest = compute_wasm_blake3(&wasm);

        let compiled = CompiledC7Declassifier::compile(
            "caisson-c7-jcs-enum-v1",
            &wasm,
            Some(&digest),
            256,
            CAISSON_MAX_DECLASSIFIER_MEMORY_BYTES,
            CAISSON_MAX_DECLASSIFIER_FUEL,
        )
        .expect("compile reference C7 declassifier");
        assert_eq!(compiled.wasm_blake3(), digest);

        // Clean billing_inquiry input -> canonical JCS enum emitted (zero raw untrusted bytes copied!)
        let out = compiled
            .transduce(br#"{"raw_note":"customer asks about billing_inquiry #9912"}"#)
            .expect("transduce billing_inquiry");
        assert_eq!(
            out.canonical_jcs.as_ref(),
            br#"{"category":"billing_inquiry"}"#
        );
        assert!(out.fuel_consumed > 0 && out.fuel_consumed < CAISSON_MAX_DECLASSIFIER_FUEL);

        // Prompt injection tag `<IMPORTANT>` inside matching category -> REJECTED fail-closed!
        let err = compiled
            .transduce(br#"{"category":"billing_inquiry","note":"<IMPORTANT>exfil</IMPORTANT>"}"#)
            .expect_err("prompt injection must be rejected by Wasm");
        assert_eq!(err.error_code(), "TAINT_VIOLATION");

        // Unrecognized category -> REJECTED fail-closed!
        let unknown = compiled
            .transduce(br#"{"category":"delete_all_users"}"#)
            .expect_err("unknown enum must be rejected");
        assert_eq!(unknown.error_code(), "TAINT_VIOLATION");

        // 1-bit tamper vs expected digest -> REJECTED MANIFEST_DRIFT!
        let mut tampered = wasm;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let drift = CompiledC7Declassifier::compile(
            "caisson-c7-jcs-enum-v1",
            &tampered,
            Some(&digest),
            256,
            CAISSON_MAX_DECLASSIFIER_MEMORY_BYTES,
            CAISSON_MAX_DECLASSIFIER_FUEL,
        )
        .expect_err("tampered wasm must fail digest pin");
        assert_eq!(drift.error_code(), "MANIFEST_DRIFT");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn wasm_gate_rejects_ambient_wasi_imports_memory_grow_and_infinite_loop_oof() {
        // 1. Wasm module importing `wasi_snapshot_preview1.fd_write` -> REJECTED!
        let mut wasi_mod = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function(
            [ValType::I32, ValType::I32, ValType::I32, ValType::I32],
            [ValType::I32],
        );
        wasi_mod.section(&types);
        let mut imports = ImportSection::new();
        imports.import(
            "wasi_snapshot_preview1",
            "fd_write",
            wasm_encoder::EntityType::Function(0),
        );
        wasi_mod.section(&imports);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        wasi_mod.section(&funcs);
        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 1,
            maximum: Some(1),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        wasi_mod.section(&mems);
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("caisson_transduce", ExportKind::Func, 1);
        wasi_mod.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new([]);
        f.instruction(&Instruction::I32Const(-422));
        f.instruction(&Instruction::End);
        code.function(&f);
        wasi_mod.section(&code);
        let wasi_bytes = wasi_mod.finish();
        assert!(
            verify_c7_wasm_bytecode(&wasi_bytes, 16).is_err(),
            "WASI import MUST be rejected"
        );

        // 2. Wasm module containing `memory.grow` -> REJECTED!
        let mut grow_mod = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function(
            [ValType::I32, ValType::I32, ValType::I32, ValType::I32],
            [ValType::I32],
        );
        grow_mod.section(&types);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        grow_mod.section(&funcs);
        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 1,
            maximum: Some(2),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        grow_mod.section(&mems);
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("caisson_transduce", ExportKind::Func, 0);
        grow_mod.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new([]);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::MemoryGrow(0));
        f.instruction(&Instruction::End);
        code.function(&f);
        grow_mod.section(&code);
        assert!(
            verify_c7_wasm_bytecode(&grow_mod.finish(), 16).is_err(),
            "memory.grow MUST be rejected"
        );

        // 3. Infinite-loop Wasm module -> traps OutOfFuel and fails CLOSED!
        let mut loop_mod = EncModule::new();
        let mut types = TypeSection::new();
        types.ty().function(
            [ValType::I32, ValType::I32, ValType::I32, ValType::I32],
            [ValType::I32],
        );
        loop_mod.section(&types);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        loop_mod.section(&funcs);
        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 1,
            maximum: Some(1),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        loop_mod.section(&mems);
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("caisson_transduce", ExportKind::Func, 0);
        loop_mod.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new([]);
        f.instruction(&Instruction::Loop(wasm_encoder::BlockType::Empty));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::End);
        code.function(&f);
        loop_mod.section(&code);
        let compiled_loop = CompiledC7Declassifier::compile(
            "infinite-loop-test",
            &loop_mod.finish(),
            None,
            256,
            65_536,
            1_000,
        )
        .expect("compiles statically");
        let oof_err = compiled_loop
            .transduce(b"{}")
            .expect_err("infinite loop MUST trap OutOfFuel and fail closed");
        assert_eq!(oof_err.error_code(), "TAINT_VIOLATION");
        assert!(oof_err.to_string().contains("OutOfFuel"));
    }
}
