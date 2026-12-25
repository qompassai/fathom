//! Managed-code provider (SPEC §9.3): .NET metadata inventory
//! via the manual ECMA-335 reader in `metadata`. A PE without a
//! CLI header is reported as native — a finding, not an error.

#![forbid(unsafe_code)]

pub mod metadata;
pub mod native_aot;
pub mod packed_il2cpp;
pub mod schema;

use serde::Serialize;
use serde_json::{Value, json};
use std::io::BufWriter;
use std::path::Path;
use std::sync::Arc;

use fathom_core::config::Config;
use fathom_core::error::FathomError;
use fathom_core::evidence::{
    Confidence, Evidence, Finding, sha256_hex, subject_for_file, subject_for_file_with_bound,
};
use fathom_core::paths;
use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, require_str, target_schema};

/// Register the managed provider's tool, implemented.
pub fn register(registry: &mut Registry) {
    registry.register(
        descriptor(
            "inspect_managed_assembly",
            ToolClass::Read,
            "managed",
            ".NET metadata inventory: identity, types, methods, P/Invoke, signature digests",
            target_schema(),
        ),
        Arc::new(inspect_managed_assembly),
    );
    registry.register(
        descriptor(
            "decode_packed_il2cpp_metadata",
            ToolClass::Observe,
            "managed",
            "Packed IL2CPP metadata decode (miHoYo packing class): locates the format's descriptor struct in the GameAssembly PE by signature and self-validation - no build-specific offsets are embedded - derives every table's location and size from the descriptor, undoes the per-record-class transforms (seeded-XOR string keystream, per-index image and assembly keystreams, plain method records), and writes decoded.json (image, assembly, and method tables with token-to-name resolution) plus manifest.json (input hashes, the recovered descriptor directory, counts, validation outcomes) under output_dir. Every structural identity the format guarantees is checked before any output is written; a file that violates one - a corrupted descriptor or blob included - is refused by name with no partial output. The 44-byte assembly source's per-field constants are not enumerated in the recovered specification, so its records are emitted at the post-keystream stage and the gap is named in the evidence.",
            packed_metadata_schema(),
        ),
        Arc::new(decode_packed_il2cpp_metadata),
    );
    registry.register(
        descriptor(
            "decode_packed_il2cpp_parameters",
            ToolClass::Observe,
            "managed",
            "Packed IL2CPP method-parameter decode (R2B §5.2/§8.2, the census §6.2 leg): runs the full decode_packed_il2cpp_metadata validation, then decodes the descriptor's parameter table (descriptor +0x98 ADD-deobfuscated offset, 12-byte records) with the reader's per-record keystream and three lane transforms - lane +0 to the parameter name via the M5 string decoder, lane +4 to the type-spec index, lane +8 to the ECMA Param token. The method table's (start, count) intervals must tile the population exactly and every lane +8 must carry the Param token top byte, or the decode is refused by name with no partial output. Writes parameters.json (every record: method join, ordinal, name and its class, type-spec index, Param token) plus parameters-manifest.json (input hashes, descriptor, population summary) under output_dir.",
            packed_metadata_schema(),
        ),
        Arc::new(decode_packed_il2cpp_parameters),
    );
}

fn inspect_managed_assembly(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file(&path)?;
    let bytes = std::fs::read(&path).map_err(|e| {
        FathomError::new(
            fathom_core::error::ErrorCode::TargetUnavailable,
            format!("cannot read target: {e}"),
        )
    })?;
    let mut evidence = Evidence::new("inspect_managed_assembly", "managed");
    evidence.subject = Some(subject);
    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    let Some(inventory) = metadata::parse_pe(&bytes)? else {
        evidence.add_finding(Finding::new(
            "managed",
            Confidence::Observed,
            json!({"format": "PE", "managed": false}),
        ));
        // S8: a PE with no CLI header may still be .NET —
        // NativeAOT images are native PEs with the runtime
        // baked in. Screen for its marker families before
        // calling the binary plain native.
        let screen = native_aot::analyze_pe(&bytes);
        evidence.add_finding(Finding::new(
            "native_aot_screen",
            Confidence::Observed,
            json!({
                "classified_native_aot": screen.classified,
                "component_strings": screen.component_strings,
                "runtime_exports": screen.runtime_exports,
                "sections": serde_json::to_value(&screen.sections).unwrap_or(Value::Null),
            }),
        ));
        if screen.classified {
            evidence.add_finding(
                Finding::new(
                    "native_aot",
                    Confidence::Derived,
                    json!({
                        "format": "NativeAOT",
                        "type_name_census": screen.type_name_census,
                    }),
                )
                .with_limitation(
                    "classification is a marker screen (component strings + runtime \
                     exports), not a metadata parse; the type-name census is \
                     string facts, not type facts",
                ),
            );
            evidence.add_unknown(
                "native_format_metadata",
                "the NativeFormat metadata graph (type and method tables) is \
                 NOT-IMPLEMENTED in this stage; the inventory is the screen, \
                 the sections, the exports, and the string census",
            );
        } else {
            evidence.add_unknown(
                "managed_metadata",
                "this PE has no CLI header; it is a native binary, not a .NET assembly",
            );
        }
        return Ok(evidence.to_value());
    };
    evidence.add_finding(Finding::new(
        "assembly",
        Confidence::Observed,
        json!({
            "assembly": inventory.assembly,
            "assembly_refs": inventory.assembly_refs,
            "module": inventory.module_name,
            "runtime_version": inventory.runtime_version,
            "table_rows": inventory.table_rows,
            "type_refs": inventory.type_refs,
        }),
    ));
    evidence.add_finding(Finding::new(
        "types",
        Confidence::Observed,
        json!({
            "count": inventory.types.len(),
            "types": serde_json::to_value(&inventory.types).unwrap_or(Value::Null),
        }),
    ));
    evidence.add_finding(Finding::new(
        "methods",
        Confidence::Observed,
        json!({
            "count": inventory.methods.len(),
            "methods": serde_json::to_value(&inventory.methods).unwrap_or(Value::Null),
        }),
    ));
    if !inventory.pinvokes.is_empty() {
        evidence.add_finding(Finding::new(
            "pinvoke",
            Confidence::Observed,
            json!({
                "count": inventory.pinvokes.len(),
                "imports": serde_json::to_value(&inventory.pinvokes).unwrap_or(Value::Null),
            }),
        ));
    }
    if !inventory.user_strings.is_empty() {
        // #US heap literals (what `ldstr` loads): the managed
        // string table, previously not surfaced at all.
        evidence.add_finding(Finding::new(
            "user_strings",
            Confidence::Observed,
            json!({
                "count": inventory.user_strings.len(),
                "strings": inventory.user_strings,
                "truncated": inventory.user_strings_truncated,
            }),
        ));
    }
    evidence.add_unknown(
        "cil_bodies",
        "CIL method bodies are not decoded in this stage; method facts are metadata-level (name, RVA, signature digest)",
    );
    Ok(evidence.to_value())
}

/// Serializable view of a packed decode for
/// `decoded.json`: the reference output's shape plus the
/// assembly table and the pair summary.
#[derive(Serialize)]
struct PackedOutput<'a> {
    images: &'a [packed_il2cpp::ImageRecord],
    assemblies: &'a [packed_il2cpp::AssemblyRecord],
    methods: &'a [packed_il2cpp::MethodRecord],
    pairs: &'a packed_il2cpp::PairSummary,
}

fn packed_metadata_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "description": "GameAssembly PE carrying the format's descriptor struct."
            },
            "global_metadata": {
                "type": "string",
                "description": "The MHY-headed global metadata blob (global-metadata.dat)."
            },
            "startup_metadata": {
                "type": "string",
                "description": "The startup metadata file (startup-metadata.dat)."
            },
            "output_dir": {
                "type": "string",
                "description": "Directory under a configured target root that receives decoded.json and manifest.json."
            }
        },
        "required": ["target", "global_metadata", "startup_metadata", "output_dir"],
        "additionalProperties": false
    })
}

/// Serializable view of a parameter decode for
/// `parameters.json`.
#[derive(Serialize)]
struct PackedParamOutput<'a> {
    parameters: &'a [packed_il2cpp::ParamRecord],
    summary: &'a packed_il2cpp::ParamSummary,
}

fn decode_packed_il2cpp_parameters(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let global_path =
        paths::validate_target(config, Path::new(require_str(args, "global_metadata")?))?;
    let startup_path =
        paths::validate_target(config, Path::new(require_str(args, "startup_metadata")?))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let read = |path: &Path| -> Result<Vec<u8>, FathomError> {
        std::fs::read(path).map_err(|e| {
            FathomError::new(
                fathom_core::error::ErrorCode::TargetUnavailable,
                format!("packed IL2CPP input {} cannot be read: {e}", path.display()),
            )
            .with_target(path.display().to_string())
        })
    };
    let dll = read(&target)?;
    let global = read(&global_path)?;
    let startup = read(&startup_path)?;
    // The full packed decode validates the descriptor
    // and every table identity first; the parameter
    // decode then enforces its own tiling and token
    // identities. Any failure is returned before any
    // output exists.
    let decoded = packed_il2cpp::decode(&dll, &global, &startup)?;
    let params = packed_il2cpp::decode_parameters(&global, &decoded.descriptor, &decoded.methods)?;
    std::fs::create_dir_all(&out_dir).map_err(|e| {
        FathomError::new(
            fathom_core::error::ErrorCode::ArtifactOperationFailed,
            format!(
                "output directory {} cannot be created: {e}",
                out_dir.display()
            ),
        )
    })?;
    let params_path = out_dir.join("parameters.json");
    let file = std::fs::File::create(&params_path).map_err(|e| {
        FathomError::new(
            fathom_core::error::ErrorCode::ArtifactOperationFailed,
            format!("parameters.json cannot be created: {e}"),
        )
    })?;
    serde_json::to_writer(
        BufWriter::new(file),
        &PackedParamOutput {
            parameters: &params.parameters,
            summary: &params.summary,
        },
    )
    .map_err(|e| {
        FathomError::new(
            fathom_core::error::ErrorCode::ArtifactOperationFailed,
            format!("parameters.json cannot be written: {e}"),
        )
    })?;
    let params_subject =
        subject_for_file_with_bound(&params_path, packed_il2cpp::INPUT_BYTES_MAX as u64)?;
    let manifest = json!({
        "tool": "decode_packed_il2cpp_parameters",
        "inputs": {
            "game_assembly": {
                "path": target.display().to_string(),
                "sha256": sha256_hex(&dll),
                "bytes": dll.len()
            },
            "global_metadata": {
                "path": global_path.display().to_string(),
                "sha256": sha256_hex(&global),
                "bytes": global.len()
            },
            "startup_metadata": {
                "path": startup_path.display().to_string(),
                "sha256": sha256_hex(&startup),
                "bytes": startup.len()
            }
        },
        "descriptor": serde_json::to_value(&decoded.descriptor).unwrap_or(Value::Null),
        "summary": serde_json::to_value(&params.summary).unwrap_or(Value::Null),
        "outputs": {
            "parameters_json": params_path.display().to_string(),
            "parameters_json_sha256": params_subject.sha256
        }
    });
    let manifest_path = out_dir.join("parameters-manifest.json");
    let manifest_text = serde_json::to_string_pretty(&manifest).map_err(|e| {
        FathomError::new(
            fathom_core::error::ErrorCode::ArtifactOperationFailed,
            format!("parameters-manifest.json cannot be encoded: {e}"),
        )
    })?;
    std::fs::write(&manifest_path, manifest_text).map_err(|e| {
        FathomError::new(
            fathom_core::error::ErrorCode::ArtifactOperationFailed,
            format!("parameters-manifest.json cannot be written: {e}"),
        )
    })?;
    let mut evidence = Evidence::new("decode_packed_il2cpp_parameters", "managed");
    evidence.subject = Some(subject_for_file_with_bound(
        &target,
        packed_il2cpp::INPUT_BYTES_MAX as u64,
    )?);
    evidence.add_finding(Finding::new(
        "parameter_summary",
        Confidence::Derived,
        serde_json::to_value(&params.summary).unwrap_or(Value::Null),
    ));
    evidence.add_finding(Finding::new(
        "outputs",
        Confidence::Observed,
        json!({
            "parameters_json": params_path.display().to_string(),
            "parameters_json_sha256": params_subject.sha256,
            "parameters_manifest_json": manifest_path.display().to_string()
        }),
    ));
    evidence.add_unknown(
        "type_spec_resolution",
        "Lane +4 is emitted as the type-spec index with its range validated against the runtime type-spec space (R1: [0, 1,011,968) on the proven instance, -1 the no-type sentinel); resolving the index to the runtime type-spec entry happens in the reader against the descriptor +0x40 table at runtime and is not materialised in this static artefact.",
    );
    evidence.coverage.examined = 3;
    evidence.coverage.total = 3;
    Ok(evidence.to_value())
}

fn decode_packed_il2cpp_metadata(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let global_path =
        paths::validate_target(config, Path::new(require_str(args, "global_metadata")?))?;
    let startup_path =
        paths::validate_target(config, Path::new(require_str(args, "startup_metadata")?))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let read = |path: &Path| -> Result<Vec<u8>, FathomError> {
        std::fs::read(path).map_err(|e| {
            FathomError::new(
                fathom_core::error::ErrorCode::TargetUnavailable,
                format!("packed IL2CPP input {} cannot be read: {e}", path.display()),
            )
            .with_target(path.display().to_string())
        })
    };
    let dll = read(&target)?;
    let global = read(&global_path)?;
    let startup = read(&startup_path)?;
    // Decode and validate everything before any output
    // exists: a file that violates a format identity is
    // refused by name with no partial output.
    let decoded = packed_il2cpp::decode(&dll, &global, &startup)?;
    std::fs::create_dir_all(&out_dir).map_err(|e| {
        FathomError::new(
            fathom_core::error::ErrorCode::ArtifactOperationFailed,
            format!(
                "output directory {} cannot be created: {e}",
                out_dir.display()
            ),
        )
    })?;
    let decoded_path = out_dir.join("decoded.json");
    let file = std::fs::File::create(&decoded_path).map_err(|e| {
        FathomError::new(
            fathom_core::error::ErrorCode::ArtifactOperationFailed,
            format!("decoded.json cannot be created: {e}"),
        )
    })?;
    serde_json::to_writer(
        BufWriter::new(file),
        &PackedOutput {
            images: &decoded.images,
            assemblies: &decoded.assemblies,
            methods: &decoded.methods,
            pairs: &decoded.pairs,
        },
    )
    .map_err(|e| {
        FathomError::new(
            fathom_core::error::ErrorCode::ArtifactOperationFailed,
            format!("decoded.json cannot be written: {e}"),
        )
    })?;
    let decoded_subject =
        subject_for_file_with_bound(&decoded_path, packed_il2cpp::INPUT_BYTES_MAX as u64)?;
    let manifest = json!({
        "tool": "decode_packed_il2cpp_metadata",
        "inputs": {
            "game_assembly": {
                "path": target.display().to_string(),
                "sha256": sha256_hex(&dll),
                "bytes": dll.len()
            },
            "global_metadata": {
                "path": global_path.display().to_string(),
                "sha256": sha256_hex(&global),
                "bytes": global.len()
            },
            "startup_metadata": {
                "path": startup_path.display().to_string(),
                "sha256": sha256_hex(&startup),
                "bytes": startup.len()
            }
        },
        "descriptor": serde_json::to_value(&decoded.descriptor).unwrap_or(Value::Null),
        "counts": {
            "images": decoded.images.len(),
            "assemblies": decoded.assemblies.len(),
            "methods": decoded.methods.len(),
            "pairs": decoded.pairs.count
        },
        "validation": {
            "image_assembly_identity": format!("{}/{}", decoded.images.len(), decoded.images.len()),
            "assembly_image_index_self": decoded.facts.assembly_image_index_self,
            "type_table_elements": decoded.facts.type_table_elements,
            "type_partition_end": decoded.facts.type_partition_end,
            "pairs_first_dword_in_range": decoded.pairs.first_dword_in_range
        },
        "outputs": {
            "decoded_json": decoded_path.display().to_string(),
            "decoded_json_sha256": decoded_subject.sha256
        }
    });
    let manifest_path = out_dir.join("manifest.json");
    let manifest_text = serde_json::to_string_pretty(&manifest).map_err(|e| {
        FathomError::new(
            fathom_core::error::ErrorCode::ArtifactOperationFailed,
            format!("manifest.json cannot be encoded: {e}"),
        )
    })?;
    std::fs::write(&manifest_path, manifest_text).map_err(|e| {
        FathomError::new(
            fathom_core::error::ErrorCode::ArtifactOperationFailed,
            format!("manifest.json cannot be written: {e}"),
        )
    })?;
    let mut evidence = Evidence::new("decode_packed_il2cpp_metadata", "managed");
    evidence.subject = Some(subject_for_file_with_bound(
        &target,
        packed_il2cpp::INPUT_BYTES_MAX as u64,
    )?);
    evidence.add_finding(Finding::new(
        "descriptor",
        Confidence::Observed,
        serde_json::to_value(&decoded.descriptor).unwrap_or(Value::Null),
    ));
    evidence.add_finding(Finding::new(
        "decode_counts",
        Confidence::Derived,
        json!({
            "images": decoded.images.len(),
            "assemblies": decoded.assemblies.len(),
            "methods": decoded.methods.len(),
            "pairs": decoded.pairs.count,
            "pairs_first_dword_in_range": decoded.pairs.first_dword_in_range,
            "assembly_image_index_self": decoded.facts.assembly_image_index_self,
            "type_table_elements": decoded.facts.type_table_elements,
            "type_partition_end": decoded.facts.type_partition_end
        }),
    ));
    evidence.add_finding(Finding::new(
        "outputs",
        Confidence::Observed,
        json!({
            "decoded_json": decoded_path.display().to_string(),
            "decoded_json_sha256": decoded_subject.sha256,
            "manifest_json": manifest_path.display().to_string()
        }),
    ));
    evidence.add_unknown(
        "assembly_b_field_semantics",
        "The 44-byte assembly source's per-field constants are not enumerated in the recovered specification; its records are emitted at the post-keystream stage (b_stage1_dwords), not as semantic fields.",
    );
    evidence.coverage.examined = 3;
    evidence.coverage.total = 3;
    Ok(evidence.to_value())
}
