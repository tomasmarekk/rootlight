//! Offline MCP compatibility evidence generation and verification.
//!
//! The checked-in current snapshot is reproducible from the public contract
//! crate. Published release snapshots are append-only and become required
//! automatically as reviewed release-history rows are added.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use rootlight_crypto::Sha256;
use rootlight_mcp_contract::accounting::tool_list_payload;
use rootlight_mcp_contract::batch::BATCH_TOOL_REGISTRY;
use rootlight_mcp_contract::catalog::{ExposureProfile, McpTool};
use rootlight_mcp_contract::vertical::VerticalTool;
use rootlight_mcp_contract::{ErrorCode, MCP_SPECIFICATION_DATE};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const HISTORY_FILE: &str = "release-history-v1.json";
const MANIFEST_FILE: &str = "immutable-manifest-v1.json";
const HISTORY_SCHEMA: &str = "rootlight.mcp-release-history/1";
const MANIFEST_SCHEMA: &str = "rootlight.mcp-compatibility-manifest/1";
const CURRENT_SCHEMA: &str = "rootlight.mcp-compatibility-current/1";
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FILES: usize = 256;
const CURRENT_FILES: [&str; 6] = [
    "current/catalog.json",
    "current/profiles.json",
    "current/batch.json",
    "current/success-examples.json",
    "current/error-examples.json",
    "current/policy.json",
];

/// Command-line options for the compatibility gate.
pub(crate) struct Options {
    fixture_root: Option<PathBuf>,
    refresh_current: bool,
}

impl Options {
    /// Parses an optional fixture root and explicit snapshot refresh mode.
    pub(crate) fn parse(
        args: &mut impl Iterator<Item = String>,
    ) -> Result<Self, CompatibilityError> {
        let mut fixture_root = None;
        let mut refresh_current = false;
        while let Some(argument) = args.next() {
            match argument.as_str() {
                "--fixture-root" if fixture_root.is_none() => {
                    fixture_root = Some(PathBuf::from(
                        args.next()
                            .ok_or(CompatibilityError::MissingArgument("--fixture-root"))?,
                    ));
                }
                "--refresh-current" if !refresh_current => refresh_current = true,
                _ => return Err(CompatibilityError::UnexpectedArgument(argument)),
            }
        }
        Ok(Self {
            fixture_root,
            refresh_current,
        })
    }
}

/// Refreshes explicitly requested current evidence, then verifies all evidence.
pub(crate) fn check(options: &Options) -> Result<(), CompatibilityError> {
    let root = options
        .fixture_root
        .clone()
        .unwrap_or_else(default_fixture_root);
    if options.refresh_current {
        refresh_current(&root)?;
    }
    let summary = verify(&root)?;
    println!(
        "MCP compatibility evidence verified: {} files, {} tools, {} required prior minor snapshot(s), owner review {}",
        summary.file_count, summary.tool_count, summary.required_prior_minors, summary.owner_review
    );
    Ok(())
}

fn default_fixture_root() -> PathBuf {
    let relative = Path::new("tests/fixtures/mcp/compatibility");
    let mut candidate = std::env::current_dir().unwrap_or_default();
    for _ in 0..8 {
        let fixture = candidate.join(relative);
        if fixture.is_dir() {
            return fixture;
        }
        if !candidate.pop() {
            break;
        }
    }
    relative.to_path_buf()
}

fn refresh_current(root: &Path) -> Result<(), CompatibilityError> {
    let history_path = root.join(HISTORY_FILE);
    let history_bytes = read_bounded(&history_path)?;
    let history: ReleaseHistory = parse_json(&history_path, &history_bytes)?;
    validate_history(&history)?;
    validate_release_refs(root, &history)?;

    let current = root.join("current");
    fs::create_dir_all(&current).map_err(|source| CompatibilityError::Io {
        path: current.clone(),
        source,
    })?;
    for (relative, value) in expected_current(root)? {
        write_json(&root.join(relative), &value)?;
    }

    let manifest_path = root.join(MANIFEST_FILE);
    if manifest_path.exists() {
        fs::remove_file(&manifest_path).map_err(|source| CompatibilityError::Io {
            path: manifest_path.clone(),
            source,
        })?;
    }
    let files = collect_files(root)?;
    let entries = files
        .into_iter()
        .map(|relative| {
            let bytes = read_bounded(&root.join(&relative))?;
            Ok(ManifestEntry {
                path: path_text(&relative)?,
                bytes: u64::try_from(bytes.len()).map_err(|_| {
                    CompatibilityError::FixtureContract("fixture length does not fit u64".into())
                })?,
                sha256: sha256(&bytes),
            })
        })
        .collect::<Result<Vec<_>, CompatibilityError>>()?;
    let manifest = ImmutableManifest {
        schema: MANIFEST_SCHEMA.to_owned(),
        algorithm: "sha256".to_owned(),
        release_history_sha256: sha256(&history_bytes),
        files: entries,
    };
    write_json(&manifest_path, &manifest)?;
    Ok(())
}

fn verify(root: &Path) -> Result<VerificationSummary, CompatibilityError> {
    let history_path = root.join(HISTORY_FILE);
    let history_bytes = read_bounded(&history_path)?;
    let history: ReleaseHistory = parse_json(&history_path, &history_bytes)?;
    validate_history(&history)?;
    validate_release_refs(root, &history)?;

    let manifest_path = root.join(MANIFEST_FILE);
    let manifest_bytes = read_bounded(&manifest_path)?;
    let manifest: ImmutableManifest = parse_json(&manifest_path, &manifest_bytes)?;
    validate_manifest(&manifest, &history_bytes)?;

    let actual_files = collect_files(root)?;
    let actual_paths = actual_files
        .iter()
        .map(|path| path_text(path))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let expected_paths = manifest
        .files
        .iter()
        .map(|entry| entry.path.clone())
        .collect::<BTreeSet<_>>();
    if actual_paths != expected_paths {
        return Err(CompatibilityError::FileSet {
            missing: expected_paths.difference(&actual_paths).cloned().collect(),
            unexpected: actual_paths.difference(&expected_paths).cloned().collect(),
        });
    }
    for entry in &manifest.files {
        validate_relative_path(&entry.path)?;
        let bytes = read_bounded(&root.join(&entry.path))?;
        let observed_bytes = u64::try_from(bytes.len()).map_err(|_| {
            CompatibilityError::FixtureContract("fixture length does not fit u64".into())
        })?;
        let observed_sha256 = sha256(&bytes);
        if observed_bytes != entry.bytes || observed_sha256 != entry.sha256 {
            return Err(CompatibilityError::Digest {
                path: entry.path.clone(),
                expected_bytes: entry.bytes,
                observed_bytes,
                expected_sha256: entry.sha256.clone(),
                observed_sha256,
            });
        }
    }

    let expected_current = expected_current(root)?;
    for (relative, expected) in expected_current {
        let path = root.join(relative);
        let bytes = read_bounded(&path)?;
        let observed: Value = parse_json(&path, &bytes)?;
        if observed != expected {
            return Err(CompatibilityError::CurrentDrift {
                path: relative.to_owned(),
            });
        }
    }
    validate_release_snapshots(root, &history, &expected_paths)?;

    Ok(VerificationSummary {
        file_count: manifest.files.len(),
        tool_count: McpTool::ALL.len(),
        required_prior_minors: required_prior_minors(history.releases.len()),
        owner_review: history.owner_review.status_name(),
    })
}

fn expected_current(root: &Path) -> Result<Vec<(&'static str, Value)>, CompatibilityError> {
    Ok(vec![
        (
            CURRENT_FILES[0],
            json!({
                "schema": CURRENT_SCHEMA,
                "mcp_specification_date": MCP_SPECIFICATION_DATE,
                "catalog": tool_list_payload(ExposureProfile::Developer),
            }),
        ),
        (CURRENT_FILES[1], profile_snapshot()),
        (CURRENT_FILES[2], batch_snapshot()),
        (CURRENT_FILES[3], success_examples(root)?),
        (CURRENT_FILES[4], error_examples()?),
        (CURRENT_FILES[5], policy_snapshot()),
    ])
}

fn profile_snapshot() -> Value {
    let profiles = ExposureProfile::ALL
        .into_iter()
        .map(|profile| {
            json!({
                "name": profile.name(),
                "tools": profile.tools().iter().map(|tool| tool.name()).collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();
    json!({
        "schema": CURRENT_SCHEMA,
        "profiles": profiles,
    })
}

fn batch_snapshot() -> Value {
    let tools = BATCH_TOOL_REGISTRY
        .iter()
        .map(|entry| {
            json!({
                "tool": entry.tool.name(),
                "contract_version": entry.contract_version,
                "required_profile": entry.required_profile.name(),
                "read_only": entry.read_only,
                "eligible": entry.eligible,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "schema": CURRENT_SCHEMA,
        "tools": tools,
    })
}

fn success_examples(root: &Path) -> Result<Value, CompatibilityError> {
    let source_root = root
        .parent()
        .ok_or_else(|| CompatibilityError::FixtureContract("fixture root has no parent".into()))?;
    let v1_path = source_root.join("1.0/tool-contracts.json");
    let v2_path = source_root.join("2.0/repo-list-contract.json");
    let v1: Value = parse_json(&v1_path, &read_bounded(&v1_path)?)?;
    let v2: Value = parse_json(&v2_path, &read_bounded(&v2_path)?)?;
    let mut tools = v1
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| {
            CompatibilityError::FixtureContract(
                "1.0 tool-contracts.json must contain a tools array".into(),
            )
        })?;
    validate_retained_output_projections(&tools)?;
    let repo_list = tools
        .iter()
        .position(|entry| entry.get("tool") == Some(&Value::String("repo.list".into())))
        .ok_or_else(|| {
            CompatibilityError::FixtureContract(
                "1.0 tool-contracts.json is missing repo.list".into(),
            )
        })?;
    tools[repo_list] = v2;
    upgrade_additive_success_example(&mut tools, "repo.index", "1.3", |data| {
        data.insert("semantic_operation_id".to_owned(), Value::Null);
        Ok(())
    })?;
    upgrade_additive_success_example(&mut tools, "repo.status", "1.2", |data| {
        data.insert("retained_durable_bytes".to_owned(), json!(0));
        data.insert("logical_snapshot".to_owned(), Value::Null);
        Ok(())
    })?;
    upgrade_additive_success_example(&mut tools, "operation.status", "1.6", |data| {
        data.insert("semantic_operation_id".to_owned(), Value::Null);
        data.insert("index_stage".to_owned(), json!("analysis"));
        data.insert("planning".to_owned(), Value::Null);
        let operation = data
            .get_mut("operation")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| {
                CompatibilityError::FixtureContract(
                    "operation.status success operation must be an object".into(),
                )
            })?;
        operation.insert("deadline_unix_ms".to_owned(), Value::Null);
        let resources = operation
            .get_mut("resources")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| {
                CompatibilityError::FixtureContract(
                    "operation.status success resources must be an object".into(),
                )
            })?;
        resources.insert("bytes_examined".to_owned(), json!(64));
        resources.insert("referenced_bytes".to_owned(), json!(0));
        resources.insert("newly_written_bytes".to_owned(), json!(0));
        resources.insert("reserved_memory_bytes".to_owned(), json!(0));
        resources.insert("owned_memory_bytes".to_owned(), json!(0));
        resources.insert("retained_durable_bytes".to_owned(), json!(0));
        Ok(())
    })?;
    upgrade_additive_success_example(
        &mut tools,
        "code.locate",
        VerticalTool::CodeLocate.contract_version(),
        |data| {
            data.insert("conditional_activity".into(), json!([]));
            Ok(())
        },
    )?;
    upgrade_additive_success_example(
        &mut tools,
        "source.read",
        VerticalTool::SourceRead.contract_version(),
        |data| {
            data.insert("conditional_activity".into(), json!([]));
            let total = data
                .get("chunks")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    CompatibilityError::FixtureContract(
                        "source.read chunks must be an array".into(),
                    )
                })?
                .iter()
                .try_fold(0_u64, |total, chunk| {
                    let bytes = if chunk.get("encoding").and_then(Value::as_str) == Some("utf8") {
                        u64::try_from(
                            chunk
                                .get("content")
                                .and_then(Value::as_str)
                                .ok_or_else(|| {
                                    CompatibilityError::FixtureContract(
                                        "source.read content must be text".into(),
                                    )
                                })?
                                .len(),
                        )
                        .map_err(|_| {
                            CompatibilityError::FixtureContract(
                                "source.read text total is invalid".into(),
                            )
                        })?
                    } else {
                        0
                    };
                    total.checked_add(bytes).ok_or_else(|| {
                        CompatibilityError::FixtureContract(
                            "source.read text total is invalid".into(),
                        )
                    })
                })?;
            data.insert("total_text_bytes".into(), json!(total));
            Ok(())
        },
    )?;
    tools
        .iter_mut()
        .find(|entry| entry["tool"] == "source.read")
        .ok_or_else(|| {
            CompatibilityError::FixtureContract("source.read example is missing".into())
        })?["input"]["encoding"] = json!("utf8_lossless_when_valid");
    upgrade_additive_success_example(
        &mut tools,
        "query.advanced",
        VerticalTool::QueryAdvanced.contract_version(),
        |_| Ok(()),
    )?;
    upgrade_additive_success_example(
        &mut tools,
        "symbol.explain",
        VerticalTool::SymbolExplain.contract_version(),
        |_| Ok(()),
    )?;
    upgrade_additive_success_example(&mut tools, "symbol.relationships", "1.1", |_| Ok(()))?;
    upgrade_additive_success_example(
        &mut tools,
        "change.impact",
        VerticalTool::ChangeImpact.contract_version(),
        |_| Ok(()),
    )?;
    upgrade_additive_success_example(&mut tools, "tests.select", "1.1", |data| {
        data.get_mut("coverage_strategy")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| {
                CompatibilityError::FixtureContract(
                    "tests.select coverage strategy must be an object".into(),
                )
            })?
            .insert("build_target_signals".to_owned(), json!(false));
        Ok(())
    })?;
    upgrade_additive_success_example(&mut tools, "architecture.overview", "1.1", |_| Ok(()))?;
    upgrade_additive_success_example(&mut tools, "architecture.cycles", "1.1", |data| {
        data.insert(
            "projection".to_owned(),
            json!({
                "relations": ["calls"],
                "min_confidence": 0,
                "level": "module",
                "rank_by": "size",
                "omitted_nodes": 0
            }),
        );
        Ok(())
    })?;
    upgrade_additive_success_example(&mut tools, "code.dead", "1.1", |data| {
        data.insert("coverage_caveats".to_owned(), json!([]));
        data.get_mut("entry_points")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| {
                CompatibilityError::FixtureContract(
                    "code.dead entry point summary must be an object".into(),
                )
            })?
            .insert("entry_symbols".to_owned(), json!([]));
        Ok(())
    })?;
    upgrade_additive_success_example(
        &mut tools,
        "history.compare",
        VerticalTool::HistoryCompare.contract_version(),
        |_| Ok(()),
    )?;
    upgrade_additive_success_example(&mut tools, "plan.change", "1.1", |_| Ok(()))?;
    upgrade_additive_success_example(&mut tools, "context.pack", "1.1", |_| Ok(()))?;
    tools.push(source_find_success_example()?);
    tools.push(code_occurrences_success_example()?);
    tools.push(source_editorconfig_success_example()?);
    validate_examples(&tools)?;
    Ok(json!({
        "schema": CURRENT_SCHEMA,
        "tools": tools,
    }))
}

fn source_editorconfig_success_example() -> Result<Value, CompatibilityError> {
    use rootlight_ids::{ContentHash, FileId, GenerationId, RepositoryId};
    use rootlight_ir::{SourceRef, SourceSpan};
    use rootlight_mcp_contract::{
        TrustClassification,
        completeness::ResultCompleteness,
        source_editorconfig::{
            SourceEditorConfigData, SourceEditorConfigEnvelope, SourceEditorConfigInput,
            SourceEditorConfigOutcome, SourceEditorConfigUnknown, SourceEditorConfigVersion,
        },
        vertical::{CacheStatus, RequiredNullable, UsageSummary},
    };

    let source = SourceRef::new(
        RepositoryId::from_bytes([1; 16]),
        GenerationId::from_bytes([2; 20]),
        SourceSpan::new(FileId::from_bytes([3; 20]), 0, 42)
            .expect("whole-file example has valid bounds"),
        ContentHash::from_bytes([4; 32]),
        None,
    );
    let input = SourceEditorConfigInput {
        source: source.clone(),
        budget: None,
    };
    let output = SourceEditorConfigEnvelope {
        schema_version: SourceEditorConfigVersion::V1_0,
        repository: source.repository(),
        generation: source.generation(),
        truncated: false,
        next_cursor: RequiredNullable(None),
        completeness: ResultCompleteness::complete(),
        usage: UsageSummary {
            rows: 0,
            edges: 0,
            source_bytes: 0,
            json_bytes: 0,
            estimated_tokens: 0,
            wall_time_ms: 0,
            cache_status: CacheStatus::NotApplicable,
            trace_id: "source-editorconfig-example".to_owned(),
        },
        data: SourceEditorConfigData {
            source,
            path: "src/Example.vue".to_owned(),
            outcome: SourceEditorConfigOutcome::Unknown {
                reason: SourceEditorConfigUnknown::UnobservedAncestry,
            },
        },
        trust: TrustClassification::UntrustedRepositoryData,
    };
    if !output.is_valid_for(&input) {
        return Err(CompatibilityError::FixtureContract(
            "source.editorconfig example violates whole-file custody".into(),
        ));
    }
    Ok(json!({"tool": "source.editorconfig", "input": input, "output": output}))
}

fn code_occurrences_success_example() -> Result<Value, CompatibilityError> {
    use rootlight_ids::{ContentHash, FactId, FileId, GenerationId, RepositoryId, SymbolId};
    use rootlight_ir::{AnalysisTier, CoverageStatus, SourceRef, SourceSpan};
    use rootlight_mcp_contract::{
        TrustClassification,
        code_occurrences::{
            CodeOccurrencesData, CodeOccurrencesEnvelope, CodeOccurrencesInput,
            CodeOccurrencesVersion, OccurrenceEvidence, OccurrenceProducer, OccurrenceRole,
            OccurrenceTarget, SourceOccurrence, SourceOccurrencesUsage,
        },
        completeness::ResultCompleteness,
        vertical::{CacheStatus, RequiredNullable, UsageSummary},
    };

    let repository = RepositoryId::from_bytes([1; 16]);
    let generation = GenerationId::from_bytes([2; 20]);
    let file = FileId::from_bytes([3; 20]);
    let hash = rootlight_ids::content_hash(b"const value = 1;\n");
    let source = SourceRef::new(
        repository,
        generation,
        SourceSpan::new(file, 6, 11).expect("authored identifier field is nonempty"),
        hash,
        None,
    );
    let input = CodeOccurrencesInput {
        source: source.clone(),
        roles: None,
        budget: None,
    };
    let provenance = FactId::from_bytes([4; 20]);
    let output = CodeOccurrencesEnvelope {
        schema_version: CodeOccurrencesVersion::V1_0,
        repository,
        generation,
        truncated: false,
        next_cursor: RequiredNullable(None),
        completeness: ResultCompleteness::complete(),
        usage: UsageSummary {
            rows: 5,
            edges: 0,
            source_bytes: 0,
            json_bytes: 0,
            estimated_tokens: 0,
            wall_time_ms: 0,
            cache_status: CacheStatus::NotApplicable,
            trace_id: "code-occurrences-example".to_owned(),
        },
        data: CodeOccurrencesData {
            source: source.clone(),
            occurrences: vec![SourceOccurrence {
                id: FactId::from_bytes([5; 20]),
                repository,
                generation,
                file,
                source: source.clone(),
                role: OccurrenceRole::Reference,
                enclosing: None,
                target: OccurrenceTarget::Candidates {
                    symbols: vec![SymbolId::from_bytes([6; 20]), SymbolId::from_bytes([7; 20])],
                    total_count: 3,
                    completeness: CoverageStatus::Bounded,
                },
                syntactic_text_hash: rootlight_ids::content_hash(b"value"),
                syntax_kind: "typescript.identifier.reference".to_owned(),
                provenance,
                confidence: 850,
                evidence: OccurrenceEvidence {
                    source: Some(source),
                    derivation: Vec::new(),
                },
            }],
            provenance: vec![OccurrenceProducer {
                id: provenance,
                repository,
                generation,
                producer_kind: "parser".to_owned(),
                producer_name: "fixture".to_owned(),
                producer_version: "1.0".to_owned(),
                configuration_hash: ContentHash::from_bytes([8; 32]),
                binary_digest: ContentHash::from_bytes([9; 32]),
                frontend_version: Some("fixture-native".to_owned()),
                language: "typescript".to_owned(),
                tier: AnalysisTier::TierB,
                build_context_digest: ContentHash::from_bytes([10; 32]),
                rule: Some("identifier-field".to_owned()),
            }],
            read_usage: SourceOccurrencesUsage {
                rows: 5,
                results: 1,
                source_bytes: 0,
                memory_upper_bytes: 8_192,
                json_bytes: 4_096,
                estimated_tokens: 4_096,
                elapsed_micros: 1,
            },
            total_response_memory_bytes: 16_384,
        },
        trust: TrustClassification::UntrustedRepositoryData,
    };
    if !output.is_valid_for(&input) {
        return Err(CompatibilityError::FixtureContract(
            "code.occurrences example violates exact source or retained target custody".into(),
        ));
    }
    Ok(json!({"tool": "code.occurrences", "input": input, "output": output}))
}

fn source_find_success_example() -> Result<Value, CompatibilityError> {
    use rootlight_ids::{ContentHash, FileId, GenerationId, RepositoryId};
    use rootlight_ir::{SourceRef, SourceSpan};
    use rootlight_mcp_contract::{
        TrustClassification,
        source_find::{
            SourceFindData, SourceFindEnvelope, SourceFindFile, SourceFindSchemaVersion,
            SourceFindStop,
        },
        source_text::SourceTextEncoding,
        vertical::{CacheStatus, RequiredNullable, ResolvedRepository, UsageSummary},
    };

    let repository = RepositoryId::from_bytes([1; 16]);
    let generation = GenerationId::from_bytes([2; 20]);
    let file = FileId::from_bytes([3; 20]);
    let source = b"aaaaa";
    let hash = ContentHash::from_bytes(*blake3::hash(source).as_bytes());
    let output = SourceFindEnvelope {
        schema_version: SourceFindSchemaVersion::V1_1,
        repository: ResolvedRepository {
            repository_id: repository,
            display_name: "fixture".to_owned(),
        },
        generation,
        data: SourceFindData {
            file: SourceFindFile {
                id: file,
                path: "file.rs".to_owned(),
                language: "rust".to_owned(),
                content_hash: hash,
                byte_length: 5,
                encoding: SourceTextEncoding::Utf8,
                generated: false,
                trust: TrustClassification::UntrustedRepositoryData,
                extracted_from: None,
            },
            matches: (0..3)
                .map(|start| {
                    SourceRef::new(
                        repository,
                        generation,
                        SourceSpan::new(file, start, start + 3)
                            .expect("authored literal spans are nonempty"),
                        hash,
                        None,
                    )
                })
                .collect(),
            scanned_start_byte: 0,
            scanned_end_byte: 5,
            restoration_bytes: 0,
            stop: SourceFindStop::EndOfSource,
            total_metadata_bytes: 11,
            total_response_memory_bytes: 400,
        },
        truncated: false,
        next_cursor: RequiredNullable(None),
        usage: UsageSummary {
            rows: 4,
            edges: 0,
            source_bytes: 0,
            json_bytes: 0,
            estimated_tokens: 0,
            wall_time_ms: 0,
            cache_status: CacheStatus::NotApplicable,
            trace_id: "source-find-example".to_owned(),
        },
        trust: TrustClassification::UntrustedRepositoryData,
    };
    output
        .validate()
        .map_err(|error| CompatibilityError::FixtureContract(error.to_string()))?;
    Ok(json!({
        "tool": "source.find",
        "input": {
            "repository": {"repository_id": repository},
            "generation": generation,
            "file_id": file,
            "literal": "aaa",
        },
        "output": output,
    }))
}

fn validate_retained_output_projections(tools: &[Value]) -> Result<(), CompatibilityError> {
    let mut observed = BTreeSet::new();
    for tool in VerticalTool::ALL {
        if tool.previous_output_schema_json().is_none()
            && tool.legacy_output_schema_json().is_none()
        {
            continue;
        }
        let example = tools
            .iter()
            .find(|entry| entry.get("tool") == Some(&Value::String(tool.name().into())))
            .ok_or_else(|| {
                CompatibilityError::FixtureContract(format!(
                    "retained output projections are missing {}",
                    tool.name()
                ))
            })?;
        let output = example.get("output").ok_or_else(|| {
            CompatibilityError::FixtureContract(format!(
                "retained output projection {} has no output",
                tool.name()
            ))
        })?;
        let output_version = output
            .get("schema_version")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                CompatibilityError::FixtureContract(format!(
                    "retained output projection {} has no schema version",
                    tool.name()
                ))
            })?;
        let schema = if tool.pre_activity_contract_version() == Some(output_version) {
            tool.pre_activity_output_schema_json()
        } else if tool.pre_label_contract_version() == Some(output_version) {
            tool.pre_label_output_schema_json()
        } else if tool.recent_contract_version() == Some(output_version) {
            tool.recent_output_schema_json()
        } else if tool.previous_contract_version() == Some(output_version) {
            tool.previous_output_schema_json()
        } else if tool.legacy_contract_version() == Some(output_version) {
            tool.legacy_output_schema_json()
        } else if tool.second_legacy_contract_version() == Some(output_version) {
            tool.second_legacy_output_schema_json()
        } else if tool.third_legacy_contract_version() == Some(output_version) {
            tool.third_legacy_output_schema_json()
        } else if tool.fourth_legacy_contract_version() == Some(output_version) {
            tool.fourth_legacy_output_schema_json()
        } else if tool.fifth_legacy_contract_version() == Some(output_version) {
            tool.fifth_legacy_output_schema_json()
        } else if tool.initial_contract_version() == Some(output_version) {
            tool.initial_output_schema_json()
        } else {
            None
        }
        .ok_or_else(|| {
            CompatibilityError::FixtureContract(format!(
                "retained output projection {} selects an unretained schema version",
                tool.name()
            ))
        })?;
        validate_instance(tool, "retained output projection", schema, output)?;
        observed.insert(tool.name());
    }
    let expected = retained_output_projection_tools()
        .into_iter()
        .map(VerticalTool::name)
        .collect::<BTreeSet<_>>();
    if observed != expected || observed.is_empty() {
        return Err(CompatibilityError::FixtureContract(
            "retained output projection inventory is incomplete".into(),
        ));
    }
    Ok(())
}

fn retained_output_projection_tools() -> Vec<VerticalTool> {
    VerticalTool::ALL
        .into_iter()
        .filter(|tool| tool.previous_output_schema_json().is_some())
        .collect()
}

fn upgrade_additive_success_example(
    tools: &mut [Value],
    tool: &'static str,
    version: &'static str,
    upgrade_data: impl FnOnce(&mut serde_json::Map<String, Value>) -> Result<(), CompatibilityError>,
) -> Result<(), CompatibilityError> {
    let example = tools
        .iter_mut()
        .find(|entry| entry.get("tool") == Some(&Value::String(tool.into())))
        .ok_or_else(|| {
            CompatibilityError::FixtureContract(format!("1.0 tool contracts are missing {tool}"))
        })?;
    let output = example
        .get_mut("output")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| {
            CompatibilityError::FixtureContract(format!("{tool} success output must be an object"))
        })?;
    output.insert(
        "schema_version".to_owned(),
        Value::String(version.to_owned()),
    );
    let data = output
        .get_mut("data")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| {
            CompatibilityError::FixtureContract(format!("{tool} success data must be an object"))
        })?;
    upgrade_data(data)
}

fn validate_examples(tools: &[Value]) -> Result<(), CompatibilityError> {
    if tools.len() != McpTool::ALL.len() {
        return Err(CompatibilityError::FixtureContract(format!(
            "success examples contain {} tools, expected {}",
            tools.len(),
            McpTool::ALL.len()
        )));
    }
    let mut observed = BTreeSet::new();
    for tool in VerticalTool::ALL {
        let example = tools
            .iter()
            .find(|entry| entry.get("tool") == Some(&Value::String(tool.name().into())))
            .ok_or_else(|| {
                CompatibilityError::FixtureContract(format!(
                    "success examples are missing {}",
                    tool.name()
                ))
            })?;
        if !observed.insert(tool.name()) {
            return Err(CompatibilityError::FixtureContract(format!(
                "success examples duplicate {}",
                tool.name()
            )));
        }
        let input = example.get("input").ok_or_else(|| {
            CompatibilityError::FixtureContract(format!(
                "success example {} has no input",
                tool.name()
            ))
        })?;
        let output = example.get("output").ok_or_else(|| {
            CompatibilityError::FixtureContract(format!(
                "success example {} has no output",
                tool.name()
            ))
        })?;
        validate_instance(tool, "input", tool.input_schema_json(), input)?;
        validate_instance(tool, "success", tool.output_schema_json(), output)?;
    }
    Ok(())
}

fn error_examples() -> Result<Value, CompatibilityError> {
    let mut examples = Vec::with_capacity(VerticalTool::ALL.len());
    for tool in VerticalTool::ALL {
        let schema_version = if tool == VerticalTool::RepoList {
            rootlight_mcp_contract::MCP_SCHEMA_VERSION
        } else {
            tool.contract_version()
        };
        let output = json!({
            "schema_version": schema_version,
            "error": {
                "code": "INVALID_ARGUMENT",
                "message": "request is invalid",
                "retryable": false,
                "details": {},
                "next_actions": [],
            },
        });
        validate_instance(tool, "error", tool.output_schema_json(), &output)?;
        examples.push(json!({
            "tool": tool.name(),
            "output": output,
        }));
    }
    Ok(json!({
        "schema": CURRENT_SCHEMA,
        "tools": examples,
    }))
}

fn validate_instance(
    tool: VerticalTool,
    kind: &'static str,
    schema_json: &str,
    instance: &Value,
) -> Result<(), CompatibilityError> {
    let schema: Value =
        serde_json::from_str(schema_json).map_err(|source| CompatibilityError::EmbeddedSchema {
            tool: tool.name(),
            source,
        })?;
    let validator =
        jsonschema::draft202012::new(&schema).map_err(|source| CompatibilityError::Schema {
            tool: tool.name(),
            message: source.to_string(),
        })?;
    if let Err(error) = validator.validate(instance) {
        return Err(CompatibilityError::InvalidExample {
            tool: tool.name(),
            kind,
            message: error.to_string(),
        });
    }
    Ok(())
}

fn policy_snapshot() -> Value {
    let retained_output_tools = retained_output_projection_tools()
        .into_iter()
        .map(|tool| {
            json!({
                "tool": tool.name(),
                "current_version": tool.contract_version(),
                "projected_version": "1.0",
            })
        })
        .collect::<Vec<_>>();
    json!({
        "schema": CURRENT_SCHEMA,
        "unknown_fields": {
            "input": "reject",
            "output": "reject",
        },
        "tool_contract_versions": McpTool::ALL
            .into_iter()
            .map(|tool| json!({
                "tool": tool.name(),
                "version": tool.contract_version(),
            }))
            .collect::<Vec<_>>(),
        "tool_version_negotiation": {
            "implemented": true,
            "selector_location": "_meta",
            "selector_key": "rootlight/toolContractVersion",
            "omitted_selector": "current_contract",
            "unsupported_major_evidence": "all_tool_process_and_zero_execution_unit",
            "required_error": ErrorCode::ProtocolMismatch,
            "required_recovery": "select_supported_version",
            "supported_version_detail": "supported_version",
        },
        "output_projection": {
            "conditional_activity_downgrade": {
                "code.locate": {"required_version": "1.10", "retained_through": "1.9"},
                "source.read": {"required_version": "1.2", "retained_through": "1.1"},
                "nonempty_sidecar": "reject_lossy_downgrade",
                "empty_sidecar": "retain_existing_versions",
                "public_error": ErrorCode::ProtocolMismatch,
                "recovery": "select_supported_version"
            },
            "implemented": true,
            "older_closed_output_claimed": true,
            "unrepresentable_entities": [{
                "tools": ["change.impact", "history.compare"],
                "retained_versions": ["1.0", "1.1"],
                "kinds": ["style_rule", "keyframes"],
                "required_version": "1.2",
                "public_error": ErrorCode::ProtocolMismatch,
                "recovery": "select_supported_version",
                "partial_result_returned": false,
            }, {
                "tools": ["change.impact", "history.compare"],
                "retained_versions": ["1.0", "1.1", "1.2"],
                "kinds": ["markup_element", "markup_attribute"],
                "required_version": "1.3",
                "public_error": ErrorCode::ProtocolMismatch,
                "recovery": "select_supported_version",
                "partial_result_returned": false,
            }, {
                "tools": ["code.locate"],
                "retained_versions": ["1.0"],
                "kinds": ["style_rule", "keyframes", "markup_element", "markup_attribute"],
                "required_version": "1.1",
                "public_error": ErrorCode::ProtocolMismatch,
                "recovery": "select_supported_version",
                "partial_result_returned": false,
            }, {
                "tools": ["symbol.explain"],
                "retained_versions": ["1.0", "1.1"],
                "kinds": ["style_rule", "keyframes", "markup_element", "markup_attribute"],
                "required_version": "1.2",
                "public_error": ErrorCode::ProtocolMismatch,
                "recovery": "select_supported_version",
                "partial_result_returned": false,
            }, {
                "tools": ["code.locate", "symbol.explain"],
                "retained_versions": ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6"],
                "kinds": ["build_target"],
                "required_version": "1.7",
                "public_error": ErrorCode::ProtocolMismatch,
                "recovery": "select_supported_version",
                "partial_result_returned": false,
            }, {
                "tools": ["query.advanced"],
                "retained_versions": ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5"],
                "kinds": ["build_target"],
                "required_version": "1.6",
                "public_error": ErrorCode::ProtocolMismatch,
                "recovery": "select_supported_version",
                "partial_result_returned": false,
            }, {
                "tools": ["code.locate", "symbol.explain"],
                "retained_versions": ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8"],
                "kinds": ["statement_label"],
                "required_version": "1.9",
                "public_error": ErrorCode::ProtocolMismatch,
                "recovery": "select_supported_version",
                "partial_result_returned": false,
            }, {
                "tools": ["query.advanced"],
                "retained_versions": ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6"],
                "kinds": ["statement_label"],
                "required_version": "1.7",
                "public_error": ErrorCode::ProtocolMismatch,
                "recovery": "select_supported_version",
                "partial_result_returned": false,
            }, {
                "tools": ["change.impact", "history.compare"],
                "retained_versions": ["1.0", "1.1", "1.2", "1.3", "1.4", "1.5"],
                "kinds": ["statement_label"],
                "required_version": "1.6",
                "public_error": ErrorCode::ProtocolMismatch,
                "recovery": "select_supported_version",
                "partial_result_returned": false,
            }],
            "evidence": [
                "retained_fixture_output_schema",
                "explicit_version_stdio_process",
            ],
            "tools": retained_output_tools,
        },
        "cursor": {
            "current_prefix": "c3.",
            "unsupported_legacy_prefixes": ["c1.", "c2."],
            "legacy_disposition": "unsupported_version",
            "public_error": ErrorCode::InvalidCursor,
            "recovery": "restart_enumeration",
        },
    })
}

fn validate_history(history: &ReleaseHistory) -> Result<(), CompatibilityError> {
    if history.schema != HISTORY_SCHEMA {
        return Err(CompatibilityError::FixtureContract(format!(
            "release history schema must be {HISTORY_SCHEMA}"
        )));
    }
    if history.machine_observation.status != "verified" {
        return Err(CompatibilityError::FixtureContract(
            "release history machine observation must be verified".into(),
        ));
    }
    if !valid_commit(&history.machine_observation.observed_revision) {
        return Err(CompatibilityError::FixtureContract(
            "machine observation revision must be a lowercase 40-digit Git object ID".into(),
        ));
    }
    if history.machine_observation.observed_release_count != history.releases.len() {
        return Err(CompatibilityError::FixtureContract(
            "machine-observed release count does not match release rows".into(),
        ));
    }
    if !history.releases.is_empty() && matches!(history.owner_review, OwnerReview::Pending) {
        return Err(CompatibilityError::FixtureContract(
            "published release rows require explicit owner approval".into(),
        ));
    }
    if let OwnerReview::Approved {
        approved_by,
        approved_on,
    } = &history.owner_review
        && (approved_by.trim().is_empty() || approved_on.trim().is_empty())
    {
        return Err(CompatibilityError::FixtureContract(
            "approved owner review requires non-empty approver and date evidence".into(),
        ));
    }
    let mut previous = None;
    let mut tags = BTreeSet::new();
    let mut directories = BTreeSet::new();
    for release in &history.releases {
        let minor = parse_minor(&release.minor)?;
        if previous.is_some_and(|value| value >= minor) {
            return Err(CompatibilityError::FixtureContract(
                "release rows must be strictly ordered by minor version".into(),
            ));
        }
        previous = Some(minor);
        if !valid_tag(&release.release_tag) {
            return Err(CompatibilityError::FixtureContract(format!(
                "invalid release tag {}",
                release.release_tag
            )));
        }
        if !valid_commit(&release.release_commit) {
            return Err(CompatibilityError::FixtureContract(format!(
                "invalid release commit {}",
                release.release_commit
            )));
        }
        validate_relative_path(&release.fixture_directory)?;
        if !release.fixture_directory.starts_with("releases/") {
            return Err(CompatibilityError::FixtureContract(format!(
                "release fixture directory {} must be below releases/",
                release.fixture_directory
            )));
        }
        if !tags.insert(release.release_tag.as_str())
            || !directories.insert(release.fixture_directory.as_str())
        {
            return Err(CompatibilityError::FixtureContract(
                "release tags and fixture directories must be unique".into(),
            ));
        }
    }
    Ok(())
}

fn validate_release_refs(
    fixture_root: &Path,
    history: &ReleaseHistory,
) -> Result<(), CompatibilityError> {
    if history.releases.is_empty() {
        return Ok(());
    }
    let workspace = fixture_root
        .ancestors()
        .find(|candidate| candidate.join("Cargo.toml").is_file())
        .ok_or_else(|| {
            CompatibilityError::FixtureContract(
                "release verification requires a workspace containing Cargo.toml".into(),
            )
        })?;
    for release in &history.releases {
        let revision = format!("refs/tags/{}^{{commit}}", release.release_tag);
        let output = Command::new("git")
            .args(["-C"])
            .arg(workspace)
            .args(["rev-parse", "--verify", "--quiet", "--end-of-options"])
            .arg(&revision)
            .output()
            .map_err(|source| CompatibilityError::Git {
                tag: release.release_tag.clone(),
                source,
            })?;
        let observed = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if !output.status.success() || observed != release.release_commit {
            return Err(CompatibilityError::ReleaseRef {
                tag: release.release_tag.clone(),
                expected: release.release_commit.clone(),
                observed,
            });
        }
    }
    Ok(())
}

fn validate_manifest(
    manifest: &ImmutableManifest,
    history_bytes: &[u8],
) -> Result<(), CompatibilityError> {
    if manifest.schema != MANIFEST_SCHEMA || manifest.algorithm != "sha256" {
        return Err(CompatibilityError::FixtureContract(
            "manifest schema or digest algorithm is unsupported".into(),
        ));
    }
    if manifest.release_history_sha256 != sha256(history_bytes) {
        return Err(CompatibilityError::FixtureContract(
            "manifest does not bind the exact release-history bytes".into(),
        ));
    }
    if manifest.files.is_empty() || manifest.files.len() > MAX_FILES {
        return Err(CompatibilityError::FixtureContract(format!(
            "manifest must contain 1..={MAX_FILES} files"
        )));
    }
    let mut previous = None;
    let mut paths = BTreeSet::new();
    for entry in &manifest.files {
        validate_relative_path(&entry.path)?;
        if entry.path == MANIFEST_FILE {
            return Err(CompatibilityError::FixtureContract(
                "manifest cannot hash itself".into(),
            ));
        }
        if entry.bytes > MAX_FILE_BYTES {
            return Err(CompatibilityError::FixtureContract(format!(
                "{} exceeds the fixture byte limit",
                entry.path
            )));
        }
        if !valid_sha256(&entry.sha256) {
            return Err(CompatibilityError::FixtureContract(format!(
                "{} has an invalid SHA-256",
                entry.path
            )));
        }
        if previous.is_some_and(|path: &str| path >= entry.path.as_str()) {
            return Err(CompatibilityError::FixtureContract(
                "manifest paths must be unique and sorted".into(),
            ));
        }
        previous = Some(entry.path.as_str());
        paths.insert(entry.path.as_str());
    }
    if !paths.contains(HISTORY_FILE) {
        return Err(CompatibilityError::FixtureContract(
            "manifest must include release history".into(),
        ));
    }
    for current in CURRENT_FILES {
        if !paths.contains(current) {
            return Err(CompatibilityError::FixtureContract(format!(
                "manifest is missing {current}"
            )));
        }
    }
    Ok(())
}

fn validate_release_snapshots(
    root: &Path,
    history: &ReleaseHistory,
    manifest_paths: &BTreeSet<String>,
) -> Result<(), CompatibilityError> {
    let required = required_prior_minors(history.releases.len());
    for release in &history.releases {
        let prefix = format!("{}/", release.fixture_directory);
        let files = manifest_paths
            .iter()
            .filter(|path| path.starts_with(&prefix))
            .count();
        if files == 0 || !root.join(&release.fixture_directory).is_dir() {
            return Err(CompatibilityError::FixtureContract(format!(
                "release {} has no immutable fixture snapshot",
                release.minor
            )));
        }
    }
    for release in history.releases.iter().rev().take(required) {
        for name in [
            "catalog.json",
            "profiles.json",
            "batch.json",
            "success-examples.json",
            "error-examples.json",
            "policy.json",
        ] {
            let path = format!("{}/{name}", release.fixture_directory);
            if !manifest_paths.contains(&path) {
                return Err(CompatibilityError::FixtureContract(format!(
                    "required prior minor {} is missing {name}",
                    release.minor
                )));
            }
        }
    }
    Ok(())
}

const fn required_prior_minors(release_count: usize) -> usize {
    if release_count > 2 { 2 } else { release_count }
}

fn parse_minor(value: &str) -> Result<(u64, u64), CompatibilityError> {
    let mut parts = value.split('.');
    let major_text = parts.next().unwrap_or_default();
    let minor_text = parts.next().unwrap_or_default();
    let valid_number = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'))
    };
    if parts.next().is_some() || !valid_number(major_text) || !valid_number(minor_text) {
        return Err(CompatibilityError::FixtureContract(format!(
            "invalid minor version {value}"
        )));
    }
    let major = major_text.parse().map_err(|_| {
        CompatibilityError::FixtureContract(format!("minor version {value} is too large"))
    })?;
    let minor = minor_text.parse().map_err(|_| {
        CompatibilityError::FixtureContract(format!("minor version {value} is too large"))
    })?;
    Ok((major, minor))
}

fn collect_files(root: &Path) -> Result<Vec<PathBuf>, CompatibilityError> {
    let mut files = Vec::new();
    collect_files_below(root, root, &mut files)?;
    files.sort();
    if files.len() > MAX_FILES {
        return Err(CompatibilityError::FixtureContract(format!(
            "fixture tree contains more than {MAX_FILES} files"
        )));
    }
    Ok(files)
}

fn collect_files_below(
    root: &Path,
    directory: &Path,
    files: &mut Vec<PathBuf>,
) -> Result<(), CompatibilityError> {
    let entries = fs::read_dir(directory).map_err(|source| CompatibilityError::Io {
        path: directory.to_owned(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| CompatibilityError::Io {
            path: directory.to_owned(),
            source,
        })?;
        let file_type = entry.file_type().map_err(|source| CompatibilityError::Io {
            path: entry.path(),
            source,
        })?;
        if file_type.is_symlink() {
            return Err(CompatibilityError::FixtureContract(format!(
                "fixture tree cannot contain symlink {}",
                entry.path().display()
            )));
        }
        if file_type.is_dir() {
            collect_files_below(root, &entry.path(), files)?;
        } else if file_type.is_file() {
            let relative = entry
                .path()
                .strip_prefix(root)
                .map_err(|_| {
                    CompatibilityError::FixtureContract("fixture path escaped its root".into())
                })?
                .to_owned();
            if relative != Path::new(MANIFEST_FILE) {
                files.push(relative);
            }
        } else {
            return Err(CompatibilityError::FixtureContract(format!(
                "fixture tree contains unsupported entry {}",
                entry.path().display()
            )));
        }
    }
    Ok(())
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, CompatibilityError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| CompatibilityError::Io {
        path: path.to_owned(),
        source,
    })?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(CompatibilityError::FixtureContract(format!(
            "{} must be a regular file",
            path.display()
        )));
    }
    if metadata.len() > MAX_FILE_BYTES {
        return Err(CompatibilityError::FixtureContract(format!(
            "{} exceeds the fixture byte limit",
            path.display()
        )));
    }
    fs::read(path).map_err(|source| CompatibilityError::Io {
        path: path.to_owned(),
        source,
    })
}

fn parse_json<T: for<'de> Deserialize<'de>>(
    path: &Path,
    bytes: &[u8],
) -> Result<T, CompatibilityError> {
    serde_json::from_slice(bytes).map_err(|source| CompatibilityError::Json {
        path: path.to_owned(),
        source,
    })
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<(), CompatibilityError> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(CompatibilityError::SerializeJson)?;
    bytes.push(b'\n');
    fs::write(path, bytes).map_err(|source| CompatibilityError::Io {
        path: path.to_owned(),
        source,
    })
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut output, byte| {
            write!(output, "{byte:02x}").expect("writing to a string cannot fail");
            output
        })
}

fn path_text(path: &Path) -> Result<String, CompatibilityError> {
    path.to_str()
        .map(|value| value.replace('\\', "/"))
        .ok_or_else(|| CompatibilityError::FixtureContract("fixture path is not UTF-8".into()))
}

fn validate_relative_path(path: &str) -> Result<(), CompatibilityError> {
    let candidate = Path::new(path);
    if path.is_empty()
        || path.contains('\\')
        || candidate.is_absolute()
        || candidate
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(CompatibilityError::FixtureContract(format!(
            "invalid fixture path {path}"
        )));
    }
    Ok(())
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_commit(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_tag(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'/'))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseHistory {
    schema: String,
    machine_observation: MachineObservation,
    owner_review: OwnerReview,
    releases: Vec<ReleaseRow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MachineObservation {
    status: String,
    observed_revision: String,
    observed_release_count: usize,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum OwnerReview {
    Pending,
    Approved {
        approved_by: String,
        approved_on: String,
    },
}

impl OwnerReview {
    const fn status_name(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved { .. } => "approved",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseRow {
    minor: String,
    release_tag: String,
    release_commit: String,
    fixture_directory: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImmutableManifest {
    schema: String,
    algorithm: String,
    release_history_sha256: String,
    files: Vec<ManifestEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestEntry {
    path: String,
    bytes: u64,
    sha256: String,
}

struct VerificationSummary {
    file_count: usize,
    tool_count: usize,
    required_prior_minors: usize,
    owner_review: &'static str,
}

/// Fail-closed errors produced by the compatibility gate.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CompatibilityError {
    #[error("{0} requires a path")]
    MissingArgument(&'static str),
    #[error("unexpected MCP compatibility argument: {0}")]
    UnexpectedArgument(String),
    #[error("I/O failed for {path}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid JSON in {path}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("failed to serialize compatibility evidence")]
    SerializeJson(#[source] serde_json::Error),
    #[error("failed to inspect release tag {tag}")]
    Git {
        tag: String,
        #[source]
        source: std::io::Error,
    },
    #[error("release tag {tag} resolves to {observed:?}, expected commit {expected}")]
    ReleaseRef {
        tag: String,
        expected: String,
        observed: String,
    },
    #[error("invalid embedded schema for {tool}")]
    EmbeddedSchema {
        tool: &'static str,
        #[source]
        source: serde_json::Error,
    },
    #[error("failed to compile the {tool} schema: {message}")]
    Schema { tool: &'static str, message: String },
    #[error("{kind} example for {tool} violates its current schema: {message}")]
    InvalidExample {
        tool: &'static str,
        kind: &'static str,
        message: String,
    },
    #[error("compatibility fixture contract failed: {0}")]
    FixtureContract(String),
    #[error("compatibility fixture set drifted; missing={missing:?}, unexpected={unexpected:?}")]
    FileSet {
        missing: Vec<String>,
        unexpected: Vec<String>,
    },
    #[error(
        "compatibility fixture {path} drifted: bytes {observed_bytes}/{expected_bytes}, sha256 {observed_sha256}/{expected_sha256}"
    )]
    Digest {
        path: String,
        expected_bytes: u64,
        observed_bytes: u64,
        expected_sha256: String,
        observed_sha256: String,
    },
    #[error("current MCP compatibility evidence drifted in {path}; refresh it explicitly")]
    CurrentDrift { path: String },
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write as _;
    use std::path::{Path, PathBuf};

    use rootlight_mcp_contract::pagination::{AuthenticatedCursor, CursorError};
    use serde_json::{Value, json};
    use tempfile::TempDir;

    use super::{
        CURRENT_FILES, CompatibilityError, MANIFEST_FILE, OwnerReview, ReleaseHistory,
        expected_current, policy_snapshot, refresh_current, required_prior_minors,
        validate_examples, validate_history, validate_relative_path, verify, write_json,
    };

    #[test]
    fn prior_minor_requirements_activate_from_release_rows() {
        assert_eq!(required_prior_minors(0), 0);
        assert_eq!(required_prior_minors(1), 1);
        assert_eq!(required_prior_minors(2), 2);
        assert_eq!(required_prior_minors(8), 2);
    }

    #[test]
    fn fixture_paths_reject_escape_and_platform_variants() {
        for invalid in ["", "../escape", "/absolute", r"current\catalog.json"] {
            assert!(validate_relative_path(invalid).is_err(), "{invalid}");
        }
        assert!(validate_relative_path(CURRENT_FILES[0]).is_ok());
        assert!(validate_relative_path(MANIFEST_FILE).is_ok());
    }

    #[test]
    fn zero_release_history_can_remain_pending_without_inventing_approval() {
        let history = ReleaseHistory {
            schema: super::HISTORY_SCHEMA.into(),
            machine_observation: super::MachineObservation {
                status: "verified".into(),
                observed_revision: "63527fb7a79886aa2e0440149d60bb622c3691d5".into(),
                observed_release_count: 0,
            },
            owner_review: OwnerReview::Pending,
            releases: Vec::new(),
        };
        assert!(validate_history(&history).is_ok());
    }

    #[test]
    fn published_rows_cannot_bypass_owner_review() {
        let source = r#"{
            "schema":"rootlight.mcp-release-history/1",
            "machine_observation":{
                "status":"verified",
                "observed_revision":"63527fb7a79886aa2e0440149d60bb622c3691d5",
                "observed_release_count":1
            },
            "owner_review":{"status":"pending"},
            "releases":[{
                "minor":"0.1",
                "release_tag":"v0.1.0",
                "release_commit":"63527fb7a79886aa2e0440149d60bb622c3691d5",
                "fixture_directory":"releases/v0.1.0"
            }]
        }"#;
        let history: ReleaseHistory = serde_json::from_str(source).expect("history parses");
        assert!(matches!(
            validate_history(&history),
            Err(CompatibilityError::FixtureContract(message))
                if message.contains("owner approval")
        ));
    }

    #[test]
    fn history_rejects_unknown_fields() {
        let source = r#"{
            "schema":"rootlight.mcp-release-history/1",
            "machine_observation":{
                "status":"verified",
                "observed_revision":"63527fb7a79886aa2e0440149d60bb622c3691d5",
                "observed_release_count":0,
                "unexpected":true
            },
            "owner_review":{"status":"pending"},
            "releases":[]
        }"#;
        assert!(serde_json::from_str::<ReleaseHistory>(source).is_err());
    }

    #[test]
    fn checked_in_fixture_tree_verifies_offline() {
        let fixture = prepared_fixture();
        let summary = verify(&fixture.root).expect("fresh fixture verifies");
        assert_eq!(summary.tool_count, 22);
        assert_eq!(summary.required_prior_minors, 0);
    }

    #[test]
    fn occurrence_example_preserves_candidate_uncertainty_under_complete_enumeration() {
        use rootlight_mcp_contract::code_occurrences::{
            CodeOccurrencesEnvelope, CodeOccurrencesInput, OccurrenceTarget,
        };
        use rootlight_mcp_contract::vertical::VerticalTool;

        let example = super::code_occurrences_success_example().expect("typed example builds");
        let input: CodeOccurrencesInput = serde_json::from_value(example["input"].clone()).unwrap();
        let output: CodeOccurrencesEnvelope =
            serde_json::from_value(example["output"].clone()).unwrap();
        assert!(output.is_valid_for(&input));
        assert_eq!(input.roles, None);
        assert_eq!(output.data.provenance.len(), 1);
        let OccurrenceTarget::Candidates {
            symbols,
            total_count,
            completeness,
        } = &output.data.occurrences[0].target
        else {
            panic!("example retains a candidate group");
        };
        assert_eq!(symbols.len(), 2);
        assert_eq!(*total_count, 3);
        assert_eq!(*completeness, rootlight_ir::CoverageStatus::Bounded);
        let visible_row_floor =
            1 + output.data.occurrences.len() + symbols.len() + output.data.provenance.len();
        assert!(output.data.read_usage.rows >= u64::try_from(visible_row_floor).unwrap());
        assert_eq!(output.usage.rows, output.data.read_usage.rows);
        assert_eq!(
            output.completeness,
            rootlight_mcp_contract::completeness::ResultCompleteness::complete()
        );
        for (kind, schema, value) in [
            (
                "input",
                VerticalTool::CodeOccurrences.input_schema_json(),
                &example["input"],
            ),
            (
                "output",
                VerticalTool::CodeOccurrences.output_schema_json(),
                &example["output"],
            ),
        ] {
            super::validate_instance(VerticalTool::CodeOccurrences, kind, schema, value)
                .expect("canonical schema accepts the example");
        }
    }

    #[test]
    fn occurrence_example_requires_source_custody_and_rejects_fallback_or_paging_fields() {
        use rootlight_mcp_contract::code_occurrences::CodeOccurrencesInput;

        let example = super::code_occurrences_success_example().unwrap();
        for field in [
            "source",
            "repository",
            "generation",
            "response_profile",
            "cursor",
            "operations",
        ] {
            let mut input = example["input"].clone();
            if field == "source" {
                input.as_object_mut().unwrap().remove(field);
            } else {
                input[field] = json!("active");
            }
            assert!(
                serde_json::from_value::<CodeOccurrencesInput>(input).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn manifest_rejects_mutated_fixture_bytes() {
        let fixture = prepared_fixture();
        let path = fixture.root.join(CURRENT_FILES[5]);
        fs::OpenOptions::new()
            .append(true)
            .open(path)
            .expect("policy fixture opens")
            .write_all(b" ")
            .expect("policy fixture mutates");
        assert!(matches!(
            verify(&fixture.root),
            Err(CompatibilityError::Digest { .. })
        ));
    }

    #[test]
    fn manifest_rejects_deleted_fixture() {
        let fixture = prepared_fixture();
        fs::remove_file(fixture.root.join(CURRENT_FILES[2])).expect("batch fixture deletes");
        assert!(matches!(
            verify(&fixture.root),
            Err(CompatibilityError::FileSet { missing, .. }) if !missing.is_empty()
        ));
    }

    #[test]
    fn manifest_rejects_untracked_fixture() {
        let fixture = prepared_fixture();
        fs::write(fixture.root.join("current/untracked.json"), b"{}\n")
            .expect("extra fixture writes");
        assert!(matches!(
            verify(&fixture.root),
            Err(CompatibilityError::FileSet { unexpected, .. }) if !unexpected.is_empty()
        ));
    }

    #[test]
    fn current_inventory_rejects_a_missing_tool() {
        let fixture = prepared_fixture();
        let bytes = fs::read(fixture.root.join(CURRENT_FILES[3])).expect("examples read");
        let mut document: Value = serde_json::from_slice(&bytes).expect("examples parse");
        let tools = document["tools"].as_array_mut().expect("tools array");
        tools.pop();
        assert!(matches!(
            validate_examples(tools),
            Err(CompatibilityError::FixtureContract(message))
                if message == "success examples contain 21 tools, expected 22"
        ));
    }

    #[test]
    fn unsupported_legacy_cursor_policy_matches_the_parser() {
        for cursor in ["c1.AAAA", "c2.AAAA"] {
            assert_eq!(
                AuthenticatedCursor::from_wire(cursor),
                Err(CursorError::UnsupportedVersion)
            );
        }
        let policy = policy_snapshot();
        assert_eq!(policy["cursor"]["current_prefix"], "c3.");
        assert_eq!(
            policy["cursor"]["public_error"],
            Value::String("INVALID_CURSOR".into())
        );
    }

    #[test]
    fn unsupported_major_policy_requires_explicit_version_selection() {
        let policy = policy_snapshot();
        assert_eq!(policy["tool_version_negotiation"]["implemented"], true);
        assert_eq!(
            policy["tool_version_negotiation"]["selector_key"],
            "rootlight/toolContractVersion"
        );
        assert_eq!(
            policy["tool_version_negotiation"]["unsupported_major_evidence"],
            "all_tool_process_and_zero_execution_unit"
        );
        assert_eq!(
            policy["output_projection"]["older_closed_output_claimed"],
            true
        );
        assert_eq!(
            policy["output_projection"]["tools"],
            json!([
                {
                    "tool": "repo.index",
                    "current_version": "1.3",
                    "projected_version": "1.0",
                },
                {
                    "tool": "repo.status",
                    "current_version": "1.2",
                    "projected_version": "1.0",
                },
                {
                    "tool": "operation.status",
                    "current_version": "1.6",
                    "projected_version": "1.0",
                },
                {
                    "tool": "code.locate",
                    "current_version": "1.10",
                    "projected_version": "1.0",
                },
                {
                    "tool": "symbol.explain",
                    "current_version": "1.9",
                    "projected_version": "1.0",
                },
                {
                    "tool": "symbol.relationships",
                    "current_version": "1.1",
                    "projected_version": "1.0",
                },
                {
                    "tool": "change.impact",
                    "current_version": "1.6",
                    "projected_version": "1.0",
                },
                {
                    "tool": "tests.select",
                    "current_version": "1.1",
                    "projected_version": "1.0",
                },
                {
                    "tool": "architecture.overview",
                    "current_version": "1.1",
                    "projected_version": "1.0",
                },
                {
                    "tool": "architecture.cycles",
                    "current_version": "1.1",
                    "projected_version": "1.0",
                },
                {
                    "tool": "code.dead",
                    "current_version": "1.1",
                    "projected_version": "1.0",
                },
                {
                    "tool": "history.compare",
                    "current_version": "1.6",
                    "projected_version": "1.0",
                },
                {
                    "tool": "plan.change",
                    "current_version": "1.1",
                    "projected_version": "1.0",
                },
                {
                    "tool": "context.pack",
                    "current_version": "1.1",
                    "projected_version": "1.0",
                },
                {
                    "tool": "source.read",
                    "current_version": "1.4",
                    "projected_version": "1.0",
                },
                {
                    "tool": "query.advanced",
                    "current_version": "1.7",
                    "projected_version": "1.0",
                },
            ])
        );
    }

    #[test]
    fn current_gate_rejects_a_broken_retained_output_projection() {
        let fixture = prepared_fixture();
        let path = fixture
            .root
            .parent()
            .expect("compatibility fixture has an MCP parent")
            .join("1.0/tool-contracts.json");
        let bytes = fs::read(&path).expect("retained contracts read");
        let mut document: Value = serde_json::from_slice(&bytes).expect("retained contracts parse");
        let operation = document["tools"]
            .as_array_mut()
            .expect("retained tools are an array")
            .iter_mut()
            .find(|entry| entry["tool"] == "operation.status")
            .expect("retained operation.status exists");
        operation["output"]["data"]["operation"]["resources"]
            .as_object_mut()
            .expect("retained resources are an object")
            .remove("files_examined");
        write_json(&path, &document).expect("broken retained fixture writes");

        assert!(matches!(
            expected_current(&fixture.root),
            Err(CompatibilityError::InvalidExample { tool, kind, .. })
                if tool == "operation.status" && kind == "retained output projection"
        ));
    }

    struct PreparedFixture {
        _directory: TempDir,
        root: PathBuf,
    }

    fn prepared_fixture() -> PreparedFixture {
        let directory = tempfile::tempdir().expect("temporary directory creates");
        let mcp_root = directory.path().join("mcp");
        let root = mcp_root.join("compatibility");
        fs::create_dir_all(mcp_root.join("1.0")).expect("1.0 directory creates");
        fs::create_dir_all(mcp_root.join("2.0")).expect("2.0 directory creates");
        fs::create_dir_all(&root).expect("compatibility directory creates");
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask has workspace parent")
            .join("tests/fixtures/mcp");
        copy(
            &source.join("1.0/tool-contracts.json"),
            &mcp_root.join("1.0/tool-contracts.json"),
        );
        copy(
            &source.join("2.0/repo-list-contract.json"),
            &mcp_root.join("2.0/repo-list-contract.json"),
        );
        copy(
            &source.join("compatibility/release-history-v1.json"),
            &root.join("release-history-v1.json"),
        );
        refresh_current(&root).expect("current fixture refreshes");
        PreparedFixture {
            _directory: directory,
            root,
        }
    }

    fn copy(source: &Path, destination: &Path) {
        fs::copy(source, destination).unwrap_or_else(|error| {
            panic!(
                "failed to copy {} to {}: {error}",
                source.display(),
                destination.display()
            )
        });
    }
}
