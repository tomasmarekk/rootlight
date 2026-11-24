//! Ordinary EditorConfig observations share the matrix daemon and its restart.
//! The fixture authors configuration bytes independently of product evidence.

use rootlight_ir::SourceRef;
use rootlight_mcp_contract::source_editorconfig::{
    EditorConfigChoice, EditorConfigValue, EditorConfigWitness, SourceEditorConfigEnvelope,
    SourceEditorConfigInput, SourceEditorConfigOutcome,
};

use super::*;

pub(super) const TOOL: &str = "source.editorconfig";
const FILE: &str = "src/settings.rs";
const SOURCE: &[u8] = b"pub fn editorconfig_anchor() {}\n";
const ROOT_CONFIG: &str = "root = true\n[*]\ncharset = utf-8\ntrim_trailing_whitespace = true\n";
const INITIAL_CONFIG: &str = "[*.rs]\nend_of_line = lf\ntrim_trailing_whitespace = unset\n";
const EDITED_CONFIG: &str = "[*.rs]\nend_of_line = crlf\ntrim_trailing_whitespace = false\n";

pub(super) struct Lifecycle {
    initial: SourceEditorConfigEnvelope,
    edited: SourceEditorConfigEnvelope,
}

/// Publishes the independently authored settings fixture and its exact edit.
///
/// # Errors
/// Returns an error for incomplete, foreign, or incorrect ordinary observations.
pub(super) fn exercise(
    process: &mut McpProcess,
    catalog: &ToolCatalog,
    transcript: &mut TranscriptWriter,
    root: &Path,
    cells: &mut Vec<ToolMatrixCell>,
) -> Result<Lifecycle, VerticalError> {
    fs::create_dir_all(root.join("src")).map_err(|source| VerticalError::Io {
        action: "create EditorConfig fixture directories",
        source,
    })?;
    write_lineage_file(&root.join(FILE), SOURCE, "write EditorConfig target")?;
    write_lineage_file(
        &root.join(".editorconfig"),
        ROOT_CONFIG.as_bytes(),
        "write repository EditorConfig",
    )?;
    write_nested(root, INITIAL_CONFIG)?;
    let initial = index_repository("editorconfig.initial", process, catalog, transcript, root)?;
    let selected = locate(process, catalog, transcript, &initial)?;
    let baseline = query(
        process,
        catalog,
        transcript,
        "editorconfig.fresh",
        &selected,
    )?;
    verify_settings(&baseline, false)?;
    cells.push(cell(
        "fresh_success",
        "inherited and nested settings match authored bytes, including unset",
    ));

    for (label, field, value) in [
        (
            "editorconfig.foreign-repository",
            "repository",
            json!(RepositoryId::from_bytes([0xed; 16])),
        ),
        (
            "editorconfig.wrong-source-hash",
            "content_hash",
            json!(rootlight_ids::content_hash(b"foreign EditorConfig source")),
        ),
    ] {
        let mut input = arguments(&selected);
        input["source"][field] = value;
        let outcome = call_tool(label, process, catalog, transcript, TOOL, input)?;
        require_refusal(&outcome, "CONFLICT")?;
        if field == "repository" {
            record_matrix_error(
                cells,
                TOOL,
                "missing_repository",
                outcome,
                "CONFLICT",
                "the exact generation refuses a foreign repository before returning settings",
            )?;
        }
    }
    let mut input = arguments(&selected);
    input["budget"] = json!({"max_results": 1});
    let outcome = call_tool(
        "editorconfig.atomic-budget",
        process,
        catalog,
        transcript,
        TOOL,
        input,
    )?;
    require_refusal(&outcome, "BUDGET_EXCEEDED")?;
    record_matrix_error(
        cells,
        TOOL,
        "truncated",
        outcome,
        "BUDGET_EXCEEDED",
        "an indivisible cascade refuses an undersized result budget without partial settings",
    )?;

    let input = arguments(&selected);
    catalog.validate_input(TOOL, &input)?;
    let exchange = process.request(
        transcript, "editorconfig.unsupported-version".to_owned(), "tools/call",
        json!({"name": TOOL, "arguments": input, "_meta": {"rootlight/toolContractVersion": "99.0"}}),
    )?;
    let unsupported = catalog.validate_result(TOOL, &exchange.response)?;
    record_matrix_error(
        cells,
        TOOL,
        "unsupported_capability",
        unsupported,
        "PROTOCOL_MISMATCH",
        "the exact-source request is refused under an unsupported tool contract",
    )?;

    write_nested(root, EDITED_CONFIG)?;
    let head = index_repository(
        "editorconfig.edited-index",
        process,
        catalog,
        transcript,
        root,
    )?;
    if head.repository != initial.repository
        || head.generation == initial.generation
        || head.parent_generation.as_deref() != Some(initial.generation.as_str())
    {
        return Err(VerticalError::Invariant(
            "EditorConfig edit failed to publish its exact child generation",
        ));
    }
    let selected = locate(process, catalog, transcript, &head)?;
    let edited = query(
        process,
        catalog,
        transcript,
        "editorconfig.edited",
        &selected,
    )?;
    verify_settings(&edited, true)?;
    verify_same(
        process,
        catalog,
        transcript,
        "editorconfig.retained",
        &baseline,
    )?;
    cells.push(cell(
        "stale_retained_generation",
        "retained old configuration still returns its original settings after the nested edit",
    ));
    Ok(Lifecycle {
        initial: baseline,
        edited,
    })
}

impl Lifecycle {
    /// Checks both generations after restart, then ages the initial generation out normally.
    ///
    /// # Errors
    /// Returns an error for changed retained evidence, partial refusal, or failed retirement.
    pub(super) fn after_restart(
        &self,
        process: &mut McpProcess,
        catalog: &ToolCatalog,
        transcript: &mut TranscriptWriter,
        root: &Path,
        cells: &mut Vec<ToolMatrixCell>,
    ) -> Result<(), VerticalError> {
        verify_same(
            process,
            catalog,
            transcript,
            "editorconfig.restart-initial",
            &self.initial,
        )?;
        verify_same(
            process,
            catalog,
            transcript,
            "editorconfig.restart-edited",
            &self.edited,
        )?;
        cells.push(cell(
            "restart_recovered",
            "both exact retained cascades survive the ordinary daemon restart",
        ));
        let mut last_generation = self.edited.generation.to_string();
        for step in 0..rootlight_config::MAXIMUM_RETAINED_GENERATIONS {
            let revision = format!("{EDITED_CONFIG}vertical_fixture_revision = {step}\n");
            write_nested(root, &revision)?;
            let next = index_repository(
                "editorconfig.aging-index",
                process,
                catalog,
                transcript,
                root,
            )?;
            if next.repository != self.initial.repository.to_string()
                || next.generation == last_generation
            {
                return Err(VerticalError::Invariant(
                    "configuration-only aging did not publish a distinct generation",
                ));
            }
            last_generation = next.generation;
            let outcome = call_tool(
                "editorconfig.retirement-probe",
                process,
                catalog,
                transcript,
                TOOL,
                arguments(&self.initial.data.source),
            )?;
            if outcome.is_error {
                require_refusal(&outcome, "STALE_GENERATION")?;
                return record_matrix_error(
                    cells,
                    TOOL,
                    "missing_generation",
                    outcome,
                    "STALE_GENERATION",
                    "an actually retired generation refuses its former source without falling back to the head",
                );
            }
            same_data(&decode(outcome, &self.initial.data.source)?, &self.initial)?;
        }
        Err(VerticalError::Invariant(
            "EditorConfig fixture did not retire within the retention ceiling",
        ))
    }
}

fn write_nested(root: &Path, config: &str) -> Result<(), VerticalError> {
    write_lineage_file(
        &root.join("src/.editorconfig"),
        config.as_bytes(),
        "write nested EditorConfig",
    )
}

fn locate(
    process: &mut McpProcess,
    catalog: &ToolCatalog,
    transcript: &mut TranscriptWriter,
    index: &IndexReceipt,
) -> Result<SourceRef, VerticalError> {
    let located = call_tool(
        "editorconfig.locate",
        process,
        catalog,
        transcript,
        "code.locate",
        json!({
            "repository": {"repository_id": index.repository}, "generation": index.generation,
            "query": FILE, "search_modes": ["path"], "kinds": ["file"], "response_profile": "compact"
        }),
    )?;
    require_tool_success(&located, "code.locate")?;
    let hits = located.structured["data"]["matches"]
        .as_array()
        .ok_or(VerticalError::Invariant(
            "EditorConfig target locator omitted matches",
        ))?;
    let exact: Vec<_> = hits.iter().filter(|hit| hit["path"] == FILE).collect();
    let [hit] = exact.as_slice() else {
        return Err(VerticalError::Invariant(
            "EditorConfig target was not uniquely discoverable",
        ));
    };
    let source: SourceRef =
        serde_json::from_value(hit["source_ref"].clone()).map_err(|source| {
            VerticalError::Json {
                action: "decode EditorConfig target source",
                source,
            }
        })?;
    if source.repository().to_string() != index.repository
        || source.generation().to_string() != index.generation
        || source.span().start_byte() != 0
        || source.span().end_byte() != SOURCE.len() as u64
        || source.content_hash() != rootlight_ids::content_hash(SOURCE)
    {
        return Err(VerticalError::Invariant(
            "EditorConfig target did not supply the exact whole-file source",
        ));
    }
    Ok(source)
}

fn arguments(source: &SourceRef) -> Value {
    json!({"source": source})
}

fn query(
    process: &mut McpProcess,
    catalog: &ToolCatalog,
    transcript: &mut TranscriptWriter,
    label: &str,
    source: &SourceRef,
) -> Result<SourceEditorConfigEnvelope, VerticalError> {
    decode(
        call_tool_with_admission_retry(
            label,
            process,
            catalog,
            transcript,
            TOOL,
            arguments(source),
        )?,
        source,
    )
}

fn decode(
    outcome: ToolOutcome,
    source: &SourceRef,
) -> Result<SourceEditorConfigEnvelope, VerticalError> {
    require_tool_success(&outcome, TOOL)?;
    require_matrix_read_contract(&outcome.structured)?;
    let result: SourceEditorConfigEnvelope =
        serde_json::from_value(outcome.structured).map_err(|source| VerticalError::Json {
            action: "decode EditorConfig evidence",
            source,
        })?;
    if !result.is_valid_for(&SourceEditorConfigInput {
        source: source.clone(),
        budget: None,
    }) || result.data.path != FILE
        || result.usage.source_bytes != 0
    {
        return Err(VerticalError::Invariant(
            "EditorConfig response lost exact atomic source custody",
        ));
    }
    Ok(result)
}

fn require_refusal(outcome: &ToolOutcome, code: &str) -> Result<(), VerticalError> {
    require_domain_error(outcome, code)?;
    if outcome.structured.get("data").is_some() {
        return Err(VerticalError::Invariant(
            "EditorConfig refusal exposed settings",
        ));
    }
    Ok(())
}

fn verify_same(
    process: &mut McpProcess,
    catalog: &ToolCatalog,
    transcript: &mut TranscriptWriter,
    label: &str,
    expected: &SourceEditorConfigEnvelope,
) -> Result<(), VerticalError> {
    same_data(
        &query(process, catalog, transcript, label, &expected.data.source)?,
        expected,
    )
}

fn same_data(
    actual: &SourceEditorConfigEnvelope,
    expected: &SourceEditorConfigEnvelope,
) -> Result<(), VerticalError> {
    if actual.data != expected.data {
        return Err(VerticalError::Invariant(
            "retained EditorConfig values or declaration evidence changed",
        ));
    }
    Ok(())
}

fn verify_settings(result: &SourceEditorConfigEnvelope, edited: bool) -> Result<(), VerticalError> {
    let SourceEditorConfigOutcome::Effective { settings } = &result.data.outcome else {
        return Err(VerticalError::Invariant(
            "known-authored EditorConfig cascade was unavailable",
        ));
    };
    let (nested, ending, trim) = if edited {
        (EDITED_CONFIG, "crlf", "false")
    } else {
        (INITIAL_CONFIG, "lf", "unset")
    };
    let properties = [
        (
            "charset",
            "utf-8",
            EditorConfigValue::Choice(EditorConfigChoice::Utf8),
            ROOT_CONFIG,
            "",
            "[*]",
        ),
        (
            "end_of_line",
            ending,
            EditorConfigValue::Choice(if edited {
                EditorConfigChoice::CrLf
            } else {
                EditorConfigChoice::Lf
            }),
            nested,
            "src",
            "[*.rs]",
        ),
        (
            "trim_trailing_whitespace",
            trim,
            if edited {
                EditorConfigValue::Boolean(false)
            } else {
                EditorConfigValue::Unset
            },
            nested,
            "src",
            "[*.rs]",
        ),
    ];
    if settings.properties.len() != properties.len()
        || !settings
            .root
            .0
            .as_ref()
            .is_some_and(|witness| matches_witness(witness, ROOT_CONFIG, "", None, "root", "true"))
        || properties
            .into_iter()
            .any(|(key, written, value, config, directory, section)| {
                settings.properties.get(key).is_none_or(|property| {
                    property.value != value
                        || property.derivation.0.is_some()
                        || !matches_witness(
                            &property.evidence,
                            config,
                            directory,
                            Some(section),
                            key,
                            written,
                        )
                })
            })
    {
        return Err(VerticalError::Invariant(
            "EditorConfig cascade disagreed with authored values, spans, or config hashes",
        ));
    }
    Ok(())
}

fn matches_witness(
    witness: &EditorConfigWitness,
    config: &str,
    directory: &str,
    section: Option<&str>,
    key: &str,
    value: &str,
) -> bool {
    let assignment = format!("{key} = {value}\n");
    let Some(start) = config.find(&assignment) else {
        return false;
    };
    let matches = |source: &SourceRef, offset: usize, len: usize| {
        source.span().start_byte() == offset as u64
            && source.span().end_byte() == (offset + len) as u64
            && source.content_hash() == rootlight_ids::content_hash(config.as_bytes())
    };
    witness.directory == directory
        && matches(&witness.key, start, key.len())
        && matches(&witness.value, start + key.len() + 3, value.len())
        && match (&witness.section.0, section) {
            (None, None) => true,
            (Some(source), Some(section)) => config
                .find(section)
                .is_some_and(|offset| matches(source, offset, section.len())),
            _ => false,
        }
}

fn cell(state: &'static str, reason: &'static str) -> ToolMatrixCell {
    ToolMatrixCell::executed(
        TOOL,
        state,
        "success",
        reason,
        "matched_exact_repository_generation_file_hash_span",
        "validated_atomic_cascade",
        "measured_nonplaceholder",
        None,
    )
}
