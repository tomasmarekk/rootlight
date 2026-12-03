//! Source-backed INI declarations and written configuration values.
//! Plain INI dialect gaps and EditorConfig path-dependent settings remain bounded.

use rootlight_adapter_sdk::{
    AdapterDiagnostic, AdapterError, CoverageReport, DescriptorError, DiagnosticCode,
    DomainCoverage, EncodingId, LanguageId, MemoryEnforcement, ParseCapabilities, ParseProvider,
    ParseReport, ParseRequest, ResourceUsage, SinkError, StreamEnd, StreamUsage, SyntaxFact,
    SyntaxFactBatch, SyntaxFactKind, SyntaxFactSink, SyntaxKindLabel,
};
use rootlight_cancel::Cancellation;
use rootlight_ids::{ContentHash, FileId, content_hash};
use rootlight_ir::{
    AnalysisTier, CoverageStatus, DiagnosticSeverity, FactDomain, SourceRef, SourceSpan,
};

const CHECK_INTERVAL: usize = 4096;
const MAX_SCOPED_GAPS: usize = 32;
const MAX_GAP_CODE_BYTES: usize = 40;
const MAX_GAP_IR_BYTES: usize = 128;
const MAX_GAP_ACCOUNTED_BYTES: usize = 256;

/// Bounded native provider for INI declarations and written configuration values.
pub struct IniParseProvider {
    capabilities: ParseCapabilities,
}

impl IniParseProvider {
    /// Returns the content identity of this first-party frontend.
    #[must_use]
    pub fn binary_digest() -> ContentHash {
        content_hash(include_bytes!("ini.rs"))
    }

    /// Creates the parser under the caller's source and syntax-node ceilings.
    ///
    /// # Errors
    /// Returns [`DescriptorError`] when a ceiling is zero.
    ///
    /// # Panics
    /// Panics only if the fixed `ini` language label violates the SDK contract.
    pub fn new(max_source_bytes: usize, max_syntax_nodes: usize) -> Result<Self, DescriptorError> {
        let language = LanguageId::new("ini").expect("fixed INI language label");
        let capabilities = ParseCapabilities::new(
            vec![language],
            vec![EncodingId::utf8()],
            max_source_bytes,
            max_syntax_nodes,
            128,
            0,
            false,
            false,
            true,
            1,
            MemoryEnforcement::Unavailable,
        )?;
        Ok(Self { capabilities })
    }

    /// Counts the syntax facts emitted by parsing before stream admission.
    ///
    /// # Errors
    /// Returns [`AdapterError`] for invalid UTF-8, cancellation, or a syntax ceiling.
    pub fn required_syntax_fact_count(
        &self,
        request: &ParseRequest<'_>,
        cancellation: &Cancellation,
    ) -> Result<usize, AdapterError> {
        Ok(scan_source(
            request.source().bytes(),
            IniDialect::for_request(request),
            request
                .limits()
                .max_syntax_nodes()
                .min(self.capabilities.max_syntax_nodes()),
            request.limits().ir().max_string_bytes,
            cancellation,
        )?
        .fact_count)
    }
}

impl ParseProvider for IniParseProvider {
    fn capabilities(&self) -> &ParseCapabilities {
        &self.capabilities
    }

    fn parse(
        &self,
        request: &ParseRequest<'_>,
        sink: &mut dyn SyntaxFactSink,
        cancellation: &Cancellation,
    ) -> Result<ParseReport, AdapterError> {
        let source = request.source();
        let dialect = IniDialect::for_request(request);
        let parsed = scan_source(
            source.bytes(),
            dialect,
            request
                .limits()
                .max_syntax_nodes()
                .min(self.capabilities.max_syntax_nodes()),
            request.limits().ir().max_string_bytes,
            cancellation,
        )?;
        let file = source.source_ref().span().file();
        let mut facts = Vec::new();
        facts
            .try_reserve_exact(parsed.fact_count)
            .map_err(|_| SinkError::AllocationFailed)?;
        facts.push(SyntaxFact::new(
            1,
            None,
            SyntaxFactKind::Root,
            source.source_ref().span(),
            0,
            label("ini.source_file"),
        ));
        let mut next_id = 2_u64;
        let mut section_id = None;
        for declaration in &parsed.declarations {
            cancellation.check()?;
            let id = next_id;
            let values = u64::try_from(declaration.written_values.len())
                .map_err(|_| failure("ini-syntax-node-limit"))?;
            next_id = next_id
                .checked_add(2)
                .and_then(|next| next.checked_add(values))
                .ok_or_else(|| failure("ini-syntax-node-limit"))?;
            let (parent, depth, kind) = match declaration.kind {
                DeclarationKind::Section => {
                    section_id = Some(id);
                    (1, 1, "ini.section.declaration")
                }
                DeclarationKind::Key => (
                    section_id.unwrap_or(1),
                    if section_id.is_some() { 2 } else { 1 },
                    "ini.key.declaration",
                ),
            };
            facts.push(SyntaxFact::new(
                id,
                Some(parent),
                SyntaxFactKind::Declaration,
                source_span(file, declaration.start, declaration.end)?,
                depth,
                label(kind),
            ));
            facts.push(SyntaxFact::new(
                id + 1,
                Some(id),
                SyntaxFactKind::Occurrence,
                source_span(file, declaration.name_start, declaration.name_end)?,
                depth + 1,
                label(match declaration.kind {
                    DeclarationKind::Section => "ini.section.definition",
                    DeclarationKind::Key => "ini.key.definition",
                }),
            ));
            for (local_id, &(start, end)) in (id + 2..next_id).zip(&declaration.written_values) {
                cancellation.check()?;
                facts.push(SyntaxFact::new(
                    local_id,
                    Some(id),
                    SyntaxFactKind::StringLiteral,
                    source_span(file, start, end)?,
                    depth + 1,
                    label(if dialect == IniDialect::Pytest {
                        "ini.pytest_value.string"
                    } else {
                        "ini.editorconfig_value.string"
                    }),
                ));
            }
        }
        for batch in facts.chunks(32) {
            cancellation.check()?;
            let mut emitted = Vec::new();
            emitted
                .try_reserve_exact(batch.len())
                .map_err(|_| SinkError::AllocationFailed)?;
            emitted.extend_from_slice(batch);
            sink.push_cancellable(
                SyntaxFactBatch::new(sink.next_sequence(), emitted, Vec::new()),
                cancellation,
            )?;
        }
        let diagnostic_budget = gap_diagnostic_budget(request, sink.staged_usage());
        if parsed.skipped_regions > 0 && diagnostic_budget > 0 {
            let diagnostic_count = parsed.skipped_regions.min(diagnostic_budget);
            let mut diagnostics = Vec::new();
            diagnostics
                .try_reserve_exact(diagnostic_count)
                .map_err(|_| SinkError::AllocationFailed)?;
            let precise_count = if parsed.skipped_regions > diagnostic_budget {
                diagnostic_count - 1
            } else {
                diagnostic_count
            };
            for gap in parsed.gaps.iter().take(precise_count) {
                diagnostics.push(gap_diagnostic(
                    source.source_ref(),
                    gap.start,
                    gap.end,
                    gap.kind.code(),
                )?);
            }
            if parsed.skipped_regions > diagnostic_budget {
                let start = parsed
                    .gaps
                    .get(precise_count)
                    .ok_or_else(|| failure("ini-gap-accounting"))?
                    .start;
                diagnostics.push(gap_diagnostic(
                    source.source_ref(),
                    start,
                    parsed.last_gap_end,
                    "ini-gap-diagnostic-limit",
                )?);
            }
            sink.push_cancellable(
                SyntaxFactBatch::new(sink.next_sequence(), Vec::new(), diagnostics),
                cancellation,
            )?;
        }
        let usage = sink.staged_usage();
        let source_bytes = source.bytes().len();
        let coverage = CoverageReport::new(
            AnalysisTier::TierD,
            CoverageStatus::Bounded,
            source_bytes,
            source_bytes,
            parsed.skipped_regions,
            vec![
                DomainCoverage::new(FactDomain::Files, CoverageStatus::Complete, 1, 1, 0)?,
                DomainCoverage::new(
                    FactDomain::Entities,
                    CoverageStatus::Bounded,
                    parsed.declarations.len(),
                    parsed.declarations.len(),
                    0,
                )?,
                DomainCoverage::new(FactDomain::Relations, CoverageStatus::Bounded, 0, 0, 0)?,
            ],
        )?;
        Ok(ParseReport::new(
            coverage,
            ResourceUsage::new(source_bytes, facts.len(), facts.len(), 3, None, usage),
            StreamEnd::new(sink.next_sequence(), usage),
        )?)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IniDialect {
    Plain,
    EditorConfig,
    Pytest,
}

impl IniDialect {
    fn for_request(request: &ParseRequest<'_>) -> Self {
        let name = request.source().path().file_name();
        if name == ".editorconfig" || cfg!(windows) && name.eq_ignore_ascii_case(".editorconfig") {
            Self::EditorConfig
        } else if ["pytest.ini", ".pytest.ini"].iter().any(|expected| {
            name == *expected || cfg!(windows) && name.eq_ignore_ascii_case(expected)
        }) {
            Self::Pytest
        } else {
            Self::Plain
        }
    }

    fn trim_start(self, text: &str) -> &str {
        match self {
            Self::Plain => text.trim_ascii_start(),
            Self::EditorConfig | Self::Pytest => text.trim_start(),
        }
    }

    fn trim_end(self, text: &str) -> &str {
        match self {
            Self::Plain => text.trim_ascii_end(),
            Self::EditorConfig | Self::Pytest => text.trim_end(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeclarationKind {
    Section,
    Key,
}

struct Declaration {
    kind: DeclarationKind,
    start: usize,
    end: usize,
    name_start: usize,
    name_end: usize,
    written_values: Vec<(usize, usize)>,
}

#[derive(Clone, Copy)]
enum Continuation {
    None,
    Backslash,
    PytestValue(usize),
}

struct ParsedSource {
    declarations: Vec<Declaration>,
    fact_count: usize,
    skipped_regions: usize,
    gaps: Vec<Gap>,
    last_gap_end: usize,
}

#[derive(Clone, Copy)]
enum GapKind {
    Section,
    Key,
    NameLimit,
    Statement,
    Value,
    EditorConfigSettings,
    Continuation,
    Indentation,
}

impl GapKind {
    const fn code(self) -> &'static str {
        match self {
            Self::Section => "ini-section-header-parse-error",
            Self::Key => "ini-key-name-parse-error",
            Self::NameLimit => "ini-name-length-limit",
            Self::Statement => "ini-statement-not-analyzed",
            Self::Value => "ini-value-semantics-not-analyzed",
            Self::EditorConfigSettings => "editorconfig-settings-not-analyzed",
            Self::Continuation => "ini-continuation-not-analyzed",
            Self::Indentation => "ini-indented-key-dialect-unverified",
        }
    }
}

struct Gap {
    start: usize,
    end: usize,
    kind: GapKind,
}

#[derive(Clone, Copy)]
struct ScanLimits {
    max_syntax_nodes: usize,
    max_name_bytes: usize,
    dialect: IniDialect,
}

fn record_gap(parsed: &mut ParsedSource, start: usize, end: usize, kind: GapKind) {
    parsed.skipped_regions = parsed.skipped_regions.saturating_add(1);
    parsed.last_gap_end = end;
    if parsed.gaps.len() < MAX_SCOPED_GAPS {
        parsed.gaps.push(Gap { start, end, kind });
    }
}

fn push_declaration(
    parsed: &mut ParsedSource,
    declaration: Declaration,
    max_syntax_nodes: usize,
) -> Result<usize, AdapterError> {
    let count = parsed
        .fact_count
        .checked_add(2)
        .and_then(|count| count.checked_add(declaration.written_values.len()))
        .filter(|count| *count <= max_syntax_nodes)
        .ok_or_else(|| failure("ini-syntax-node-limit"))?;
    parsed
        .declarations
        .try_reserve(1)
        .map_err(|_| SinkError::AllocationFailed)?;
    let index = parsed.declarations.len();
    parsed.declarations.push(declaration);
    parsed.fact_count = count;
    Ok(index)
}

fn scan_source(
    source: &[u8],
    dialect: IniDialect,
    max_syntax_nodes: usize,
    max_name_bytes: usize,
    cancellation: &Cancellation,
) -> Result<ParsedSource, AdapterError> {
    if max_syntax_nodes == 0 {
        return Err(failure("ini-syntax-node-limit"));
    }
    let text = std::str::from_utf8(source).map_err(|_| failure("invalid-utf8"))?;
    let mut parsed = ParsedSource {
        declarations: Vec::new(),
        fact_count: 1,
        skipped_regions: 0,
        gaps: Vec::new(),
        last_gap_end: 0,
    };
    let mut current_section = None;
    let mut unknown_section = false;
    let mut continued_value = Continuation::None;
    let mut line_start = 0;
    let limits = ScanLimits {
        max_syntax_nodes,
        max_name_bytes,
        dialect,
    };
    for (index, &byte) in source.iter().enumerate() {
        if index % CHECK_INTERVAL == 0 {
            cancellation.check()?;
        }
        if byte == b'\n' {
            scan_line(
                text.get(line_start..index).unwrap_or_default(),
                line_start,
                &mut current_section,
                &mut unknown_section,
                &mut continued_value,
                &mut parsed,
                limits,
            )?;
            line_start = index + 1;
        }
    }
    if line_start < source.len() {
        scan_line(
            text.get(line_start..).unwrap_or_default(),
            line_start,
            &mut current_section,
            &mut unknown_section,
            &mut continued_value,
            &mut parsed,
            limits,
        )?;
    }
    if let Some(section) = current_section {
        parsed.declarations[section].end = source.len();
    }
    if dialect == IniDialect::EditorConfig
        && parsed
            .declarations
            .iter()
            .any(|declaration| declaration.kind == DeclarationKind::Key)
    {
        record_gap(&mut parsed, 0, source.len(), GapKind::EditorConfigSettings);
    }
    cancellation.check()?;
    Ok(parsed)
}

fn scan_line(
    raw_line: &str,
    offset: usize,
    current_section: &mut Option<usize>,
    unknown_section: &mut bool,
    continued_value: &mut Continuation,
    parsed: &mut ParsedSource,
    limits: ScanLimits,
) -> Result<(), AdapterError> {
    let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
    let end = offset
        .checked_add(line.len())
        .ok_or_else(|| failure("ini-source-offset-limit"))?;
    let dialect = limits.dialect;
    let trimmed = dialect.trim_start(line);
    let leading = line.len() - trimmed.len();
    if matches!(continued_value, Continuation::Backslash) {
        if !trimmed.is_empty() {
            record_gap(parsed, offset, end, GapKind::Continuation);
        }
        if leading != 0 {
            *continued_value = if trimmed.trim_ascii_end().ends_with('\\') {
                Continuation::Backslash
            } else {
                Continuation::None
            };
            return Ok(());
        }
        *continued_value = Continuation::None;
    }
    if trimmed.is_empty() || is_comment(trimmed) {
        return Ok(());
    }
    if dialect == IniDialect::Pytest && leading != 0 {
        if let Continuation::PytestValue(owner) = *continued_value {
            let count = parsed
                .fact_count
                .checked_add(1)
                .filter(|count| *count <= limits.max_syntax_nodes)
                .ok_or_else(|| failure("ini-syntax-node-limit"))?;
            let key = &mut parsed.declarations[owner];
            key.written_values
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            let start = offset + leading;
            key.written_values
                .push((start, start + dialect.trim_end(trimmed).len()));
            key.end = end;
            parsed.fact_count = count;
        } else {
            record_gap(parsed, offset + leading, end, GapKind::Continuation);
        }
        return Ok(());
    }
    *continued_value = Continuation::None;
    if trimmed.starts_with('[') {
        if let Some(section) = current_section.take() {
            parsed.declarations[section].end = offset;
        }
        let close = trimmed.find(']');
        if let Some(close) = close {
            let name = trimmed.get(1..close).unwrap_or_default();
            // EditorConfig glob names and pytest section names preserve their whitespace.
            let (name, name_leading) = if dialect != IniDialect::Plain {
                (name, 0)
            } else {
                let without_leading = name.trim_ascii_start();
                (
                    without_leading.trim_ascii_end(),
                    name.len() - without_leading.len(),
                )
            };
            let suffix = dialect.trim_start(trimmed.get(close + 1..).unwrap_or_default());
            if static_name(name.as_bytes())
                && (suffix.is_empty() || dialect != IniDialect::EditorConfig && is_comment(suffix))
            {
                if name.len() > limits.max_name_bytes {
                    *unknown_section = true;
                    record_gap(parsed, offset + leading, end, GapKind::NameLimit);
                    return Ok(());
                }
                let name_start = offset + leading + 1 + name_leading;
                let section = push_declaration(
                    parsed,
                    Declaration {
                        kind: DeclarationKind::Section,
                        start: offset + leading,
                        end,
                        name_start,
                        name_end: name_start + name.len(),
                        written_values: Vec::new(),
                    },
                    limits.max_syntax_nodes,
                )?;
                *current_section = Some(section);
                *unknown_section = false;
                return Ok(());
            }
        }
        *unknown_section = true;
        record_gap(parsed, offset + leading, end, GapKind::Section);
        return Ok(());
    }
    if *unknown_section {
        record_gap(parsed, offset + leading, end, GapKind::Statement);
        return Ok(());
    }
    let delimiter = if dialect == IniDialect::Pytest {
        trimmed.find(['=', ':'])
    } else {
        trimmed.find('=')
    };
    let Some(equal) = delimiter else {
        record_gap(parsed, offset + leading, end, GapKind::Statement);
        return Ok(());
    };
    let name = dialect.trim_end(trimmed.get(..equal).unwrap_or_default());
    if !static_name(name.as_bytes()) {
        record_gap(parsed, offset + leading, end, GapKind::Key);
        return Ok(());
    }
    if name.len() > limits.max_name_bytes {
        record_gap(parsed, offset + leading, end, GapKind::NameLimit);
        return Ok(());
    }
    if leading != 0 && dialect == IniDialect::Plain {
        // An indentation-based multiline dialect could interpret this line as
        // a value continuation. Preserve the assignment shape but not certainty.
        record_gap(parsed, offset, end, GapKind::Indentation);
    }
    let value = trimmed.get(equal + 1..).unwrap_or_default();
    let mut written_values = Vec::new();
    if dialect != IniDialect::Plain {
        let without_leading = value.trim_start();
        let literal = without_leading.trim_end();
        let start = offset + leading + equal + 1 + value.len() - without_leading.len();
        if !literal.is_empty() {
            written_values
                .try_reserve(1)
                .map_err(|_| SinkError::AllocationFailed)?;
            written_values.push((start, start + literal.len()));
        }
    }
    let key = push_declaration(
        parsed,
        Declaration {
            kind: DeclarationKind::Key,
            start: offset + leading,
            end,
            name_start: offset + leading,
            name_end: offset + leading + name.len(),
            written_values,
        },
        limits.max_syntax_nodes,
    )?;
    if dialect == IniDialect::Pytest {
        *continued_value = Continuation::PytestValue(key);
    } else if dialect == IniDialect::Plain && !value.trim_ascii().is_empty() {
        record_gap(parsed, offset + leading + equal + 1, end, GapKind::Value);
        if value.trim_ascii_end().ends_with('\\') {
            *continued_value = Continuation::Backslash;
        }
    }
    Ok(())
}

fn is_comment(line: &str) -> bool {
    line.starts_with([';', '#'])
}

fn static_name(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|name| {
        !name.is_empty()
            && name.chars().all(|character| {
                !character.is_control()
                    && !matches!(
                        character,
                        '[' | ']' | '=' | ';' | '#' | '%' | '$' | '{' | '}'
                    )
            })
    })
}

fn gap_diagnostic_budget(request: &ParseRequest<'_>, used: StreamUsage) -> usize {
    let syntax = request.limits().syntax_stream();
    if used.batches() >= syntax.max_batches() {
        return 0;
    }
    let batch = syntax.batch();
    let ir = request.limits().ir();
    [
        MAX_SCOPED_GAPS,
        batch.max_diagnostics(),
        batch.max_diagnostic_bytes() / MAX_GAP_CODE_BYTES,
        batch.max_output_bytes() / MAX_GAP_ACCOUNTED_BYTES,
        syntax.max_diagnostics().saturating_sub(used.diagnostics()),
        syntax
            .max_diagnostic_bytes()
            .saturating_sub(used.diagnostic_bytes())
            / MAX_GAP_CODE_BYTES,
        syntax
            .max_string_bytes()
            .saturating_sub(used.string_bytes())
            / MAX_GAP_CODE_BYTES,
        syntax
            .max_output_bytes()
            .saturating_sub(used.output_bytes())
            / MAX_GAP_ACCOUNTED_BYTES,
        ir.max_diagnostics,
        ir.max_skipped_regions,
        ir.max_total_diagnostic_bytes / MAX_GAP_IR_BYTES,
    ]
    .into_iter()
    .min()
    .unwrap_or(0)
}

fn gap_diagnostic(
    full: &SourceRef,
    start: usize,
    end: usize,
    code: &str,
) -> Result<AdapterDiagnostic, AdapterError> {
    debug_assert!(code.len() <= MAX_GAP_CODE_BYTES);
    let span = source_span(full.span().file(), start, end)?;
    let source = SourceRef::new(
        full.repository(),
        full.generation(),
        span,
        full.content_hash(),
        None,
    );
    Ok(AdapterDiagnostic::new(
        DiagnosticCode::new(code).map_err(|_| failure("ini-diagnostic-code"))?,
        DiagnosticSeverity::Warning,
        Some(source),
        CoverageStatus::Bounded,
    ))
}

fn source_span(file: FileId, start: usize, end: usize) -> Result<SourceSpan, AdapterError> {
    let start = u64::try_from(start).map_err(|_| failure("ini-source-offset-limit"))?;
    let end = u64::try_from(end).map_err(|_| failure("ini-source-offset-limit"))?;
    SourceSpan::new(file, start, end).map_err(|_| failure("ini-source-span-invalid"))
}

fn label(value: &str) -> SyntaxKindLabel {
    SyntaxKindLabel::new(value).expect("fixed INI syntax label")
}

fn failure(value: &str) -> AdapterError {
    AdapterError::ProviderFailed {
        code: DiagnosticCode::new(value).expect("fixed INI diagnostic code"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootlight_adapter_sdk::{
        AnalysisLimits, AnalysisOutput, AnalysisRequest, BatchThresholds, GenerationBoundSnapshot,
        MemoryAdmissionPolicy, StreamLimits, execute_analysis,
    };
    use rootlight_adapter_treesitter::TreeSitterAnalyzer;
    use rootlight_ids::{GenerationId, derive_repository};
    use rootlight_ir::{
        BuildContextIdentity, ContainerRef, EntityKind, ExtensionSupport, IrLimits, OccurrenceRole,
        OccurrenceTarget, ProducerIdentity, validate_ir_document,
    };
    use rootlight_vfs::{RelativePath, RepositoryRoot};
    use std::{fs, path::Path, sync::Arc};

    const VUE_EDITORCONFIG: &[u8] =
        include_bytes!("../../rootlight-discovery/tests/fixtures/editorconfig/vue.editorconfig");

    fn analyze(
        source: &[u8],
        path: &str,
        max_nodes: usize,
    ) -> Result<AnalysisOutput, AdapterError> {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join(path), source).unwrap();
        let repository = derive_repository(b"editorconfig-value-evidence").id();
        let root = RepositoryRoot::open(repository, directory.path()).unwrap();
        let snapshot = root
            .snapshot(&RelativePath::parse(Path::new(path)).unwrap(), 65536)
            .unwrap();
        let source = SourceRef::new(
            repository,
            GenerationId::from_bytes([53; 20]),
            SourceSpan::new(snapshot.file(), 0, u64::try_from(source.len()).unwrap()).unwrap(),
            snapshot.content_hash(),
            None,
        );
        let parser = Arc::new(IniParseProvider::new(65536, 16384).unwrap());
        let language = LanguageId::new("ini").unwrap();
        let analyzer = TreeSitterAnalyzer::new(
            Arc::clone(&parser) as Arc<dyn ParseProvider>,
            ProducerIdentity::new("editorconfig-native-test", "1", content_hash(b"test")).unwrap(),
            language.clone(),
            "ini-native-structural-1",
            IniParseProvider::binary_digest(),
        )
        .unwrap();
        let stream = StreamLimits::new(
            128,
            4096,
            16 * 1024 * 1024,
            128,
            128 * 1024,
            1024 * 1024,
            BatchThresholds::new(64, 1024 * 1024, 32, 16 * 1024).unwrap(),
        )
        .unwrap();
        let limits = AnalysisLimits::new(
            65536,
            max_nodes,
            128,
            1,
            16 * 1024 * 1024,
            stream.clone(),
            stream,
            IrLimits::default(),
        )
        .unwrap();
        let request = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&snapshot, &source).unwrap(),
            language,
            EncodingId::utf8(),
            Vec::new(),
            AnalysisTier::TierD,
            BuildContextIdentity::new(content_hash(b"test-build")),
            &limits,
        )
        .unwrap()
        .with_generated_status(false);
        let cancellation = Cancellation::new();
        parser.required_syntax_fact_count(&request.to_parse_request(), &cancellation)?;
        let output = execute_analysis(
            &analyzer,
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &cancellation,
        )?;
        validate_ir_document(output.document(), limits.ir(), &ExtensionSupport::default()).unwrap();
        Ok(output)
    }

    #[test]
    fn original_editorconfig_uses_literal_ini_facts_and_exact_required_floor() {
        let source = VUE_EDITORCONFIG;
        assert_eq!(source.len(), 260);
        let dialect = IniDialect::EditorConfig;
        let parsed = scan_source(source, dialect, 32, 128, &Cancellation::new()).unwrap();
        assert_eq!(parsed.fact_count, 32);
        let names: Vec<_> = parsed
            .declarations
            .iter()
            .map(|declaration| &source[declaration.name_start..declaration.name_end])
            .collect();
        assert_eq!(
            names,
            [
                b"root".as_slice(),
                b"*",
                b"charset",
                b"indent_style",
                b"indent_size",
                b"end_of_line",
                b"insert_final_newline",
                b"trim_trailing_whitespace",
                b"*.md",
                b"insert_final_newline",
                b"trim_trailing_whitespace",
            ]
        );
        assert_eq!(parsed.skipped_regions, 1);
        assert_eq!(
            parsed.gaps[0].kind.code(),
            "editorconfig-settings-not-analyzed"
        );
        assert_eq!(
            (parsed.gaps[0].start, parsed.gaps[0].end),
            (0, source.len())
        );
        assert!(scan_source(source, dialect, 31, 128, &Cancellation::new()).is_err());
        let cancelled = Cancellation::new();
        cancelled.cancel(rootlight_cancel::CancellationReason::ClientRequest);
        assert!(scan_source(source, dialect, 32, 128, &cancelled).is_err());
    }

    #[test]
    fn pytest_continuations_keep_the_written_value_and_its_parent_field() {
        let source = concat!(
            "[pytest]\r\n",
            "markers =\r\n",
            "    physics: exercises the simulator\r\n",
            "    with_equals = literal # marker text\r\n",
            "addopts: -q\r\n",
        );
        for path in ["pytest.ini", ".pytest.ini"] {
            let output = analyze(source.as_bytes(), path, 32).unwrap();
            let document = output.document();
            let values = document
                .occurrences
                .iter()
                .filter(|row| row.role == OccurrenceRole::StringEvidence);
            let expected = [
                ("physics: exercises the simulator", "markers"),
                ("with_equals = literal # marker text", "markers"),
                ("-q", "addopts"),
            ];
            assert_eq!(values.clone().count(), expected.len());
            for (written, expected_owner) in expected {
                let start = source.find(written).unwrap();
                let value = values
                    .clone()
                    .find(|value| {
                        let span = value.source.span();
                        (span.start_byte(), span.end_byte())
                            == (start as u64, (start + written.len()) as u64)
                    })
                    .unwrap();
                let owner = document
                    .entities
                    .iter()
                    .find(|entity| Some(entity.id) == value.enclosing)
                    .unwrap();
                assert_eq!(owner.canonical_name, expected_owner);
            }
            assert!(
                !document
                    .entities
                    .iter()
                    .any(|entity| entity.canonical_name == "with_equals")
            );
            assert!(
                !document
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.detail == "ini-statement-not-analyzed")
            );
        }
        let plain = analyze(source.as_bytes(), "settings.ini", 32).unwrap();
        assert!(
            plain
                .document()
                .occurrences
                .iter()
                .all(|row| row.role != OccurrenceRole::StringEvidence)
        );
    }

    #[test]
    fn original_editorconfig_values_lower_with_exact_written_spans_and_owners() {
        let output = analyze(VUE_EDITORCONFIG, ".editorconfig", 32).unwrap();
        let document = output.document();
        let file = &document.files[0];
        let mut evidence: Vec<_> = document
            .occurrences
            .iter()
            .filter(|row| row.role == OccurrenceRole::StringEvidence)
            .collect();
        evidence.sort_unstable_by_key(|row| row.source.span().start_byte());
        let expected = [
            (37, 41, "true", "root", None),
            (60, 65, "utf-8", "charset", Some("*")),
            (82, 87, "space", "indent_style", Some("*")),
            (103, 104, "2", "indent_size", Some("*")),
            (120, 122, "lf", "end_of_line", Some("*")),
            (147, 151, "true", "insert_final_newline", Some("*")),
            (180, 184, "true", "trim_trailing_whitespace", Some("*")),
            (219, 224, "false", "insert_final_newline", Some("*.md")),
            (253, 258, "false", "trim_trailing_whitespace", Some("*.md")),
        ];
        assert_eq!(evidence.len(), expected.len());
        let mut field_ids = std::collections::BTreeSet::new();
        for (row, (start, end, literal, key, section)) in evidence.iter().zip(expected) {
            let span = row.source.span();
            assert_eq!((span.start_byte(), span.end_byte()), (start, end));
            assert_eq!(span.file(), file.id);
            assert_eq!(row.source.content_hash(), file.content_hash);
            assert_eq!(row.evidence.source.as_ref(), Some(&row.source));
            assert_eq!(row.syntax_kind, "ini.editorconfig_value.string");
            let written =
                &VUE_EDITORCONFIG[usize::try_from(start).unwrap()..usize::try_from(end).unwrap()];
            assert_eq!(written, literal.as_bytes());
            let text_hash = content_hash(written);
            assert_eq!(row.syntactic_text_hash, text_hash);
            assert_eq!(row.target, OccurrenceTarget::Unresolved { text_hash });
            let field = document
                .entities
                .iter()
                .find(|entity| Some(entity.id) == row.enclosing)
                .unwrap();
            assert_eq!(field.kind, EntityKind::Field);
            assert_eq!(field.canonical_name, key);
            assert!(field_ids.insert(field.id));
            if let Some(section) = section {
                let Some(ContainerRef::Entity(section_id)) = field.container else {
                    panic!("section-owned assignment expected");
                };
                let owner = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == section_id)
                    .unwrap();
                assert_eq!(owner.kind, EntityKind::DocumentSection);
                assert_eq!(owner.canonical_name, section);
            } else {
                assert_eq!(field.container, Some(ContainerRef::File(file.id)));
            }
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|definition| {
                        definition.role == OccurrenceRole::Definition
                            && definition.target
                                == (OccurrenceTarget::Resolved { symbol: field.id })
                    })
                    .count(),
                1
            );
        }
        assert_eq!(document.occurrences.len(), 20);
        assert!(document.skipped_regions.iter().any(|gap| {
            gap.detail == "editorconfig-settings-not-analyzed"
                && gap.source.span() == SourceSpan::new(file.id, 0, 260).unwrap()
        }));
        assert!(
            !document
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "ini-value-semantics-not-analyzed")
        );
        assert!(analyze(VUE_EDITORCONFIG, ".editorconfig", 31).is_err());
    }

    #[test]
    fn editorconfig_rhs_trims_whitespace_without_inventing_assignments() {
        let source = concat!(
            "\u{2003}# comment_decoy = ignored\r\n",
            "Root = TrUe\r\n",
            " [ * ]\t\r\n",
            "\tTheme \t= \u{2003}one = #two;three\\ \t\r\n",
            "  next = alpha\r\n",
            "\tempty = \t\r\n",
            " [*.txt]\t\r\n",
            " Theme = late\r\n",
            "[invalid] # inline comment\r\n",
            "trap = ghost\r\n",
        );
        let output = analyze(source.as_bytes(), ".editorconfig", 32).unwrap();
        let document = output.document();
        let mut literals: Vec<_> = document
            .occurrences
            .iter()
            .filter(|row| row.role == OccurrenceRole::StringEvidence)
            .map(|row| {
                let span = row.source.span();
                (
                    usize::try_from(span.start_byte()).unwrap(),
                    usize::try_from(span.end_byte()).unwrap(),
                )
            })
            .collect();
        literals.sort_unstable();
        assert_eq!(
            literals,
            ["TrUe", "one = #two;three\\", "alpha", "late"].map(|literal| {
                let start = source.find(literal).unwrap();
                (start, start + literal.len())
            })
        );
        assert!(
            document.entities.iter().any(|row| {
                row.kind == EntityKind::DocumentSection && row.canonical_name == " * "
            })
        );
        assert!(
            document
                .entities
                .iter()
                .any(|row| { row.kind == EntityKind::Field && row.canonical_name == "empty" })
        );
        assert!(!document.entities.iter().any(|row| {
            matches!(
                row.canonical_name.as_str(),
                "comment_decoy" | "invalid" | "trap"
            )
        }));
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "ini-section-header-parse-error")
        );
        assert!(!document.skipped_regions.iter().any(|gap| {
            matches!(
                gap.detail.as_str(),
                "ini-continuation-not-analyzed" | "ini-indented-key-dialect-unverified"
            )
        }));
        let plain = analyze(VUE_EDITORCONFIG, ".editorconfig.bak", 23).unwrap();
        assert_eq!(plain.document().occurrences.len(), 11);
        assert!(
            plain
                .document()
                .occurrences
                .iter()
                .all(|row| row.role == OccurrenceRole::Definition)
        );
        assert_eq!(
            plain
                .document()
                .skipped_regions
                .iter()
                .filter(|gap| gap.detail == "ini-value-semantics-not-analyzed")
                .count(),
            9
        );
    }

    #[test]
    fn editorconfig_extended_globs_remain_unproved_ini_sections() {
        for header in ["[*.{js,ts}]", "[[ab].rs]"] {
            let source = format!("{header}\nphantom=1\n[good]\nactual=2\n");
            let parsed = scan_source(
                source.as_bytes(),
                IniDialect::EditorConfig,
                16,
                128,
                &Cancellation::new(),
            )
            .unwrap();
            let names: Vec<_> = parsed
                .declarations
                .iter()
                .map(|declaration| &source.as_bytes()[declaration.name_start..declaration.name_end])
                .collect();
            assert_eq!(names, [b"good".as_slice(), b"actual"]);
            assert!(
                parsed
                    .gaps
                    .iter()
                    .any(|gap| gap.kind.code() == "ini-section-header-parse-error")
            );
            assert!(
                parsed
                    .gaps
                    .iter()
                    .any(|gap| gap.kind.code() == "ini-statement-not-analyzed")
            );
        }
    }

    #[test]
    fn literal_sections_and_keys_keep_exact_source_spans() {
        let source = b"; header\r\n[Network]\r\nHost = server\r\nPort=443\r\n[UI] # comment\r\nTheme=dark\r\n";
        let parsed = scan_source(source, IniDialect::Plain, 16, 64, &Cancellation::new()).unwrap();
        let names: Vec<_> = parsed
            .declarations
            .iter()
            .map(|declaration| &source[declaration.name_start..declaration.name_end])
            .collect();
        assert_eq!(
            names,
            [b"Network".as_slice(), b"Host", b"Port", b"UI", b"Theme",]
        );
        assert_eq!(parsed.fact_count, 11);
        assert_eq!(parsed.skipped_regions, 3);
        assert!(parsed.declarations[0].end <= parsed.declarations[3].start);
        assert!(scan_source(source, IniDialect::Plain, 10, 64, &Cancellation::new()).is_err());
    }

    #[test]
    fn malformed_headers_quarantine_keys_until_next_verified_section() {
        let source = b"[valid]\na=1\n[broken\nphantom=2\n[again]\nb=3\n";
        let parsed = scan_source(source, IniDialect::Plain, 16, 64, &Cancellation::new()).unwrap();
        let names: Vec<_> = parsed
            .declarations
            .iter()
            .map(|declaration| &source[declaration.name_start..declaration.name_end])
            .collect();
        assert_eq!(names, [b"valid".as_slice(), b"a", b"again", b"b"]);
        assert!(parsed.gaps.iter().any(|gap| {
            gap.kind.code() == "ini-section-header-parse-error"
                && &source[gap.start..gap.end] == b"[broken"
        }));
        assert!(parsed.gaps.iter().any(|gap| {
            gap.kind.code() == "ini-statement-not-analyzed"
                && &source[gap.start..gap.end] == b"phantom=2"
        }));
    }

    #[test]
    fn comments_values_and_continuations_never_invent_keys() {
        let source = b"# fake=1\n[section]\n  actual=1\nkey=before\\\n  phantom=2\n  continuation\nother=3\n";
        let parsed = scan_source(source, IniDialect::Plain, 16, 64, &Cancellation::new()).unwrap();
        let names: Vec<_> = parsed
            .declarations
            .iter()
            .map(|declaration| &source[declaration.name_start..declaration.name_end])
            .collect();
        assert_eq!(names, [b"section".as_slice(), b"actual", b"key", b"other"]);
        assert!(parsed.skipped_regions >= 6);
        assert!(parsed.gaps.iter().any(|gap| {
            gap.kind.code() == "ini-indented-key-dialect-unverified"
                && &source[gap.start..gap.end] == b"  actual=1"
        }));
        assert!(parsed.gaps.iter().any(|gap| {
            gap.kind.code() == "ini-continuation-not-analyzed"
                && &source[gap.start..gap.end] == b"  phantom=2"
        }));
    }

    #[test]
    fn trailing_path_separator_does_not_hide_an_unindented_section() {
        let source = b"[first]\nRoot=C:\\folder\\\n[second]\nName=value\n";
        let parsed = scan_source(source, IniDialect::Plain, 16, 64, &Cancellation::new()).unwrap();
        let names: Vec<_> = parsed
            .declarations
            .iter()
            .map(|declaration| &source[declaration.name_start..declaration.name_end])
            .collect();
        assert_eq!(names, [b"first".as_slice(), b"Root", b"second", b"Name"]);
        assert!(parsed.gaps.iter().any(|gap| {
            gap.kind.code() == "ini-continuation-not-analyzed"
                && &source[gap.start..gap.end] == b"[second]"
        }));
    }

    #[test]
    fn many_unanalyzed_values_keep_bounded_gap_summary() {
        let source = b"key=value\n".repeat(MAX_SCOPED_GAPS + 8);
        let parsed =
            scan_source(&source, IniDialect::Plain, 128, 64, &Cancellation::new()).unwrap();
        assert_eq!(parsed.skipped_regions, MAX_SCOPED_GAPS + 8);
        assert_eq!(parsed.gaps.len(), MAX_SCOPED_GAPS);
        assert_eq!(parsed.last_gap_end, source.len() - 1);
    }

    #[test]
    fn oversized_names_have_explicit_gaps_instead_of_disappearing() {
        let source = b"[LongSection]\na=1\n[ok]\nLongKey=2\nshort=3\n";
        let parsed = scan_source(source, IniDialect::Plain, 16, 5, &Cancellation::new()).unwrap();
        let names: Vec<_> = parsed
            .declarations
            .iter()
            .map(|declaration| &source[declaration.name_start..declaration.name_end])
            .collect();
        assert_eq!(names, [b"ok".as_slice(), b"short"]);
        let limited: Vec<_> = parsed
            .gaps
            .iter()
            .filter(|gap| gap.kind.code() == "ini-name-length-limit")
            .map(|gap| &source[gap.start..gap.end])
            .collect();
        assert_eq!(limited, [b"[LongSection]".as_slice(), b"LongKey=2"]);
        assert!(static_name("key_π".as_bytes()));
        assert!(!static_name("bad\u{0085}".as_bytes()));
    }

    #[test]
    fn diagnostic_codes_fit_stream_budget() {
        for kind in [
            GapKind::Section,
            GapKind::Key,
            GapKind::NameLimit,
            GapKind::Statement,
            GapKind::Value,
            GapKind::EditorConfigSettings,
            GapKind::Continuation,
            GapKind::Indentation,
        ] {
            assert!(kind.code().len() <= MAX_GAP_CODE_BYTES);
        }
        assert!("ini-gap-diagnostic-limit".len() <= MAX_GAP_CODE_BYTES);
    }
}
