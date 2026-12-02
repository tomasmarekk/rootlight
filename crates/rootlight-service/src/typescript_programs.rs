//! Captures compiler programs from the same immutable sources as normal indexing.
//! Retained packets remain compiler observations; build-context gaps are preserved
//! until the resolver can establish the stronger authority each import requires.

use super::*;

mod vue_alias_ir;
use rootlight_adapters::typescript_program::{
    ReviewedVueCompilerContext, ReviewedVueCompilerExecution, TypeScriptProgramCaptureResponse,
    TypeScriptProgramError, TypeScriptProgramLookup, TypeScriptProgramRequest,
    TypeScriptProgramResult, TypeScriptProgramSource, decode_typescript_program_result,
};
use rootlight_ir::{
    MAX_TYPESCRIPT_PROGRAM_EXPANDED_LOOKUP_BYTES, TypeScriptProgramCaptureChunk,
    TypeScriptProgramCaptureKind, new_typescript_program_capture_envelope,
};

const RULE: &str = "typescript.compiler-program-capture/1";
const CHUNK_BYTES: usize = 128 * 1024;

pub(crate) mod callable_fields;
mod import_fields;
mod jsx;
mod keys;
mod library_keys;
mod local_keys;
mod projection;
mod property;

#[cfg(test)]
mod tests;

/// Host-authorized compiler execution over captured data, independent of index mode.
///
/// Implementations must enforce native isolation, authenticate the complete tool
/// bundle and execute no repository code. A packet is not a build certificate.
pub trait FirstSliceTypeScriptProgramProvider: Send + Sync {
    /// Identifies the exact executor, tool bundle and resource policy.
    fn identity(&self) -> ContentHash;

    /// Returns immutable profiles, libraries and limits with no project sources.
    fn request_template(&self) -> &TypeScriptProgramRequest;

    /// Executes the request and returns its bounded compiler response.
    ///
    /// # Errors
    /// Returns cancellation or an unavailable native/compiler boundary. Repository
    /// text and child diagnostics must not be incorporated into public errors.
    fn capture(
        &self,
        request: &TypeScriptProgramRequest,
        cancellation: &Cancellation,
    ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError>;

    /// Executes the capture over the service's authenticated current project snapshots.
    ///
    /// Existing providers may use the request alone. Snapshot-aware providers can
    /// join host policy against the raw physical sources before an opt-in capture.
    ///
    /// # Errors
    /// Returns cancellation or an unavailable native/compiler boundary.
    fn capture_with_project_snapshots(
        &self,
        request: &TypeScriptProgramRequest,
        _repository: RepositoryId,
        _generation: GenerationId,
        _sources: &[GenerationBoundSnapshot<'_>],
        cancellation: &Cancellation,
    ) -> Result<Vec<u8>, FirstSliceTypeScriptProgramError> {
        self.capture(request, cancellation)
    }

    /// Captures immutable inputs and preserves native reviewed execution provenance.
    ///
    /// The default forwards the existing transport bytes without authority.
    ///
    /// # Errors
    /// Returns a provider capture failure or cooperative cancellation.
    fn capture_with_execution_provenance(
        &self,
        request: &TypeScriptProgramRequest,
        repository: RepositoryId,
        generation: GenerationId,
        sources: &[GenerationBoundSnapshot<'_>],
        cancellation: &Cancellation,
    ) -> Result<TypeScriptProgramCaptureResponse, FirstSliceTypeScriptProgramError> {
        self.capture_with_project_snapshots(request, repository, generation, sources, cancellation)
            .map(TypeScriptProgramCaptureResponse::stock)
    }
}

/// Source-free failures reported by a compiler-program provider.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FirstSliceTypeScriptProgramError {
    /// Native execution, immutable tool inputs or compiler capture are unavailable.
    #[error("typescript compiler program capture unavailable")]
    Unavailable,
    /// Cancellation remains cancellation rather than selecting a fallback.
    #[error(transparent)]
    Cancelled(#[from] rootlight_cancel::Cancelled),
}

pub(super) struct ConfiguredProvider {
    provider: Arc<dyn FirstSliceTypeScriptProgramProvider>,
    template: TypeScriptProgramRequest,
    executor: ContentHash,
    identity: ContentHash,
}

impl ConfiguredProvider {
    pub(super) fn new(
        provider: Arc<dyn FirstSliceTypeScriptProgramProvider>,
        cancellation: &Cancellation,
    ) -> Result<Self, FirstSliceError> {
        let template = provider.request_template();
        let encoded = template
            .encode_template(cancellation)
            .map_err(program_error)?;
        let template = template.clone();
        let executor = provider.identity();
        // Admission semantics participate alongside the executor and template.
        let identity = hash_static_components(&[
            b"rootlight.typescript-program-provider/18",
            executor.as_bytes(),
            &encoded,
        ])?;
        Ok(Self {
            provider,
            template,
            executor,
            identity,
        })
    }

    pub(super) fn identity(&self) -> Result<ContentHash, FirstSliceError> {
        if self.provider.identity() != self.executor
            || self.provider.request_template() != &self.template
        {
            return Err(FirstSliceError::Identity);
        }
        Ok(self.identity)
    }

    pub(super) fn fingerprint(&self) -> Result<InputFingerprint, FirstSliceError> {
        Ok(InputFingerprint::new(
            InputKey::CompilerOptions(
                derive_fact("rootlight.typescript.program-input", RULE.as_bytes()).id(),
            ),
            self.identity()?,
        ))
    }

    #[cfg(test)]
    pub(super) fn capture(
        &self,
        document: &mut NormalizedIrDocument,
        sources: &[RustSourceInput],
        analysis: &rootlight_adapter_sdk::AnalysisLimits,
        parser: Option<&dyn StructuralPreflight>,
        cancellation: &Cancellation,
        admission: &mut dyn FnMut(u64) -> Result<(), FirstSliceError>,
    ) -> Result<(), FirstSliceError> {
        self.capture_with_routes(
            document,
            sources,
            analysis,
            parser,
            None,
            cancellation,
            admission,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the capture shares the structural and compiler source frame"
    )]
    pub(super) fn capture_with_routes(
        &self,
        document: &mut NormalizedIrDocument,
        sources: &[RustSourceInput],
        analysis: &rootlight_adapter_sdk::AnalysisLimits,
        parser: Option<&dyn StructuralPreflight>,
        routes: Option<&TypeScriptProjectRoutes<'_>>,
        cancellation: &Cancellation,
        admission: &mut dyn FnMut(u64) -> Result<(), FirstSliceError>,
    ) -> Result<(), FirstSliceError> {
        check_cancellation(cancellation)?;
        let limits = analysis.ir();
        if !document
            .files
            .iter()
            .any(|file| matches!(file.language.as_str(), "javascript" | "typescript"))
        {
            return Ok(());
        }
        let identity = self.identity()?;
        if sources.len() > 4096 {
            return Err(FirstSliceError::Limits);
        }
        // This is an admitted peak, not a blanket free-memory reservation. It
        // covers request text, serialized packets, decoded observations and IR
        // packet chunks while the immutable original snapshots remain owned.
        let packet_limit =
            rootlight_adapters::typescript_program::TYPESCRIPT_PROGRAM_MAX_REQUEST_BYTES;
        let mut peak = packet_limit
            .checked_mul(12)
            .ok_or(FirstSliceError::Limits)?;
        if self.template.lookup_encoding.is_some() {
            // The typed service retains one logical row per position. The expanded
            // JSON cap covers its text and the row allowance covers owned storage.
            let row_overhead = size_of::<TypeScriptProgramLookup>() + 4 * size_of::<usize>();
            peak = self
                .template
                .limits
                .max_lookups
                .checked_mul(row_overhead)
                .and_then(|rows| rows.checked_add(MAX_TYPESCRIPT_PROGRAM_EXPANDED_LOOKUP_BYTES))
                .and_then(|expansion| peak.checked_add(expansion))
                .ok_or(FirstSliceError::Limits)?;
        }
        peak = sources
            .len()
            .checked_mul(size_of::<GenerationBoundSnapshot<'_>>())
            .and_then(|snapshot_bytes| peak.checked_add(snapshot_bytes))
            .ok_or(FirstSliceError::Limits)?;
        admission(u64::try_from(peak).map_err(|_| FirstSliceError::Limits)?)?;
        let mut request = self.template.clone();
        request.request_id = format!("generation-{}", document.generation);
        let mut text_bytes = request
            .libraries
            .iter()
            .try_fold(0_usize, |total, library| {
                total
                    .checked_add(library.text.len())
                    .ok_or(FirstSliceError::Limits)
            })?;
        request
            .sources
            .try_reserve_exact(sources.len())
            .map_err(|_| FirstSliceError::Limits)?;
        let files = document
            .files
            .iter()
            .map(|file| (file.id, file))
            .collect::<BTreeMap<_, _>>();
        let mut source_refs = Vec::new();
        source_refs
            .try_reserve_exact(sources.len())
            .map_err(|_| FirstSliceError::Limits)?;
        let mut project_snapshots = Vec::new();
        project_snapshots
            .try_reserve_exact(sources.len())
            .map_err(|_| FirstSliceError::Limits)?;
        for source in sources {
            check_cancellation(cancellation)?;
            let snapshot = &source.snapshot;
            let Some(file) = files.get(&snapshot.file()) else {
                return Err(FirstSliceError::Identity);
            };
            if file.content_hash != snapshot.content_hash()
                || file.path != snapshot.path().as_str()
                || file.byte_length
                    != u64::try_from(snapshot.content().len())
                        .map_err(|_| FirstSliceError::Limits)?
            {
                return Err(FirstSliceError::Identity);
            }
            let Some(view) = rootlight_vfs::SourceText::parse(snapshot.content(), cancellation)
                .map_err(|error| FirstSliceError::Cancelled(error.reason()))?
            else {
                return Err(FirstSliceError::Adapter);
            };
            let mut text = String::new();
            for (index, character) in view.chars().enumerate() {
                if index % 1024 == 0 {
                    check_cancellation(cancellation)?;
                }
                if text
                    .len()
                    .checked_add(character.len_utf8())
                    .is_none_or(|length| length > 1024 * 1024)
                {
                    return Err(FirstSliceError::Limits);
                }
                text_bytes = text_bytes
                    .checked_add(character.len_utf8())
                    .filter(|bytes| *bytes <= packet_limit)
                    .ok_or(FirstSliceError::Limits)?;
                text.try_reserve(character.len_utf8())
                    .map_err(|_| FirstSliceError::Limits)?;
                text.push(character);
            }
            request.sources.push(TypeScriptProgramSource {
                path: snapshot.path().as_str().to_owned(),
                text,
                file_id: snapshot.file().to_string(),
                content_hash: snapshot.content_hash().to_string(),
            });
            let source_ref = SourceRef::new(
                document.repository,
                document.generation,
                SourceSpan::new(snapshot.file(), 0, file.byte_length)
                    .map_err(|_| FirstSliceError::Identity)?,
                snapshot.content_hash(),
                None,
            );
            project_snapshots.push(
                GenerationBoundSnapshot::new(snapshot, &source_ref)
                    .map_err(|_| FirstSliceError::Identity)?,
            );
            source_refs.push(source_ref);
        }
        request
            .sources
            .sort_unstable_by(|left, right| left.path.cmp(&right.path));
        let encoded = request.encode(cancellation).map_err(program_error)?;
        project_snapshots
            .sort_unstable_by(|left, right| left.path().as_str().cmp(right.path().as_str()));
        let output = match self.provider.capture_with_execution_provenance(
            &request,
            document.repository,
            document.generation,
            &project_snapshots,
            cancellation,
        ) {
            Ok(response) => response,
            Err(FirstSliceTypeScriptProgramError::Cancelled(error)) => {
                return Err(FirstSliceError::Cancelled(error.reason()));
            }
            Err(FirstSliceTypeScriptProgramError::Unavailable) => {
                return Err(FirstSliceError::Adapter);
            }
        };
        self.identity()?;
        let (response, capture, reviewed) = checked_execution_capture(
            output,
            &request,
            ReviewedVueCompilerContext {
                repository: document.repository,
                generation: document.generation,
                executor: self.executor,
                bundle: bundle_digest(request.bundle_digest())?,
            },
            &project_snapshots,
            cancellation,
        )?;
        source_refs.sort_unstable();
        source_refs.dedup();
        let mut provenance = ProvenanceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: document.repository,
            generation: document.generation,
            producer_kind: ProducerKind::Compiler,
            producer: ProducerIdentity::new("rootlight-typescript-program", "1", identity)
                .map_err(|_| FirstSliceError::Identity)?,
            binary_digest: bundle_digest(&request.compiler.bundle_digest)?,
            frontend_version: Some(request.compiler.version.clone()),
            language: "typescript".to_owned(),
            tier: AnalysisTier::TierB,
            build_context: BuildContextIdentity::new(identity),
            input_sources: source_refs,
            evidence_sources: Vec::new(),
            derivation_parents: Vec::new(),
            rule: Some(RULE.to_owned()),
        };
        provenance.id =
            derive_provenance_record_id(&provenance).map_err(|_| FirstSliceError::Identity)?;
        let mut plan = NormalizedIrDocument::empty(document.repository, document.generation);
        plan.version = document.version;
        plan.provenance.push(provenance);
        append_packet(
            &mut plan,
            TypeScriptProgramCaptureKind::Request,
            &encoded,
            identity,
        )?;
        let response_start = plan.extensions.len();
        append_packet(
            &mut plan,
            TypeScriptProgramCaptureKind::Response,
            &response,
            identity,
        )?;
        let response_end = plan.extensions.len();
        let projected = projection::project(
            document,
            &request,
            &capture,
            sources,
            &plan,
            limits,
            cancellation,
            admission,
        )?;
        plan.extensions
            .try_reserve(projected.len())
            .map_err(|_| FirstSliceError::Limits)?;
        plan.extensions.extend(projected);
        let projected = keys::project(
            document,
            &capture,
            sources,
            &plan,
            limits,
            cancellation,
            admission,
        )?;
        plan.extensions
            .try_reserve(projected.len())
            .map_err(|_| FirstSliceError::Limits)?;
        plan.extensions.extend(projected);
        let projected = jsx::project(
            document,
            &request,
            &capture,
            sources,
            &plan,
            limits,
            cancellation,
            admission,
        )?;
        plan.extensions
            .try_reserve(projected.len())
            .map_err(|_| FirstSliceError::Limits)?;
        plan.extensions.extend(projected);
        callable_fields::project(
            document,
            &request,
            &capture,
            sources,
            &mut plan,
            limits,
            cancellation,
            admission,
        )?;
        let projected = property::project(
            document,
            &request,
            &capture,
            sources,
            &plan,
            limits,
            cancellation,
            admission,
        )?;
        plan.extensions
            .try_reserve(projected.len())
            .map_err(|_| FirstSliceError::Limits)?;
        plan.extensions.extend(projected);
        let local_bindings = capture.programs.iter().any(|program| {
            program
                .local_keys
                .as_ref()
                .is_some_and(|rows| !rows.is_empty())
        });
        let library_keys_present = capture.programs.iter().any(|program| {
            program
                .library_keys
                .as_ref()
                .is_some_and(|rows| !rows.is_empty())
        });
        if local_bindings || library_keys_present {
            let native = library_keys::NativeIndex::new(document, cancellation, local_bindings)?;
            let projected = library_keys::project(
                document,
                &request,
                &capture,
                sources,
                &plan,
                limits,
                cancellation,
                admission,
                &native,
            )?;
            plan.extensions
                .try_reserve(projected.len())
                .map_err(|_| FirstSliceError::Limits)?;
            plan.extensions.extend(projected);
            let projected = local_keys::project(
                document,
                &request,
                &capture,
                sources,
                &plan,
                limits,
                cancellation,
                admission,
                &native,
            )?;
            plan.extensions
                .try_reserve(projected.len())
                .map_err(|_| FirstSliceError::Limits)?;
            plan.extensions.extend(projected);
        }
        if let (Some(review), Some(parser)) = (reviewed.as_ref(), parser) {
            let projection = vue_alias_ir::project(
                document,
                vue_alias_ir::Capture {
                    request: &request,
                    result: &capture,
                    snapshots: &project_snapshots,
                    review,
                    compiler: &plan.provenance[0],
                    response: &plan.extensions[response_start..response_end],
                },
                parser,
                analysis,
                cancellation,
                admission,
            )?;
            plan.version = plan.version.max(projection.version);
            plan.entities.extend(projection.entities);
            plan.occurrences.extend(projection.occurrences);
            plan.relations.extend(projection.relations);
            plan.provenance.extend(projection.provenance);
            plan.extensions.extend(projection.extensions);
        }
        let usage = rootlight_ir::IrDocumentUsage::measure(document, limits)
            .map_err(|_| FirstSliceError::Limits)?;
        let additional = rootlight_ir::IrDocumentUsage::measure(&plan, limits)
            .map_err(|_| FirstSliceError::Limits)?;
        usage
            .checked_add(additional, limits)
            .map_err(|_| FirstSliceError::Limits)?;
        document
            .provenance
            .try_reserve(plan.provenance.len())
            .map_err(|_| FirstSliceError::Limits)?;
        document
            .extensions
            .try_reserve(plan.extensions.len())
            .map_err(|_| FirstSliceError::Limits)?;
        document
            .entities
            .try_reserve(plan.entities.len())
            .map_err(|_| FirstSliceError::Limits)?;
        document
            .occurrences
            .try_reserve(plan.occurrences.len())
            .map_err(|_| FirstSliceError::Limits)?;
        document
            .relations
            .try_reserve(plan.relations.len())
            .map_err(|_| FirstSliceError::Limits)?;
        let compiler = plan.provenance[0].id;
        let response_chunk = plan.extensions[response_start].id;
        document.version = document.version.max(plan.version);
        document.entities.extend(plan.entities);
        document.occurrences.extend(plan.occurrences);
        document.relations.extend(plan.relations);
        document.provenance.extend(plan.provenance);
        document.extensions.extend(plan.extensions);
        import_fields::project(
            document,
            &request,
            &capture,
            sources,
            compiler,
            response_chunk,
            routes,
            reviewed.as_ref(),
            limits,
            cancellation,
            admission,
        )
    }
}

fn program_error(
    error: rootlight_adapters::typescript_program::TypeScriptProgramError,
) -> FirstSliceError {
    match error {
        rootlight_adapters::typescript_program::TypeScriptProgramError::Cancelled(error) => {
            FirstSliceError::Cancelled(error.reason())
        }
        _ => FirstSliceError::Adapter,
    }
}

fn checked_execution_capture(
    output: TypeScriptProgramCaptureResponse,
    request: &TypeScriptProgramRequest,
    expected: ReviewedVueCompilerContext,
    snapshots: &[GenerationBoundSnapshot<'_>],
    cancellation: &Cancellation,
) -> Result<
    (
        Vec<u8>,
        TypeScriptProgramResult,
        Option<ReviewedVueCompilerExecution>,
    ),
    FirstSliceError,
> {
    let (response, reviewed) = output
        .into_checked(expected, snapshots, cancellation)
        .map_err(|error| match error {
            TypeScriptProgramError::Identity => FirstSliceError::Identity,
            error => program_error(error),
        })?;
    let capture = decode_typescript_program_result(request, &response, cancellation)
        .map_err(program_error)?;
    check_reviewed_vue_witnesses(&capture, reviewed.as_ref(), cancellation)?;
    Ok((response, capture, reviewed))
}

fn check_reviewed_vue_witnesses(
    capture: &TypeScriptProgramResult,
    review: Option<&ReviewedVueCompilerExecution>,
    cancellation: &Cancellation,
) -> Result<(), FirstSliceError> {
    let mut witnessed = false;
    for program in &capture.programs {
        check_cancellation(cancellation)?;
        let Some(rows) = &program.vue_template_witnesses else {
            continue;
        };
        let paths = review
            .ok_or(FirstSliceError::Identity)?
            .endpoints()
            .each_ref()
            .map(|endpoint| endpoint.virtual_path.as_str());
        witnessed = true;
        for row in rows {
            check_cancellation(cancellation)?;
            if [
                row.entry.path.as_str(),
                row.runtime_installer.path.as_str(),
                row.compiler.path.as_str(),
            ] != paths
            {
                return Err(FirstSliceError::Identity);
            }
        }
    }
    if witnessed != review.is_some() {
        return Err(FirstSliceError::Identity);
    }
    Ok(())
}

fn bundle_digest(value: &str) -> Result<ContentHash, FirstSliceError> {
    let mut bytes = [0_u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let pair = value
            .get(index * 2..index * 2 + 2)
            .ok_or(FirstSliceError::Identity)?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| FirstSliceError::Identity)?;
    }
    Ok(ContentHash::from_bytes(bytes))
}

fn append_packet(
    plan: &mut NormalizedIrDocument,
    kind: TypeScriptProgramCaptureKind,
    bytes: &[u8],
    identity: ContentHash,
) -> Result<(), FirstSliceError> {
    let text = std::str::from_utf8(bytes).map_err(|_| FirstSliceError::Adapter)?;
    let packet_hash = content_hash(bytes);
    let provenance = plan.provenance[0].id;
    let mut start = 0_usize;
    let mut index = 0;
    while start < text.len() {
        let mut end = start.saturating_add(CHUNK_BYTES).min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let chunk = TypeScriptProgramCaptureChunk {
            kind,
            provider: identity,
            packet_hash,
            packet_bytes: bytes.len(),
            index,
            text: text[start..end].to_owned(),
        };
        plan.extensions
            .try_reserve(1)
            .map_err(|_| FirstSliceError::Limits)?;
        plan.extensions.push(
            new_typescript_program_capture_envelope(
                plan.repository,
                plan.generation,
                provenance,
                identity,
                &chunk,
            )
            .map_err(|_| FirstSliceError::Identity)?,
        );
        start = end;
        index += 1;
    }
    Ok(())
}
