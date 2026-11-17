//! Complete retained occurrence evidence for an exact immutable physical field.
//! Source identity and every target variant survive the wire unchanged; the
//! client refuses cropped candidate sets and mismatched producer custody.

use super::*;

/// Closed normalized roles accepted by exact-source occurrence queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OccurrenceRole {
    /// Defining occurrence.
    Definition,
    /// Non-defining declaration.
    Declaration,
    /// General reference.
    Reference,
    /// Call site.
    CallSite,
    /// Type use.
    TypeUse,
    /// Import use.
    ImportUse,
    /// Write.
    Write,
    /// Read.
    Read,
    /// Inheritance use.
    InheritanceUse,
    /// Implementation use.
    ImplementationUse,
    /// Decorator or annotation use.
    DecoratorUse,
    /// Macro use.
    MacroUse,
    /// Route use.
    RouteUse,
    /// Test use.
    TestUse,
    /// Documentation evidence.
    Documentation,
    /// String-literal evidence.
    StringEvidence,
}

impl OccurrenceRole {
    fn wire(self) -> i32 {
        match self {
            Self::Definition => 1,
            Self::Declaration => 2,
            Self::Reference => 3,
            Self::CallSite => 4,
            Self::TypeUse => 5,
            Self::ImportUse => 6,
            Self::Write => 7,
            Self::Read => 8,
            Self::InheritanceUse => 9,
            Self::ImplementationUse => 10,
            Self::DecoratorUse => 11,
            Self::MacroUse => 12,
            Self::RouteUse => 13,
            Self::TestUse => 14,
            Self::Documentation => 15,
            Self::StringEvidence => 16,
        }
    }
    fn parse(value: i32) -> Result<Self, ClientError> {
        match value {
            1 => Ok(Self::Definition),
            2 => Ok(Self::Declaration),
            3 => Ok(Self::Reference),
            4 => Ok(Self::CallSite),
            5 => Ok(Self::TypeUse),
            6 => Ok(Self::ImportUse),
            7 => Ok(Self::Write),
            8 => Ok(Self::Read),
            9 => Ok(Self::InheritanceUse),
            10 => Ok(Self::ImplementationUse),
            11 => Ok(Self::DecoratorUse),
            12 => Ok(Self::MacroUse),
            13 => Ok(Self::RouteUse),
            14 => Ok(Self::TestUse),
            15 => Ok(Self::Documentation),
            16 => Ok(Self::StringEvidence),
            _ => Err(ClientError::InvalidResponseCorrelation),
        }
    }
}

/// Unmodified retained target evidence; complete enumeration does not strengthen ambiguity.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OccurrenceTarget {
    /// One retained resolved symbol.
    Resolved {
        /// Original retained symbol identity, without re-resolution.
        symbol: SymbolId,
    },
    /// Every materialized retained candidate with its original pre-bound count.
    Candidates {
        /// Every materialized candidate in its retained order.
        symbols: Vec<SymbolId>,
        /// Original pre-bound pool size, independent of the materialized vector.
        total_count: u64,
        /// Retained target coverage, independent of query enumeration completeness.
        completeness: CoverageStatus,
    },
    /// Original unresolved spelling hash.
    Unresolved {
        /// Original spelling digest when no target is retained.
        text_hash: ContentHash,
    },
}

/// A retained typed derivation parent identity, without graph expansion.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum OccurrenceFactRef {
    /// File fact identity.
    File(FileId),
    /// Entity identity.
    Entity(SymbolId),
    /// Non-entity fact identity.
    Fact(FactId),
}

/// Original occurrence evidence, without reinterpretation or recursive expansion.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct OccurrenceEvidence {
    /// Direct retained source evidence, when present.
    pub source: Option<SourceReference>,
    /// Ordered typed retained parent identities.
    pub derivation: Vec<OccurrenceFactRef>,
}

/// One exact-source retained normalized occurrence.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SourceOccurrence {
    /// Original occurrence fact identity.
    pub id: FactId,
    /// Owning repository.
    pub repository: RepositoryId,
    /// Owning immutable generation.
    pub generation: GenerationId,
    /// Physical file identity.
    pub file: FileId,
    /// Exact retained source, including any advisory line hint.
    pub source: SourceReference,
    /// Retained role.
    pub role: OccurrenceRole,
    /// Retained enclosing owner, when present.
    pub enclosing: Option<SymbolId>,
    /// Unmodified retained target variant.
    pub target: OccurrenceTarget,
    /// Original spelling hash.
    pub syntactic_text_hash: ContentHash,
    /// Producer-defined syntax label, treated as untrusted data.
    pub syntax_kind: String,
    /// Actual provenance fact identity in the response table.
    pub provenance: FactId,
    /// Original calibrated confidence, from zero through one thousand.
    pub confidence: u16,
    /// Direct source or typed parent evidence.
    pub evidence: OccurrenceEvidence,
}

/// Compact actual producer custody, keyed by the original provenance fact identity.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct OccurrenceProducer {
    /// Original provenance identity.
    pub id: FactId,
    /// Owning repository.
    pub repository: RepositoryId,
    /// Owning immutable generation.
    pub generation: GenerationId,
    /// Closed producer-kind label.
    pub producer_kind: String,
    /// Retained source-free producer name.
    pub producer_name: String,
    /// Retained producer version.
    pub producer_version: String,
    /// Retained configuration identity.
    pub configuration_hash: ContentHash,
    /// Actual producing artifact identity.
    pub binary_digest: ContentHash,
    /// Retained optional frontend version.
    pub frontend_version: Option<String>,
    /// Retained language label.
    pub language: String,
    /// Original analysis tier.
    pub tier: AnalysisTier,
    /// Original interpretation context digest.
    pub build_context_digest: ContentHash,
    /// Original optional rule label.
    pub rule: Option<String>,
}

/// Producer-accounted read work, independent of the final public JSON envelope.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SourceOccurrencesUsage {
    /// File, occurrence, producer and candidate entries inspected.
    pub rows: u64,
    /// Complete returned occurrence count.
    pub results: u64,
    /// Zero: no source text is returned or fetched.
    pub source_bytes: u64,
    /// Conservative read and response workspace accounting.
    pub memory_upper_bytes: u64,
    /// Exact serialized backend DTO bytes.
    pub json_bytes: u64,
    /// Conservative backend token accounting.
    pub estimated_tokens: u64,
    /// Measured backend execution time.
    pub elapsed_micros: u64,
}

/// Complete retained occurrence enumeration for one exact source field.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CodeOccurrencesResult {
    /// Repository owning the exact selected source.
    pub repository: RepositoryId,
    /// Exact immutable generation owning every returned record.
    pub generation: GenerationId,
    /// Authenticated query field; line hints remain advisory.
    pub source: SourceReference,
    /// Every retained matching occurrence, including Definitions and unresolved roles.
    pub occurrences: Vec<SourceOccurrence>,
    /// Deduplicated actual provenance records referenced by returned occurrences.
    pub provenance: Vec<OccurrenceProducer>,
    /// Complete retained enumeration, distinct from candidate or language coverage.
    pub completeness: ResultCompleteness,
    /// Conservative backend accounting.
    pub usage: SourceOccurrencesUsage,
    /// Conservative backend and daemon wire-projection capacity.
    pub total_response_memory_bytes: u64,
}

impl Client {
    /// Reads all retained occurrences at exactly this immutable physical geometry.
    ///
    /// Absent roles select all roles; an empty union selects none after source validation.
    /// # Errors
    /// Returns protocol, capability, source-custody, budget, cancellation, or correlation failures.
    pub fn code_occurrences(
        &self,
        source: &SourceReference,
        roles: Option<&[OccurrenceRole]>,
    ) -> Result<CodeOccurrencesResult, ClientError> {
        self.code_occurrences_with_options(source, roles, RequestOptions::new())
    }

    /// Reads exact-source occurrences with explicit transport resource controls.
    /// # Errors
    /// Refuses noncanonical role unions, unavailable protocol/capability, cropped results or invalid custody.
    pub fn code_occurrences_with_options(
        &self,
        source: &SourceReference,
        roles: Option<&[OccurrenceRole]>,
        options: RequestOptions,
    ) -> Result<CodeOccurrencesResult, ClientError> {
        let (response, minor) =
            self.request_with_protocol_and_options(build_request(source, roles)?, options)?;
        match response {
            daemon::response_envelope::Response::CodeOccurrences(value) => {
                parse_response(value, source, roles, options, minor)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Asynchronously reads complete retained occurrence evidence; dropping the future cancels transport.
    /// # Panics
    /// Panics when polled without Tokio time or I/O drivers.
    /// # Errors
    /// Returns the same admission and correlation failures as the synchronous request.
    pub async fn code_occurrences_async_with_options(
        &self,
        source: &SourceReference,
        roles: Option<&[OccurrenceRole]>,
        options: RequestOptions,
    ) -> Result<CodeOccurrencesResult, ClientError> {
        let (response, minor) = self
            .request_async_with_options_and_protocol(build_request(source, roles)?, options)
            .await?;
        match response {
            daemon::response_envelope::Response::CodeOccurrences(value) => {
                parse_response(value, source, roles, options, minor)
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }
}

pub(super) fn build_request(
    source: &SourceReference,
    roles: Option<&[OccurrenceRole]>,
) -> Result<daemon::request_envelope::Request, ClientError> {
    if roles
        .is_some_and(|roles| roles.len() > 16 || !roles.windows(2).all(|pair| pair[0] < pair[1]))
    {
        return Err(ClientError::InvalidFirstSliceRequest);
    }
    Ok(daemon::request_envelope::Request::CodeOccurrences(
        daemon::CodeOccurrencesRequest {
            schema_version: Some(first_slice_schema()),
            source: Some(source_reference_to_wire(source)),
            roles: roles.map(|roles| daemon::SourceOccurrenceRoles {
                roles: roles.iter().map(|role| role.wire()).collect(),
            }),
        },
    ))
}

fn fact(value: Option<common::FactId>) -> Result<FactId, ClientError> {
    Ok(FactId::from_bytes(
        value
            .ok_or(ClientError::InvalidResponseCorrelation)?
            .value
            .try_into()
            .map_err(|_| ClientError::InvalidResponseCorrelation)?,
    ))
}

fn same_geometry(left: &SourceReference, right: &SourceReference) -> bool {
    left.repository == right.repository
        && left.generation == right.generation
        && left.file == right.file
        && left.content_hash == right.content_hash
        && left.start_byte == right.start_byte
        && left.end_byte == right.end_byte
}

fn parse_target(value: daemon::SourceOccurrenceTarget) -> Result<OccurrenceTarget, ClientError> {
    use daemon::source_occurrence_target::Target;
    match value
        .target
        .ok_or(ClientError::InvalidResponseCorrelation)?
    {
        Target::Resolved(symbol) => Ok(OccurrenceTarget::Resolved {
            symbol: parse_symbol(Some(symbol))?,
        }),
        Target::UnresolvedTextHash(hash) => Ok(OccurrenceTarget::Unresolved {
            text_hash: parse_content_hash(Some(hash))?,
        }),
        Target::Candidates(value) => {
            let mut symbols = Vec::new();
            symbols
                .try_reserve_exact(value.symbols.len())
                .map_err(|_| ClientError::ResponseAllocationFailed)?;
            for symbol in value.symbols {
                symbols.push(parse_symbol(Some(symbol))?);
            }
            let completeness = match value.completeness {
                1 => CoverageStatus::Complete,
                2 => CoverageStatus::Bounded,
                3 => CoverageStatus::Sampled,
                4 => CoverageStatus::Unknown,
                _ => return Err(ClientError::InvalidResponseCorrelation),
            };
            if !symbols.windows(2).all(|pair| pair[0] < pair[1])
                || value.total_count < symbols.len() as u64
                || completeness == CoverageStatus::Complete
                    && value.total_count != symbols.len() as u64
            {
                return Err(ClientError::InvalidResponseCorrelation);
            }
            Ok(OccurrenceTarget::Candidates {
                symbols,
                total_count: value.total_count,
                completeness,
            })
        }
    }
}

// Admission borrows the decoded message before any second representation is
// reserved. Actual Vec/String capacities are charged alongside exact typed
// vector slots; daemon-reported counters cannot authorize a larger payload.
struct WireAdmission {
    wire_bytes: u64,
    typed_bytes: u64,
    payload_bytes: u64,
    rows: u64,
    memory_limit: u64,
    reported_memory: u64,
    reported_payload: u64,
    reported_rows: u64,
    started: std::time::Instant,
    duration: Duration,
}

impl WireAdmission {
    fn check(&self) -> Result<(), ClientError> {
        if self.wire_bytes > self.reported_memory
            || self
                .wire_bytes
                .checked_add(self.typed_bytes)
                .is_none_or(|bytes| bytes > self.memory_limit)
            || self.payload_bytes > self.reported_payload
            || self.rows > self.reported_rows
            || self.started.elapsed() > self.duration
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        Ok(())
    }

    fn add_wire(&mut self, bytes: usize) -> Result<(), ClientError> {
        self.wire_bytes = self
            .wire_bytes
            .checked_add(u64::try_from(bytes).map_err(|_| ClientError::InvalidResponseCorrelation)?)
            .ok_or(ClientError::InvalidResponseCorrelation)?;
        self.check()
    }

    fn add_typed(&mut self, bytes: usize) -> Result<(), ClientError> {
        self.typed_bytes = self
            .typed_bytes
            .checked_add(u64::try_from(bytes).map_err(|_| ClientError::InvalidResponseCorrelation)?)
            .ok_or(ClientError::InvalidResponseCorrelation)?;
        self.check()
    }

    fn vector<W, T>(&mut self, value: &Vec<W>) -> Result<(), ClientError> {
        self.add_wire(
            value
                .capacity()
                .checked_mul(std::mem::size_of::<W>())
                .ok_or(ClientError::InvalidResponseCorrelation)?,
        )?;
        self.add_typed(
            value
                .len()
                .checked_mul(std::mem::size_of::<T>())
                .ok_or(ClientError::InvalidResponseCorrelation)?,
        )
    }

    fn payload(&mut self, bytes: usize) -> Result<(), ClientError> {
        // These strings and identities also occur in the backend DTO. Their
        // raw lengths are a lower bound on its escaped UTF-8 JSON, independent
        // of the reported serialized size; this is not a new exact byte count.
        self.payload_bytes = self
            .payload_bytes
            .checked_add(u64::try_from(bytes).map_err(|_| ClientError::InvalidResponseCorrelation)?)
            .ok_or(ClientError::InvalidResponseCorrelation)?;
        self.check()
    }

    fn rows(&mut self, count: usize) -> Result<(), ClientError> {
        self.rows = self
            .rows
            .checked_add(u64::try_from(count).map_err(|_| ClientError::InvalidResponseCorrelation)?)
            .ok_or(ClientError::InvalidResponseCorrelation)?;
        self.check()
    }

    fn id(&mut self, value: Option<&Vec<u8>>, length: usize) -> Result<(), ClientError> {
        let value = value
            .filter(|value| value.len() == length)
            .ok_or(ClientError::InvalidResponseCorrelation)?;
        self.add_wire(value.capacity())?;
        self.payload(value.len())
    }

    fn text(&mut self, value: &String) -> Result<(), ClientError> {
        self.add_wire(value.capacity())?;
        self.payload(value.len())
    }

    fn source(&mut self, value: Option<&daemon::FirstSliceSourceRef>) -> Result<(), ClientError> {
        let value = value.ok_or(ClientError::InvalidResponseCorrelation)?;
        self.id(value.repository.as_ref().map(|id| &id.value), 16)?;
        self.id(value.generation.as_ref().map(|id| &id.value), 20)?;
        self.id(value.file.as_ref().map(|id| &id.value), 20)?;
        self.id(value.content_hash.as_ref().map(|id| &id.value), 32)?;
        if value.start_byte > value.end_byte
            || !matches!((value.start_line, value.end_line), (None, None))
                && !matches!((value.start_line,value.end_line), (Some(start),Some(end)) if start>0 && start<=end)
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        Ok(())
    }
}

fn admit_wire_response(
    value: &daemon::CodeOccurrencesResponse,
    options: RequestOptions,
) -> Result<(), ClientError> {
    let usage = value
        .usage
        .as_ref()
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    let count = u64::try_from(value.occurrences.len())
        .map_err(|_| ClientError::InvalidResponseCorrelation)?;
    let limits = options.effective_budget().map(|budget| budget.limits());
    if usage.results != count
        || value.provenance.len() > value.occurrences.len()
        || usage.source_bytes != 0
        || usage.rows == 0
        || usage.rows < count
        || usage.json_bytes == 0
        || usage.estimated_tokens != usage.json_bytes
        || usage.memory_upper_bytes == 0
        || value.total_response_memory_bytes < usage.memory_upper_bytes
        || usage.rows > rootlight_protocol::MAX_FIRST_SLICE_BUDGET_ROWS
        || count > rootlight_protocol::MAX_FIRST_SLICE_BUDGET_RESULTS
        || usage.json_bytes > rootlight_protocol::MAX_FIRST_SLICE_BUDGET_JSON_BYTES
        || usage.estimated_tokens > rootlight_protocol::MAX_FIRST_SLICE_BUDGET_ESTIMATED_TOKENS
        || usage.elapsed_micros > rootlight_protocol::MAX_FIRST_SLICE_BUDGET_DURATION_MICROS
        || value.total_response_memory_bytes > MAX_FIRST_SLICE_BUDGET_MEMORY_BYTES
        || limits.is_some_and(|limits| {
            usage.rows > limits.rows
                || count > limits.results
                || usage.json_bytes > limits.json_bytes
                || usage.estimated_tokens > limits.estimated_tokens
                || value.total_response_memory_bytes > limits.memory_bytes
                || u128::from(usage.elapsed_micros) > limits.duration.as_micros()
        })
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let completion = value
        .completeness
        .as_ref()
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    if completion.state
        != daemon::FirstSliceCompletenessState::FirstSliceCompletenessComplete as i32
        || !completion.limiting_resources.is_empty()
        || !completion.guidance.is_empty()
        || completion.continuation
            != daemon::FirstSliceContinuationAvailability::FirstSliceContinuationNotApplicable
                as i32
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let mut admission = WireAdmission {
        wire_bytes: 0,
        typed_bytes: 0,
        payload_bytes: 0,
        rows: 1,
        memory_limit: limits.map_or(MAX_FIRST_SLICE_BUDGET_MEMORY_BYTES, |limits| {
            limits.memory_bytes
        }),
        reported_memory: value.total_response_memory_bytes,
        reported_payload: usage.json_bytes,
        reported_rows: usage.rows,
        started: std::time::Instant::now(),
        duration: limits.map_or(
            Duration::from_micros(rootlight_protocol::MAX_FIRST_SLICE_BUDGET_DURATION_MICROS),
            |limits| limits.duration,
        ),
    };
    admission.add_wire(std::mem::size_of::<daemon::CodeOccurrencesResponse>())?;
    admission.add_typed(std::mem::size_of::<CodeOccurrencesResult>())?;
    admission.vector::<_, u8>(&completion.limiting_resources)?;
    admission.vector::<_, u8>(&completion.guidance)?;
    admission.vector::<_, SourceOccurrence>(&value.occurrences)?;
    admission.vector::<_, OccurrenceProducer>(&value.provenance)?;
    admission.add_typed(
        value
            .occurrences
            .len()
            .checked_mul(std::mem::size_of::<FactId>())
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    // These two wire fields duplicate the source fence rather than adding
    // backend DTO payload, so only their actual owned capacity is charged.
    for (id, length) in [
        (value.repository.as_ref().map(|id| &id.value), 16),
        (value.generation.as_ref().map(|id| &id.value), 20),
    ] {
        let id = id
            .filter(|id| id.len() == length)
            .ok_or(ClientError::InvalidResponseCorrelation)?;
        admission.add_wire(id.capacity())?;
    }
    admission.source(value.source.as_ref())?;
    admission.rows(value.occurrences.len())?;
    admission.rows(value.provenance.len())?;
    for row in &value.occurrences {
        admission.id(row.id.as_ref().map(|id| &id.value), 20)?;
        admission.id(row.repository.as_ref().map(|id| &id.value), 16)?;
        admission.id(row.generation.as_ref().map(|id| &id.value), 20)?;
        admission.id(row.file.as_ref().map(|id| &id.value), 20)?;
        admission.source(row.source.as_ref())?;
        if let Some(id) = &row.enclosing {
            admission.id(Some(&id.value), 20)?;
        }
        admission.id(row.syntactic_text_hash.as_ref().map(|id| &id.value), 32)?;
        admission.id(row.provenance.as_ref().map(|id| &id.value), 20)?;
        admission.text(&row.syntax_kind)?;
        use daemon::source_occurrence_target::Target;
        match row
            .target
            .as_ref()
            .and_then(|target| target.target.as_ref())
            .ok_or(ClientError::InvalidResponseCorrelation)?
        {
            Target::Resolved(id) => admission.id(Some(&id.value), 20)?,
            Target::UnresolvedTextHash(hash) => admission.id(Some(&hash.value), 32)?,
            Target::Candidates(group) => {
                admission.rows(group.symbols.len())?;
                admission.vector::<_, SymbolId>(&group.symbols)?;
                if group.total_count < group.symbols.len() as u64
                    || !(1..=4).contains(&group.completeness)
                    || group.completeness == 1 && group.total_count != group.symbols.len() as u64
                    || !group
                        .symbols
                        .windows(2)
                        .all(|pair| pair[0].value < pair[1].value)
                {
                    return Err(ClientError::InvalidResponseCorrelation);
                }
                for id in &group.symbols {
                    admission.id(Some(&id.value), 20)?;
                }
            }
        }
        let evidence = row
            .evidence
            .as_ref()
            .ok_or(ClientError::InvalidResponseCorrelation)?;
        if let Some(source) = &evidence.source {
            admission.source(Some(source))?;
        }
        admission.vector::<_, OccurrenceFactRef>(&evidence.derivation)?;
        for parent in &evidence.derivation {
            use daemon::source_occurrence_fact_ref::Identity;
            let id = match parent
                .identity
                .as_ref()
                .ok_or(ClientError::InvalidResponseCorrelation)?
            {
                Identity::File(id) => &id.value,
                Identity::Entity(id) => &id.value,
                Identity::Fact(id) => &id.value,
            };
            admission.id(Some(id), 20)?;
        }
    }
    for row in &value.provenance {
        admission.id(row.id.as_ref().map(|id| &id.value), 20)?;
        admission.id(row.repository.as_ref().map(|id| &id.value), 16)?;
        admission.id(row.generation.as_ref().map(|id| &id.value), 20)?;
        for hash in [
            &row.configuration_hash,
            &row.binary_digest,
            &row.build_context_digest,
        ] {
            admission.id(hash.as_ref().map(|hash| &hash.value), 32)?;
        }
        for text in [
            &row.producer_kind,
            &row.producer_name,
            &row.producer_version,
            &row.language,
        ] {
            admission.text(text)?;
        }
        for text in [&row.frontend_version, &row.rule].into_iter().flatten() {
            admission.text(text)?;
        }
    }
    if !value.occurrences.windows(2).all(|pair| {
        pair[0].id.as_ref().map(|id| &id.value) < pair[1].id.as_ref().map(|id| &id.value)
    }) || !value.provenance.windows(2).all(|pair| {
        pair[0].id.as_ref().map(|id| &id.value) < pair[1].id.as_ref().map(|id| &id.value)
    }) {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    admission.check()
}

pub(super) fn parse_response(
    value: daemon::CodeOccurrencesResponse,
    expected: &SourceReference,
    roles: Option<&[OccurrenceRole]>,
    options: RequestOptions,
    minor: u32,
) -> Result<CodeOccurrencesResult, ClientError> {
    parse_response_after_admission(value, expected, roles, options, minor, || {})
}

pub(super) fn parse_response_after_admission(
    value: daemon::CodeOccurrencesResponse,
    expected: &SourceReference,
    roles: Option<&[OccurrenceRole]>,
    options: RequestOptions,
    minor: u32,
    before_typed_reserve: impl FnOnce(),
) -> Result<CodeOccurrencesResult, ClientError> {
    require_first_slice_response_schema(value.schema_version)?;
    if minor < rootlight_protocol::CODE_OCCURRENCES_PROTOCOL_MINOR {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    admit_wire_response(&value, options)?;
    let repository = parse_repository(
        value
            .repository
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    let generation = parse_generation(
        value
            .generation
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    if repository != expected.repository || generation != expected.generation {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let source = parse_reference(
        value
            .source
            .ok_or(ClientError::InvalidResponseCorrelation)?,
        repository,
        generation,
    )?;
    if !same_geometry(&source, expected) {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let completeness = parse_result_completeness(value.completeness, Some(false), false)?;
    if completeness.state != ResultCompletenessState::Complete
        || !completeness.limiting_resources.is_empty()
        || completeness.continuation != ContinuationAvailability::NotApplicable
        || !completeness.guidance.is_empty()
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    before_typed_reserve();
    let mut occurrences = Vec::new();
    occurrences
        .try_reserve_exact(value.occurrences.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for row in value.occurrences {
        let occurrence = parse_occurrence(row, repository, generation)?;
        if !same_geometry(&occurrence.source, expected)
            || roles.is_some_and(|roles| !roles.contains(&occurrence.role))
        {
            return Err(ClientError::InvalidResponseCorrelation);
        }
        occurrences.push(occurrence);
    }
    let mut provenance = Vec::new();
    provenance
        .try_reserve_exact(value.provenance.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for row in value.provenance {
        let producer = parse_producer(row, repository, generation)?;
        provenance.push(producer);
    }
    let mut needed = Vec::new();
    needed
        .try_reserve_exact(occurrences.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    needed.extend(occurrences.iter().map(|row| row.provenance));
    needed.sort_unstable();
    needed.dedup();
    if needed.len() != provenance.len()
        || !needed
            .iter()
            .zip(&provenance)
            .all(|(id, producer)| *id == producer.id)
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let total_response_memory_bytes = value.total_response_memory_bytes;
    let usage = value.usage.ok_or(ClientError::InvalidResponseCorrelation)?;
    Ok(CodeOccurrencesResult {
        repository,
        generation,
        source,
        occurrences,
        provenance,
        completeness,
        total_response_memory_bytes,
        usage: SourceOccurrencesUsage {
            rows: usage.rows,
            results: usage.results,
            source_bytes: usage.source_bytes,
            memory_upper_bytes: usage.memory_upper_bytes,
            json_bytes: usage.json_bytes,
            estimated_tokens: usage.estimated_tokens,
            elapsed_micros: usage.elapsed_micros,
        },
    })
}

fn parse_occurrence(
    row: daemon::SourceOccurrence,
    expected_repository: RepositoryId,
    expected_generation: GenerationId,
) -> Result<SourceOccurrence, ClientError> {
    let repository = parse_repository(
        row.repository
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    let generation = parse_generation(
        row.generation
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    let file = parse_file(row.file)?;
    let source = parse_reference(
        row.source.ok_or(ClientError::InvalidResponseCorrelation)?,
        expected_repository,
        expected_generation,
    )?;
    if repository != expected_repository
        || generation != expected_generation
        || file != source.file
        || row.confidence > 1000
        || row.syntax_kind.is_empty()
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let evidence = row
        .evidence
        .ok_or(ClientError::InvalidResponseCorrelation)?;
    let mut derivation = Vec::new();
    derivation
        .try_reserve_exact(evidence.derivation.len())
        .map_err(|_| ClientError::ResponseAllocationFailed)?;
    for parent in evidence.derivation {
        use daemon::source_occurrence_fact_ref::Identity;
        derivation.push(
            match parent
                .identity
                .ok_or(ClientError::InvalidResponseCorrelation)?
            {
                Identity::File(value) => OccurrenceFactRef::File(parse_file(Some(value))?),
                Identity::Entity(value) => OccurrenceFactRef::Entity(parse_symbol(Some(value))?),
                Identity::Fact(value) => OccurrenceFactRef::Fact(fact(Some(value))?),
            },
        );
    }
    Ok(SourceOccurrence {
        id: fact(row.id)?,
        repository,
        generation,
        file,
        source,
        role: OccurrenceRole::parse(row.role)?,
        enclosing: row
            .enclosing
            .map(|value| parse_symbol(Some(value)))
            .transpose()?,
        target: parse_target(row.target.ok_or(ClientError::InvalidResponseCorrelation)?)?,
        syntactic_text_hash: parse_content_hash(row.syntactic_text_hash)?,
        syntax_kind: row.syntax_kind,
        provenance: fact(row.provenance)?,
        confidence: u16::try_from(row.confidence)
            .map_err(|_| ClientError::InvalidResponseCorrelation)?,
        evidence: OccurrenceEvidence {
            source: evidence
                .source
                .map(|source| parse_reference(source, expected_repository, expected_generation))
                .transpose()?,
            derivation,
        },
    })
}

fn parse_producer(
    row: daemon::SourceOccurrenceProducer,
    expected_repository: RepositoryId,
    expected_generation: GenerationId,
) -> Result<OccurrenceProducer, ClientError> {
    let repository = parse_repository(
        row.repository
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    let generation = parse_generation(
        row.generation
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )?;
    if repository != expected_repository
        || generation != expected_generation
        || !matches!(
            row.producer_kind.as_str(),
            "parser"
                | "compiler"
                | "scip"
                | "build_manifest"
                | "git"
                | "runtime_trace"
                | "rule"
                | "heuristic"
                | "user_configuration"
                | "derivation"
        )
        || row.producer_name.is_empty()
        || row.producer_version.is_empty()
        || row.language.is_empty()
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    Ok(OccurrenceProducer {
        id: fact(row.id)?,
        repository,
        generation,
        producer_kind: row.producer_kind,
        producer_name: row.producer_name,
        producer_version: row.producer_version,
        configuration_hash: parse_content_hash(row.configuration_hash)?,
        binary_digest: parse_content_hash(row.binary_digest)?,
        frontend_version: row.frontend_version,
        language: row.language,
        tier: parse_analysis_tier(row.tier)?,
        build_context_digest: parse_content_hash(row.build_context_digest)?,
        rule: row.rule,
    })
}

fn parse_reference(
    reference: daemon::FirstSliceSourceRef,
    repository: RepositoryId,
    generation: GenerationId,
) -> Result<SourceReference, ClientError> {
    if parse_repository(
        reference
            .repository
            .ok_or(ClientError::InvalidResponseCorrelation)?,
    )? != repository
        || parse_generation(
            reference
                .generation
                .ok_or(ClientError::InvalidResponseCorrelation)?,
        )? != generation
    {
        return Err(ClientError::InvalidResponseCorrelation);
    }
    let lines = match (reference.start_line, reference.end_line) {
        (None, None) => None,
        (Some(start), Some(end)) => Some(start..=end),
        _ => return Err(ClientError::InvalidResponseCorrelation),
    };
    SourceReference::new(
        repository,
        generation,
        parse_file(reference.file)?,
        reference.start_byte..reference.end_byte,
        parse_content_hash(reference.content_hash)?,
        lines,
    )
    .map_err(|_| ClientError::InvalidResponseCorrelation)
}
