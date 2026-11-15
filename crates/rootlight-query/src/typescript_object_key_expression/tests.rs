//! Indexed key-expression reads reject forged native evidence and broken paging.
//! A deliberately small reader makes global scans and uncharged backend paths fail.

use super::*;
use rootlight_cancel::{Cancellation, CancellationReason};
use rootlight_ids::{GenerationIdentity, SymbolId, content_hash, derive_generation};
use rootlight_ir::{
    Confidence, CoverageRecord, EntityRecord, ExtensionEnvelope, ExtensionSupport, FactEvidence,
    IrDocument, IrLimits, OccurrenceRecord, ProvenanceRecord, RelationRecord, SourceSpan,
    TypeScriptObjectKeyValue, decode_ir_document, new_typescript_object_key_expression_envelope,
};
use rootlight_storage::{
    CoverageReadRequest, GenerationMetadata, GenerationStats, IdentityVerifiedGeneration,
    OccurrenceReadRequest, ReadPage, RelationReadRequest,
};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Reader {
    metadata: GenerationMetadata,
    file: rootlight_ir::FileRecord,
    provenance: ProvenanceRecord,
    entities: Vec<EntityRecord>,
    extensions: Vec<ExtensionEnvelope>,
    occurrences: Vec<OccurrenceRecord>,
    relations: Vec<RelationRecord>,
    project_provenance: Option<ProvenanceRecord>,
    occurrence_pages: AtomicUsize,
    indexed: bool,
    ignore_cursor: bool,
    total: Option<u64>,
    cancel_on_read: Option<Cancellation>,
    file_pages: AtomicUsize,
}

impl GenerationReader for Reader {
    type Error = std::io::Error;

    fn metadata(&self) -> GenerationMetadata {
        self.metadata
    }

    fn stats(&self) -> GenerationStats {
        GenerationStats::new(
            1,
            u64::try_from(self.entities.len()).unwrap(),
            u64::try_from(self.occurrences.len()).unwrap(),
            u64::try_from(self.relations.len()).unwrap(),
            1 + u64::from(self.project_provenance.is_some()),
            0,
            0,
            0,
            0,
            u64::try_from(self.extensions.len()).unwrap(),
            1,
            30,
            0,
        )
        .unwrap()
    }

    fn file(
        &self,
        id: FileId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<rootlight_ir::FileRecord>, Self::Error> {
        context.check().map_err(std::io::Error::other)?;
        Ok((id == self.file.id).then(|| self.file.clone()))
    }

    fn entity(
        &self,
        id: SymbolId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<EntityRecord>, Self::Error> {
        context.check().map_err(std::io::Error::other)?;
        Ok(self.entities.iter().find(|entity| entity.id == id).cloned())
    }

    fn provenance(
        &self,
        id: FactId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<ProvenanceRecord>, Self::Error> {
        context.check().map_err(std::io::Error::other)?;
        Ok(std::iter::once(&self.provenance)
            .chain(self.project_provenance.iter())
            .find(|producer| producer.id == id)
            .cloned())
    }

    fn extensions_for_file(
        &self,
        file: FileId,
        after: Option<FactId>,
        limit: GenerationReadLimit,
        context: &GenerationContext<'_>,
    ) -> Result<Option<ReadPage<ExtensionEnvelope>>, Self::Error> {
        context.check().map_err(std::io::Error::other)?;
        assert_eq!(file, self.file.id);
        self.file_pages.fetch_add(1, Ordering::Relaxed);
        if !self.indexed {
            return Ok(None);
        }
        if let Some(token) = &self.cancel_on_read {
            token.cancel(CancellationReason::ClientRequest);
        }
        let rows = self
            .extensions
            .iter()
            .filter(|record| self.ignore_cursor || after.is_none_or(|after| record.id > after))
            .take(usize::from(limit.get()) + 1)
            .cloned()
            .collect();
        ReadPage::from_limit_plus_one(
            rows,
            self.total
                .unwrap_or_else(|| u64::try_from(self.extensions.len()).unwrap()),
            limit,
            |record| record.id,
        )
        .map(Some)
        .map_err(std::io::Error::other)
    }

    fn relations(
        &self,
        request: &RelationReadRequest,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<RelationRecord>, Self::Error> {
        context.check().map_err(std::io::Error::other)?;
        assert_eq!(request.direction(), RelationReadDirection::Outgoing);
        assert_eq!(request.predicates(), &[RelationPredicate::RefersTo]);
        let matching = self
            .relations
            .iter()
            .filter(|edge| {
                edge.subject == request.anchor() && edge.predicate == RelationPredicate::RefersTo
            })
            .collect::<Vec<_>>();
        let rows = matching
            .iter()
            .filter(|edge| request.after().is_none_or(|after| edge.id > after))
            .take(usize::from(request.limit().get()) + 1)
            .map(|edge| (*edge).clone())
            .collect();
        ReadPage::from_limit_plus_one(
            rows,
            u64::try_from(matching.len()).unwrap(),
            request.limit(),
            |edge| edge.id,
        )
        .map_err(std::io::Error::other)
    }
    fn occurrences(
        &self,
        request: &OccurrenceReadRequest,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<OccurrenceRecord>, Self::Error> {
        context.check().map_err(std::io::Error::other)?;
        assert_eq!(request.file(), self.file.id);
        assert!(
            !self.occurrences.is_empty(),
            "unevaluated expression pages must not read occurrences"
        );
        self.occurrence_pages.fetch_add(1, Ordering::Relaxed);
        let rows = self
            .occurrences
            .iter()
            .filter(|site| request.after().is_none_or(|after| site.id > after))
            .take(usize::from(request.limit().get()) + 1)
            .cloned()
            .collect();
        ReadPage::from_limit_plus_one(
            rows,
            u64::try_from(self.occurrences.len()).unwrap(),
            request.limit(),
            |site| site.id,
        )
        .map_err(std::io::Error::other)
    }
    fn coverage(
        &self,
        _: &CoverageReadRequest,
        _: &GenerationContext<'_>,
    ) -> Result<ReadPage<CoverageRecord>, Self::Error> {
        panic!("key expression query must not scan coverage")
    }
    fn extensions(
        &self,
        _: Option<FactId>,
        _: GenerationReadLimit,
        _: &GenerationContext<'_>,
    ) -> Result<ReadPage<ExtensionEnvelope>, Self::Error> {
        panic!("missing file index must not become a global extension scan")
    }
    fn read_generation(
        &self,
        _: &GenerationContext<'_>,
    ) -> Result<IdentityVerifiedGeneration, Self::Error> {
        panic!("key expression query must not materialize the generation")
    }
}

fn fixture() -> Reader {
    let IrDocument::NormalizedV1_1(document) = decode_ir_document(
        include_bytes!("../../../../tests/fixtures/compatibility/ir/1.1/document.json"),
        &IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .unwrap() else {
        panic!("normalized test fixture")
    };
    let hash = content_hash(b"object key expression query fixture");
    let generation = derive_generation(GenerationIdentity {
        repository: document.repository,
        parent: None,
        manifest_hash: hash,
        config_hash: hash,
        provider_set_hash: hash,
        format_version: (u32::from(rootlight_storage::GENERATION_CONTRACT_VERSION.major()) << 16)
            | u32::from(rootlight_storage::GENERATION_CONTRACT_VERSION.minor()),
    })
    .id();
    let mut file = document.files[0].clone();
    file.generation = generation;
    file.language = "typescript".into();
    file.byte_length = 128;
    file.content_hash = hash;
    let source = |start, end| {
        SourceRef::new(
            document.repository,
            generation,
            SourceSpan::new(file.id, start, end).unwrap(),
            hash,
            None,
        )
    };
    let whole = source(0, 128);
    let mut provenance = document.provenance[0].clone();
    provenance.generation = generation;
    provenance.producer_kind = ProducerKind::Parser;
    provenance.language = "typescript".into();
    provenance.tier = AnalysisTier::TierD;
    provenance.input_sources = vec![whole.clone()];
    provenance.evidence_sources = vec![whole.clone()];
    provenance.derivation_parents.clear();
    provenance.rule = None;
    provenance.id = derive_provenance_record_id(&provenance).unwrap();
    file.provenance = provenance.id;
    file.evidence.source = Some(whole);
    let mut field = document.entities[0].clone();
    field.id = SymbolId::from_bytes([11; 20]);
    field.generation = generation;
    field.kind = EntityKind::Field;
    field.language = "typescript".into();
    field.tier = AnalysisTier::TierD;
    field.provenance = provenance.id;
    field.container = Some(ContainerRef::Entity(SymbolId::from_bytes([12; 20])));
    field.evidence.source = Some(source(20, 40));
    let mut owner = field.clone();
    owner.id = SymbolId::from_bytes([12; 20]);
    owner.kind = EntityKind::Struct;
    owner.canonical_name = "<object-literal>".into();
    owner.flags = vec![EntityFlag::Synthetic];
    owner.container = Some(ContainerRef::File(file.id));
    owner.evidence.source = Some(source(10, 80));
    let expression = TypeScriptObjectKeyExpression {
        field: field.id,
        bracketed_name: SourceSpan::new(file.id, 20, 30).unwrap(),
        expression: SourceSpan::new(file.id, 21, 29).unwrap(),
        value: TypeScriptObjectKeyValue::Unevaluated,
    };
    let envelope = new_typescript_object_key_expression_envelope(
        document.repository,
        generation,
        provenance.id,
        source(20, 40),
        &expression,
    )
    .unwrap();
    Reader {
        metadata: GenerationMetadata::new(document.repository, generation, None, hash, hash, hash)
            .unwrap(),
        file,
        provenance,
        entities: vec![field, owner],
        extensions: vec![envelope],
        occurrences: Vec::new(),
        relations: Vec::new(),
        project_provenance: None,
        occurrence_pages: AtomicUsize::new(0),
        indexed: true,
        ignore_cursor: false,
        total: None,
        cancel_on_read: None,
        file_pages: AtomicUsize::new(0),
    }
}

fn request(reader: &Reader, limit: u32) -> TypeScriptObjectKeyExpressionReadRequest {
    TypeScriptObjectKeyExpressionReadRequest::new(
        reader.metadata.repository(),
        reader.metadata.generation(),
        reader.file.id,
        GenerationReadLimit::new(limit).unwrap(),
    )
}

fn read(
    reader: &Reader,
) -> Result<TypeScriptObjectKeyExpressionPage, TypeScriptObjectKeyExpressionReadError<std::io::Error>>
{
    let cancellation = Cancellation::new();
    let context = GenerationContext::new(&cancellation, GenerationBudget::default());
    read_typescript_object_key_expression_page(
        reader,
        request(reader, 20),
        &context,
        QueryBudget::default(),
    )
}

#[test]
fn typed_expression_page_exposes_source_and_unevaluated_value_with_exact_accounting() {
    let reader = fixture();
    let page = read(&reader).unwrap();
    assert_eq!(page.expressions().len(), 1);
    let record = &page.expressions()[0];
    assert_eq!(record.id(), reader.extensions[0].id);
    assert_eq!(record.provenance(), reader.provenance.id);
    assert_eq!(
        Some(record.source()),
        reader.entities[0].evidence.source.as_ref()
    );
    assert_eq!(record.expression().field, reader.entities[0].id);
    assert_eq!(record.expression().expression.start_byte(), 21);
    assert_eq!(
        record.expression().value,
        TypeScriptObjectKeyValue::Unevaluated
    );
    assert!(page.range_complete());
    assert_eq!(page.next_cursor(), None);
    assert_eq!(page.total_matching_expressions(), Some(1));
    assert_eq!(page.usage().rows, 5);
    assert_eq!(page.usage().source_bytes, 8);
    assert_eq!(
        page.usage().json_bytes,
        u64::try_from(serde_json::to_vec(&page).unwrap().len()).unwrap()
    );
    assert_eq!(page.usage().estimated_tokens, page.usage().json_bytes);
    assert_eq!(reader.file_pages.load(Ordering::Relaxed), 1);
}

#[test]
fn filtered_empty_page_preserves_unfiltered_cursor_and_unknown_total() {
    let mut reader = fixture();
    let mut unrelated = reader.extensions[0].clone();
    unrelated.id = FactId::from_bytes([0; 20]);
    unrelated.namespace = "rootlight.unrelated".into();
    unrelated.payload = "opaque".into();
    reader.extensions.push(unrelated.clone());
    reader.extensions.sort_by_key(|record| record.id);
    let cancellation = Cancellation::new();
    let context = GenerationContext::new(&cancellation, GenerationBudget::default());
    let first = read_typescript_object_key_expression_page(
        &reader,
        request(&reader, 1),
        &context,
        QueryBudget::default(),
    )
    .unwrap();
    assert!(first.expressions().is_empty());
    assert!(!first.range_complete());
    assert_eq!(first.next_cursor(), Some(unrelated.id));
    assert_eq!(first.total_matching_expressions(), None);
    let second = read_typescript_object_key_expression_page(
        &reader,
        request(&reader, 1).with_after(unrelated.id),
        &context,
        QueryBudget::default(),
    )
    .unwrap();
    assert_eq!(second.expressions().len(), 1);
    assert!(second.range_complete());
    assert_eq!(second.total_matching_expressions(), None);
    assert_eq!(second.total_extensions(), 2);
}

#[test]
fn unsupported_file_index_is_explicit_without_global_scan_fallback() {
    let mut reader = fixture();
    reader.indexed = false;
    assert!(matches!(
        read(&reader),
        Err(TypeScriptObjectKeyExpressionReadError::IndexedFileReadUnsupported)
    ));
}

#[test]
fn canonical_envelope_and_native_field_owner_provenance_must_agree() {
    for mutation in 0..10 {
        let mut reader = fixture();
        match mutation {
            0 => reader.extensions[0].payload.push(' '),
            1 => reader.extensions[0].version = "2".into(),
            2 => reader.entities[0].kind = EntityKind::Variable,
            3 => reader.entities[0].container = Some(ContainerRef::File(reader.file.id)),
            4 => reader.entities[0].evidence.source = reader.entities[1].evidence.source.clone(),
            5 => reader.entities[1].kind = EntityKind::Class,
            6 => reader.entities[1].flags.clear(),
            7 => reader.provenance.producer_kind = ProducerKind::Derivation,
            8 => reader.provenance.input_sources.clear(),
            9 => reader.extensions[0].id = FactId::from_bytes([0; 20]),
            _ => unreachable!(),
        }
        assert!(
            matches!(
                read(&reader),
                Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord)
            ),
            "mutation {mutation}"
        );
    }
}

#[test]
fn file_hash_language_and_generation_selectors_are_checked() {
    for mutation in 0..3 {
        let mut reader = fixture();
        match mutation {
            0 => reader.file.content_hash = content_hash(b"stale bytes"),
            1 => reader.file.language = "javascript".into(),
            2 => reader.file.generation = GenerationId::from_bytes([1; 20]),
            _ => unreachable!(),
        }
        assert!(matches!(
            read(&reader),
            Err(TypeScriptObjectKeyExpressionReadError::InvalidFile)
        ));
    }
    let reader = fixture();
    let cancellation = Cancellation::new();
    let context = GenerationContext::new(&cancellation, GenerationBudget::default());
    let request = TypeScriptObjectKeyExpressionReadRequest::new(
        reader.metadata.repository(),
        GenerationId::from_bytes([2; 20]),
        reader.file.id,
        GenerationReadLimit::default(),
    );
    assert!(matches!(
        read_typescript_object_key_expression_page(
            &reader,
            request,
            &context,
            QueryBudget::default()
        ),
        Err(TypeScriptObjectKeyExpressionReadError::Query(
            QueryError::GenerationMismatch
        ))
    ));
}

#[test]
fn inconsistent_totals_replayed_cursors_and_duplicate_field_records_are_rejected() {
    let mut reader = fixture();
    reader.total = Some(2);
    assert!(matches!(
        read(&reader),
        Err(TypeScriptObjectKeyExpressionReadError::InvalidPage)
    ));
    let mut reader = fixture();
    reader.ignore_cursor = true;
    let cancellation = Cancellation::new();
    let context = GenerationContext::new(&cancellation, GenerationBudget::default());
    assert!(matches!(
        read_typescript_object_key_expression_page(
            &reader,
            request(&reader, 20).with_after(reader.extensions[0].id),
            &context,
            QueryBudget::default()
        ),
        Err(TypeScriptObjectKeyExpressionReadError::InvalidPage)
    ));
    let mut reader = fixture();
    let mut payload =
        decode_typescript_object_key_expression_envelope(&reader.extensions[0]).unwrap();
    payload.expression = SourceSpan::new(reader.file.id, 21, 28).unwrap();
    let duplicate = new_typescript_object_key_expression_envelope(
        reader.metadata.repository(),
        reader.metadata.generation(),
        reader.provenance.id,
        reader.extensions[0].evidence.source.clone().unwrap(),
        &payload,
    )
    .unwrap();
    reader.extensions.push(duplicate);
    reader.extensions.sort_by_key(|record| record.id);
    assert!(matches!(
        read(&reader),
        Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord)
    ));
}

#[test]
fn cancellation_before_and_during_page_read_never_returns_partial_success() {
    let cancellation = Cancellation::new();
    let reader = fixture();
    let context = GenerationContext::new(&cancellation, GenerationBudget::default());
    cancellation.cancel(CancellationReason::ClientRequest);
    assert!(
        read_typescript_object_key_expression_page(
            &reader,
            request(&reader, 20),
            &context,
            QueryBudget::default()
        )
        .is_err()
    );
    assert_eq!(reader.file_pages.load(Ordering::Relaxed), 0);
    let cancellation = Cancellation::new();
    let mut reader = fixture();
    reader.cancel_on_read = Some(cancellation.clone());
    let context = GenerationContext::new(&cancellation, GenerationBudget::default());
    assert!(
        read_typescript_object_key_expression_page(
            &reader,
            request(&reader, 20),
            &context,
            QueryBudget::default()
        )
        .is_err()
    );
    assert_eq!(reader.file_pages.load(Ordering::Relaxed), 1);
}

#[test]
fn row_source_and_output_budgets_fail_without_partial_pages() {
    let reader = fixture();
    let cancellation = Cancellation::new();
    let context = GenerationContext::new(&cancellation, GenerationBudget::default());
    for (budget, resource) in [
        (QueryBudget::default().with_max_rows(1), QueryResource::Rows),
        (
            QueryBudget::default().with_max_source_bytes(1),
            QueryResource::SourceBytes,
        ),
        (
            QueryBudget::default().with_max_json_bytes(1),
            QueryResource::JsonBytes,
        ),
        (
            QueryBudget::default().with_max_tokens(1),
            QueryResource::Tokens,
        ),
    ] {
        assert!(
            matches!(read_typescript_object_key_expression_page(&reader, request(&reader, 20), &context, budget), Err(TypeScriptObjectKeyExpressionReadError::Query(QueryError::BudgetExceeded { resource: actual, .. })) if actual == resource)
        );
    }
}

fn runtime_fixture(project: bool) -> Reader {
    let mut reader = fixture();
    let mut producer = reader.provenance.clone();
    if project {
        producer.producer_kind = ProducerKind::Derivation;
        producer.tier = AnalysisTier::TierB;
        producer.rule = Some("rootlight.project-structural.v1".into());
        producer.id = derive_provenance_record_id(&producer).unwrap();
        reader.project_provenance = Some(producer.clone());
    }
    let source = |start, end| {
        SourceRef::new(
            reader.file.repository,
            reader.file.generation,
            SourceSpan::new(reader.file.id, start, end).unwrap(),
            reader.file.content_hash,
            None,
        )
    };
    let mut function = reader.entities[0].clone();
    function.id = SymbolId::from_bytes([13; 20]);
    function.kind = EntityKind::Function;
    function.canonical_name = "make".into();
    function.flags.clear();
    function.container = Some(ContainerRef::File(reader.file.id));
    function.provenance = producer.id;
    function.tier = producer.tier;
    function.evidence.source = Some(source(0, 128));
    let mut parameter = function.clone();
    parameter.id = SymbolId::from_bytes([14; 20]);
    parameter.kind = EntityKind::Parameter;
    parameter.canonical_name = "option".into();
    parameter.container = Some(ContainerRef::Entity(function.id));
    parameter.evidence.source = Some(source(2, 12));
    let confidence = Confidence::new(if project { 850 } else { 900 }).unwrap();
    let site = |symbol,
                span,
                enclosing,
                provenance,
                syntax: &str,
                evidence: SourceRef,
                spelling: &[u8],
                role| {
        let mut record = OccurrenceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: reader.file.repository,
            generation: reader.file.generation,
            file: reader.file.id,
            source: span,
            role,
            enclosing,
            target: OccurrenceTarget::Resolved { symbol },
            syntactic_text_hash: content_hash(spelling),
            syntax_kind: syntax.into(),
            provenance,
            confidence,
            evidence: FactEvidence {
                source: Some(evidence),
                derivation: Vec::new(),
            },
        };
        record.id = rootlight_ir::derive_occurrence_record_id(&record).unwrap();
        record
    };
    let field_definition = site(
        reader.entities[0].id,
        source(20, 30),
        Some(reader.entities[1].id),
        reader.provenance.id,
        "typescript.source_object_computed_field.definition",
        source(20, 40),
        b"[option.x]",
        OccurrenceRole::Definition,
    );
    let function_definition = site(
        function.id,
        source(0, 1),
        Some(function.id),
        producer.id,
        "typescript.identifier.definition",
        if project {
            source(0, 1)
        } else {
            source(0, 128)
        },
        b"make",
        OccurrenceRole::Definition,
    );
    let definition = site(
        parameter.id,
        source(2, 8),
        Some(if project { parameter.id } else { function.id }),
        producer.id,
        "typescript.identifier.definition",
        source(2, 12),
        b"option",
        OccurrenceRole::Definition,
    );
    let reference = site(
        parameter.id,
        source(21, 27),
        Some(function.id),
        producer.id,
        "typescript.identifier.reference",
        source(21, 27),
        b"option",
        OccurrenceRole::Reference,
    );
    let mut edge = RelationRecord {
        id: FactId::from_bytes([0; 20]),
        repository: reader.file.repository,
        generation: reader.file.generation,
        subject: RelationEndpoint::Occurrence(reference.id),
        predicate: RelationPredicate::RefersTo,
        object: RelationEndpoint::Entity(parameter.id),
        confidence,
        evidence_kind: EvidenceKind::Derived,
        provenance: producer.id,
        evidence: FactEvidence {
            source: Some(source(21, 27)),
            derivation: Vec::new(),
        },
    };
    edge.id = rootlight_ir::derive_relation_record_id(&edge).unwrap();
    let mut proof =
        decode_typescript_object_key_expression_envelope(&reader.extensions[0]).unwrap();
    proof.value = TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
        parameter: parameter.id,
        receiver: SourceSpan::new(reader.file.id, 21, 27).unwrap(),
        member_name: SourceSpan::new(reader.file.id, 28, 29).unwrap(),
    };
    reader.extensions[0] = new_typescript_object_key_expression_envelope(
        reader.file.repository,
        reader.file.generation,
        reader.provenance.id,
        source(20, 40),
        &proof,
    )
    .unwrap();
    reader.entities.extend([function, parameter]);
    reader.occurrences = vec![field_definition, function_definition, definition, reference];
    reader.occurrences.sort_by_key(|site| site.id);
    reader.relations.push(edge);
    reader
}

#[test]
fn runtime_member_queries_validate_native_and_project_binding_conventions() {
    for project in [false, true] {
        let reader = runtime_fixture(project);
        let page = read(&reader).unwrap();
        let TypeScriptObjectKeyValue::RuntimeDependentParameterMember { parameter, .. } =
            page.expressions()[0].expression().value
        else {
            panic!("supported runtime operation")
        };
        assert_eq!(parameter, SymbolId::from_bytes([14; 20]));
        assert_eq!(page.usage().edges, 1);
        assert_eq!(reader.occurrence_pages.load(Ordering::Relaxed), 1);
        let function = reader
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function)
            .unwrap();
        let definition = reader
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target
                        == (OccurrenceTarget::Resolved {
                            symbol: function.id,
                        })
            })
            .unwrap();
        assert_eq!(
            definition.evidence.source.as_ref(),
            Some(if project {
                &definition.source
            } else {
                function.evidence.source.as_ref().unwrap()
            })
        );
    }
}

#[test]
fn runtime_member_queries_reject_missing_or_forged_binding_companions() {
    for mutation in 0..8 {
        let mut reader = runtime_fixture(false);
        match mutation {
            0 => reader
                .occurrences
                .retain(|site| site.role != OccurrenceRole::Reference),
            1 => reader.relations.clear(),
            2 => {
                reader
                    .entities
                    .iter_mut()
                    .find(|entity| entity.kind == EntityKind::Parameter)
                    .unwrap()
                    .kind = EntityKind::Variable
            }
            3 => {
                let full = reader.entities[0].evidence.source.clone();
                reader
                    .entities
                    .iter_mut()
                    .find(|entity| entity.kind == EntityKind::Function)
                    .unwrap()
                    .evidence
                    .source = full;
            }
            4 => {
                let reference = reader
                    .occurrences
                    .iter_mut()
                    .find(|site| site.role == OccurrenceRole::Reference)
                    .unwrap();
                reference.enclosing = None;
                reference.id = rootlight_ir::derive_occurrence_record_id(reference).unwrap();
            }
            5 => reader.occurrences.retain(|site| {
                site.target
                    != (OccurrenceTarget::Resolved {
                        symbol: SymbolId::from_bytes([14; 20]),
                    })
                    || site.role != OccurrenceRole::Definition
            }),
            6 => {
                let edge = &mut reader.relations[0];
                edge.object = RelationEndpoint::Entity(reader.entities[0].id);
                edge.id = rootlight_ir::derive_relation_record_id(edge).unwrap();
            }
            7 => {
                let reference = reader
                    .occurrences
                    .iter_mut()
                    .find(|site| site.role == OccurrenceRole::Reference)
                    .unwrap();
                reference.confidence = Confidence::new(850).unwrap();
                reference.id = rootlight_ir::derive_occurrence_record_id(reference).unwrap();
            }
            _ => unreachable!(),
        }
        reader.occurrences.sort_by_key(|site| site.id);
        assert!(
            matches!(
                read(&reader),
                Err(TypeScriptObjectKeyExpressionReadError::InvalidRecord)
            ),
            "mutation {mutation}"
        );
    }
    let reader = runtime_fixture(false);
    let cancellation = Cancellation::new();
    let context = GenerationContext::new(&cancellation, GenerationBudget::default());
    assert!(matches!(
        read_typescript_object_key_expression_page(
            &reader,
            request(&reader, 20),
            &context,
            QueryBudget::default().with_max_rows(6)
        ),
        Err(TypeScriptObjectKeyExpressionReadError::Query(
            QueryError::BudgetExceeded {
                resource: QueryResource::Rows,
                ..
            }
        ))
    ));
}
