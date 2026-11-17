//! Exact source reads preserve candidate groups, same-span roles and producer custody.
//! The reader permits indexed file pages only and checks admission before cloning rows.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

use rootlight_cancel::{Cancellation, CancellationReason};
use rootlight_ids::{FileId, GenerationIdentity, SymbolId, content_hash, derive_generation};
use rootlight_ir::{
    Confidence, ContainerRef, CoverageRecord, EntityKind, EntityRecord, EntityVisibility,
    ExtensionEnvelope, ExtensionSupport, FactEvidence, FileRecord, IrDocument, IrLimits, LineRange,
    RelationRecord, SourceSpan, decode_ir_document, derive_occurrence_record_id,
    derive_provenance_record_id,
};
use rootlight_storage::{
    CoverageReadRequest, GenerationMetadata, GenerationStats, IdentityVerifiedGeneration, ReadPage,
    RelationReadRequest,
};

struct Reader {
    metadata: GenerationMetadata,
    files: Vec<FileRecord>,
    entities: Vec<EntityRecord>,
    records: Vec<OccurrenceRecord>,
    provenance: Vec<ProvenanceRecord>,
    token: Cancellation,
    cancel_at: Option<&'static str>,
    ignore_cursor: bool,
    total_override: Option<u64>,
    fail_at: Option<&'static str>,
    file_reads: AtomicUsize,
    pages: AtomicUsize,
    producer_reads: AtomicUsize,
    cloned_rows: AtomicUsize,
}

impl Reader {
    fn source(&self, start: u64, end: u64) -> SourceRef {
        let file = &self.files[0];
        SourceRef::new(
            file.repository,
            file.generation,
            SourceSpan::new(file.id, start, end).unwrap(),
            file.content_hash,
            None,
        )
    }

    fn request(&self, roles: Option<BTreeSet<OccurrenceRole>>) -> SourceOccurrencesReadRequest {
        SourceOccurrencesReadRequest::new(self.source(9, 14), roles)
    }

    fn run(
        &self,
        roles: Option<BTreeSet<OccurrenceRole>>,
        budget: QueryBudget,
    ) -> Result<SourceOccurrencesReadResult, SourceOccurrencesReadError<std::io::Error>> {
        let context = GenerationContext::new(&self.token, GenerationBudget::default());
        read_source_occurrences(self, self.request(roles), &context, budget)
    }

    fn stop(&self, point: &str) {
        if self.cancel_at == Some(point) {
            self.token.cancel(CancellationReason::ClientRequest);
        }
    }

    fn failure(&self, point: &str) -> Result<(), std::io::Error> {
        if self.fail_at == Some(point) {
            Err(std::io::Error::other("indexed test reader refused work"))
        } else {
            Ok(())
        }
    }

    fn reidentify_records(&mut self) {
        for record in &mut self.records {
            record.id = derive_occurrence_record_id(record).unwrap();
        }
        self.records.sort_by_key(|row| row.id);
    }
}

impl GenerationReader for Reader {
    type Error = std::io::Error;

    fn metadata(&self) -> GenerationMetadata {
        self.metadata
    }

    fn stats(&self) -> GenerationStats {
        GenerationStats::new(
            2,
            u64::try_from(self.entities.len()).unwrap(),
            u64::try_from(self.records.len()).unwrap(),
            0,
            u64::try_from(self.provenance.len()).unwrap(),
            0,
            0,
            0,
            0,
            0,
            8,
            self.files.iter().map(|file| file.byte_length).sum(),
            0,
        )
        .unwrap()
    }

    fn file(
        &self,
        id: FileId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<FileRecord>, Self::Error> {
        context.check().map_err(std::io::Error::other)?;
        self.failure("file")?;
        self.file_reads.fetch_add(1, Ordering::Relaxed);
        let record = self.files.iter().find(|file| file.id == id).cloned();
        self.stop("file");
        Ok(record)
    }

    fn occurrences(
        &self,
        request: &OccurrenceReadRequest,
        context: &GenerationContext<'_>,
    ) -> Result<ReadPage<OccurrenceRecord>, Self::Error> {
        context.check().map_err(std::io::Error::other)?;
        self.failure("page")?;
        self.pages.fetch_add(1, Ordering::Relaxed);
        let selected = || {
            self.records
                .iter()
                .filter(|row| row.file == request.file())
                .filter(|row| {
                    self.ignore_cursor || request.after().is_none_or(|after| row.id > after)
                })
                .take(usize::from(request.limit().get()) + 1)
        };
        let rows = selected()
            .map(|row| {
                1 + match &row.target {
                    OccurrenceTarget::Candidates { symbols, .. } => {
                        u64::try_from(symbols.len()).unwrap()
                    }
                    _ => 0,
                }
            })
            .sum();
        context
            .require(GenerationResource::Rows, rows)
            .map_err(std::io::Error::other)?;
        let items = selected().cloned().collect::<Vec<_>>();
        self.cloned_rows.fetch_add(items.len(), Ordering::Relaxed);
        let total = self.total_override.unwrap_or_else(|| {
            u64::try_from(
                self.records
                    .iter()
                    .filter(|row| row.file == request.file())
                    .count(),
            )
            .unwrap()
        });
        let page = ReadPage::from_limit_plus_one(items, total, request.limit(), |row| row.id)
            .map_err(std::io::Error::other)?;
        self.stop("page");
        Ok(page)
    }

    fn provenance(
        &self,
        id: FactId,
        context: &GenerationContext<'_>,
    ) -> Result<Option<ProvenanceRecord>, Self::Error> {
        context.check().map_err(std::io::Error::other)?;
        self.failure("provenance")?;
        self.producer_reads.fetch_add(1, Ordering::Relaxed);
        let record = self.provenance.iter().find(|record| record.id == id);
        if let Some(record) = record {
            let rows = 1
                + record.input_sources.len()
                + record.evidence_sources.len()
                + record.derivation_parents.len();
            context
                .require(GenerationResource::Rows, u64::try_from(rows).unwrap())
                .map_err(std::io::Error::other)?;
            let text = record.producer.name().len()
                + record.producer.version().len()
                + record.language.len()
                + record.frontend_version.as_ref().map_or(0, String::len)
                + record.rule.as_ref().map_or(0, String::len);
            context
                .require(GenerationResource::TextBytes, u64::try_from(text).unwrap())
                .map_err(std::io::Error::other)?;
        }
        let result = record.cloned();
        self.stop("provenance");
        Ok(result)
    }

    fn entity(
        &self,
        _: SymbolId,
        _: &GenerationContext<'_>,
    ) -> Result<Option<EntityRecord>, Self::Error> {
        panic!("exact occurrence reads must not re-resolve names or hydrate a graph")
    }

    fn relations(
        &self,
        _: &RelationReadRequest,
        _: &GenerationContext<'_>,
    ) -> Result<ReadPage<RelationRecord>, Self::Error> {
        panic!("exact occurrence reads must not substitute relation samples")
    }

    fn coverage(
        &self,
        _: &CoverageReadRequest,
        _: &GenerationContext<'_>,
    ) -> Result<ReadPage<CoverageRecord>, Self::Error> {
        panic!("exact occurrence reads must preserve stored target completeness")
    }

    fn extensions(
        &self,
        _: Option<FactId>,
        _: GenerationReadLimit,
        _: &GenerationContext<'_>,
    ) -> Result<ReadPage<ExtensionEnvelope>, Self::Error> {
        panic!("exact occurrence reads must not globally scan extensions")
    }

    fn read_generation(
        &self,
        _: &GenerationContext<'_>,
    ) -> Result<IdentityVerifiedGeneration, Self::Error> {
        panic!("exact occurrence reads must not load the whole generation")
    }
}

fn fixture() -> Reader {
    let IrDocument::NormalizedV1_1(document) = decode_ir_document(
        include_bytes!("../../../../tests/fixtures/compatibility/ir/1.1/document.json"),
        &IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .unwrap() else {
        panic!("normalized fixture")
    };
    let client = b"import { relay } from './origin';\n";
    let declarations = [
        b"export function relay(value: number): number;\n".as_slice(),
        b"export function relay(value: string): string;\n".as_slice(),
        b"export function relay(value: any): any { return value; }\n".as_slice(),
    ];
    let origin = declarations.concat();
    let hash = content_hash(&[client.as_slice(), origin.as_slice()].concat());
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
    let source = |file, raw: &[u8], start, end| {
        SourceRef::new(
            document.repository,
            generation,
            SourceSpan::new(file, start, end).unwrap(),
            content_hash(raw),
            None,
        )
    };
    let mut client_file = document.files[0].clone();
    client_file.generation = generation;
    client_file.path = "src/client.ts".to_owned();
    client_file.path_locator = None;
    client_file.language = "typescript".to_owned();
    client_file.byte_length = u64::try_from(client.len()).unwrap();
    client_file.content_hash = content_hash(client);
    client_file.evidence = FactEvidence {
        source: Some(source(client_file.id, client, 0, client_file.byte_length)),
        derivation: Vec::new(),
    };
    let mut origin_file = client_file.clone();
    origin_file.id = FileId::from_bytes([20; 20]);
    origin_file.path = "src/origin.ts".to_owned();
    origin_file.byte_length = u64::try_from(origin.len()).unwrap();
    origin_file.content_hash = content_hash(&origin);
    origin_file.evidence.source = Some(source(origin_file.id, &origin, 0, origin_file.byte_length));
    let mut parser = document.provenance[0].clone();
    parser.generation = generation;
    parser.producer_kind = ProducerKind::Parser;
    parser.producer = ProducerIdentity::new("rootlight-typescript", "1.0", hash).unwrap();
    parser.language = "typescript".to_owned();
    parser.tier = AnalysisTier::TierD;
    parser.input_sources = vec![client_file.evidence.source.clone().unwrap()];
    parser.evidence_sources = parser.input_sources.clone();
    parser.derivation_parents.clear();
    parser.rule = Some("typescript.import_binding".to_owned());
    parser.id = derive_provenance_record_id(&parser).unwrap();
    let mut project = parser.clone();
    project.producer_kind = ProducerKind::Derivation;
    project.producer = ProducerIdentity::new("rootlight-project-semantics", "1.0", hash).unwrap();
    project.tier = AnalysisTier::TierB;
    project.rule = Some("typescript.module_names".to_owned());
    project
        .input_sources
        .push(origin_file.evidence.source.clone().unwrap());
    project.input_sources.sort();
    project.id = derive_provenance_record_id(&project).unwrap();
    client_file.provenance = parser.id;
    origin_file.provenance = project.id;
    let module = SymbolId::from_bytes([21; 20]);
    let import = SymbolId::from_bytes([22; 20]);
    let mut entities = Vec::new();
    let mut offset = 0_u64;
    for (byte, declaration) in (23_u8..=25).zip(declarations) {
        let mut entity = document.entities[0].clone();
        entity.id = SymbolId::from_bytes([byte; 20]);
        entity.generation = generation;
        entity.kind = EntityKind::Function;
        entity.language = "typescript".to_owned();
        entity.tier = project.tier;
        entity.canonical_name = "relay".to_owned();
        entity.display_name = "relay".to_owned();
        entity.qualified_name = "origin::relay".to_owned();
        entity.container = Some(ContainerRef::File(origin_file.id));
        entity.visibility = EntityVisibility::Public;
        entity.provenance = project.id;
        entity.evidence = FactEvidence {
            source: Some(source(
                origin_file.id,
                &origin,
                offset + 7,
                offset + u64::try_from(declaration.len()).unwrap() - 1,
            )),
            derivation: Vec::new(),
        };
        entities.push(entity);
        offset += u64::try_from(declaration.len()).unwrap();
    }
    let targets = entities.iter().map(|entity| entity.id).collect::<Vec<_>>();
    let field = source(client_file.id, client, 9, 14);
    for (id, kind, name, evidence, container) in [
        (
            module,
            EntityKind::Module,
            "client",
            client_file.evidence.source.clone().unwrap(),
            ContainerRef::File(client_file.id),
        ),
        (
            import,
            EntityKind::Import,
            "relay",
            field.clone(),
            ContainerRef::Entity(module),
        ),
    ] {
        let mut entity = document.entities[0].clone();
        entity.id = id;
        entity.generation = generation;
        entity.kind = kind;
        entity.language = "typescript".to_owned();
        entity.canonical_name = name.to_owned();
        entity.display_name = name.to_owned();
        entity.qualified_name = format!("client::{name}");
        entity.container = Some(container);
        entity.tier = parser.tier;
        entity.provenance = parser.id;
        entity.evidence = FactEvidence {
            source: Some(evidence),
            derivation: Vec::new(),
        };
        entities.push(entity);
    }
    let mut records = Vec::new();
    for role in [
        OccurrenceRole::Definition,
        OccurrenceRole::Reference,
        OccurrenceRole::ImportUse,
    ] {
        let definition = role == OccurrenceRole::Definition;
        let mut record = document.occurrences[0].clone();
        record.generation = generation;
        record.file = client_file.id;
        record.source = field.clone();
        record.role = role;
        record.enclosing = Some(if definition { import } else { module });
        record.target = if definition {
            OccurrenceTarget::Resolved { symbol: import }
        } else {
            OccurrenceTarget::Candidates {
                symbols: targets.clone(),
                total_count: 3,
                completeness: CoverageStatus::Complete,
            }
        };
        record.syntactic_text_hash = content_hash(b"relay");
        record.syntax_kind = if definition {
            "typescript.import_binding.definition"
        } else {
            "typescript.import_name.reference"
        }
        .to_owned();
        record.provenance = if definition { parser.id } else { project.id };
        record.confidence = Confidence::new(if definition { 1000 } else { 800 }).unwrap();
        record.evidence = FactEvidence {
            source: Some(field.clone()),
            derivation: Vec::new(),
        };
        record.id = derive_occurrence_record_id(&record).unwrap();
        records.push(record);
    }
    records.sort_by_key(|row| row.id);
    Reader {
        metadata: GenerationMetadata::new(document.repository, generation, None, hash, hash, hash)
            .unwrap(),
        files: vec![client_file, origin_file],
        entities,
        records,
        provenance: vec![parser, project],
        token: Cancellation::new(),
        cancel_at: None,
        ignore_cursor: false,
        total_override: None,
        fail_at: None,
        file_reads: AtomicUsize::new(0),
        pages: AtomicUsize::new(0),
        producer_reads: AtomicUsize::new(0),
        cloned_rows: AtomicUsize::new(0),
    }
}

#[test]
fn exact_field_preserves_three_overloads_same_span_roles_and_original_authority() {
    let reader = fixture();
    let result = reader
        .run(None, QueryBudget::new().with_max_tokens(16_000))
        .unwrap();
    assert_eq!(result.occurrences(), reader.records);
    assert!(result.execution().is_complete());
    assert_eq!(result.provenance().len(), 2);
    assert_eq!(result.usage().results, 3);
    assert_eq!(result.usage().source_bytes, 0);
    assert!(result.usage().json_bytes < 16_000);
    assert_eq!(
        u64::try_from(serde_json::to_vec(&result).unwrap().len()).unwrap(),
        result.usage().json_bytes
    );
    assert_eq!(result.usage().estimated_tokens, result.usage().json_bytes);
    let origins = reader
        .entities
        .iter()
        .filter(|row| row.kind == EntityKind::Function)
        .collect::<Vec<_>>();
    let ids = origins.iter().map(|row| row.id).collect::<Vec<_>>();
    assert_eq!(ids.len(), 3);
    assert!(origins.iter().all(|row| row.kind == EntityKind::Function
        && row.evidence.source.as_ref().unwrap().span().file() == reader.files[1].id));
    for occurrence in result.occurrences() {
        let producer = result
            .provenance()
            .iter()
            .find(|row| row.id == occurrence.provenance)
            .unwrap();
        let stored = reader
            .provenance
            .iter()
            .find(|row| row.id == producer.id)
            .unwrap();
        assert_eq!(*producer, OccurrenceProducer::from(stored));
        if occurrence.role != OccurrenceRole::Definition {
            assert_eq!(
                occurrence.target,
                OccurrenceTarget::Candidates {
                    symbols: ids.clone(),
                    total_count: 3,
                    completeness: CoverageStatus::Complete
                }
            );
            assert_eq!(producer.producer.name(), "rootlight-project-semantics");
            assert_eq!(occurrence.enclosing, Some(SymbolId::from_bytes([21; 20])));
        } else {
            assert_eq!(
                occurrence.target,
                OccurrenceTarget::Resolved {
                    symbol: SymbolId::from_bytes([22; 20])
                }
            );
            let import = reader
                .entities
                .iter()
                .find(|entity| Some(entity.id) == occurrence.enclosing)
                .unwrap();
            assert_eq!(import.kind, EntityKind::Import);
            assert_eq!(
                import.evidence.source.as_ref().unwrap().span(),
                occurrence.source.span()
            );
        }
    }
}

#[test]
fn role_union_is_exact_and_empty_still_validates_file_custody() {
    let reader = fixture();
    let roles = BTreeSet::from([OccurrenceRole::Reference, OccurrenceRole::ImportUse]);
    let result = reader.run(Some(roles.clone()), QueryBudget::new()).unwrap();
    assert_eq!(result.occurrences().len(), 2);
    assert!(
        result
            .occurrences()
            .iter()
            .all(|row| roles.contains(&row.role))
    );
    let reader = fixture();
    let result = reader
        .run(Some(BTreeSet::new()), QueryBudget::new())
        .unwrap();
    assert!(result.occurrences().is_empty());
    assert!(result.provenance().is_empty());
    assert!(result.execution().is_complete());
    assert_eq!(reader.file_reads.load(Ordering::Relaxed), 1);
    assert_eq!(reader.pages.load(Ordering::Relaxed), 0);
}

#[test]
fn advisory_line_hints_do_not_change_exact_geometry_or_rewrite_records() {
    let reader = fixture();
    let old = reader.request(None);
    let source = SourceRef::new(
        old.source.repository(),
        old.source.generation(),
        old.source.span(),
        old.source.content_hash(),
        Some(LineRange::new(1, 1).unwrap()),
    );
    let context = GenerationContext::new(&reader.token, GenerationBudget::default());
    let result = read_source_occurrences(
        &reader,
        SourceOccurrencesReadRequest::new(source.clone(), None),
        &context,
        QueryBudget::new(),
    )
    .unwrap();
    assert_eq!(result.source(), &source);
    assert_eq!(result.occurrences(), reader.records);
}

#[test]
fn stale_selectors_fail_even_with_an_explicit_empty_role_union() {
    for empty in [false, true] {
        for change in ["repository", "generation", "file", "hash", "span"] {
            let reader = fixture();
            let source = reader.source(9, 14);
            let changed = SourceRef::new(
                if change == "repository" {
                    RepositoryId::from_bytes([90; 16])
                } else {
                    source.repository()
                },
                if change == "generation" {
                    GenerationId::from_bytes([90; 20])
                } else {
                    source.generation()
                },
                SourceSpan::new(
                    if change == "file" {
                        FileId::from_bytes([90; 20])
                    } else {
                        source.span().file()
                    },
                    9,
                    if change == "span" { 1000 } else { 14 },
                )
                .unwrap(),
                if change == "hash" {
                    content_hash(b"stale")
                } else {
                    source.content_hash()
                },
                None,
            );
            let context = GenerationContext::new(&reader.token, GenerationBudget::default());
            assert!(
                read_source_occurrences(
                    &reader,
                    SourceOccurrencesReadRequest::new(changed, empty.then(BTreeSet::new)),
                    &context,
                    QueryBudget::new()
                )
                .is_err(),
                "accepted {change}"
            );
            assert_eq!(reader.pages.load(Ordering::Relaxed), 0);
        }
    }
}

#[test]
fn overlap_and_other_roles_do_not_substitute_for_exact_matches() {
    let reader = fixture();
    let context = GenerationContext::new(&reader.token, GenerationBudget::default());
    for (start, end) in [(8, 14), (9, 15), (10, 13), (0, 33)] {
        let result = read_source_occurrences(
            &reader,
            SourceOccurrencesReadRequest::new(reader.source(start, end), None),
            &context,
            QueryBudget::new(),
        )
        .unwrap();
        assert!(result.occurrences().is_empty());
        assert!(result.execution().is_complete());
    }
    assert!(
        reader
            .run(
                Some(BTreeSet::from([OccurrenceRole::CallSite])),
                QueryBudget::new()
            )
            .unwrap()
            .occurrences()
            .is_empty()
    );
}

#[test]
fn bounded_sampled_unknown_and_unresolved_targets_remain_original() {
    for status in [
        CoverageStatus::Bounded,
        CoverageStatus::Sampled,
        CoverageStatus::Unknown,
    ] {
        let mut reader = fixture();
        for record in &mut reader.records {
            if let OccurrenceTarget::Candidates {
                total_count,
                completeness,
                ..
            } = &mut record.target
            {
                *total_count = 9;
                *completeness = status;
            }
        }
        reader.reidentify_records();
        let result = reader.run(None, QueryBudget::new()).unwrap();
        assert!(result.execution().is_complete());
        assert_eq!(result.occurrences(), reader.records);
    }
    let mut reader = fixture();
    for record in &mut reader.records {
        if record.role != OccurrenceRole::Definition {
            record.target = OccurrenceTarget::Unresolved {
                text_hash: content_hash(b"relay"),
            };
        }
    }
    reader.reidentify_records();
    assert_eq!(
        reader.run(None, QueryBudget::new()).unwrap().occurrences(),
        reader.records
    );
}

#[test]
fn malformed_candidate_sets_and_foreign_records_are_refused() {
    for mutation in [
        "duplicate",
        "order",
        "total",
        "complete_total",
        "source_hash",
        "source_file",
        "generation",
    ] {
        let mut reader = fixture();
        let record = reader
            .records
            .iter_mut()
            .find(|row| row.role == OccurrenceRole::Reference)
            .unwrap();
        if let OccurrenceTarget::Candidates {
            symbols,
            total_count,
            ..
        } = &mut record.target
        {
            match mutation {
                "duplicate" => symbols[1] = symbols[0],
                "order" => symbols.reverse(),
                "total" => *total_count = 2,
                "complete_total" => *total_count = 4,
                "source_hash" => {
                    record.source = SourceRef::new(
                        record.repository,
                        record.generation,
                        record.source.span(),
                        content_hash(b"stale"),
                        None,
                    )
                }
                "source_file" => {
                    record.source = SourceRef::new(
                        record.repository,
                        record.generation,
                        SourceSpan::new(FileId::from_bytes([91; 20]), 9, 14).unwrap(),
                        record.source.content_hash(),
                        None,
                    )
                }
                "generation" => record.generation = GenerationId::from_bytes([91; 20]),
                _ => unreachable!(),
            }
        }
        assert!(
            reader.run(None, QueryBudget::new()).is_err(),
            "accepted {mutation}"
        );
    }
}

#[test]
fn current_producer_identity_is_required_and_missing_producers_are_explicit() {
    for mutation in ["generation", "producer", "missing"] {
        let mut reader = fixture();
        match mutation {
            "generation" => reader.provenance[0].generation = GenerationId::from_bytes([92; 20]),
            "producer" => reader.provenance[0].rule = Some("another-rule".to_owned()),
            "missing" => {
                reader.provenance.clear();
            }
            _ => unreachable!(),
        }
        assert!(
            reader.run(None, QueryBudget::new()).is_err(),
            "accepted {mutation}"
        );
    }
}

#[test]
fn cancellation_and_backend_failures_never_return_partial_matches() {
    for point in ["file", "page", "provenance"] {
        let mut reader = fixture();
        reader.cancel_at = Some(point);
        assert!(matches!(
            reader.run(None, QueryBudget::new()),
            Err(SourceOccurrencesReadError::Query(QueryError::Cancelled(_)))
        ));
        let mut reader = fixture();
        reader.fail_at = Some(point);
        assert!(matches!(
            reader.run(None, QueryBudget::new()),
            Err(SourceOccurrencesReadError::Backend(_))
        ));
    }
    let reader = fixture();
    reader.token.cancel(CancellationReason::ClientRequest);
    assert!(matches!(
        reader.run(None, QueryBudget::new()),
        Err(SourceOccurrencesReadError::Query(QueryError::Cancelled(_)))
    ));
    assert_eq!(reader.file_reads.load(Ordering::Relaxed), 0);
}

#[test]
fn work_and_late_output_budgets_refuse_without_mutating_retained_records() {
    for (budget, resource) in [
        (QueryBudget::new().with_max_rows(1), QueryResource::Rows),
        (
            QueryBudget::new().with_max_results(2),
            QueryResource::Results,
        ),
        (
            QueryBudget::new().with_max_json_bytes(1_024),
            QueryResource::JsonBytes,
        ),
        (
            QueryBudget::new().with_max_tokens(1_024),
            QueryResource::Tokens,
        ),
    ] {
        let reader = fixture();
        let original = reader.records.clone();
        assert!(
            matches!(reader.run(None, budget), Err(SourceOccurrencesReadError::Query(QueryError::BudgetExceeded { resource: actual, .. })) if actual == resource)
        );
        assert_eq!(reader.records, original);
    }
    let reader = fixture();
    assert!(
        reader
            .run(None, QueryBudget::new().with_max_memory_bytes(1_024))
            .is_err()
    );
    assert_eq!(reader.file_reads.load(Ordering::Relaxed), 0);
}

#[test]
fn budget_validation_is_available_before_any_reader_work() {
    let budget = QueryBudget::new().with_max_rows(0);
    assert!(matches!(
        SourceOccurrencesReadRequest::validate_budget(budget),
        Err(QueryError::InvalidBudget {
            resource: QueryResource::Rows,
            ..
        })
    ));
    let reader = fixture();
    assert!(matches!(
        reader.run(None, budget),
        Err(SourceOccurrencesReadError::Query(
            QueryError::InvalidBudget {
                resource: QueryResource::Rows,
                ..
            }
        ))
    ));
    assert_eq!(reader.file_reads.load(Ordering::Relaxed), 0);
    assert_eq!(reader.pages.load(Ordering::Relaxed), 0);
}

#[test]
fn oversized_full_provenance_is_bounded_before_projection_or_extra_clones() {
    let mut reader = fixture();
    reader.provenance[0].rule = Some("r".repeat(200_000));
    assert!(matches!(
        reader.run(None, QueryBudget::new()),
        Err(SourceOccurrencesReadError::Backend(_))
    ));
}

#[test]
fn backend_row_limits_precede_occurrence_clone_allocation() {
    let reader = fixture();
    let context =
        GenerationContext::new(&reader.token, GenerationBudget::new(1, 100, 1000).unwrap());
    assert!(matches!(
        read_source_occurrences(&reader, reader.request(None), &context, QueryBudget::new()),
        Err(SourceOccurrencesReadError::Backend(_))
    ));
    assert_eq!(reader.cloned_rows.load(Ordering::Relaxed), 0);
}

#[test]
fn prelude_usage_is_remeasured_against_the_original_limits() {
    let reader = fixture();
    let original = QueryBudget::new();
    let reduced = original
        .with_max_rows(original.max_rows() - 4)
        .with_max_memory_bytes(original.max_memory_bytes() - 4_096);
    let result = reader.run(None, reduced).unwrap();
    let before = *result.usage();
    let result = result
        .with_prelude_usage(4, 4_096, 200, original, &reader.token)
        .unwrap();
    assert_eq!(result.usage().rows, before.rows + 4);
    assert_eq!(
        result.usage().memory_upper_bytes,
        before.memory_upper_bytes + 4_096
    );
    assert_eq!(result.usage().elapsed_micros, before.elapsed_micros + 200);
    assert_eq!(
        result.usage().json_bytes,
        u64::try_from(serde_json::to_vec(&result).unwrap().len()).unwrap()
    );
    assert_eq!(result.usage().estimated_tokens, result.usage().json_bytes);
    assert_eq!(result.occurrences(), reader.records);
}

#[test]
fn prelude_limit_failures_return_no_result_or_invalid_synthetic_budget() {
    let reader = fixture();
    let original = QueryBudget::new();
    let result = reader.run(None, original).unwrap();
    assert!(matches!(
        result
            .clone()
            .with_prelude_usage(original.max_rows(), 0, 0, original, &reader.token),
        Err(QueryError::BudgetExceeded {
            resource: QueryResource::Rows,
            ..
        })
    ));
    assert!(matches!(
        result.clone().with_prelude_usage(
            0,
            original.max_memory_bytes(),
            0,
            original,
            &reader.token
        ),
        Err(QueryError::BudgetExceeded {
            resource: QueryResource::MemoryBytes,
            ..
        })
    ));
    assert!(matches!(
        result.clone().with_prelude_usage(
            0,
            0,
            u64::try_from(original.max_duration().as_micros()).unwrap(),
            original,
            &reader.token
        ),
        Err(QueryError::Cancelled(CancellationReason::DeadlineExceeded))
    ));
    assert!(matches!(
        result.with_prelude_usage(0, 0, 0, original.with_max_tokens(1_024), &reader.token),
        Err(QueryError::BudgetExceeded {
            resource: QueryResource::Tokens,
            ..
        })
    ));
}

#[test]
fn constructor_and_backend_share_remaining_limits_before_backend_allocations() {
    let original = QueryBudget::new().with_max_rows(17);
    let standalone = fixture().run(None, original).unwrap();
    assert_eq!(standalone.usage().rows, 17);
    let constructor_rows = 9;
    assert!(constructor_rows < original.max_rows());
    let reader = fixture();
    let remaining = original.with_max_rows(original.max_rows() - constructor_rows);
    assert!(reader.run(None, remaining).is_err());
    assert_eq!(reader.cloned_rows.load(Ordering::Relaxed), 0);
    let reader = fixture();
    let original = QueryBudget::new();
    let constructor_memory = original.max_memory_bytes() - 1_024;
    assert!(constructor_memory < original.max_memory_bytes());
    assert!(
        reader
            .run(
                None,
                original.with_max_memory_bytes(original.max_memory_bytes() - constructor_memory)
            )
            .is_err()
    );
    assert_eq!(reader.file_reads.load(Ordering::Relaxed), 0);
}

#[test]
fn indexed_file_paging_is_exhaustive_or_refused_on_drift() {
    let mut reader = fixture();
    let mut control = reader.records[0].clone();
    control.source = reader.source(20, 21);
    control.evidence.source = Some(control.source.clone());
    control.target = OccurrenceTarget::Resolved {
        symbol: SymbolId::from_bytes([22; 20]),
    };
    for ordinal in 0..150 {
        let mut row = control.clone();
        row.syntax_kind = format!("typescript.control_{ordinal}.reference");
        row.id = derive_occurrence_record_id(&row).unwrap();
        reader.records.push(row);
    }
    reader.records.sort_by_key(|row| row.id);
    assert_eq!(
        reader
            .run(None, QueryBudget::new())
            .unwrap()
            .occurrences()
            .len(),
        3
    );
    assert_eq!(reader.pages.load(Ordering::Relaxed), 3);
    reader.ignore_cursor = true;
    assert!(matches!(
        reader.run(None, QueryBudget::new()),
        Err(SourceOccurrencesReadError::InvalidPage)
    ));
    let mut reader = fixture();
    reader.total_override = Some(4);
    assert!(matches!(
        reader.run(None, QueryBudget::new()),
        Err(SourceOccurrencesReadError::InvalidPage)
    ));
}
