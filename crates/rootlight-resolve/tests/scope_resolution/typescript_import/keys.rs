//! Imported keys retain source identity and cannot borrow ordinary name scoring.

use super::*;
use rootlight_ir::{
    TypeScriptCompilerKey, decode_typescript_compiler_key_envelope,
    new_typescript_compiler_key_envelope,
};

const KEY_RULE: &str = "typescript-compiler-key-v1.host-selected-programs";
const KEY_MARKER: &str = "typescript.computed_source_key.reference";
const KEY_GAP: &str = "typescript-computed-key-identity-unavailable";

pub(crate) fn keyed_fixture(aliased: bool) -> Fixture {
    keyed_fixture_encoding(aliased, false)
}

fn keyed_fixture_encoding(aliased: bool, utf16: bool) -> Fixture {
    let mut fixture = fixture("./events", &["src/core/events.ts"]);
    let offset = |value| if utf16 { 2 + value * 2 } else { value };
    if utf16 {
        for file in &mut fixture.document.files {
            file.byte_length = 130;
            file.encoding = "utf-16le".to_owned();
            file.evidence.source = Some(source_ref(
                file.repository,
                file.generation,
                file.id,
                file.content_hash,
                0,
                130,
            ));
        }
        for entity in &mut fixture.document.entities {
            let Some(ContainerRef::File(id)) = entity.container else {
                unreachable!()
            };
            entity.evidence = fixture
                .document
                .files
                .iter()
                .find(|f| f.id == id)
                .unwrap()
                .evidence
                .clone();
        }
        rewrite_source(&mut fixture, 2, 62, 42, 60);
    }
    let file = fixture.primary_file;
    let owner = fixture.add_entity(41, "Shape", file, EntityKind::TypeAlias, None);
    let field = fixture.add_entity(
        42,
        "<computed-property>",
        file,
        EntityKind::Field,
        Some(owner),
    );
    let target_file = fixture.document.files[1].id;
    let target = fixture.add_entity(
        43,
        "value",
        target_file,
        EntityKind::Variable,
        Some(SymbolId::from_bytes([11; 20])),
    );
    for (symbol, start, end) in [(owner, 31, 63), (field, 35, 50), (target, 2, 30)] {
        let entity = fixture
            .document
            .entities
            .iter_mut()
            .find(|e| e.id == symbol)
            .unwrap();
        entity.language = "typescript".to_owned();
        entity.evidence.source = Some(source_ref(
            fixture.document.repository,
            fixture.document.generation,
            if symbol == target { target_file } else { file },
            fixture.content_hash,
            offset(start),
            offset(end),
        ));
        if symbol == field {
            entity.flags = vec![EntityFlag::Synthetic];
            entity.display_name = "[key]".to_owned();
        }
    }
    let local = if aliased { "key" } else { "value" };
    for (identity, symbol, spelling, definition_file, start, end, syntax, enclosing) in [
        (
            70,
            field,
            "[key]",
            file,
            35,
            40,
            "typescript.computed_source_field.definition",
            Some(owner),
        ),
        (
            71,
            target,
            "value",
            target_file,
            2,
            7,
            "typescript.identifier.definition",
            Some(SymbolId::from_bytes([11; 20])),
        ),
    ] {
        fixture.add_occurrence(
            identity,
            spelling,
            definition_file,
            OccurrenceRole::Definition,
            enclosing,
        );
        let site = fixture.document.occurrences.last_mut().unwrap();
        site.source = source_ref(
            fixture.document.repository,
            fixture.document.generation,
            definition_file,
            fixture.content_hash,
            offset(start),
            offset(end),
        );
        site.target = OccurrenceTarget::Resolved { symbol };
        site.syntax_kind = syntax.to_owned();
        site.evidence = fixture
            .document
            .entities
            .iter()
            .find(|e| e.id == symbol)
            .unwrap()
            .evidence
            .clone();
        site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
    }
    fixture.add_occurrence(72, local, file, OccurrenceRole::Reference, Some(owner));
    let site = fixture.document.occurrences.last_mut().unwrap();
    site.source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        file,
        fixture.content_hash,
        offset(36),
        offset(39),
    );
    site.evidence.source = Some(site.source.clone());
    site.syntax_kind = KEY_MARKER.to_owned();
    site.confidence = Confidence::new(900).unwrap();
    site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
    let full = fixture
        .document
        .entities
        .iter()
        .find(|e| e.id == field)
        .unwrap()
        .evidence
        .source
        .clone()
        .unwrap();
    let mut gap = fixture.document.skipped_regions[0].clone();
    gap.source = full.clone();
    gap.evidence.source = Some(full);
    gap.detail = KEY_GAP.to_owned();
    gap.id = derive_skipped_region_id(&gap).unwrap();
    fixture.document.skipped_regions.push(gap);
    add_certificate(&mut fixture);
    let module = certificate(&fixture.document);
    let proof = TypeScriptCompilerKey {
        field,
        target,
        bracketed_name: SourceSpan::new(file, offset(35), offset(40)).unwrap(),
        key_use: SourceSpan::new(file, offset(36), offset(39)).unwrap(),
        import_statement: module.evidence.source.clone().unwrap(),
        import_specifier: source_ref(
            fixture.document.repository,
            fixture.document.generation,
            file,
            fixture.content_hash,
            offset(8),
            offset(if aliased { 17 } else { 13 }),
        ),
        import_local_name: source_ref(
            fixture.document.repository,
            fixture.document.generation,
            file,
            fixture.content_hash,
            offset(if aliased { 14 } else { 8 }),
            offset(if aliased { 17 } else { 13 }),
        ),
        imported_name_span: source_ref(
            fixture.document.repository,
            fixture.document.generation,
            file,
            fixture.content_hash,
            offset(8),
            offset(13),
        ),
        local_name: local.to_owned(),
        imported_name: "value".to_owned(),
        declaration: source_ref(
            fixture.document.repository,
            fixture.document.generation,
            target_file,
            fixture.content_hash,
            offset(2),
            offset(30),
        ),
        declaration_name: source_ref(
            fixture.document.repository,
            fixture.document.generation,
            target_file,
            fixture.content_hash,
            offset(2),
            offset(7),
        ),
        unique_symbol_annotation: source_ref(
            fixture.document.repository,
            fixture.document.generation,
            target_file,
            fixture.content_hash,
            offset(9),
            offset(22),
        ),
        module_proof: module.id,
        profiles: vec!["root".to_owned()],
    };
    fixture.document.extensions.push(
        new_typescript_compiler_key_envelope(
            fixture.document.repository,
            fixture.document.generation,
            module.provenance,
            fixture
                .document
                .entities
                .iter()
                .find(|e| e.id == field)
                .unwrap()
                .evidence
                .source
                .clone()
                .unwrap(),
            &proof,
        )
        .unwrap(),
    );
    fixture.validate();
    fixture
}

fn key_site(document: &NormalizedIrDocument) -> &OccurrenceRecord {
    document
        .occurrences
        .iter()
        .find(|o| o.syntax_kind == KEY_MARKER)
        .unwrap()
}

fn key_envelope(document: &NormalizedIrDocument) -> &ExtensionEnvelope {
    document
        .extensions
        .iter()
        .find(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE)
        .unwrap()
}

fn mutate_key(
    document: &mut NormalizedIrDocument,
    mutate: impl FnOnce(&mut TypeScriptCompilerKey),
) {
    let old = key_envelope(document).clone();
    let mut proof = decode_typescript_compiler_key_envelope(&old).unwrap();
    mutate(&mut proof);
    let replacement = new_typescript_compiler_key_envelope(
        document.repository,
        document.generation,
        old.provenance,
        old.evidence.source.clone().unwrap(),
        &proof,
    )
    .unwrap();
    *document
        .extensions
        .iter_mut()
        .find(|e| e.id == old.id)
        .unwrap() = replacement;
}

fn assert_key_unavailable(document: &NormalizedIrDocument) {
    let site = key_site(document);
    assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    assert!(
        !document
            .relations
            .iter()
            .any(|r| r.predicate == RelationPredicate::RefersTo
                && r.subject == RelationEndpoint::Occurrence(site.id))
    );
    assert!(
        document
            .skipped_regions
            .iter()
            .any(|g| g.detail == KEY_GAP && g.source.span().start_byte() == 35)
    );
}

#[test]
fn compiler_keys_bind_exact_cross_file_variables_without_reidentifying_fields() {
    for aliased in [false, true] {
        let fixture = keyed_fixture(aliased);
        let field = fixture
            .document
            .entities
            .iter()
            .find(|e| e.kind == EntityKind::Field)
            .unwrap()
            .clone();
        let context = ResolverFactContext::new(content_hash(b"key resolver"));
        let engine = ResolutionEngine::default();
        let expected = engine
            .apply(fixture.document.clone(), context, &Cancellation::new())
            .unwrap();
        let decision = expected
            .batch
            .decisions
            .iter()
            .find(|d| d.occurrence == key_site(&fixture.document).id)
            .unwrap();
        assert_eq!(
            decision.explanation.rule,
            ResolutionRule::TypeScriptCompilerKey
        );
        assert!(
            decision
                .explanation
                .completeness_assumptions
                .contains(&CompletenessAssumption::HostSelectedCompilerPrograms)
        );
        let output = expected.document;
        assert_eq!(
            key_site(&output).target,
            OccurrenceTarget::Resolved {
                symbol: SymbolId::from_bytes([43; 20])
            }
        );
        assert_eq!(
            output.entities.iter().find(|e| e.id == field.id),
            Some(&field)
        );
        assert!(!output.skipped_regions.iter().any(|g| g.detail == KEY_GAP));
        let provenance = output
            .provenance
            .iter()
            .find(|p| p.id == key_site(&output).provenance)
            .unwrap();
        assert_eq!(provenance.rule.as_deref(), Some(KEY_RULE));
        assert!(
            provenance
                .derivation_parents
                .contains(&FactRef::Fact(key_envelope(&output).id))
        );
        assert!(
            output
                .relations
                .iter()
                .any(|r| r.predicate == RelationPredicate::RefersTo
                    && r.subject == RelationEndpoint::Occurrence(key_site(&output).id)
                    && r.object == RelationEndpoint::Entity(SymbolId::from_bytes([43; 20]))
                    && r.provenance == provenance.id)
        );
        let streamed = engine
            .apply_document(fixture.document.clone(), context, &Cancellation::new())
            .unwrap();
        let (bounded, work) = engine
            .apply_document_bounded(fixture.document, context, &Cancellation::new())
            .unwrap();
        assert!(work.fits());
        assert_eq!(output, streamed);
        assert_eq!(output, bounded);
        assert_eq!(
            engine
                .apply_document(output.clone(), context, &Cancellation::new())
                .unwrap(),
            output
        );
    }
}

#[test]
fn compiler_keys_refuse_missing_module_profiles_target_or_native_witnesses() {
    for fault in [
        "module",
        "profile",
        "target",
        "definition",
        "duplicate-definition",
        "duplicate-key",
        "reference",
        "annotation",
        "context",
    ] {
        let mut fixture = keyed_fixture(true);
        match fault {
            "module" => {
                let native = fixture
                    .document
                    .extensions
                    .iter()
                    .find(|e| e.namespace == rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
                    .unwrap()
                    .id;
                mutate_key(&mut fixture.document, |p| p.module_proof = native);
                fixture
                    .document
                    .extensions
                    .retain(|e| e.namespace != rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE);
            }
            "profile" => mutate_key(&mut fixture.document, |p| {
                p.profiles = vec!["other".to_owned()]
            }),
            "target" => mutate_key(&mut fixture.document, |p| {
                p.target = SymbolId::from_bytes([11; 20])
            }),
            "definition" => fixture.document.occurrences.retain(|o| {
                !(o.role == OccurrenceRole::Definition
                    && o.syntax_kind == "typescript.identifier.definition")
            }),
            "duplicate-definition" => {
                let mut extra = fixture
                    .document
                    .occurrences
                    .iter()
                    .find(|o| o.syntax_kind == "typescript.identifier.definition")
                    .unwrap()
                    .clone();
                extra.syntactic_text_hash = content_hash(b"another");
                extra.id = rootlight_ir::derive_occurrence_record_id(&extra).unwrap();
                fixture.document.occurrences.push(extra);
            }
            "duplicate-key" => {
                let mut other = key_envelope(&fixture.document).clone();
                let mut proof = decode_typescript_compiler_key_envelope(&other).unwrap();
                proof.profiles = vec!["other".to_owned()];
                other = new_typescript_compiler_key_envelope(
                    other.repository,
                    other.generation,
                    other.provenance,
                    other.evidence.source.unwrap(),
                    &proof,
                )
                .unwrap();
                fixture.document.extensions.push(other);
            }
            "reference" => {
                let site = fixture
                    .document
                    .occurrences
                    .iter_mut()
                    .find(|o| o.syntax_kind == KEY_MARKER)
                    .unwrap();
                site.syntactic_text_hash = content_hash(b"different");
                site.target = OccurrenceTarget::Unresolved {
                    text_hash: site.syntactic_text_hash,
                };
                site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
            }
            "annotation" => {
                let envelope = key_envelope(&fixture.document);
                let mut proof = decode_typescript_compiler_key_envelope(envelope).unwrap();
                proof.unique_symbol_annotation = SourceRef::new(
                    proof.unique_symbol_annotation.repository(),
                    proof.unique_symbol_annotation.generation(),
                    proof.unique_symbol_annotation.span(),
                    content_hash(b"stale"),
                    None,
                );
                assert!(
                    new_typescript_compiler_key_envelope(
                        envelope.repository,
                        envelope.generation,
                        envelope.provenance,
                        envelope.evidence.source.clone().unwrap(),
                        &proof,
                    )
                    .is_err(),
                    "a foreign annotation snapshot must fail before resolver admission"
                );
                continue;
            }
            "context" => {
                fixture.document.files[0].path = "renamed.ts".to_owned();
            }
            _ => unreachable!(),
        }
        assert_key_unavailable(&apply(fixture.document));
    }
}

#[test]
fn compiler_key_removal_and_exhaustion_reopen_exact_property_gaps() {
    let fixture = keyed_fixture(true);
    let resolved = apply(fixture.document);
    for remove in [true, false] {
        let mut input = resolved.clone();
        if remove {
            let certificate = key_envelope(&input).id;
            input
                .extensions
                .retain(|e| e.namespace != rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE);
            // Retire the removed Fact parent canonically, keeping the stale
            // resolver-owned target for the next pass to invalidate.
            let mut provenance = std::collections::BTreeMap::new();
            for record in &mut input.provenance {
                if record
                    .derivation_parents
                    .contains(&FactRef::Fact(certificate))
                {
                    let old = record.id;
                    record
                        .derivation_parents
                        .retain(|p| *p != FactRef::Fact(certificate));
                    record.id = rootlight_ir::derive_provenance_record_id(record).unwrap();
                    provenance.insert(old, record.id);
                }
            }
            let mut occurrences = std::collections::BTreeMap::new();
            for occurrence in &mut input.occurrences {
                if let Some(new) = provenance.get(&occurrence.provenance) {
                    let old = occurrence.id;
                    occurrence.provenance = *new;
                    occurrence.id = rootlight_ir::derive_occurrence_record_id(occurrence).unwrap();
                    occurrences.insert(old, occurrence.id);
                }
            }
            for relation in &mut input.relations {
                if let Some(new) = provenance.get(&relation.provenance) {
                    relation.provenance = *new;
                }
                if let RelationEndpoint::Occurrence(id) = &mut relation.subject
                    && let Some(new) = occurrences.get(id)
                {
                    *id = *new;
                }
                for parent in &mut relation.evidence.derivation {
                    if let FactRef::Fact(id) = parent
                        && let Some(new) = occurrences.get(id)
                    {
                        *id = *new;
                    }
                }
                relation.evidence.derivation.sort_unstable();
                relation.evidence.derivation.dedup();
                relation.id = rootlight_ir::derive_relation_record_id(relation).unwrap();
            }
        }
        validate_ir_document(&input, &IrLimits::default(), &ExtensionSupport::default())
            .expect("proof retirement must retain a valid source and derivation graph");
        let engine = if remove {
            ResolutionEngine::default()
        } else {
            ResolutionEngine::new(ResolutionLimits::with_work_limit(1, 1).unwrap())
        };
        let (output, work) = engine
            .apply_document_bounded(
                input,
                ResolverFactContext::new(content_hash(b"again")),
                &Cancellation::new(),
            )
            .unwrap();
        if !remove {
            assert!(!work.fits());
        }
        assert_key_unavailable(&output);
        assert_eq!(output.entities, resolved.entities);
    }
}

#[test]
fn unproved_computed_references_never_borrow_ordinary_imported_name_candidates() {
    let mut fixture = keyed_fixture(false);
    fixture
        .document
        .extensions
        .retain(|e| e.namespace != rootlight_ir::TYPESCRIPT_COMPILER_KEY_NAMESPACE);
    assert_key_unavailable(&apply(fixture.document));
}

#[test]
fn compiler_keys_compare_physical_utf16_witnesses_without_utf8_offset_donation() {
    let mut fixture = keyed_fixture_encoding(true, true);
    let output = apply(fixture.document.clone());
    assert_eq!(key_site(&output).source.span().start_byte(), 74);
    assert_eq!(key_site(&output).source.span().end_byte(), 80);
    assert!(
        matches!(key_site(&output).target, OccurrenceTarget::Resolved { symbol } if symbol == SymbolId::from_bytes([43; 20]))
    );
    assert!(!output.skipped_regions.iter().any(|g| g.detail == KEY_GAP));
    mutate_key(&mut fixture.document, |p| {
        p.key_use = SourceSpan::new(p.key_use.file(), 75, 80).unwrap()
    });
    let refused = apply(fixture.document);
    assert!(matches!(
        key_site(&refused).target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(
        refused
            .skipped_regions
            .iter()
            .any(|g| g.detail == KEY_GAP && g.source.span().start_byte() == 72)
    );
}
