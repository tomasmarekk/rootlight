//! Cross-file acceptance fixtures for language-neutral scope resolution.
//!
//! These tests verify exact local binding and explicit ambiguity before
//! adapter-specific semantic evidence is added.

use rootlight_cancel::{Cancellation, CancellationReason};
use rootlight_ids::{
    ContentHash, FactId, FileId, GenerationId, RepositoryId, SymbolId, content_hash,
};
use rootlight_ir::{
    AnalysisTier, BuildContextIdentity, Confidence, ContainerRef, CoverageStatus, EntityFlag,
    EntityKind, EntityRecord, EntityVisibility, EvidenceKind, ExtensionSupport, FactEvidence,
    FactRef, FileRecord, IrLimits, NormalizedIrDocument, OccurrenceRecord, OccurrenceRole,
    OccurrenceTarget, ProducerIdentity, ProducerKind, ProvenanceRecord, RelationEndpoint,
    RelationPredicate, RelationRecord, SourceRef, SourceSpan, validate_ir_document,
};
use rootlight_resolve::{
    CompletenessAssumption, CxxContextInput, DEFAULT_CANDIDATE_LIMIT, DynamicCallCalibration,
    ExpectedResolution, ForeignLinkEngine, ForeignLinkError, ForeignLinkInput, ForeignLinkLimits,
    ForeignLinkNamespace, ForeignLinkOutcome, RESOLVER_PROVIDER_NAME, RESOLVER_PROVIDER_VERSION,
    RejectionReason, ResolutionError, ResolutionExpectation, ResolutionPenalty, ResolutionPolicy,
    ResolutionSignal, ResolverFactContext, UnresolvedReason, evaluate_resolution_quality,
};
use rootlight_resolve::{ResolutionEngine, ResolutionLimits, ResolutionOutcome};

const SOURCE_BYTES: u64 = 64;

#[path = "scope_resolution/perl_binding.rs"]
mod perl_binding;

#[path = "scope_resolution/erlang_binding.rs"]
mod erlang_binding;

#[path = "scope_resolution/elm_binding.rs"]
mod elm_binding;

#[path = "scope_resolution/fsharp_binding.rs"]
mod fsharp_binding;

#[path = "scope_resolution/groovy_import.rs"]
mod groovy_import;

#[path = "scope_resolution/typescript_import.rs"]
mod typescript_import;

#[path = "scope_resolution/ecmascript_module_names.rs"]
mod ecmascript_module_names;

#[path = "scope_resolution/typescript_jsx.rs"]
mod typescript_jsx;
#[path = "scope_resolution/typescript_library_keys.rs"]
mod typescript_library_keys;
#[path = "scope_resolution/typescript_local_keys.rs"]
mod typescript_local_keys;
#[path = "scope_resolution/typescript_package_globals.rs"]
mod typescript_package_globals;

#[path = "scope_resolution/typescript_class_expression.rs"]
mod typescript_class_expression;

#[path = "scope_resolution/typescript_interface_field.rs"]
mod typescript_interface_field;

#[path = "scope_resolution/typescript_type_alias_field.rs"]
mod typescript_type_alias_field;

#[path = "scope_resolution/typescript_computed_method.rs"]
mod typescript_computed_method;

#[path = "scope_resolution/typescript_local_type_alias.rs"]
mod typescript_local_type_alias;

#[path = "scope_resolution/typescript_assignment_writes.rs"]
mod typescript_assignment_writes;
#[path = "scope_resolution/typescript_formal_receivers.rs"]
mod typescript_formal_receivers;
#[path = "scope_resolution/typescript_type_parameter.rs"]
mod typescript_type_parameter;

#[path = "scope_resolution/typescript_rejected_contexts.rs"]
mod typescript_rejected_contexts;

#[path = "scope_resolution/typescript_object_fields.rs"]
mod typescript_object_fields;

#[path = "scope_resolution/typescript_extension_preparation.rs"]
mod typescript_extension_preparation;

#[path = "scope_resolution/rust_binding.rs"]
mod rust_binding;

#[test]
fn coq_written_references_keep_shadowed_sources_and_producer_proven_targets() {
    let source = "Definition chosen := 0.\nDefinition consumer (chosen : nat) : nat := chosen.\n";
    let consumer_start = source.find("Definition consumer").unwrap();
    let binder_start = source.find("(chosen").unwrap() + 1;
    let reference_start = source.rfind("chosen").unwrap();
    assert_eq!(&source[binder_start..binder_start + 6], "chosen");
    assert_eq!(&source[reference_start..reference_start + 6], "chosen");
    for producer_proven in [false, true] {
        let mut fixture = Fixture::new();
        fixture.content_hash = content_hash(source.as_bytes());
        let full_source = source_ref(
            fixture.document.repository,
            fixture.document.generation,
            fixture.primary_file,
            fixture.content_hash,
            0,
            u64::try_from(source.len()).unwrap(),
        );
        let file = &mut fixture.document.files[0];
        file.language = "coq".to_owned();
        file.path = "src/proof.v".to_owned();
        file.content_hash = fixture.content_hash;
        file.byte_length = u64::try_from(source.len()).unwrap();
        file.evidence.source = Some(full_source.clone());
        let provenance = &mut fixture.document.provenance[0];
        provenance.language = "coq".to_owned();
        provenance.tier = AnalysisTier::TierD;
        provenance.input_sources = vec![full_source.clone()];
        provenance.evidence_sources = vec![full_source];

        fixture.add_entity(
            10,
            "chosen",
            fixture.primary_file,
            EntityKind::Constant,
            None,
        );
        let consumer = fixture.add_entity(
            11,
            "consumer",
            fixture.primary_file,
            EntityKind::Constant,
            None,
        );
        let mut ranges = vec![
            (0, source.find('.').unwrap()),
            (consumer_start, source.len() - 2),
        ];
        let proven_target = producer_proven.then(|| {
            ranges.push((binder_start, binder_start + 6));
            fixture.add_entity(
                12,
                "chosen",
                fixture.primary_file,
                EntityKind::Parameter,
                Some(consumer),
            )
        });
        for (entity, (start, end)) in fixture.document.entities.iter_mut().zip(ranges) {
            entity.language = "coq".to_owned();
            entity.tier = AnalysisTier::TierD;
            entity.evidence.source = Some(source_ref(
                fixture.document.repository,
                fixture.document.generation,
                fixture.primary_file,
                fixture.content_hash,
                u64::try_from(start).unwrap(),
                u64::try_from(end).unwrap(),
            ));
        }
        fixture.add_occurrence(
            20,
            "chosen",
            fixture.primary_file,
            OccurrenceRole::Reference,
            Some(consumer),
        );
        let occurrence = &mut fixture.document.occurrences[0];
        occurrence.source = source_ref(
            fixture.document.repository,
            fixture.document.generation,
            fixture.primary_file,
            fixture.content_hash,
            u64::try_from(reference_start).unwrap(),
            u64::try_from(reference_start + 6).unwrap(),
        );
        occurrence.evidence.source = Some(occurrence.source.clone());
        occurrence.syntax_kind = "coq.written_reference.reference".to_owned();
        if let Some(symbol) = proven_target {
            occurrence.target = OccurrenceTarget::Resolved { symbol };
        }
        let original = occurrence.clone();
        fixture.validate();
        let engine = ResolutionEngine::default();
        let cancellation = Cancellation::new();
        let estimate = engine
            .estimate_work(&fixture.document, &cancellation)
            .unwrap();
        let context = ResolverFactContext::new(fixture.content_hash);
        let applied = engine
            .apply(fixture.document.clone(), context, &cancellation)
            .unwrap();
        assert_eq!(
            applied.document.occurrences.as_slice(),
            std::slice::from_ref(&original),
            "a written Coq name must not borrow an unrelated global candidate"
        );
        assert!(applied.batch.decisions.is_empty());
        assert_eq!(estimate.required, 0);
        let streamed = engine
            .apply_document(fixture.document.clone(), context, &cancellation)
            .unwrap();
        let (bounded, bounded_estimate) = engine
            .apply_document_bounded(fixture.document, context, &cancellation)
            .unwrap();
        assert_eq!(bounded_estimate, estimate);
        assert_eq!(bounded, streamed);
        assert_eq!(streamed, applied.document);
        assert_eq!(bounded.occurrences, [original]);
        assert!(bounded.relations.is_empty());
    }
}

#[test]
fn assembly_written_uses_require_assembler_owned_target_proof() {
    for (syntax, role, kind) in [
        (
            "assembly.identifier.reference",
            OccurrenceRole::Read,
            EntityKind::Variable,
        ),
        (
            "assembly.macro.reference",
            OccurrenceRole::MacroUse,
            EntityKind::Function,
        ),
        (
            "assembly.label.reference",
            OccurrenceRole::Reference,
            EntityKind::Variable,
        ),
        (
            "assembly.unproven_call.reference",
            OccurrenceRole::CallSite,
            EntityKind::Function,
        ),
    ] {
        for cross_file in [false, true] {
            for resolved in [false, true] {
                let mut fixture = Fixture::new();
                let file = if cross_file {
                    fixture.add_file(2, "src/other.asm")
                } else {
                    fixture.primary_file
                };
                let symbol = fixture.add_entity(10, "target", file, kind, None);
                fixture.add_occurrence(20, "target", fixture.primary_file, role, None);
                for record in &mut fixture.document.files {
                    record.language = "assembly".to_owned();
                }
                fixture.document.provenance[0].language = "assembly".to_owned();
                fixture.document.entities[0].language = "assembly".to_owned();
                fixture.document.entities[0].qualified_name = "target".to_owned();
                let occurrence = &mut fixture.document.occurrences[0];
                occurrence.syntax_kind = syntax.to_owned();
                if resolved {
                    occurrence.target = OccurrenceTarget::Resolved { symbol };
                }
                let original = occurrence.clone();
                fixture.validate();
                let engine = ResolutionEngine::default();
                let cancellation = Cancellation::new();
                let estimate = engine
                    .estimate_work(&fixture.document, &cancellation)
                    .unwrap();
                assert_eq!(
                    estimate.required, 0,
                    "{syntax}: cross_file={cross_file}, resolved={resolved}"
                );
                assert!(
                    engine
                        .resolve(&fixture.document, &cancellation)
                        .unwrap()
                        .decisions
                        .is_empty()
                );
                let context = ResolverFactContext::new(fixture.content_hash);
                let applied = engine
                    .apply(fixture.document.clone(), context, &cancellation)
                    .unwrap();
                let streamed = engine
                    .apply_document(fixture.document.clone(), context, &cancellation)
                    .unwrap();
                let (bounded, bounded_estimate) = engine
                    .apply_document_bounded(fixture.document, context, &cancellation)
                    .unwrap();
                assert_eq!(bounded_estimate, estimate);
                assert_eq!(bounded, streamed);
                assert_eq!(streamed, applied.document);
                assert_eq!(bounded.occurrences, [original]);
                assert!(bounded.relations.is_empty());
            }
        }
    }
}

#[test]
fn glsl_written_uses_require_shader_owned_target_proof() {
    shader_written_uses_require_owned_target_proof("glsl");
}

#[test]
fn apex_uses_require_adapter_proof_and_preserve_proven_targets() {
    for (syntax, role, kind) in [
        (
            "apex.identifier.reference",
            OccurrenceRole::Reference,
            EntityKind::Parameter,
        ),
        (
            "apex.formal_identifier.reference",
            OccurrenceRole::Reference,
            EntityKind::Parameter,
        ),
        (
            "apex.local_identifier.reference",
            OccurrenceRole::Reference,
            EntityKind::Variable,
        ),
        (
            "apex.member.reference",
            OccurrenceRole::Read,
            EntityKind::Field,
        ),
        (
            "apex.unproven_call.reference",
            OccurrenceRole::CallSite,
            EntityKind::Method,
        ),
    ] {
        for cross_file in [false, true] {
            for resolved in [false, true] {
                let mut fixture = Fixture::new();
                let file = if cross_file {
                    fixture.add_file(2, "src/other.cls")
                } else {
                    fixture.primary_file
                };
                let symbol = fixture.add_entity(10, "target", file, kind, None);
                fixture.add_occurrence(20, "target", fixture.primary_file, role, None);
                for record in &mut fixture.document.files {
                    record.language = "apex".to_owned();
                }
                fixture.document.provenance[0].language = "apex".to_owned();
                fixture.document.entities[0].language = "apex".to_owned();
                fixture.document.entities[0].qualified_name = "target".to_owned();
                let occurrence = &mut fixture.document.occurrences[0];
                occurrence.syntax_kind = syntax.to_owned();
                if resolved {
                    occurrence.target = OccurrenceTarget::Resolved { symbol };
                }
                let original = occurrence.clone();
                fixture.validate();
                let engine = ResolutionEngine::default();
                let cancellation = Cancellation::new();
                let estimate = engine
                    .estimate_work(&fixture.document, &cancellation)
                    .unwrap();
                assert_eq!(
                    estimate.required, 0,
                    "{syntax}: cross_file={cross_file}, resolved={resolved}"
                );
                assert!(
                    engine
                        .resolve(&fixture.document, &cancellation)
                        .unwrap()
                        .decisions
                        .is_empty()
                );
                let context = ResolverFactContext::new(fixture.content_hash);
                let applied = engine
                    .apply(fixture.document.clone(), context, &cancellation)
                    .unwrap();
                let streamed = engine
                    .apply_document(fixture.document.clone(), context, &cancellation)
                    .unwrap();
                let (bounded, bounded_estimate) = engine
                    .apply_document_bounded(fixture.document, context, &cancellation)
                    .unwrap();
                assert_eq!(bounded_estimate, estimate);
                assert_eq!(bounded, streamed);
                assert_eq!(streamed, applied.document);
                assert_eq!(bounded.occurrences, [original]);
                assert!(bounded.relations.is_empty());
            }
        }
    }
}

#[test]
fn hlsl_written_uses_require_shader_owned_target_proof() {
    shader_written_uses_require_owned_target_proof("hlsl");
}

#[test]
fn wgsl_written_uses_require_shader_owned_target_proof() {
    shader_written_uses_require_owned_target_proof("wgsl");
}

fn shader_written_uses_require_owned_target_proof(language: &str) {
    for (syntax, role, kind) in [
        (
            "identifier.reference",
            OccurrenceRole::Read,
            EntityKind::Variable,
        ),
        (
            "type.reference",
            OccurrenceRole::Reference,
            EntityKind::Struct,
        ),
        (
            "member.reference",
            OccurrenceRole::Reference,
            EntityKind::Field,
        ),
        (
            "unproven_call.reference",
            OccurrenceRole::CallSite,
            EntityKind::Function,
        ),
    ] {
        let syntax = format!("{language}.{syntax}");
        for cross_file in [false, true] {
            let mut fixture = Fixture::new();
            let file = if cross_file {
                fixture.add_file(2, &format!("src/other.{language}"))
            } else {
                fixture.primary_file
            };
            let first = fixture.add_entity(10, "target", file, kind, None);
            let second = fixture.add_entity(11, "target", file, kind, None);
            fixture.add_occurrence(20, "target", fixture.primary_file, role, None);
            for record in &mut fixture.document.files {
                record.language = language.to_owned();
            }
            fixture.document.provenance[0].language = language.to_owned();
            for entity in &mut fixture.document.entities {
                entity.language = language.to_owned();
                entity.qualified_name = "target".to_owned();
            }
            let mut symbols = vec![first, second];
            symbols.sort_unstable();
            for target in [
                OccurrenceTarget::Unresolved {
                    text_hash: content_hash(b"target"),
                },
                OccurrenceTarget::Resolved { symbol: first },
                OccurrenceTarget::Candidates {
                    symbols: symbols.clone(),
                    total_count: 2,
                    completeness: CoverageStatus::Complete,
                },
            ] {
                let occurrence = &mut fixture.document.occurrences[0];
                occurrence.syntax_kind = syntax.to_owned();
                occurrence.target = target;
                let original = occurrence.clone();
                fixture.validate();
                let engine = ResolutionEngine::default();
                let cancellation = Cancellation::new();
                let estimate = engine
                    .estimate_work(&fixture.document, &cancellation)
                    .unwrap();
                let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
                let independently_ambiguous =
                    matches!(original.target, OccurrenceTarget::Candidates { .. });
                if independently_ambiguous {
                    assert!(estimate.required > 0, "{syntax}: {cross_file}");
                    assert_eq!(batch.decisions.len(), 1);
                    assert!(matches!(
                        batch.decisions[0].outcome,
                        ResolutionOutcome::Candidates { .. }
                    ));
                } else {
                    assert_eq!(estimate.required, 0, "{syntax}: {cross_file}: {original:?}");
                    assert!(batch.decisions.is_empty());
                }
                let context = ResolverFactContext::new(fixture.content_hash);
                let applied = engine
                    .apply(fixture.document.clone(), context, &cancellation)
                    .unwrap();
                let streamed = engine
                    .apply_document(fixture.document.clone(), context, &cancellation)
                    .unwrap();
                let (bounded, bounded_estimate) = engine
                    .apply_document_bounded(fixture.document.clone(), context, &cancellation)
                    .unwrap();
                assert_eq!(bounded_estimate, estimate);
                assert_eq!(bounded, streamed);
                assert_eq!(streamed, applied.document);
                if independently_ambiguous {
                    let retained = &bounded.occurrences[0];
                    assert_eq!(retained.target, original.target);
                    assert_eq!(retained.source, original.source);
                    assert_eq!(retained.syntactic_text_hash, original.syntactic_text_hash);
                    assert_eq!(retained.syntax_kind, original.syntax_kind);
                    assert_eq!(retained.role, original.role);
                    assert!(!bounded.relations.iter().any(|relation| matches!(
                        relation.predicate,
                        RelationPredicate::Calls | RelationPredicate::RefersTo
                    )));
                } else {
                    assert_eq!(bounded.occurrences, [original]);
                    assert!(bounded.relations.is_empty());
                }
            }
        }
    }
}

#[test]
fn glsl_resolved_definition_retains_its_physical_identity() {
    shader_resolved_definition_retains_its_physical_identity("glsl");
}

#[test]
fn hlsl_resolved_definition_retains_its_physical_identity() {
    shader_resolved_definition_retains_its_physical_identity("hlsl");
}

#[test]
fn wgsl_resolved_definition_retains_its_physical_identity() {
    shader_resolved_definition_retains_its_physical_identity("wgsl");
}

fn shader_resolved_definition_retains_its_physical_identity(language: &str) {
    let mut fixture = Fixture::new();
    let symbol = fixture.add_entity(
        10,
        "target",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    fixture.add_occurrence(
        20,
        "target",
        fixture.primary_file,
        OccurrenceRole::Definition,
        None,
    );
    fixture.document.files[0].language = language.to_owned();
    fixture.document.provenance[0].language = language.to_owned();
    fixture.document.entities[0].language = language.to_owned();
    let source = fixture.document.entities[0]
        .evidence
        .source
        .clone()
        .unwrap();
    let occurrence = &mut fixture.document.occurrences[0];
    occurrence.target = OccurrenceTarget::Resolved { symbol };
    occurrence.syntax_kind = format!("{language}.name.definition");
    occurrence.source = source.clone();
    occurrence.evidence.source = Some(source);
    let original = occurrence.clone();
    fixture.validate();
    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    assert_eq!(
        engine
            .estimate_work(&fixture.document, &cancellation)
            .unwrap()
            .required,
        0
    );
    assert!(
        engine
            .resolve(&fixture.document, &cancellation)
            .unwrap()
            .decisions
            .is_empty()
    );
    let context = ResolverFactContext::new(fixture.content_hash);
    let applied = engine
        .apply(fixture.document.clone(), context, &cancellation)
        .unwrap();
    let streamed = engine
        .apply_document(fixture.document.clone(), context, &cancellation)
        .unwrap();
    let (bounded, _) = engine
        .apply_document_bounded(fixture.document, context, &cancellation)
        .unwrap();
    assert_eq!(bounded, streamed);
    assert_eq!(streamed, applied.document);
    assert_eq!(bounded.occurrences, [original]);
    assert!(bounded.relations.is_empty());
}

#[test]
fn common_lisp_unproven_reads_retain_exact_written_source() {
    for (spelling, role, syntax, kind) in [
        (
            "value",
            OccurrenceRole::Read,
            "common_lisp.symbol.read",
            EntityKind::Variable,
        ),
        (
            "pkg::value",
            OccurrenceRole::Reference,
            "common_lisp.symbol.reference",
            EntityKind::Variable,
        ),
        (
            "|Case sensitive|",
            OccurrenceRole::MacroUse,
            "common_lisp.macro.reference",
            EntityKind::Function,
        ),
        (
            "pkg:value",
            OccurrenceRole::TypeUse,
            "common_lisp.type.reference",
            EntityKind::Class,
        ),
    ] {
        assert_common_lisp_unproven_target(spelling, role, syntax, kind, false);
    }
}

#[test]
fn common_lisp_unproven_calls_ignore_same_spelling_and_written_packages() {
    for (spelling, syntax, cross_file) in [
        ("transform", "common_lisp.function.scoped_call", true),
        ("transform", "common_lisp.function.call", false),
        ("pkg:transform", "common_lisp.function.scoped_call", true),
        ("pkg::transform", "common_lisp.function.scoped_call", false),
        ("/", "common_lisp.function.call", false),
    ] {
        assert_common_lisp_unproven_target(
            spelling,
            OccurrenceRole::CallSite,
            syntax,
            EntityKind::Function,
            cross_file,
        );
    }
}

fn assert_common_lisp_unproven_target(
    spelling: &str,
    role: OccurrenceRole,
    syntax: &str,
    kind: EntityKind,
    cross_file: bool,
) {
    let mut fixture = Fixture::new();
    let target_file = if cross_file {
        fixture.add_file(2, "src/other.lisp")
    } else {
        fixture.primary_file
    };
    fixture.add_entity(10, spelling, target_file, kind, None);
    fixture.add_occurrence(20, spelling, fixture.primary_file, role, None);
    for file in &mut fixture.document.files {
        file.language = "common-lisp".to_owned();
    }
    fixture.document.provenance[0].language = "common-lisp".to_owned();
    fixture.document.entities[0].language = "common-lisp".to_owned();
    fixture.document.entities[0].qualified_name = spelling.to_owned();
    fixture.document.occurrences[0].syntax_kind = syntax.to_owned();
    fixture.validate();
    let original = fixture.document.occurrences[0].clone();
    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    let estimate = engine
        .estimate_work(&fixture.document, &cancellation)
        .unwrap();
    let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
    assert!(
        batch.decisions.is_empty(),
        "{spelling}: {syntax}: {batch:?}"
    );
    assert_eq!(estimate.required, 0, "{spelling}: {syntax}");
    let context = ResolverFactContext::new(fixture.content_hash);
    let applied = engine
        .apply(fixture.document.clone(), context, &cancellation)
        .unwrap();
    let streamed = engine
        .apply_document(fixture.document.clone(), context, &cancellation)
        .unwrap();
    let (bounded, bounded_estimate) = engine
        .apply_document_bounded(fixture.document, context, &cancellation)
        .unwrap();
    assert_eq!(bounded_estimate, estimate);
    assert_eq!(bounded, streamed);
    assert_eq!(streamed, applied.document);
    assert_eq!(bounded.occurrences, [original], "{spelling}: {syntax}");
    assert!(bounded.relations.is_empty(), "{spelling}: {syntax}");
}

#[test]
fn common_lisp_resolved_definition_retains_its_physical_identity() {
    let mut fixture = Fixture::new();
    let symbol = fixture.add_entity(
        10,
        "transform",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    fixture.add_occurrence(
        20,
        "transform",
        fixture.primary_file,
        OccurrenceRole::Definition,
        None,
    );
    fixture.document.files[0].language = "common-lisp".to_owned();
    fixture.document.provenance[0].language = "common-lisp".to_owned();
    fixture.document.entities[0].language = "common-lisp".to_owned();
    let source = fixture.document.entities[0]
        .evidence
        .source
        .clone()
        .unwrap();
    let occurrence = &mut fixture.document.occurrences[0];
    occurrence.target = OccurrenceTarget::Resolved { symbol };
    occurrence.syntax_kind = "common_lisp.function.definition".to_owned();
    occurrence.source = source.clone();
    occurrence.evidence.source = Some(source);
    let original = occurrence.clone();
    fixture.validate();
    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    assert!(
        engine
            .resolve(&fixture.document, &cancellation)
            .unwrap()
            .decisions
            .is_empty()
    );
    let applied = engine
        .apply(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &cancellation,
        )
        .unwrap();
    assert_eq!(applied.document.occurrences, [original]);
    assert!(applied.document.relations.is_empty());
}

#[test]
fn embedded_code_uses_its_language_and_does_not_bind_other_markdown_examples() {
    for language in ["rust", "python", "javascript"] {
        let mut fixture = Fixture::new();
        let file = fixture.primary_file;
        fixture.document.files[0].language = "markdown".to_owned();
        let root = fixture.add_entity(10, "document", file, EntityKind::Module, None);
        let first = fixture.add_entity(11, "example", file, EntityKind::Module, Some(root));
        let second = fixture.add_entity(12, "example", file, EntityKind::Module, Some(root));
        let host = fixture.add_entity(13, "value", file, EntityKind::Module, Some(root));
        for entity in &mut fixture.document.entities {
            entity.language = "markdown".to_owned();
            entity.flags.push(EntityFlag::Synthetic);
        }
        let caller = fixture.add_entity(14, "caller", file, EntityKind::Function, Some(first));
        let local = fixture.add_entity(15, "value", file, EntityKind::Variable, Some(first));
        let sibling = fixture.add_entity(16, "value", file, EntityKind::Variable, Some(second));
        let foreign_file = fixture.add_file(2, "src/other");
        fixture.document.files[1].language = language.to_owned();
        let foreign = fixture.add_entity(17, "value", foreign_file, EntityKind::Variable, None);
        for entity in &mut fixture.document.entities {
            if ![root, first, second, host].contains(&entity.id) {
                entity.language = language.to_owned();
            }
        }
        for (id, owner) in [(20, Some(caller)), (21, Some(second)), (22, None)] {
            fixture.add_occurrence(id, "value", file, OccurrenceRole::Reference, owner);
        }
        for occurrence in &mut fixture.document.occurrences {
            occurrence.syntax_kind = format!("{language}.identifier.reference");
        }
        fixture.validate();
        let engine = ResolutionEngine::default();
        let cancellation = Cancellation::new();
        if language == "rust" {
            assert_eq!(
                engine
                    .estimate_work(&fixture.document, &cancellation)
                    .unwrap()
                    .required,
                0
            );
            assert!(
                engine
                    .resolve(&fixture.document, &cancellation)
                    .unwrap()
                    .decisions
                    .is_empty()
            );
            let original = fixture.document.occurrences.clone();
            let unresolved = engine
                .apply_document(
                    fixture.document.clone(),
                    ResolverFactContext::new(fixture.content_hash),
                    &cancellation,
                )
                .unwrap();
            assert_eq!(unresolved.occurrences, original);
            fixture.document.occurrences[0].target = OccurrenceTarget::Resolved { symbol: local };
            fixture.document.occurrences[1].target = OccurrenceTarget::Resolved { symbol: sibling };
            let proven = fixture.document.occurrences.clone();
            let applied = engine
                .apply_document(
                    fixture.document,
                    ResolverFactContext::new(fixture.content_hash),
                    &cancellation,
                )
                .unwrap();
            assert_eq!(applied.occurrences, proven);
            continue;
        }
        assert_eq!(
            engine
                .estimate_work(&fixture.document, &cancellation)
                .unwrap()
                .required,
            15
        );
        let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
        assert_eq!(batch.decisions.len(), 3);
        for (decision, expected) in batch
            .decisions
            .iter()
            .zip([Some(local), Some(sibling), None])
        {
            if let Some(symbol) = expected {
                assert!(
                    matches!(decision.outcome, ResolutionOutcome::Resolved { symbol: actual, .. } if actual == symbol),
                    "{decision:?}"
                );
            } else {
                assert!(
                    matches!(decision.outcome, ResolutionOutcome::Unresolved { .. }),
                    "{decision:?}"
                );
            }
            assert!(
                decision
                    .explanation
                    .rejected_candidates
                    .iter()
                    .any(|candidate| candidate.symbol == host
                        && candidate.reason == RejectionReason::LanguageMismatch)
            );
            let foreign_rejection = if language == "python" {
                RejectionReason::MissingLexicalEvidence
            } else {
                RejectionReason::OutsideLexicalScope
            };
            assert!(
                decision
                    .explanation
                    .rejected_candidates
                    .iter()
                    .any(|candidate| candidate.symbol == foreign
                        && candidate.reason == foreign_rejection)
            );
        }
    }
}

#[test]
fn r_parameter_references_exclude_unrelated_function_scopes() {
    assert_r_parameter_candidates(OccurrenceRole::Reference);
}

#[test]
fn r_parameter_calls_retain_lexical_candidates_without_exact_dispatch() {
    assert_r_parameter_candidates(OccurrenceRole::CallSite);
}

fn assert_r_parameter_candidates(role: OccurrenceRole) {
    let mut fixture = Fixture::new();
    let file = fixture.primary_file;
    let outer = fixture.add_entity(10, "outer", file, EntityKind::Function, None);
    let nested = fixture.add_entity(11, "nested", file, EntityKind::Function, Some(outer));
    let sibling = fixture.add_entity(12, "sibling", file, EntityKind::Function, None);
    let parameter = fixture.add_entity(13, "callback", file, EntityKind::Parameter, Some(outer));
    let other = fixture.add_entity(14, "callback", file, EntityKind::Parameter, Some(sibling));
    let foreign_file = fixture.add_file(2, "other.R");
    let foreign_owner = fixture.add_entity(15, "foreign", foreign_file, EntityKind::Function, None);
    fixture.add_entity(
        16,
        "callback",
        foreign_file,
        EntityKind::Parameter,
        Some(foreign_owner),
    );
    for (id, owner) in [
        (20, Some(outer)),
        (21, Some(nested)),
        (22, Some(sibling)),
        (23, None),
    ] {
        fixture.add_occurrence(id, "callback", file, role, owner);
    }
    for file in &mut fixture.document.files {
        file.language = "r".to_owned();
    }
    fixture.document.provenance[0].language = "r".to_owned();
    fixture.document.provenance[0].tier = AnalysisTier::TierD;
    for entity in &mut fixture.document.entities {
        entity.language = "r".to_owned();
        entity.tier = AnalysisTier::TierD;
    }
    for occurrence in &mut fixture.document.occurrences {
        occurrence.syntax_kind = if role == OccurrenceRole::CallSite {
            "r.call.call"
        } else {
            "r.identifier.reference"
        }
        .to_owned();
    }
    fixture.validate();
    let cancellation = Cancellation::new();
    // Rejected candidates still consume inspected work, even with one output slot.
    for limit in [1, DEFAULT_CANDIDATE_LIMIT] {
        let engine = ResolutionEngine::new(ResolutionLimits::with_work_limit(limit, 16).unwrap());
        assert_eq!(
            engine
                .estimate_work(&fixture.document, &cancellation)
                .unwrap()
                .required,
            16
        );
        let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
        for (decision, expected) in
            batch
                .decisions
                .iter()
                .zip([Some(parameter), Some(parameter), Some(other), None])
        {
            if let Some(expected) = expected {
                assert!(
                    matches!(&decision.outcome,
                    ResolutionOutcome::Candidates { symbols, total_count: 1, completeness: CoverageStatus::Complete, .. }
                        if symbols == &[expected]),
                    "{:?}",
                    decision
                );
                assert_eq!(decision.explanation.rejected_total, 2);
            } else {
                assert!(matches!(
                    decision.outcome,
                    ResolutionOutcome::Unresolved { .. }
                ));
                assert_eq!(decision.explanation.rejected_total, 3);
            }
        }
        assert_eq!(batch.decisions.len(), 4);
        assert!(
            batch
                .decisions
                .iter()
                .flat_map(|decision| &decision.explanation.rejected_candidates)
                .all(|candidate| candidate.reason == RejectionReason::OutsideLexicalScope)
        );
        let context = ResolverFactContext::new(fixture.content_hash);
        let applied = engine
            .apply(fixture.document.clone(), context, &cancellation)
            .unwrap();
        let streamed = engine
            .apply_document(fixture.document.clone(), context, &cancellation)
            .unwrap();
        let (bounded, estimate) = engine
            .apply_document_bounded(fixture.document.clone(), context, &cancellation)
            .unwrap();
        assert_eq!(estimate.required, 16);
        assert_eq!(bounded, streamed);
        assert_eq!(streamed, applied.document);
        let dispatch: Vec<_> = bounded
            .relations
            .iter()
            .filter(|relation| relation.predicate == RelationPredicate::DispatchCandidate)
            .collect();
        assert_eq!(
            dispatch.len(),
            if role == OccurrenceRole::CallSite {
                3
            } else {
                0
            }
        );
        assert!(
            !bounded
                .relations
                .iter()
                .any(|relation| relation.predicate == RelationPredicate::Calls)
        );
    }
    let insufficient = ResolutionEngine::new(ResolutionLimits::with_work_limit(1, 15).unwrap());
    assert!(matches!(
        insufficient.resolve(&fixture.document, &cancellation),
        Err(ResolutionError::WorkLimit { maximum: 15 })
    ));
}

#[test]
fn r_parameter_call_binding_is_not_exact_even_with_strong_provenance() {
    let mut fixture = Fixture::new();
    let owner = fixture.add_entity(
        10,
        "apply",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    let parameter = fixture.add_entity(
        11,
        "callback",
        fixture.primary_file,
        EntityKind::Parameter,
        Some(owner),
    );
    fixture.add_occurrence(
        20,
        "callback",
        fixture.primary_file,
        OccurrenceRole::CallSite,
        Some(owner),
    );
    fixture.document.files[0].language = "r".to_owned();
    fixture.document.provenance[0].language = "r".to_owned();
    fixture.document.occurrences[0].syntax_kind = "r.call.call".to_owned();
    for entity in &mut fixture.document.entities {
        entity.language = "r".to_owned();
    }
    fixture.validate();
    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .unwrap();
    assert!(
        matches!(&batch.decisions[0].outcome, ResolutionOutcome::Candidates { symbols, total_count: 1, .. } if symbols == &[parameter])
    );
    let candidate = &batch.decisions[0].explanation.candidates[0];
    assert_eq!(candidate.score.get(), 899);
    assert!(
        candidate
            .penalties
            .contains(&ResolutionPenalty::IndirectCallableBinding)
    );
}

#[test]
fn parameter_scope_filter_preserves_language_owned_rules() {
    for language in ["rust", "python"] {
        let mut fixture = Fixture::new();
        let file = fixture.primary_file;
        let owner = fixture.add_entity(10, "owner", file, EntityKind::Function, None);
        let parameter = fixture.add_entity(11, "value", file, EntityKind::Parameter, Some(owner));
        fixture.add_occurrence(20, "value", file, OccurrenceRole::Reference, None);
        fixture.document.files[0].language = language.to_owned();
        fixture.document.provenance[0].language = language.to_owned();
        fixture.document.provenance[0].tier = AnalysisTier::TierD;
        for entity in &mut fixture.document.entities {
            entity.language = language.to_owned();
            entity.tier = AnalysisTier::TierD;
        }
        fixture.validate();
        let batch = ResolutionEngine::default()
            .resolve(&fixture.document, &Cancellation::new())
            .unwrap();
        if language == "rust" {
            assert!(matches!(
                batch.decisions[0].outcome,
                ResolutionOutcome::Unresolved { .. }
            ));
            assert_eq!(
                batch.decisions[0].explanation.rejected_candidates[0].reason,
                RejectionReason::MissingLexicalEvidence
            );
            fixture.document.occurrences[0].target =
                OccurrenceTarget::Resolved { symbol: parameter };
            let original = fixture.document.occurrences[0].clone();
            let applied = ResolutionEngine::default()
                .apply_document(
                    fixture.document,
                    ResolverFactContext::new(fixture.content_hash),
                    &Cancellation::new(),
                )
                .unwrap();
            assert_eq!(applied.occurrences[0], original);
        } else {
            assert!(
                matches!(&batch.decisions[0].outcome, ResolutionOutcome::Candidates { symbols, total_count: 1, .. } if symbols == &[parameter])
            );
            assert_eq!(batch.decisions[0].explanation.rejected_total, 0);
        }
    }
}

#[test]
fn r_parameter_scope_walk_limit_preserves_unknown_ancestry() {
    let mut fixture = Fixture::new();
    let file = fixture.primary_file;
    let outer = fixture.add_entity(10, "outer", file, EntityKind::Function, None);
    let parameter = fixture.add_entity(11, "value", file, EntityKind::Parameter, Some(outer));
    let mut enclosing = outer;
    for identity in 20..90 {
        enclosing = fixture.add_entity(
            identity,
            "nested",
            file,
            EntityKind::Function,
            Some(enclosing),
        );
    }
    fixture.add_occurrence(
        100,
        "value",
        file,
        OccurrenceRole::Reference,
        Some(enclosing),
    );
    fixture.document.files[0].language = "r".to_owned();
    fixture.document.provenance[0].language = "r".to_owned();
    fixture.document.provenance[0].tier = AnalysisTier::TierD;
    fixture.document.occurrences[0].syntax_kind = "r.identifier.reference".to_owned();
    for entity in &mut fixture.document.entities {
        entity.language = "r".to_owned();
        entity.tier = AnalysisTier::TierD;
    }
    fixture.validate();
    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .unwrap();
    assert!(
        matches!(&batch.decisions[0].outcome, ResolutionOutcome::Candidates { symbols, total_count: 1, .. } if symbols == &[parameter])
    );
    assert_eq!(batch.decisions[0].explanation.rejected_total, 0);
}

#[test]
fn language_owned_targets_bypass_name_scoring_in_all_apply_paths() {
    for syntax in [
        "r.namespace_name.reference",
        "r.namespace_call.call",
        "r.member_name.reference",
        "r.member_call.call",
        "r.computed_call.call",
        "r.unavailable_name.reference",
        "r.unavailable_name.call",
        "javascript.member_name.reference",
        "typescript.member_name.reference",
        "typescript.type_member_name.reference",
        "typescript.type_namespace_member.reference",
        "typescript.type_query_member_name.reference",
        "typescript.type_namespace_root.reference",
        "javascript.unavailable_name.reference",
        "javascript.unavailable_name.call",
        "typescript.unavailable_name.reference",
        "typescript.unavailable_name.call",
    ] {
        let language = syntax.split('.').next().unwrap();
        let mut fixture = Fixture::new();
        fixture.document.files[0].language = language.to_owned();
        fixture.document.provenance[0].language = language.to_owned();
        fixture.add_entity(
            10,
            "target",
            fixture.primary_file,
            EntityKind::Function,
            None,
        );
        fixture.document.entities[0].language = language.to_owned();
        let role = if syntax.ends_with(".call") {
            OccurrenceRole::CallSite
        } else {
            OccurrenceRole::Reference
        };
        let blocked_id = fixture.add_occurrence(20, "target", fixture.primary_file, role, None);
        fixture.document.occurrences[0].syntax_kind = syntax.to_owned();
        let blocked = fixture.document.occurrences[0].clone();
        let control = fixture.add_occurrence(
            21,
            "target",
            fixture.primary_file,
            OccurrenceRole::Reference,
            None,
        );
        fixture.document.occurrences[1].syntax_kind = format!("{language}.identifier.reference");
        fixture.validate();
        let engine = ResolutionEngine::default();
        let cancellation = Cancellation::new();
        assert_eq!(
            engine
                .estimate_work(&fixture.document, &cancellation)
                .unwrap()
                .required,
            2
        );
        let decisions = engine
            .resolve(&fixture.document, &cancellation)
            .unwrap()
            .decisions;
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].occurrence, control);
        let applied = engine
            .apply(
                fixture.document.clone(),
                ResolverFactContext::new(fixture.content_hash),
                &cancellation,
            )
            .unwrap();
        let streamed = engine
            .apply_document(
                fixture.document.clone(),
                ResolverFactContext::new(fixture.content_hash),
                &cancellation,
            )
            .unwrap();
        let (bounded, estimate) = engine
            .apply_document_bounded(
                fixture.document,
                ResolverFactContext::new(fixture.content_hash),
                &cancellation,
            )
            .unwrap();
        assert_eq!(estimate.required, 2);
        assert_eq!(bounded, streamed);
        assert_eq!(streamed, applied.document);
        assert_eq!(
            bounded
                .occurrences
                .iter()
                .find(|occurrence| occurrence.id == blocked_id),
            Some(&blocked),
            "{syntax}"
        );
        assert!(
            !bounded
                .relations
                .iter()
                .any(|relation| relation.subject == RelationEndpoint::Occurrence(blocked_id))
        );
    }
}

#[test]
fn typescript_type_parameters_require_native_binding_evidence() {
    let mut fixture = Fixture::new();
    fixture.document.files[0].language = "typescript".to_owned();
    fixture.document.provenance[0].language = "typescript".to_owned();
    let symbol = fixture.add_entity(
        10,
        "Local",
        fixture.primary_file,
        EntityKind::TypeParameter,
        None,
    );
    fixture.document.entities[0].language = "typescript".to_owned();
    fixture.add_occurrence(
        20,
        "Local",
        fixture.primary_file,
        OccurrenceRole::TypeUse,
        None,
    );
    fixture.document.occurrences[0].syntax_kind = "typescript.type_identifier.reference".to_owned();
    fixture.add_occurrence(
        21,
        "Local",
        fixture.primary_file,
        OccurrenceRole::TypeUse,
        None,
    );
    fixture.document.occurrences[1].syntax_kind = "typescript.type_identifier.reference".to_owned();
    fixture.document.occurrences[1].target = OccurrenceTarget::Resolved { symbol };
    fixture.validate();
    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    let output = engine.resolve(&fixture.document, &cancellation).unwrap();
    assert_eq!(output.decisions.len(), 1);
    assert!(matches!(
        output.decisions[0].outcome,
        ResolutionOutcome::Unresolved { .. }
    ));
    assert_eq!(
        output.decisions[0].explanation.rejected_candidates[0].reason,
        RejectionReason::MissingLexicalEvidence
    );
    let applied = engine
        .apply_document(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &cancellation,
        )
        .unwrap();
    assert!(matches!(
        applied.occurrences[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert_eq!(
        applied.occurrences[1].target,
        OccurrenceTarget::Resolved { symbol }
    );
}

#[test]
fn markdown_references_are_not_promoted_by_code_symbol_scoring() {
    for syntax in [
        "markdown.reference_label.reference",
        "markdown.shortcut_link.reference",
        "markdown.collapsed_link.reference",
        "markdown.shortcut_image.reference",
        "markdown.collapsed_image.reference",
        "markdown.link_destination.reference",
    ] {
        for resolved in [false, true] {
            let mut fixture = Fixture::new();
            fixture.document.files[0].language = "markdown".to_owned();
            let target = fixture.add_entity(
                10,
                "[guide]",
                fixture.primary_file,
                EntityKind::Variable,
                None,
            );
            fixture.add_occurrence(
                20,
                "[guide]",
                fixture.primary_file,
                OccurrenceRole::Reference,
                None,
            );
            let reference = fixture.document.occurrences.last_mut().unwrap();
            reference.syntax_kind = syntax.to_owned();
            if resolved {
                reference.target = OccurrenceTarget::Resolved { symbol: target };
            }
            let reference = reference.clone();
            fixture.validate();
            let engine = ResolutionEngine::default();
            let cancellation = Cancellation::new();
            assert_eq!(
                engine
                    .estimate_work(&fixture.document, &cancellation)
                    .unwrap()
                    .required,
                0
            );
            assert!(
                engine
                    .resolve(&fixture.document, &cancellation)
                    .unwrap()
                    .decisions
                    .is_empty()
            );
            let (document, estimate) = engine
                .apply_document_bounded(
                    fixture.document,
                    ResolverFactContext::new(fixture.content_hash),
                    &cancellation,
                )
                .unwrap();
            assert_eq!(estimate.required, 0);
            assert_eq!(document.occurrences, [reference]);
            assert!(document.relations.is_empty());
        }
    }
}

#[test]
fn language_owned_targets_are_not_promoted_or_replaced_by_name_scoring() {
    for (language, syntax) in [
        ("yaml", "yaml.alias.reference"),
        ("fortran", "fortran.identifier.reference"),
        ("fortran", "fortran.application.reference"),
        ("fortran", "fortran.explicit_subroutine.call"),
        ("fortran", "fortran.use.import"),
        ("plsql", "plsql.identifier.reference"),
        ("plsql", "plsql.application.reference"),
        ("plsql", "plsql.package.reference"),
        ("nix", "nix.identifier.reference"),
        ("nix", "nix.inherited_name.reference"),
        ("nix", "nix.member_name.reference"),
        ("nix", "nix.call.call"),
        ("haskell", "haskell.identifier.reference"),
        ("haskell", "haskell.qualified_name.reference"),
        ("haskell", "haskell.type_name.reference"),
        ("haskell", "haskell.import.reference"),
        ("haskell", "haskell.application.call"),
        ("haskell", "haskell.infix.call"),
        ("matlab", "matlab.identifier.reference"),
        ("matlab", "matlab.application.reference"),
        ("matlab", "matlab.command.reference"),
        ("vba", "vba.identifier.reference"),
        ("vba", "vba.member.reference"),
        ("vba", "vba.invoked_member.reference"),
        ("vba", "vba.get_member.reference"),
        ("vba", "vba.let_member.reference"),
        ("vba", "vba.set_member.reference"),
        ("vba", "vba.invoked_get_member.reference"),
        ("vba", "vba.invoked_let_member.reference"),
        ("vba", "vba.invoked_set_member.reference"),
        ("visual-basic-classic", "vba.invoked_member.reference"),
        ("vba", "vba.application.reference"),
        ("perl", "perl.variable_name.reference"),
        ("perl", "perl.function_name.reference"),
        ("perl", "perl.method_application.reference"),
        ("perl", "perl.identifier.reference"),
        ("perl", "perl.package_context.reference"),
        ("groovy", "groovy.identifier.reference"),
        ("groovy", "groovy.type_identifier.reference"),
        ("groovy", "groovy.qualified_type_identifier.reference"),
        ("groovy", "groovy.call.call"),
    ] {
        for resolved in [false, true] {
            let mut fixture = Fixture::new();
            fixture.document.files[0].language = language.to_owned();
            let target = fixture.add_entity(
                10,
                "anchor",
                fixture.primary_file,
                EntityKind::Variable,
                None,
            );
            fixture.add_occurrence(
                20,
                "anchor",
                fixture.primary_file,
                OccurrenceRole::Reference,
                None,
            );
            let alias = fixture.document.occurrences.last_mut().unwrap();
            alias.syntax_kind = syntax.to_owned();
            if syntax.ends_with(".call") {
                alias.role = OccurrenceRole::CallSite;
            }
            if resolved {
                alias.target = OccurrenceTarget::Resolved { symbol: target };
            }
            let alias = alias.clone();
            fixture.validate();
            let engine = ResolutionEngine::default();
            let cancellation = Cancellation::new();
            assert_eq!(
                engine
                    .estimate_work(&fixture.document, &cancellation)
                    .unwrap()
                    .required,
                0
            );
            assert!(
                engine
                    .resolve(&fixture.document, &cancellation)
                    .unwrap()
                    .decisions
                    .is_empty()
            );
            let applied = engine
                .apply(
                    fixture.document.clone(),
                    ResolverFactContext::new(fixture.content_hash),
                    &cancellation,
                )
                .unwrap();
            let streamed = engine
                .apply_document(
                    fixture.document.clone(),
                    ResolverFactContext::new(fixture.content_hash),
                    &cancellation,
                )
                .unwrap();
            let (bounded, estimate) = engine
                .apply_document_bounded(
                    fixture.document,
                    ResolverFactContext::new(fixture.content_hash),
                    &cancellation,
                )
                .unwrap();
            assert_eq!(estimate.required, 0);
            assert_eq!(streamed, applied.document);
            assert_eq!(bounded, streamed);
            assert_eq!(bounded.occurrences, [alias]);
            assert!(bounded.relations.is_empty());
        }
    }
}

#[test]
fn cobol_targets_require_language_owned_evidence_in_all_apply_paths() {
    for language in ["cobol-fixed", "cobol-free"] {
        for (syntax, role, kind) in [
            (
                "cobol.storage.reference",
                OccurrenceRole::Reference,
                EntityKind::Variable,
            ),
            (
                "cobol.using_name.reference",
                OccurrenceRole::Reference,
                EntityKind::Variable,
            ),
            (
                "cobol.call_target.reference",
                OccurrenceRole::CallSite,
                EntityKind::Function,
            ),
            (
                "cobol.perform_target.reference",
                OccurrenceRole::CallSite,
                EntityKind::Function,
            ),
            (
                "cobol.end_program_name.reference",
                OccurrenceRole::Reference,
                EntityKind::Module,
            ),
            (
                "cobol.copy.import",
                OccurrenceRole::ImportUse,
                EntityKind::Module,
            ),
        ] {
            let mut fixture = Fixture::new();
            fixture.document.files[0].language = language.to_owned();
            fixture.document.files[0].path = "src/sample.cob".to_owned();
            fixture.document.provenance[0].language = language.to_owned();
            fixture.document.provenance[0].tier = AnalysisTier::TierD;
            let symbol = fixture.add_entity(10, "anchor", fixture.primary_file, kind, None);
            fixture.document.entities[0].language = language.to_owned();
            fixture.document.entities[0].tier = AnalysisTier::TierD;
            fixture.add_occurrence(20, "anchor", fixture.primary_file, role, None);
            fixture.document.occurrences[0].syntax_kind = syntax.to_owned();
            for target in [
                OccurrenceTarget::Unresolved {
                    text_hash: content_hash(b"anchor"),
                },
                OccurrenceTarget::Candidates {
                    symbols: vec![symbol],
                    total_count: 1,
                    completeness: CoverageStatus::Complete,
                },
                OccurrenceTarget::Resolved { symbol },
            ] {
                fixture.document.occurrences[0].target = target;
                fixture.validate();
                let engine = ResolutionEngine::default();
                let cancellation = Cancellation::new();
                assert_eq!(
                    engine
                        .estimate_work(&fixture.document, &cancellation)
                        .unwrap()
                        .required,
                    0,
                    "{language}: {syntax}"
                );
                assert!(
                    engine
                        .resolve(&fixture.document, &cancellation)
                        .unwrap()
                        .decisions
                        .is_empty(),
                    "{language}: {syntax}"
                );
                let applied = engine
                    .apply(
                        fixture.document.clone(),
                        ResolverFactContext::new(fixture.content_hash),
                        &cancellation,
                    )
                    .unwrap();
                let streamed = engine
                    .apply_document(
                        fixture.document.clone(),
                        ResolverFactContext::new(fixture.content_hash),
                        &cancellation,
                    )
                    .unwrap();
                let (bounded, estimate) = engine
                    .apply_document_bounded(
                        fixture.document.clone(),
                        ResolverFactContext::new(fixture.content_hash),
                        &cancellation,
                    )
                    .unwrap();
                assert_eq!(estimate.required, 0);
                assert_eq!(streamed, applied.document);
                assert_eq!(bounded, streamed);
                assert_eq!(bounded, fixture.document, "{language}: {syntax}");
                assert!(bounded.relations.is_empty());
            }
        }
    }
}

#[test]
fn matlab_primary_functions_remain_uncertain_cross_file_candidates() {
    let mut fixture = Fixture::new();
    fixture.document.files[0].path = "main.m".to_owned();
    fixture.document.files[0].language = "matlab".to_owned();
    let helper_file = fixture.add_file(2, "helpers/helper.m");
    fixture.document.files[1].language = "matlab".to_owned();
    let module = fixture.add_entity(
        10,
        "helpers/helper.m",
        helper_file,
        EntityKind::Module,
        None,
    );
    let function = fixture.add_entity(
        11,
        "helper",
        helper_file,
        EntityKind::Function,
        Some(module),
    );
    let variable = fixture.add_entity(
        12,
        "helper",
        helper_file,
        EntityKind::Variable,
        Some(module),
    );
    for entity in &mut fixture.document.entities {
        entity.language = "matlab".to_owned();
    }
    fixture.add_occurrence(
        20,
        "helper",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    fixture.document.occurrences[0].syntax_kind = "matlab.identifier.reference".to_owned();
    fixture.add_occurrence(
        21,
        "helper",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    fixture.document.occurrences[1].syntax_kind =
        "matlab.unqualified_function_handle_name.reference".to_owned();
    fixture.add_occurrence(
        22,
        "helper",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    fixture.document.occurrences[2].syntax_kind = "matlab.named_application.reference".to_owned();
    fixture.validate();

    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
    assert_eq!(batch.decisions.len(), 2);
    for decision in &batch.decisions {
        assert!(matches!(
            &decision.outcome,
            ResolutionOutcome::Candidates {
                symbols,
                total_count: 1,
                completeness: CoverageStatus::Complete,
                confidence,
            } if symbols == &[function] && confidence.get() <= 399
        ));
        assert_eq!(decision.explanation.candidates.len(), 1);
        assert!(
            decision.explanation.candidates[0]
                .penalties
                .contains(&ResolutionPenalty::UnverifiedMatlabSearchPath)
        );
        assert!(decision.explanation.rejected_candidates.is_empty());
        assert_ne!(decision.explanation.candidates[0].symbol, variable);
    }
    let (document, estimate) = engine
        .apply_document_bounded(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &cancellation,
        )
        .unwrap();
    assert_eq!(estimate.required, 6);
    for syntax in [
        "matlab.identifier.reference",
        "matlab.unqualified_function_handle_name.reference",
    ] {
        let occurrence = document
            .occurrences
            .iter()
            .find(|occurrence| occurrence.syntax_kind == syntax)
            .unwrap();
        assert!(matches!(
            &occurrence.target,
            OccurrenceTarget::Candidates { symbols, total_count: 1, .. } if symbols == &[function]
        ));
    }
    assert!(document.occurrences.iter().any(|occurrence| {
        occurrence.syntax_kind == "matlab.named_application.reference"
            && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    }));
    assert!(document.relations.is_empty());
}

#[test]
fn matlab_nonprimary_and_special_folder_functions_are_not_candidates() {
    let mut fixture = Fixture::new();
    fixture.document.files[0].language = "matlab".to_owned();
    for (identity, path) in [
        (2, "helpers/other.m"),
        (3, "private/helper.m"),
        (4, "+package/helper.m"),
    ] {
        let file = fixture.add_file(identity, path);
        fixture.document.files.last_mut().unwrap().language = "matlab".to_owned();
        let module = fixture.add_entity(identity + 10, path, file, EntityKind::Module, None);
        fixture.add_entity(
            identity + 20,
            "helper",
            file,
            EntityKind::Function,
            Some(module),
        );
    }
    for entity in &mut fixture.document.entities {
        entity.language = "matlab".to_owned();
    }
    fixture.add_occurrence(
        30,
        "helper",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    fixture.document.occurrences[0].syntax_kind = "matlab.identifier.reference".to_owned();
    fixture.validate();

    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    assert_eq!(
        engine
            .estimate_work(&fixture.document, &cancellation)
            .unwrap()
            .required,
        0
    );
    assert!(
        engine
            .resolve(&fixture.document, &cancellation)
            .unwrap()
            .decisions
            .is_empty()
    );
}

#[test]
fn matlab_duplicate_primary_files_remain_ambiguous() {
    let mut fixture = Fixture::new();
    fixture.document.files[0].language = "matlab".to_owned();
    let mut functions = Vec::new();
    for (identity, path) in [(2, "one/helper.m"), (3, "two/helper.m")] {
        let file = fixture.add_file(identity, path);
        fixture.document.files.last_mut().unwrap().language = "matlab".to_owned();
        let module = fixture.add_entity(identity + 10, path, file, EntityKind::Module, None);
        functions.push(fixture.add_entity(
            identity + 20,
            "helper",
            file,
            EntityKind::Function,
            Some(module),
        ));
    }
    for entity in &mut fixture.document.entities {
        entity.language = "matlab".to_owned();
    }
    fixture.add_occurrence(
        30,
        "helper",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    fixture.document.occurrences[0].syntax_kind = "matlab.identifier.reference".to_owned();
    fixture.validate();

    let (document, _) = ResolutionEngine::default()
        .apply_document_bounded(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .unwrap();
    let OccurrenceTarget::Candidates {
        symbols,
        total_count,
        completeness,
    } = &document.occurrences[0].target
    else {
        panic!("multiple path candidates must remain ambiguous");
    };
    functions.sort_unstable();
    assert_eq!(symbols, &functions);
    assert_eq!(*total_count, 2);
    assert_eq!(*completeness, CoverageStatus::Complete);
    assert!(document.relations.is_empty());
}

#[test]
fn resolves_a_unique_same_file_declaration() {
    let mut fixture = Fixture::new();
    let target = fixture.add_entity(
        10,
        "target",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    let occurrence = fixture.add_occurrence(
        20,
        "target",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    fixture.validate();

    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .expect("valid fixture resolves");

    assert_eq!(batch.decisions.len(), 1);
    assert_eq!(batch.decisions[0].occurrence, occurrence);
    assert_eq!(
        batch.decisions[0].outcome,
        ResolutionOutcome::Resolved {
            symbol: target,
            confidence: Confidence::new(900).expect("fixture confidence is valid"),
        }
    );
}

#[test]
fn typescript_global_namespace_export_does_not_bind_value_references() {
    let mut fixture = Fixture::new();
    let authored = "export as namespace PublicKit;\nexport = PublicKit;\n";
    let raw = format!("{authored:<64}");
    assert_eq!(raw.len(), usize::try_from(SOURCE_BYTES).unwrap());
    fixture.content_hash = content_hash(raw.as_bytes());

    let file = fixture.primary_file;
    let module = fixture.add_entity(9, "fixture", file, EntityKind::Module, None);
    let export = fixture.add_entity(10, "PublicKit", file, EntityKind::Export, Some(module));
    let definition = fixture.add_occurrence(
        20,
        "PublicKit",
        file,
        OccurrenceRole::Definition,
        Some(module),
    );
    let reference = fixture.add_occurrence(
        21,
        "PublicKit",
        file,
        OccurrenceRole::Reference,
        Some(module),
    );
    let source = |start, end| {
        source_ref(
            fixture.document.repository,
            fixture.document.generation,
            file,
            fixture.content_hash,
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
    };
    let full_source = source(0, raw.len());
    let export_source = source(0, authored.find(';').unwrap() + 1);
    let name_start = authored.find("PublicKit").unwrap();
    let reference_start = authored.rfind("PublicKit").unwrap();
    let name_source = source(name_start, name_start + "PublicKit".len());
    let reference_source = source(reference_start, reference_start + "PublicKit".len());

    let file = &mut fixture.document.files[0];
    file.path = "fixture.d.ts".to_owned();
    file.language = "typescript".to_owned();
    file.content_hash = fixture.content_hash;
    file.evidence.source = Some(full_source.clone());
    let provenance = &mut fixture.document.provenance[0];
    provenance.language = "typescript".to_owned();
    provenance.input_sources = vec![full_source.clone()];
    provenance.evidence_sources = vec![full_source.clone()];
    for entity in &mut fixture.document.entities {
        entity.language = "typescript".to_owned();
        entity.evidence.source = Some(if entity.id == export {
            export_source.clone()
        } else {
            full_source.clone()
        });
    }
    let declaration = &mut fixture.document.occurrences[0];
    declaration.source = name_source.clone();
    declaration.evidence.source = Some(name_source.clone());
    declaration.syntax_kind = "typescript.umd_namespace_export_name.definition".to_owned();
    declaration.target = OccurrenceTarget::Resolved { symbol: export };
    declaration.confidence = Confidence::new(1_000).unwrap();
    let value_site = &mut fixture.document.occurrences[1];
    value_site.source = reference_source.clone();
    value_site.evidence.source = Some(reference_source);
    value_site.syntax_kind = "typescript.identifier.reference".to_owned();
    let defines_at = RelationRecord {
        id: FactId::from_bytes([22; 20]),
        repository: fixture.document.repository,
        generation: fixture.document.generation,
        subject: RelationEndpoint::Entity(export),
        predicate: RelationPredicate::DefinesAt,
        object: RelationEndpoint::Occurrence(definition),
        confidence: Confidence::new(1_000).unwrap(),
        evidence_kind: EvidenceKind::Syntax,
        provenance: fixture.provenance,
        evidence: FactEvidence {
            source: Some(name_source),
            derivation: vec![FactRef::Entity(export), FactRef::Fact(definition)],
        },
    };
    fixture.document.relations.push(defines_at.clone());
    fixture.validate();

    let entities = fixture.document.entities.clone();
    let occurrences = fixture.document.occurrences.clone();
    let applied = ResolutionEngine::default()
        .apply(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .expect("valid TypeScript fixture applies");

    let [decision] = applied.batch.decisions.as_slice() else {
        panic!("only the ordinary reference is a resolver input");
    };
    assert_eq!(decision.occurrence, reference);
    assert!(matches!(
        decision.outcome,
        ResolutionOutcome::Unresolved {
            reason: UnresolvedReason::NoCandidate,
            ..
        }
    ));
    assert!(decision.explanation.candidates.is_empty());
    assert_eq!(decision.explanation.rejected_total, 0);
    assert_eq!(applied.document.entities, entities);
    assert_eq!(applied.document.occurrences.len(), occurrences.len());
    assert!(
        occurrences
            .iter()
            .all(|site| applied.document.occurrences.contains(site))
    );
    assert_eq!(applied.document.relations, vec![defines_at]);
}

#[test]
fn preserves_cross_file_import_ambiguity() {
    let mut fixture = Fixture::new();
    let first_file = fixture.add_file(2, "src/first.rs");
    let second_file = fixture.add_file(3, "src/second.rs");
    let first = fixture.add_entity(11, "shared", first_file, EntityKind::Module, None);
    let second = fixture.add_entity(12, "shared", second_file, EntityKind::Module, None);
    let occurrence = fixture.add_occurrence(
        21,
        "shared",
        fixture.primary_file,
        OccurrenceRole::ImportUse,
        None,
    );
    fixture.validate();

    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .expect("valid fixture resolves");

    let mut expected = vec![first, second];
    expected.sort_unstable();
    assert_eq!(batch.decisions.len(), 1);
    assert_eq!(batch.decisions[0].occurrence, occurrence);
    assert_eq!(
        batch.decisions[0].outcome,
        ResolutionOutcome::Candidates {
            symbols: expected,
            total_count: 2,
            completeness: CoverageStatus::Complete,
            confidence: Confidence::new(900).expect("fixture confidence is valid"),
        }
    );
}

#[test]
fn rust_scoped_calls_preserve_missing_path_evidence() {
    let mut fixture = Fixture::new();
    let target_file = fixture.add_file(4, "src/service.rs");
    fixture.add_entity(13, "transform", target_file, EntityKind::Function, None);
    fixture.add_occurrence(
        22,
        "transform",
        fixture.primary_file,
        OccurrenceRole::CallSite,
        None,
    );
    fixture
        .document
        .occurrences
        .last_mut()
        .expect("scoped call occurrence exists")
        .syntax_kind = "rust.scoped_call.scoped_call".to_owned();
    fixture.validate();

    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .expect("valid scoped call resolves");

    assert!(batch.decisions.is_empty());
    assert_eq!(
        ResolutionEngine::default()
            .estimate_work(&fixture.document, &Cancellation::new())
            .unwrap()
            .required,
        0
    );
    let original = fixture.document.occurrences[0].clone();
    let applied = ResolutionEngine::default()
        .apply_document(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .unwrap();
    assert_eq!(applied.occurrences[0], original);
}

#[test]
fn validates_candidate_bounds() {
    assert_eq!(
        ResolutionLimits::default().candidate_limit(),
        DEFAULT_CANDIDATE_LIMIT
    );
    assert_eq!(DEFAULT_CANDIDATE_LIMIT, 256);
    assert!(ResolutionLimits::new(0).is_err());
    assert!(ResolutionLimits::new(4_096).is_ok());
    assert!(ResolutionLimits::new(4_097).is_err());
    assert!(ResolutionLimits::with_work_limit(1, 0).is_err());
    assert!(
        ResolutionLimits::with_work_limit(1, rootlight_resolve::MAX_RESOLUTION_WORK_LIMIT).is_ok()
    );
    assert!(
        ResolutionLimits::with_work_limit(1, rootlight_resolve::MAX_RESOLUTION_WORK_LIMIT + 1)
            .is_err()
    );
}

#[test]
fn nearest_lexical_scope_wins_without_erasing_shadowed_candidates() {
    let mut fixture = Fixture::new();
    let outer_scope = fixture.add_entity(
        30,
        "outer",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    let inner_scope = fixture.add_entity(
        31,
        "inner",
        fixture.primary_file,
        EntityKind::Function,
        Some(outer_scope),
    );
    let _outer_value = fixture.add_entity(
        32,
        "value",
        fixture.primary_file,
        EntityKind::Variable,
        Some(outer_scope),
    );
    let inner_value = fixture.add_entity(
        33,
        "value",
        fixture.primary_file,
        EntityKind::Variable,
        Some(inner_scope),
    );
    fixture.add_occurrence(
        34,
        "value",
        fixture.primary_file,
        OccurrenceRole::Reference,
        Some(inner_scope),
    );
    fixture.validate();

    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .expect("valid nested scopes resolve");
    let decision = &batch.decisions[0];

    assert_eq!(
        decision.outcome,
        ResolutionOutcome::Resolved {
            symbol: inner_value,
            confidence: Confidence::new(940).expect("fixture confidence is valid"),
        }
    );
    assert_eq!(decision.explanation.candidates.len(), 2);
    assert!(
        decision.explanation.candidates[0]
            .positive_signals
            .contains(&ResolutionSignal::SameScope)
    );
    assert!(
        decision.explanation.candidates[1]
            .positive_signals
            .contains(&ResolutionSignal::AncestorScope { depth: 1 })
    );
}

#[test]
fn truncates_candidates_without_hiding_total_or_order() {
    let mut fixture = Fixture::new();
    for identity in [42, 40, 41] {
        let file = fixture.add_file(identity, &format!("src/{identity}.rs"));
        fixture.add_entity(identity, "shared", file, EntityKind::Module, None);
    }
    fixture.add_occurrence(
        43,
        "shared",
        fixture.primary_file,
        OccurrenceRole::ImportUse,
        None,
    );
    fixture.validate();
    let engine =
        ResolutionEngine::new(ResolutionLimits::new(2).expect("fixture candidate limit is valid"));

    let batch = engine
        .resolve(&fixture.document, &Cancellation::new())
        .expect("valid fixture resolves");
    let ResolutionOutcome::Candidates {
        symbols,
        total_count,
        completeness,
        ..
    } = &batch.decisions[0].outcome
    else {
        panic!("ambiguous import must remain a candidate set");
    };

    let mut expected = vec![
        SymbolId::from_bytes([40; 20]),
        SymbolId::from_bytes([41; 20]),
    ];
    expected.sort_unstable();
    assert_eq!(symbols, &expected);
    assert_eq!(*total_count, 3);
    assert_eq!(*completeness, CoverageStatus::Bounded);
    assert_eq!(batch.decisions[0].explanation.candidates.len(), 2);
}

#[test]
fn bounded_candidate_ties_keep_physical_members_across_repositories() {
    let build = |identity: u8, locator_tie: bool| {
        let repository = RepositoryId::from_bytes([identity; 16]);
        let generation = GenerationId::from_bytes([identity; 20]);
        let provenance = FactId::from_bytes([identity + 64; 20]);
        let context = content_hash(b"source-stable-candidate-fixture");
        let mut document = NormalizedIrDocument::empty(repository, generation);
        for (path, text, kind) in [
            (
                "src/a.js",
                "function shared() {}\n",
                Some(EntityKind::Function),
            ),
            (
                "src/b.js",
                "function shared() {}\n",
                Some(EntityKind::Function),
            ),
            (
                "src/c.js",
                "function shared() {}\n",
                Some(EntityKind::Function),
            ),
            (
                "src/z.js",
                "const shared = externalBinding;\n",
                Some(EntityKind::ExternalSymbol),
            ),
            ("src/use.js", "shared();\n", None),
        ] {
            if locator_tie && path == "src/c.js" {
                continue;
            }
            let mut path_identity = path.as_bytes().to_vec();
            let locator = if locator_tie && kind == Some(EntityKind::Function) {
                // Literal @raw-ff and Unix 0xff have the same presentation path.
                let first: &[u8] = if path == "src/a.js" {
                    b"@raw-ff"
                } else {
                    b"\xff"
                };
                path_identity.clear();
                for component in [first, b"same.js".as_slice()] {
                    let length = u32::try_from(component.len() + 1).unwrap();
                    path_identity.extend_from_slice(&length.to_be_bytes());
                    path_identity.push(u8::from(std::str::from_utf8(component).is_err()));
                    path_identity.extend_from_slice(component);
                }
                Some(
                    rootlight_ir::FilePathLocator::new(
                        rootlight_ir::FilePathLocatorEncoding::UnixBytesV1,
                        vec![
                            if path == "src/a.js" {
                                "407261772d6666"
                            } else {
                                "ff"
                            }
                            .to_owned(),
                            "73616d652e6a73".to_owned(),
                        ],
                    )
                    .unwrap(),
                )
            } else {
                None
            };
            let path = if locator.is_some() {
                "@raw-ff/same.js"
            } else {
                path
            };
            let file = rootlight_ids::derive_file(rootlight_ids::FileIdentity {
                repository,
                path_identity: &path_identity,
            })
            .id();
            let hash = content_hash(text.as_bytes());
            let length = u64::try_from(text.len()).unwrap();
            let full = source_ref(repository, generation, file, hash, 0, length);
            document.files.push(FileRecord {
                path_locator: locator,
                language: "javascript".to_owned(),
                byte_length: length,
                evidence: FactEvidence {
                    source: Some(full),
                    derivation: Vec::new(),
                },
                ..file_record(repository, generation, file, provenance, hash, path)
            });
            let start = u64::try_from(text.find("shared").unwrap()).unwrap();
            let name = source_ref(repository, generation, file, hash, start, start + 6);
            if let Some(kind) = kind {
                let symbol = rootlight_ids::derive_symbol(rootlight_ids::SymbolIdentity {
                    repository,
                    language: "javascript",
                    semantic_kind: rootlight_ir::entity_kind_identity_label(kind),
                    container_identity: &path_identity,
                    declared_identity: "shared",
                    signature_discriminator: &[],
                    build_context_discriminator: context.as_bytes(),
                })
                .id();
                document.entities.push(EntityRecord {
                    id: symbol,
                    repository,
                    generation,
                    kind,
                    language: "javascript".to_owned(),
                    tier: AnalysisTier::TierB,
                    canonical_name: "shared".to_owned(),
                    display_name: "shared".to_owned(),
                    qualified_name: format!("{path}::shared"),
                    container: Some(if kind == EntityKind::ExternalSymbol {
                        ContainerRef::Repository(repository)
                    } else {
                        ContainerRef::File(file)
                    }),
                    visibility: EntityVisibility::Unknown,
                    flags: Vec::new(),
                    provenance,
                    evidence: FactEvidence {
                        source: Some(name),
                        derivation: Vec::new(),
                    },
                });
            } else {
                let spelling = content_hash(b"shared");
                let mut reference = OccurrenceRecord {
                    id: FactId::from_bytes([0; 20]),
                    repository,
                    generation,
                    file,
                    source: name.clone(),
                    role: OccurrenceRole::CallSite,
                    enclosing: None,
                    target: OccurrenceTarget::Unresolved {
                        text_hash: spelling,
                    },
                    syntactic_text_hash: spelling,
                    syntax_kind: "javascript.call.call".to_owned(),
                    provenance,
                    confidence: Confidence::new(550).unwrap(),
                    evidence: FactEvidence {
                        source: Some(name),
                        derivation: Vec::new(),
                    },
                };
                reference.id = rootlight_ir::derive_occurrence_record_id(&reference).unwrap();
                document.occurrences.push(reference);
            }
        }
        let sources = document
            .files
            .iter()
            .map(|file| file.evidence.source.clone().unwrap())
            .collect::<Vec<_>>();
        document.provenance.push(ProvenanceRecord {
            id: provenance,
            repository,
            generation,
            producer_kind: ProducerKind::Parser,
            producer: ProducerIdentity::new("rootlight-resolve-fixture", "1.0", context).unwrap(),
            binary_digest: context,
            frontend_version: Some("fixture-1".to_owned()),
            language: "javascript".to_owned(),
            tier: AnalysisTier::TierB,
            build_context: BuildContextIdentity::new(context),
            input_sources: sources.clone(),
            evidence_sources: sources,
            derivation_parents: Vec::new(),
            rule: None,
        });
        validate_ir_document(
            &document,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        document
    };
    let physical_member = |document: &NormalizedIrDocument, symbol: SymbolId| {
        let entity = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        let file = entity.evidence.source.as_ref().unwrap().span().file();
        let record = document
            .files
            .iter()
            .find(|record| record.id == file)
            .unwrap();
        (
            record.path.clone(),
            record.path_locator.as_ref().map(|locator| {
                (
                    locator.encoding().as_str().to_owned(),
                    locator.components().to_vec(),
                )
            }),
        )
    };
    let raw_tie_cut = |document: &NormalizedIrDocument| {
        let symbol = document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Function)
            .map(|entity| entity.id)
            .min()
            .unwrap();
        physical_member(document, symbol)
    };
    let first = build(1, false);
    let second = (2..=32)
        .map(|identity| build(identity, false))
        .find(|document| raw_tie_cut(document) != raw_tie_cut(&first))
        .expect("repository-scoped identities must exercise different raw-ID tie cuts");
    let raw_cuts = [raw_tie_cut(&first), raw_tie_cut(&second)];
    assert_ne!(raw_cuts[0], raw_cuts[1]);
    let locator_first = build(1, true);
    let locator_second = (2..=32)
        .map(|identity| build(identity, true))
        .find(|document| raw_tie_cut(document) != raw_tie_cut(&locator_first))
        .expect("lossless identities must exercise different raw-ID locator cuts");
    let locator_cuts = [raw_tie_cut(&locator_first), raw_tie_cut(&locator_second)];
    assert_ne!(locator_cuts[0], locator_cuts[1]);
    for document in [&locator_first, &locator_second] {
        let collision = document
            .files
            .iter()
            .filter(|file| file.path == "@raw-ff/same.js")
            .collect::<Vec<_>>();
        assert_eq!(collision.len(), 2);
        assert_ne!(collision[0].id, collision[1].id);
        assert_ne!(collision[0].path_locator, collision[1].path_locator);
    }
    let physical_files = |document: &NormalizedIrDocument| {
        document
            .files
            .iter()
            .map(|file| {
                (
                    file.path.clone(),
                    file.byte_length,
                    file.content_hash,
                    file.path_locator.as_ref().map(|locator| {
                        (
                            locator.encoding().as_str().to_owned(),
                            locator.components().to_vec(),
                        )
                    }),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(physical_files(&first), physical_files(&second));
    assert_eq!(
        physical_files(&locator_first),
        physical_files(&locator_second)
    );
    let engine = ResolutionEngine::new(ResolutionLimits::new(2).unwrap());
    let mut selected = Vec::new();
    for (locator_tie, document) in [
        (false, first),
        (false, second),
        (true, locator_first),
        (true, locator_second),
    ] {
        let winner = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::ExternalSymbol)
            .unwrap()
            .id;
        let batch = engine.resolve(&document, &Cancellation::new()).unwrap();
        let decision = &batch.decisions[0];
        assert_eq!(decision.explanation.candidates[0].symbol, winner);
        assert_eq!(decision.explanation.candidates[0].score.get(), 550);
        let applied = engine
            .apply_document(
                document,
                ResolverFactContext::new(content_hash(b"candidate-cut")),
                &Cancellation::new(),
            )
            .unwrap();
        let OccurrenceTarget::Candidates {
            symbols,
            total_count,
            completeness,
        } = &applied.occurrences[0].target
        else {
            panic!("bounded lexical ambiguity must remain candidates");
        };
        assert_eq!(*total_count, if locator_tie { 3 } else { 4 });
        assert_eq!(*completeness, CoverageStatus::Bounded);
        assert_eq!(symbols.len(), 2);
        assert!(
            symbols.contains(&winner),
            "a tie must not displace the higher-score candidate"
        );
        assert!(
            symbols.windows(2).all(|pair| pair[0] < pair[1]),
            "stored IR keeps its own canonical SymbolId order"
        );
        let mut paths = symbols
            .iter()
            .map(|symbol| physical_member(&applied, *symbol))
            .collect::<Vec<_>>();
        paths.sort();
        selected.push(paths);
    }
    let ordinary = vec![("src/a.js".to_owned(), None), ("src/z.js".to_owned(), None)];
    let collision = vec![
        (
            "@raw-ff/same.js".to_owned(),
            Some((
                "unix_bytes_v1".to_owned(),
                vec!["407261772d6666".to_owned(), "73616d652e6a73".to_owned()],
            )),
        ),
        ("src/z.js".to_owned(), None),
    ];
    assert_eq!(
        selected,
        vec![ordinary.clone(), ordinary, collision.clone(), collision],
        "equal scores must keep the physical path and lossless locator cut across repositories; ordinary raw cuts: {raw_cuts:?}; locator raw cuts: {locator_cuts:?}"
    );
}

#[test]
fn resolver_work_limit_bounds_same_name_candidate_scans() {
    let mut fixture = Fixture::new();
    for identity in [44, 45, 46] {
        let file = fixture.add_file(identity, &format!("src/{identity}.rs"));
        fixture.add_entity(identity, "shared", file, EntityKind::Module, None);
    }
    fixture.add_occurrence(
        47,
        "shared",
        fixture.primary_file,
        OccurrenceRole::ImportUse,
        None,
    );
    fixture.validate();

    let constrained = ResolutionEngine::new(
        ResolutionLimits::with_work_limit(1, 3).expect("fixture work limit is valid"),
    );
    assert_eq!(
        constrained
            .estimate_work(&fixture.document, &Cancellation::new())
            .expect("valid fixture has a bounded estimate"),
        rootlight_resolve::ResolutionWorkEstimate {
            required: 4,
            limit: 3,
        }
    );
    assert!(matches!(
        constrained.resolve(&fixture.document, &Cancellation::new()),
        Err(ResolutionError::WorkLimit { maximum: 3 })
    ));

    let exact = ResolutionEngine::new(
        ResolutionLimits::with_work_limit(1, 4).expect("exact work limit is valid"),
    )
    .resolve(&fixture.document, &Cancellation::new())
    .expect("exact occurrence and candidate work is admitted");
    let ResolutionOutcome::Candidates {
        total_count,
        completeness,
        ..
    } = exact.decisions[0].outcome
    else {
        panic!("same-name fixture remains ambiguous");
    };
    assert_eq!(total_count, 3);
    assert_eq!(completeness, CoverageStatus::Bounded);
    assert_eq!(exact.decisions[0].explanation.candidates.len(), 1);
}

#[test]
fn cpp_preparation_does_not_charge_unrelated_language_occurrences() {
    let mut fixture = Fixture::new();
    let target = fixture.add_entity(
        30,
        "selected",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    fixture.add_occurrence(
        31,
        "selected",
        fixture.primary_file,
        OccurrenceRole::CallSite,
        None,
    );
    let foreign = fixture.add_file(32, "src/foreign.js");
    fixture.document.files.last_mut().unwrap().language = "javascript".to_owned();
    // Reuse the complete retained route witnesses whose PUBLIC root is exercised
    // by the native CMake tests; an empty CPP unit needs no invented declarations.
    let sources = [
        (
            "packages/react-native/settings.gradle.kts",
            "kotlin",
            include_str!(
                "../../rootlight-service/src/tests/fixtures/cpp_include_resolution/packages/react-native/settings.gradle.kts"
            ),
        ),
        (
            "packages/react-native/ReactAndroid/build.gradle.kts",
            "kotlin",
            include_str!(
                "../../rootlight-service/src/tests/fixtures/cpp_include_resolution/packages/react-native/ReactAndroid/build.gradle.kts"
            ),
        ),
        (
            "packages/react-native/ReactAndroid/src/main/jni/CMakeLists.txt",
            "cmake",
            include_str!(
                "../../rootlight-service/src/tests/fixtures/cpp_include_resolution/packages/react-native/ReactAndroid/src/main/jni/CMakeLists.txt"
            ),
        ),
        (
            "packages/react-native/ReactCommon/react/utils/CMakeLists.txt",
            "cmake",
            include_str!(
                "../../rootlight-service/src/tests/fixtures/cpp_include_resolution/packages/react-native/ReactCommon/react/utils/CMakeLists.txt"
            ),
        ),
        ("src/native.cpp", "cpp", "// native translation unit\n"),
    ];
    let mut inputs = Vec::new();
    for (ordinal, (path, language, bytes)) in sources.iter().enumerate() {
        let file = fixture.add_file(40 + u8::try_from(ordinal).unwrap(), path);
        let source = source_ref(
            fixture.document.repository,
            fixture.document.generation,
            file,
            content_hash(bytes.as_bytes()),
            0,
            u64::try_from(bytes.len()).unwrap(),
        );
        let record = fixture.document.files.last_mut().unwrap();
        record.language = (*language).to_owned();
        record.content_hash = source.content_hash();
        record.byte_length = source.span().end_byte();
        record.evidence.source = Some(source);
        inputs.push(CxxContextInput::new(file, bytes.as_bytes()));
    }
    fixture.validate();
    let context = ResolverFactContext::new(fixture.content_hash);
    let cancellation = Cancellation::new();
    let (baseline, estimate) = ResolutionEngine::default()
        .apply_document_bounded_with_cxx_context(
            fixture.document.clone(),
            context,
            &[],
            &[],
            &inputs,
            &cancellation,
        )
        .unwrap();
    assert_eq!(
        baseline
            .occurrences
            .iter()
            .find(|site| site.file == fixture.primary_file
                && site.role == OccurrenceRole::CallSite
                && site.syntactic_text_hash == content_hash(b"selected"))
            .unwrap()
            .target,
        OccurrenceTarget::Resolved { symbol: target }
    );
    assert!(estimate.required > 0 && estimate.required < estimate.limit);
    let budget = estimate.required;
    let unrelated = budget.checked_add(1).unwrap();
    fixture.add_occurrence(
        33,
        "foreign_documentation",
        foreign,
        OccurrenceRole::Documentation,
        None,
    );
    let template = fixture.document.occurrences.pop().unwrap();
    for ordinal in 0..unrelated {
        let mut occurrence = template.clone();
        let mut identity = [0; 20];
        identity[..8].copy_from_slice(&u64::try_from(ordinal).unwrap().to_le_bytes());
        identity[19] = 197;
        occurrence.id = FactId::from_bytes(identity);
        occurrence.syntax_kind = "javascript.comment.documentation".to_owned();
        fixture.document.occurrences.push(occurrence);
    }
    fixture.validate();
    assert!(
        unrelated > budget,
        "the former first full-document pass alone exceeds this budget"
    );
    let engine = ResolutionEngine::new(
        ResolutionLimits::with_work_limit(DEFAULT_CANDIDATE_LIMIT, budget).unwrap(),
    );
    let (document, observed) = engine
        .apply_document_bounded_with_cxx_context(
            fixture.document,
            context,
            &[],
            &[],
            &inputs,
            &cancellation,
        )
        .unwrap();
    assert_eq!(
        observed.required, budget,
        "foreign facts must not consume CPP preparation work"
    );
    assert_eq!(observed.limit, budget);
    assert!(
        document
            .occurrences
            .iter()
            .any(|site| site.syntactic_text_hash == content_hash(b"selected")
                && site.target == OccurrenceTarget::Resolved { symbol: target })
    );
    assert_eq!(
        document
            .occurrences
            .iter()
            .filter(|site| site.file == foreign && site.role == OccurrenceRole::Documentation)
            .count(),
        unrelated,
        "unrelated facts remain conserved"
    );
}

#[test]
fn ordinary_repeated_contexts_preserve_bounded_decisions_and_applied_identity() {
    for language in ["csharp", "bash", "powershell", "rust", "python"] {
        for candidate_limit in [1, 8] {
            let mut fixture = ordinary_repeated_fixture(language);
            let original_occurrences = fixture.document.occurrences.clone();
            for (index, occurrence) in original_occurrences.iter().enumerate() {
                fixture.document.relations.push(RelationRecord {
                    id: FactId::from_bytes([80 + u8::try_from(index).unwrap(); 20]),
                    repository: fixture.document.repository,
                    generation: fixture.document.generation,
                    subject: RelationEndpoint::Entity(fixture.document.entities[0].id),
                    predicate: RelationPredicate::DefinesAt,
                    object: RelationEndpoint::Occurrence(occurrence.id),
                    confidence: Confidence::new(1_000).unwrap(),
                    evidence_kind: EvidenceKind::Syntax,
                    provenance: fixture.provenance,
                    evidence: FactEvidence {
                        source: Some(occurrence.source.clone()),
                        derivation: vec![FactRef::Fact(occurrence.id)],
                    },
                });
            }
            fixture.validate();
            let cancellation = Cancellation::new();
            let engine = ResolutionEngine::new(
                ResolutionLimits::with_work_limit(candidate_limit, 8).unwrap(),
            );
            // All five indexed names are inspected, including rejected languages and kinds.
            assert_eq!(
                engine
                    .estimate_work(&fixture.document, &cancellation)
                    .unwrap()
                    .required,
                8,
                "{language}: three sites plus one five-candidate inspection"
            );
            let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
            assert_eq!(batch.decisions.len(), 3);
            for decision in &batch.decisions {
                let mut independent = fixture.document.clone();
                independent
                    .occurrences
                    .retain(|occurrence| occurrence.id == decision.occurrence);
                independent.relations.retain(|relation| {
                    relation.object == RelationEndpoint::Occurrence(decision.occurrence)
                });
                assert_eq!(
                    engine
                        .resolve(&independent, &cancellation)
                        .unwrap()
                        .decisions,
                    vec![decision.clone()],
                    "{language}: isolated scoring retains the exact occurrence and explanation"
                );
                let ResolutionOutcome::Candidates {
                    symbols,
                    total_count,
                    completeness,
                    ..
                } = &decision.outcome
                else {
                    panic!("two native modules remain ambiguous");
                };
                assert_eq!(symbols.len(), candidate_limit.min(2));
                assert_eq!(*total_count, 2);
                assert_eq!(
                    *completeness,
                    if candidate_limit == 1 {
                        CoverageStatus::Bounded
                    } else {
                        CoverageStatus::Complete
                    }
                );
                assert_eq!(decision.explanation.rejected_total, 3);
                if candidate_limit > 1 {
                    assert!(
                        decision
                            .explanation
                            .rejected_candidates
                            .iter()
                            .any(|candidate| {
                                candidate.reason == RejectionReason::LanguageMismatch
                            })
                    );
                    assert!(
                        decision
                            .explanation
                            .rejected_candidates
                            .iter()
                            .any(|candidate| {
                                candidate.reason == RejectionReason::TargetKindMismatch
                            })
                    );
                }
            }
            let context = ResolverFactContext::new(fixture.content_hash);
            let applied = engine
                .apply(fixture.document.clone(), context, &cancellation)
                .unwrap();
            let streamed = engine
                .apply_document(fixture.document.clone(), context, &cancellation)
                .unwrap();
            let (bounded, estimate) = engine
                .apply_document_bounded(fixture.document.clone(), context, &cancellation)
                .unwrap();
            assert_eq!(applied.batch, batch);
            assert_eq!(streamed, applied.document);
            assert_eq!(bounded, applied.document);
            assert_eq!(estimate.required, 8);
            for original in &original_occurrences {
                let occurrence = applied
                    .document
                    .occurrences
                    .iter()
                    .find(|occurrence| occurrence.source == original.source)
                    .unwrap();
                assert_ne!(occurrence.id, original.id);
                assert_eq!(occurrence.evidence.source, original.evidence.source);
                assert_eq!(occurrence.syntax_kind, original.syntax_kind);
                assert_eq!(
                    occurrence.id,
                    rootlight_ir::derive_occurrence_record_id(occurrence).unwrap()
                );
                let provenance = applied
                    .document
                    .provenance
                    .iter()
                    .find(|record| record.id == occurrence.provenance)
                    .unwrap();
                assert_eq!(provenance.producer_kind, ProducerKind::Rule);
                assert!(provenance.input_sources.contains(&original.source));
                assert_eq!(
                    provenance.id,
                    rootlight_ir::derive_provenance_record_id(provenance).unwrap()
                );
                let relation = applied
                    .document
                    .relations
                    .iter()
                    .find(|relation| {
                        relation.predicate == RelationPredicate::DefinesAt
                            && relation.object == RelationEndpoint::Occurrence(occurrence.id)
                    })
                    .unwrap();
                assert!(
                    relation
                        .evidence
                        .derivation
                        .contains(&FactRef::Fact(occurrence.id))
                );
                assert!(
                    !relation
                        .evidence
                        .derivation
                        .contains(&FactRef::Fact(original.id))
                );
                assert_eq!(
                    relation.id,
                    rootlight_ir::derive_relation_record_id(relation).unwrap()
                );
            }
            let limited = ResolutionEngine::new(
                ResolutionLimits::with_work_limit(candidate_limit, 7).unwrap(),
            );
            assert!(matches!(
                limited.resolve(&fixture.document, &cancellation),
                Err(ResolutionError::WorkLimit { maximum: 7 })
            ));
            let (partial, partial_estimate) = limited
                .apply_document_bounded(fixture.document.clone(), context, &cancellation)
                .unwrap();
            assert_eq!(partial_estimate.required, 8);
            assert!(partial.occurrences.iter().all(|occurrence| {
                matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
            }));
            fixture.document.entities.reverse();
            fixture.document.occurrences.reverse();
            fixture.document.relations.reverse();
            fixture.document.provenance.reverse();
            assert_eq!(
                engine.resolve(&fixture.document, &cancellation).unwrap(),
                batch
            );
            let (reordered, reordered_estimate) = limited
                .apply_document_bounded(fixture.document, context, &cancellation)
                .unwrap();
            assert_eq!(reordered_estimate, partial_estimate);
            assert_eq!(reordered, partial);
        }
    }
}

#[test]
fn bounded_repeated_contexts_keep_physical_selection_across_generations() {
    let fixture = bounded_repeated_fixture();
    let limits = IrLimits::default();
    let support = ExtensionSupport::default();
    let chunk =
        rootlight_ir::CanonicalNormalizedFileChunk::new(&fixture.document, &limits, &support)
            .unwrap();
    let cancellation = Cancellation::new();
    let context = ResolverFactContext::new(fixture.content_hash);
    let selected_spans = |document: &NormalizedIrDocument| {
        document
            .occurrences
            .iter()
            .filter(|occurrence| !matches!(occurrence.target, OccurrenceTarget::Unresolved { .. }))
            .map(|occurrence| {
                let span = occurrence.source.span();
                (span.start_byte(), span.end_byte())
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    let mut expected = None;
    for generation in 3..19u8 {
        let rebound = chunk
            .rebind(
                GenerationId::from_bytes([generation; 20]),
                &limits,
                &support,
            )
            .unwrap();
        for reverse in [false, true] {
            let mut input = rebound.clone();
            if reverse {
                input.entities.reverse();
                input.occurrences.reverse();
                input.provenance.reverse();
            }
            for (budget, selected) in [(10, 0), (11, 6), (33, 18)] {
                let engine =
                    ResolutionEngine::new(ResolutionLimits::with_work_limit(8, budget).unwrap());
                let (applied, estimate) = engine
                    .apply_document_bounded(input.clone(), context, &cancellation)
                    .unwrap();
                assert_eq!(estimate.required, 33);
                assert_eq!(estimate.limit, budget);
                let spans = selected_spans(&applied);
                assert_eq!(spans.len(), selected);
                if budget == 11 {
                    if let Some(expected) = &expected {
                        assert_eq!(
                            &spans, expected,
                            "generation {generation}, reverse {reverse}"
                        );
                    } else {
                        expected = Some(spans);
                    }
                }
            }
        }
    }
}

#[test]
fn bounded_context_collisions_keep_semantic_selection_across_generations() {
    for mode in ["enclosing", "provenance", "indistinguishable"] {
        let mut fixture = bounded_repeated_fixture();
        if mode != "enclosing" {
            for group in 0..3u8 {
                let mut provenance = fixture.document.provenance[0].clone();
                provenance.id = FactId::from_bytes([110 + group; 20]);
                provenance.rule = Some(format!("fixture-context-{group}"));
                if mode == "provenance" {
                    provenance.build_context = BuildContextIdentity::new(content_hash(&[group]));
                }
                fixture.document.provenance.push(provenance);
            }
        }
        for (index, occurrence) in fixture.document.occurrences.iter_mut().enumerate() {
            let start = 16 + u64::try_from(index % 6).unwrap();
            occurrence.source = source_ref(
                fixture.document.repository,
                fixture.document.generation,
                fixture.primary_file,
                fixture.content_hash,
                start,
                start + 1,
            );
            occurrence.evidence.source = Some(occurrence.source.clone());
            if mode != "enclosing" {
                occurrence.enclosing = None;
                occurrence.provenance =
                    FactId::from_bytes([110 + u8::try_from(index / 6).unwrap(); 20]);
            }
        }
        fixture.validate();
        let limits = IrLimits::default();
        let support = ExtensionSupport::default();
        let chunk =
            rootlight_ir::CanonicalNormalizedFileChunk::new(&fixture.document, &limits, &support)
                .unwrap();
        let context = ResolverFactContext::new(fixture.content_hash);
        let mut expected = None;
        for generation in 3..11u8 {
            for reverse in [false, true] {
                let mut input = chunk
                    .rebind(
                        GenerationId::from_bytes([generation; 20]),
                        &limits,
                        &support,
                    )
                    .unwrap();
                if reverse {
                    input.occurrences.reverse();
                    input.entities.reverse();
                    input.provenance.reverse();
                }
                for budget in [11, 33] {
                    let (applied, estimate) = ResolutionEngine::new(
                        ResolutionLimits::with_work_limit(8, budget).unwrap(),
                    )
                    .apply_document_bounded(input.clone(), context, &Cancellation::new())
                    .unwrap();
                    assert_eq!(estimate.required, 33);
                    let selected = applied
                        .occurrences
                        .iter()
                        .filter(|occurrence| {
                            !matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(
                        selected.len(),
                        if budget == 33 {
                            // Equal finalized facts at one physical site canonicalize once.
                            if mode == "indistinguishable" { 6 } else { 18 }
                        } else if mode == "indistinguishable" {
                            0
                        } else {
                            6
                        },
                        "{mode}, generation {generation}, reverse {reverse}, budget {budget}"
                    );
                    if budget == 11 && mode != "indistinguishable" {
                        let keys = selected
                            .iter()
                            .map(|occurrence| {
                                let name = if let Some(enclosing) = occurrence.enclosing {
                                    applied
                                        .entities
                                        .iter()
                                        .find(|entity| entity.id == enclosing)
                                        .unwrap()
                                        .canonical_name
                                        .clone()
                                } else {
                                    let provenance = applied
                                        .provenance
                                        .iter()
                                        .find(|record| record.id == occurrence.provenance)
                                        .unwrap();
                                    format!("{:?}", provenance.build_context.digest())
                                };
                                let span = occurrence.source.span();
                                (name, span.start_byte(), span.end_byte())
                            })
                            .collect::<std::collections::BTreeSet<_>>();
                        if let Some(expected) = &expected {
                            assert_eq!(&keys, expected, "{mode}, generation {generation}");
                        } else {
                            expected = Some(keys);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn bounded_repeated_contexts_prioritize_amortized_work_before_source_order() {
    let mut fixture = Fixture::new();
    fixture.add_entity(
        10,
        "repeated",
        fixture.primary_file,
        EntityKind::Module,
        None,
    );
    fixture.add_entity(11, "single", fixture.primary_file, EntityKind::Module, None);
    for site in 0..6u8 {
        fixture.add_occurrence(
            20 + site,
            "repeated",
            fixture.primary_file,
            OccurrenceRole::ImportUse,
            None,
        );
        let occurrence = fixture.document.occurrences.last_mut().unwrap();
        let start = 32 + u64::from(site);
        occurrence.source = source_ref(
            fixture.document.repository,
            fixture.document.generation,
            fixture.primary_file,
            fixture.content_hash,
            start,
            start + 1,
        );
        occurrence.evidence.source = Some(occurrence.source.clone());
    }
    fixture.add_occurrence(
        30,
        "single",
        fixture.primary_file,
        OccurrenceRole::ImportUse,
        None,
    );
    fixture.validate();
    let context = ResolverFactContext::new(fixture.content_hash);
    let cancellation = Cancellation::new();
    for (budget, repeated, single) in [(1, 0, 0), (6, 0, 1), (7, 6, 0), (9, 6, 1)] {
        for reverse in [false, true] {
            let mut document = fixture.document.clone();
            if reverse {
                document.entities.reverse();
                document.occurrences.reverse();
            }
            let (applied, estimate) =
                ResolutionEngine::new(ResolutionLimits::with_work_limit(8, budget).unwrap())
                    .apply_document_bounded(document, context, &cancellation)
                    .unwrap();
            assert_eq!(estimate.required, 9);
            assert_eq!(estimate.limit, budget);
            for (spelling, expected) in [("repeated", repeated), ("single", single)] {
                assert_eq!(
                    applied
                        .occurrences
                        .iter()
                        .filter(|occurrence| {
                            occurrence.syntactic_text_hash == content_hash(spelling.as_bytes())
                                && !matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
                        })
                        .count(),
                    expected,
                    "budget {budget}, reverse {reverse}, spelling {spelling}"
                );
            }
        }
    }
}

#[test]
fn ordinary_repeated_contexts_keep_all_scoring_inputs_distinct() {
    let mut fixture = ordinary_repeated_fixture("rust");
    let second_file = fixture.add_file(2, "src/other.rs");
    let scope = fixture.add_entity(
        50,
        "scope",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    let mut provenance = fixture.document.provenance[0].clone();
    provenance.id = FactId::from_bytes([60; 20]);
    provenance.tier = AnalysisTier::TierD;
    provenance.build_context = BuildContextIdentity::new(content_hash(b"other-context"));
    fixture.document.provenance.push(provenance);
    for identity in 30..36 {
        let mut occurrence = fixture.document.occurrences[0].clone();
        occurrence.id = FactId::from_bytes([identity; 20]);
        match identity {
            30 => occurrence.file = second_file,
            31 => occurrence.enclosing = Some(scope),
            32 => occurrence.syntax_kind = "rust.other.import".to_owned(),
            33 => occurrence.provenance = FactId::from_bytes([60; 20]),
            34 => {
                occurrence.role = OccurrenceRole::CallSite;
            }
            35 => {
                let hash = content_hash(b"absent");
                occurrence.syntactic_text_hash = hash;
                occurrence.target = OccurrenceTarget::Unresolved { text_hash: hash };
            }
            _ => unreachable!("fixture identity is within its bounded range"),
        }
        let start = u64::from(identity);
        occurrence.source = source_ref(
            fixture.document.repository,
            fixture.document.generation,
            occurrence.file,
            fixture.content_hash,
            start,
            start + 1,
        );
        occurrence.evidence.source = Some(occurrence.source.clone());
        fixture.document.occurrences.push(occurrence);
    }
    fixture.validate();
    let cancellation = Cancellation::new();
    let engine = ResolutionEngine::new(ResolutionLimits::with_work_limit(8, 39).unwrap());
    assert_eq!(
        engine
            .estimate_work(&fixture.document, &cancellation)
            .unwrap()
            .required,
        39
    );
    let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
    assert_eq!(batch.decisions.len(), 9);
    for decision in &batch.decisions {
        let mut independent = fixture.document.clone();
        independent
            .occurrences
            .retain(|occurrence| occurrence.id == decision.occurrence);
        assert_eq!(
            engine
                .resolve(&independent, &cancellation)
                .unwrap()
                .decisions,
            vec![decision.clone()]
        );
    }
    assert_ne!(batch.decisions[0].outcome, batch.decisions[6].outcome);
    let context = ResolverFactContext::new(fixture.content_hash);
    let expected = engine
        .apply(fixture.document.clone(), context, &cancellation)
        .unwrap();
    assert_eq!(
        engine
            .apply_document(fixture.document.clone(), context, &cancellation)
            .unwrap(),
        expected.document
    );
    let (bounded, estimate) = engine
        .apply_document_bounded(fixture.document, context, &cancellation)
        .unwrap();
    assert_eq!(estimate.required, 39);
    assert_eq!(bounded, expected.document);
}

#[test]
fn ordinary_context_reuse_excludes_span_sensitive_elm_routes() {
    for (syntax_kind, role, kind) in [
        ("elm.import", OccurrenceRole::ImportUse, EntityKind::Module),
        (
            "elm.type.reference",
            OccurrenceRole::TypeUse,
            EntityKind::TypeAlias,
        ),
    ] {
        let mut fixture = Fixture::new();
        let target_file = if role == OccurrenceRole::ImportUse {
            fixture.add_file(2, "src/Shared.elm")
        } else {
            fixture.primary_file
        };
        let target = fixture.add_entity(10, "Shared", target_file, kind, None);
        for identity in [20, 21] {
            fixture.add_occurrence(identity, "Shared", fixture.primary_file, role, None);
        }
        for file in &mut fixture.document.files {
            file.language = "elm".to_owned();
        }
        fixture.document.entities[0].language = "elm".to_owned();
        fixture.document.provenance[0].language = "elm".to_owned();
        for (index, occurrence) in fixture.document.occurrences.iter_mut().enumerate() {
            let start = 16 + u64::try_from(index).unwrap() * 8;
            occurrence.source = source_ref(
                fixture.document.repository,
                fixture.document.generation,
                fixture.primary_file,
                fixture.content_hash,
                start,
                start + 6 + u64::try_from(index).unwrap(),
            );
            occurrence.evidence.source = Some(occurrence.source.clone());
            occurrence.syntax_kind = syntax_kind.to_owned();
        }
        fixture.validate();
        let engine = ResolutionEngine::new(ResolutionLimits::with_work_limit(8, 4).unwrap());
        assert_eq!(
            engine
                .estimate_work(&fixture.document, &Cancellation::new())
                .unwrap()
                .required,
            4
        );
        let batch = engine
            .resolve(&fixture.document, &Cancellation::new())
            .unwrap();
        assert!(
            matches!(batch.decisions[0].outcome, ResolutionOutcome::Resolved { symbol, .. } if symbol == target)
        );
        assert!(matches!(
            batch.decisions[1].outcome,
            ResolutionOutcome::Unresolved { .. }
        ));
    }
}

#[test]
fn repeated_typescript_contexts_reuse_decisions_without_merging_occurrences() {
    let mut fixture = Fixture::new();
    let first_file = fixture.primary_file;
    let second_file = fixture.add_file(11, "src/other.ts");
    let first = fixture.add_entity(20, "shared", first_file, EntityKind::Variable, None);
    let second = fixture.add_entity(21, "shared", second_file, EntityKind::Variable, None);
    for identity in [30, 31, 32] {
        fixture.add_occurrence(
            identity,
            "shared",
            first_file,
            OccurrenceRole::Reference,
            None,
        );
    }
    fixture.add_occurrence(33, "shared", second_file, OccurrenceRole::Reference, None);
    for (index, occurrence) in fixture.document.occurrences.iter_mut().take(3).enumerate() {
        let start = 16 + u64::try_from(index).unwrap() * 8;
        let source = source_ref(
            fixture.document.repository,
            fixture.document.generation,
            first_file,
            fixture.content_hash,
            start,
            start + 8,
        );
        occurrence.source = source.clone();
        occurrence.evidence.source = Some(source);
    }
    for file in &mut fixture.document.files {
        file.language = "typescript".to_owned();
    }
    fixture.document.provenance[0].language = "typescript".to_owned();
    for entity in &mut fixture.document.entities {
        entity.language = "typescript".to_owned();
    }
    for occurrence in &mut fixture.document.occurrences {
        occurrence.syntax_kind = "typescript.identifier.reference".to_owned();
    }
    fixture.validate();

    let engine = ResolutionEngine::new(ResolutionLimits::with_work_limit(8, 8).unwrap());
    let estimate = engine
        .estimate_work(&fixture.document, &Cancellation::new())
        .unwrap();
    assert_eq!(estimate.required, 8);
    let batch = engine
        .resolve(&fixture.document, &Cancellation::new())
        .unwrap();
    assert_eq!(batch.decisions.len(), 4);
    for decision in &batch.decisions[..3] {
        assert!(matches!(
            decision.outcome,
            ResolutionOutcome::Resolved { symbol, .. } if symbol == first
        ));
        assert_eq!(decision.explanation, batch.decisions[0].explanation);
    }
    assert!(matches!(
        batch.decisions[3].outcome,
        ResolutionOutcome::Resolved { symbol, .. } if symbol == second
    ));
    assert_ne!(batch.decisions[0].occurrence, batch.decisions[1].occurrence);
    for decision in &batch.decisions {
        let mut single = fixture.document.clone();
        single
            .occurrences
            .retain(|occurrence| occurrence.id == decision.occurrence);
        let independent = engine.resolve(&single, &Cancellation::new()).unwrap();
        assert_eq!(&independent.decisions[0], decision);
    }

    let context = ResolverFactContext::new(fixture.content_hash);
    let limited = ResolutionEngine::new(ResolutionLimits::with_work_limit(8, 7).unwrap());
    let (partial, partial_estimate) = limited
        .apply_document_bounded(fixture.document.clone(), context, &Cancellation::new())
        .unwrap();
    assert_eq!(partial_estimate.required, 8);
    assert_eq!(
        partial
            .occurrences
            .iter()
            .filter(|occurrence| matches!(occurrence.target, OccurrenceTarget::Resolved { .. }))
            .count(),
        3
    );
    let mut reordered = fixture.document.clone();
    reordered.occurrences.reverse();
    let (reordered_partial, reordered_estimate) = limited
        .apply_document_bounded(reordered, context, &Cancellation::new())
        .unwrap();
    assert_eq!(reordered_estimate, partial_estimate);
    assert_eq!(reordered_partial, partial);
    let expected = engine
        .apply(fixture.document.clone(), context, &Cancellation::new())
        .unwrap();
    let streamed = engine
        .apply_document(fixture.document.clone(), context, &Cancellation::new())
        .unwrap();
    let (bounded, bounded_estimate) = engine
        .apply_document_bounded(fixture.document, context, &Cancellation::new())
        .unwrap();
    assert_eq!(streamed, expected.document);
    assert_eq!(bounded, expected.document);
    assert_eq!(bounded_estimate.required, 8);
    assert_eq!(bounded.occurrences.len(), 4);
}

#[test]
fn repeated_typescript_properties_and_calls_share_bounded_candidate_work() {
    for (syntax_kind, role) in [
        (
            "typescript.property_identifier.reference",
            OccurrenceRole::Reference,
        ),
        ("typescript.call.call", OccurrenceRole::CallSite),
    ] {
        let mut fixture = Fixture::new();
        fixture.add_entity(
            40,
            "shared",
            fixture.primary_file,
            EntityKind::Function,
            None,
        );
        fixture.add_occurrence(41, "shared", fixture.primary_file, role, None);
        fixture.add_occurrence(42, "shared", fixture.primary_file, role, None);
        for file in &mut fixture.document.files {
            file.language = "typescript".to_owned();
        }
        fixture.document.provenance[0].language = "typescript".to_owned();
        for entity in &mut fixture.document.entities {
            entity.language = "typescript".to_owned();
        }
        for occurrence in &mut fixture.document.occurrences {
            occurrence.syntax_kind = syntax_kind.to_owned();
        }
        fixture.validate();

        let engine = ResolutionEngine::new(ResolutionLimits::with_work_limit(8, 3).unwrap());
        assert_eq!(
            engine
                .estimate_work(&fixture.document, &Cancellation::new())
                .unwrap()
                .required,
            3,
            "{syntax_kind}"
        );
        let batch = engine
            .resolve(&fixture.document, &Cancellation::new())
            .unwrap();
        assert_eq!(batch.decisions.len(), 2);
        assert_eq!(batch.decisions[0].outcome, batch.decisions[1].outcome);
        assert_eq!(
            batch.decisions[0].explanation,
            batch.decisions[1].explanation
        );
        assert_ne!(batch.decisions[0].occurrence, batch.decisions[1].occurrence);
    }
}

#[test]
fn javascript_lexical_references_inspect_only_visible_owners() {
    let mut fixture = Fixture::new();
    let file = fixture.primary_file;
    let outer = fixture.add_entity(10, "outer", file, EntityKind::Function, None);
    let inner = fixture.add_entity(11, "inner", file, EntityKind::Function, Some(outer));
    let local = fixture.add_entity(12, "shared", file, EntityKind::Variable, Some(outer));
    for identity in 20..28 {
        let sibling = fixture.add_entity(identity, "sibling", file, EntityKind::Function, None);
        fixture.add_entity(
            identity + 20,
            "shared",
            file,
            EntityKind::Variable,
            Some(sibling),
        );
    }
    let foreign_file = fixture.add_file(70, "src/other.js");
    fixture.add_entity(71, "shared", foreign_file, EntityKind::Variable, None);
    fixture.add_entity(72, "remote", foreign_file, EntityKind::Variable, None);
    fixture.add_occurrence(80, "shared", file, OccurrenceRole::Reference, Some(inner));
    fixture.add_occurrence(81, "remote", file, OccurrenceRole::Reference, Some(inner));
    for file in &mut fixture.document.files {
        file.language = "javascript".to_owned();
    }
    fixture.document.provenance[0].language = "javascript".to_owned();
    for entity in &mut fixture.document.entities {
        entity.language = "javascript".to_owned();
    }
    for occurrence in &mut fixture.document.occurrences {
        occurrence.syntax_kind = "javascript.identifier.reference".to_owned();
    }
    fixture.validate();

    let engine = ResolutionEngine::default();
    let estimate = engine
        .estimate_work(&fixture.document, &Cancellation::new())
        .expect("valid fixture has a bounded estimate");
    assert_eq!(estimate.required, 7);
    let batch = engine
        .resolve(&fixture.document, &Cancellation::new())
        .expect("visible JavaScript bindings resolve");
    assert_eq!(batch.decisions.len(), 2);
    assert!(matches!(
        batch.decisions[0].outcome,
        ResolutionOutcome::Resolved { symbol, .. } if symbol == local
    ));
    assert_eq!(batch.decisions[0].explanation.candidates.len(), 1);
    assert!(matches!(
        batch.decisions[1].outcome,
        ResolutionOutcome::Unresolved { .. }
    ));
    assert!(batch.decisions[1].explanation.candidates.is_empty());
}

#[test]
fn work_estimate_deduplicates_entity_name_aliases() {
    let mut fixture = Fixture::new();
    fixture.add_entity(
        48,
        "shared",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    fixture.add_occurrence(
        49,
        "shared",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    fixture.validate();

    let estimate = ResolutionEngine::default()
        .estimate_work(&fixture.document, &Cancellation::new())
        .expect("valid fixture has a bounded estimate");

    assert_eq!(estimate.required, 2);
    assert!(estimate.fits());
}

#[test]
fn typescript_application_skips_only_empty_native_bare_sites() {
    let mut fixture = Fixture::new();
    let file = fixture.primary_file;
    let text = "function kept() {}\nmissingCall(); anotherCall(); void missingRef; void otherRef; void kept;\n";
    let hash = content_hash(text.as_bytes());
    fixture.content_hash = hash;
    let (repository, generation) = (fixture.document.repository, fixture.document.generation);
    let source = |start, end| {
        source_ref(
            repository,
            generation,
            file,
            hash,
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
    };
    let whole = source(0, text.len());
    let row = &mut fixture.document.files[0];
    row.path = "src/empty.ts".to_owned();
    row.language = "typescript".to_owned();
    row.byte_length = u64::try_from(text.len()).unwrap();
    row.content_hash = fixture.content_hash;
    row.evidence.source = Some(whole.clone());
    let provenance = &mut fixture.document.provenance[0];
    provenance.language = "typescript".to_owned();
    provenance.input_sources = vec![whole.clone()];
    provenance.evidence_sources = vec![whole];

    let function = fixture.add_entity(121, "kept", file, EntityKind::Function, None);
    let entity = &mut fixture.document.entities[0];
    entity.language = "typescript".to_owned();
    entity.evidence.source = Some(source(0, text.find('\n').unwrap()));
    let mut kept = None;
    for (id, spelling, role, label) in [
        (
            122,
            "missingCall",
            OccurrenceRole::CallSite,
            "typescript.call.call",
        ),
        (
            123,
            "anotherCall",
            OccurrenceRole::CallSite,
            "typescript.call.call",
        ),
        (
            124,
            "missingRef",
            OccurrenceRole::Reference,
            "typescript.identifier.reference",
        ),
        (
            125,
            "otherRef",
            OccurrenceRole::Reference,
            "typescript.identifier.reference",
        ),
        (
            126,
            "kept",
            OccurrenceRole::Reference,
            "typescript.identifier.reference",
        ),
    ] {
        let site = fixture.add_occurrence(id, spelling, file, role, None);
        let occurrence = fixture.document.occurrences.last_mut().unwrap();
        occurrence.syntax_kind = label.to_owned();
        let start = text.rfind(spelling).unwrap();
        occurrence.source = source(start, start + spelling.len());
        occurrence.evidence.source = Some(occurrence.source.clone());
        if spelling == "kept" {
            kept = Some(site);
        }
    }
    let kept = kept.unwrap();
    fixture.validate();
    let cancellation = Cancellation::new();
    let reporter = ResolutionEngine::default();
    assert_eq!(
        reporter
            .estimate_work(&fixture.document, &cancellation)
            .unwrap()
            .required,
        6
    );
    let direct = reporter.resolve(&fixture.document, &cancellation).unwrap();
    assert_eq!(direct.decisions.len(), 5);
    for decision in &direct.decisions {
        if decision.occurrence == kept {
            assert!(
                matches!(decision.outcome, ResolutionOutcome::Resolved { symbol, .. } if symbol == function)
            );
        } else {
            assert!(matches!(
                decision.outcome,
                ResolutionOutcome::Unresolved {
                    reason: UnresolvedReason::NoCandidate,
                    ..
                }
            ));
            assert!(decision.explanation.rejected_candidates.is_empty());
        }
    }

    let engine = ResolutionEngine::new(ResolutionLimits::with_work_limit(8, 2).unwrap());
    let context = ResolverFactContext::new(fixture.content_hash);
    let (bounded, estimate) = engine
        .apply_document_bounded(fixture.document.clone(), context, &cancellation)
        .unwrap();
    assert_eq!(estimate.required, 2);
    assert!(estimate.fits());
    let bound = bounded
        .occurrences
        .iter()
        .find(|site| site.target == OccurrenceTarget::Resolved { symbol: function })
        .unwrap();
    assert!(bounded.relations.iter().any(|relation| {
        relation.subject == RelationEndpoint::Occurrence(bound.id)
            && relation.predicate == RelationPredicate::RefersTo
            && relation.object == RelationEndpoint::Entity(function)
    }));
    for original in fixture
        .document
        .occurrences
        .iter()
        .filter(|site| site.id != kept)
    {
        assert!(bounded.occurrences.contains(original));
    }
    assert_eq!(
        engine
            .apply_document(fixture.document.clone(), context, &cancellation)
            .unwrap(),
        bounded
    );
    assert_eq!(
        reporter
            .apply(fixture.document, context, &cancellation)
            .unwrap()
            .batch,
        direct
    );
}

#[test]
fn bounded_application_prioritizes_low_cost_sites_deterministically() {
    let mut fixture = Fixture::new();
    for identity in [60, 61, 62] {
        fixture.add_entity(
            identity,
            "crowded",
            fixture.primary_file,
            EntityKind::Function,
            None,
        );
    }
    fixture.add_occurrence(
        63,
        "crowded",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    let unique = fixture.add_entity(
        64,
        "unique",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    fixture.add_occurrence(
        65,
        "unique",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    fixture.validate();
    let engine = ResolutionEngine::new(
        ResolutionLimits::with_work_limit(3, 2).expect("fixture work limit is valid"),
    );
    assert!(matches!(
        engine.apply_document(
            fixture.document.clone(),
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        ),
        Err(ResolutionError::WorkLimit { maximum: 2 })
    ));

    let (expected, estimate) = engine
        .apply_document_bounded(
            fixture.document.clone(),
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .expect("bounded application retains affordable semantic facts");
    let mut reordered = fixture.document;
    reordered.occurrences.reverse();
    let (actual, reordered_estimate) = engine
        .apply_document_bounded(
            reordered,
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .expect("producer order does not change bounded application");

    assert_eq!(estimate.required, 6);
    assert_eq!(estimate.limit, 2);
    assert_eq!(reordered_estimate, estimate);
    assert_eq!(actual, expected);
    assert!(expected.occurrences.iter().any(|occurrence| {
        occurrence.syntactic_text_hash == content_hash(b"crowded")
            && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    }));
    assert!(expected.occurrences.iter().any(|occurrence| {
        occurrence.syntactic_text_hash == content_hash(b"unique")
            && occurrence.target == OccurrenceTarget::Resolved { symbol: unique }
    }));
    assert!(expected.relations.iter().any(|relation| {
        relation.predicate == RelationPredicate::RefersTo
            && relation.object == RelationEndpoint::Entity(unique)
    }));
}

#[test]
fn decisions_are_independent_of_producer_order() {
    let mut fixture = Fixture::new();
    let second_file = fixture.add_file(51, "src/second.rs");
    fixture.add_entity(50, "shared", fixture.primary_file, EntityKind::Module, None);
    fixture.add_entity(51, "shared", second_file, EntityKind::Module, None);
    fixture.add_occurrence(
        52,
        "shared",
        fixture.primary_file,
        OccurrenceRole::ImportUse,
        None,
    );
    fixture.validate();
    let expected = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .expect("ordered fixture resolves");

    fixture.document.files.reverse();
    fixture.document.entities.reverse();
    fixture.document.occurrences.reverse();
    fixture.validate();
    let shuffled = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .expect("shuffled fixture resolves");

    assert_eq!(shuffled, expected);
}

#[test]
fn reports_bounded_explanations_and_incompatible_rejections() {
    let mut fixture = Fixture::new();
    fixture.add_entity(
        60,
        "dependency",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    fixture.add_occurrence(
        61,
        "dependency",
        fixture.primary_file,
        OccurrenceRole::ImportUse,
        None,
    );
    fixture.validate();

    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .expect("valid fixture resolves");
    let decision = &batch.decisions[0];

    assert_eq!(
        decision.outcome,
        ResolutionOutcome::Unresolved {
            reason: UnresolvedReason::UnsupportedTargetKind,
            confidence: Confidence::new(0).expect("zero confidence is valid"),
        }
    );
    assert_eq!(decision.explanation.provider_name, RESOLVER_PROVIDER_NAME);
    assert_eq!(
        decision.explanation.provider_version,
        RESOLVER_PROVIDER_VERSION
    );
    assert_eq!(decision.explanation.rejected_total, 1);
    assert_eq!(decision.explanation.rejected_candidates.len(), 1);
    assert!(
        decision
            .explanation
            .completeness_assumptions
            .contains(&CompletenessAssumption::NoRepositoryExecution)
    );
}

#[test]
fn validates_input_and_observes_cancellation() {
    let mut fixture = Fixture::new();
    fixture.add_occurrence(
        70,
        "missing",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    fixture.validate();
    let cancellation = Cancellation::new();
    assert!(cancellation.cancel(CancellationReason::ClientRequest));

    assert!(matches!(
        ResolutionEngine::default().resolve(&fixture.document, &cancellation),
        Err(ResolutionError::Cancelled(cancelled))
            if cancelled.reason() == CancellationReason::ClientRequest
    ));

    fixture.document.files.clear();
    assert!(matches!(
        ResolutionEngine::default().resolve(&fixture.document, &Cancellation::new()),
        Err(ResolutionError::InvalidDocument(_))
    ));
}

#[test]
fn language_mismatch_does_not_masquerade_as_a_kind_failure() {
    let mut fixture = Fixture::new();
    let python_file = fixture.add_file(80, "src/provider.py");
    let python_symbol = fixture.add_entity(80, "provider", python_file, EntityKind::Module, None);
    fixture
        .document
        .files
        .iter_mut()
        .find(|file| file.id == python_file)
        .expect("fixture file exists")
        .language = "python".to_owned();
    fixture
        .document
        .entities
        .iter_mut()
        .find(|entity| entity.id == python_symbol)
        .expect("fixture entity exists")
        .language = "python".to_owned();
    fixture.add_occurrence(
        81,
        "provider",
        fixture.primary_file,
        OccurrenceRole::ImportUse,
        None,
    );
    fixture.validate();

    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .expect("valid fixture resolves");

    assert_eq!(
        batch.decisions[0].outcome,
        ResolutionOutcome::Unresolved {
            reason: UnresolvedReason::MissingDependency,
            confidence: Confidence::new(0).expect("zero confidence is valid"),
        }
    );
    assert_eq!(batch.decisions[0].explanation.rejected_total, 1);
}

#[test]
fn tier_d_evidence_never_becomes_an_exact_semantic_binding() {
    let mut fixture = Fixture::new();
    let symbol = fixture.add_entity(
        90,
        "syntax_only",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    fixture.add_occurrence(
        91,
        "syntax_only",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    fixture.document.provenance[0].tier = AnalysisTier::TierD;
    fixture.document.entities[0].tier = AnalysisTier::TierD;
    fixture.validate();

    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .expect("valid syntax-only fixture resolves conservatively");

    assert_eq!(
        batch.decisions[0].outcome,
        ResolutionOutcome::Candidates {
            symbols: vec![symbol],
            total_count: 1,
            completeness: CoverageStatus::Complete,
            confidence: Confidence::new(399).expect("tier-D ceiling is valid"),
        }
    );
}

#[test]
fn applies_exact_bindings_with_derived_provenance_and_identity() {
    let mut fixture = Fixture::new();
    let target = fixture.add_entity(
        100,
        "target",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    let original_occurrence = fixture.add_occurrence(
        101,
        "target",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    let relation_source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        16,
        24,
    );
    fixture.document.relations.push(RelationRecord {
        id: FactId::from_bytes([102; 20]),
        repository: fixture.document.repository,
        generation: fixture.document.generation,
        subject: RelationEndpoint::Entity(target),
        predicate: RelationPredicate::DefinesAt,
        object: RelationEndpoint::Occurrence(original_occurrence),
        confidence: Confidence::new(1_000).expect("fixture confidence is valid"),
        evidence_kind: EvidenceKind::Syntax,
        provenance: fixture.provenance,
        evidence: FactEvidence {
            source: Some(relation_source),
            derivation: vec![FactRef::Entity(target), FactRef::Fact(original_occurrence)],
        },
    });
    fixture.validate();

    let streaming_input = fixture.document.clone();
    let applied = ResolutionEngine::default()
        .apply(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .expect("valid exact binding applies");
    let streamed = ResolutionEngine::default()
        .apply_document(
            streaming_input,
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .expect("streamed exact binding applies");
    assert_eq!(
        streamed, applied.document,
        "streamed application preserves canonical resolved IR"
    );
    validate_ir_document(
        &applied.document,
        &IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .expect("resolved IR remains valid");
    let occurrence = &applied.document.occurrences[0];

    assert_ne!(occurrence.id, original_occurrence);
    assert_eq!(
        occurrence.target,
        OccurrenceTarget::Resolved { symbol: target }
    );
    let provenance = applied
        .document
        .provenance
        .iter()
        .find(|provenance| provenance.id == occurrence.provenance)
        .expect("resolved occurrence provenance exists");
    assert_eq!(provenance.producer_kind, ProducerKind::Rule);
    assert_eq!(provenance.rule.as_deref(), Some("scope-v1.lexical_scope"));
    assert!(applied.document.relations.iter().any(|relation| {
        relation.subject == RelationEndpoint::Occurrence(occurrence.id)
            && relation.predicate == RelationPredicate::RefersTo
            && relation.object == RelationEndpoint::Entity(target)
    }));
    assert!(applied.document.relations.iter().any(|relation| {
        relation.subject == RelationEndpoint::Entity(target)
            && relation.predicate == RelationPredicate::DefinesAt
            && relation.object == RelationEndpoint::Occurrence(occurrence.id)
            && relation.id != FactId::from_bytes([102; 20])
            && relation
                .evidence
                .derivation
                .contains(&FactRef::Fact(occurrence.id))
    }));
}

#[test]
fn ecmascript_bare_calls_exclude_methods_and_preserve_function_and_member_candidates() {
    for (language, path) in [
        ("typescript", "src/calls.ts"),
        ("javascript", "src/calls.js"),
    ] {
        let mut fixture = Fixture::new();
        let file = fixture.primary_file;
        let owner = fixture.add_entity(110, "receiver", file, EntityKind::Class, None);
        let method = fixture.add_entity(111, "test", file, EntityKind::Method, Some(owner));
        let function = fixture.add_entity(112, "test", file, EntityKind::Function, None);
        let bare = fixture.add_occurrence(113, "test", file, OccurrenceRole::CallSite, None);
        let member = fixture.add_occurrence(114, "test", file, OccurrenceRole::CallSite, None);
        let bare_label = format!("{language}.call.call");
        let member_label = format!("{language}.member_call.call");
        fixture.document.files[0].path = path.to_owned();
        fixture.document.files[0].language = language.to_owned();
        fixture.document.provenance[0].language = language.to_owned();
        for entity in &mut fixture.document.entities {
            entity.language = language.to_owned();
        }
        fixture.document.occurrences[0].syntax_kind = bare_label.clone();
        let member_site = &mut fixture.document.occurrences[1];
        member_site.syntax_kind = member_label;
        member_site.target = OccurrenceTarget::Candidates {
            symbols: vec![method],
            total_count: 1,
            completeness: CoverageStatus::Complete,
        };
        member_site.confidence = Confidence::new(500).unwrap();
        let producer_member = member_site.clone();
        let producer_edge = RelationRecord {
            id: FactId::from_bytes([115; 20]),
            repository: fixture.document.repository,
            generation: fixture.document.generation,
            subject: RelationEndpoint::Occurrence(member),
            predicate: RelationPredicate::DispatchCandidate,
            object: RelationEndpoint::Entity(method),
            confidence: producer_member.confidence,
            evidence_kind: EvidenceKind::Derived,
            provenance: fixture.provenance,
            evidence: producer_member.evidence.clone(),
        };
        fixture.document.relations.push(producer_edge.clone());
        fixture.validate();

        let engine = ResolutionEngine::default();
        let cancellation = Cancellation::new();
        let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
        let decision = |id| {
            batch
                .decisions
                .iter()
                .find(|decision| decision.occurrence == id)
                .unwrap()
        };
        let bare_decision = decision(bare);
        assert_eq!(
            bare_decision
                .explanation
                .candidates
                .iter()
                .map(|candidate| candidate.symbol)
                .collect::<Vec<_>>(),
            [function],
            "{language} bare call candidate"
        );
        assert_eq!(bare_decision.explanation.rejected_total, 1);
        let rejected = &bare_decision.explanation.rejected_candidates[0];
        assert_eq!(rejected.symbol, method);
        assert_eq!(rejected.reason, RejectionReason::MissingLexicalEvidence);
        assert_eq!(batch.decisions.len(), 1);

        fixture
            .document
            .entities
            .retain(|entity| entity.id != function);
        let context = ResolverFactContext::new(fixture.content_hash);
        let applied = engine
            .apply_document(fixture.document.clone(), context, &cancellation)
            .unwrap();
        let bare_site = applied
            .occurrences
            .iter()
            .find(|site| site.syntax_kind == bare_label)
            .unwrap();
        assert!(applied.occurrences.contains(&producer_member));
        assert!(applied.relations.contains(&producer_edge));
        assert!(matches!(
            bare_site.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        assert!(applied.relations.iter().all(|relation| {
            relation.subject != RelationEndpoint::Occurrence(bare_site.id)
                || !matches!(
                    relation.predicate,
                    RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                )
        }));

        fixture.document.relations.clear();
        fixture.document.occurrences.retain(|site| site.id == bare);
        fixture.document.occurrences[0].target = OccurrenceTarget::Resolved { symbol: method };
        let proven = fixture.document.occurrences[0].clone();
        let applied = engine
            .apply_document(fixture.document, context, &cancellation)
            .unwrap();
        assert_eq!(applied.occurrences, [proven]);
    }
}

#[test]
fn typescript_bare_reference_excludes_method_and_preserves_property() {
    check_ecmascript_bare_reference("typescript", "src/references.ts");
}

#[test]
fn javascript_bare_reference_excludes_method_and_preserves_property() {
    check_ecmascript_bare_reference("javascript", "src/references.js");
}

fn check_ecmascript_bare_reference(language: &str, path: &str) {
    let mut fixture = Fixture::new();
    let file = fixture.primary_file;
    let owner = fixture.add_entity(120, "receiver", file, EntityKind::Class, None);
    let method = fixture.add_entity(121, "test", file, EntityKind::Method, Some(owner));
    let function = fixture.add_entity(122, "test", file, EntityKind::Function, None);
    let bare = fixture.add_occurrence(123, "test", file, OccurrenceRole::Reference, Some(owner));
    let property =
        fixture.add_occurrence(124, "test", file, OccurrenceRole::Reference, Some(owner));
    let bare_label = format!("{language}.identifier.reference");
    fixture.document.files[0].path = path.to_owned();
    fixture.document.files[0].language = language.to_owned();
    fixture.document.provenance[0].language = language.to_owned();
    for entity in &mut fixture.document.entities {
        entity.language = language.to_owned();
    }
    fixture.document.occurrences[0].syntax_kind = bare_label.clone();
    fixture.document.occurrences[1].syntax_kind =
        format!("{language}.property_identifier.reference");
    fixture.validate();

    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
    let decision = |id| {
        batch
            .decisions
            .iter()
            .find(|decision| decision.occurrence == id)
            .unwrap()
    };
    let bare_decision = decision(bare);
    assert_eq!(
        bare_decision
            .explanation
            .candidates
            .iter()
            .map(|candidate| candidate.symbol)
            .collect::<Vec<_>>(),
        [function],
        "{language} bare reference candidate"
    );
    assert_eq!(bare_decision.explanation.rejected_total, 1);
    let rejected = &bare_decision.explanation.rejected_candidates[0];
    assert_eq!(rejected.symbol, method);
    assert_eq!(rejected.reason, RejectionReason::MissingLexicalEvidence);
    assert!(
        decision(property)
            .explanation
            .candidates
            .iter()
            .any(|candidate| candidate.symbol == method)
    );

    fixture
        .document
        .entities
        .retain(|entity| entity.id != function);
    let context = ResolverFactContext::new(fixture.content_hash);
    let applied = engine
        .apply_document(fixture.document.clone(), context, &cancellation)
        .unwrap();
    let bare_site = applied
        .occurrences
        .iter()
        .find(|site| site.syntax_kind == bare_label)
        .unwrap();
    assert!(matches!(
        bare_site.target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(applied.relations.iter().all(|relation| {
        relation.subject != RelationEndpoint::Occurrence(bare_site.id)
            || relation.predicate != RelationPredicate::RefersTo
    }));

    fixture.document.occurrences.retain(|site| site.id == bare);
    fixture.document.occurrences[0].target = OccurrenceTarget::Resolved { symbol: method };
    let proven = fixture.document.occurrences[0].clone();
    let applied = engine
        .apply_document(fixture.document, context, &cancellation)
        .unwrap();
    assert_eq!(applied.occurrences, [proven]);
}

#[test]
fn applies_ambiguous_calls_only_as_dispatch_candidates() {
    let mut fixture = Fixture::new();
    let first = fixture.add_entity(
        110,
        "dispatch",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    let second = fixture.add_entity(
        111,
        "dispatch",
        fixture.primary_file,
        EntityKind::Method,
        None,
    );
    fixture.add_occurrence(
        112,
        "dispatch",
        fixture.primary_file,
        OccurrenceRole::CallSite,
        None,
    );
    fixture.validate();

    let applied = ResolutionEngine::default()
        .apply(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .expect("valid ambiguous call applies");
    let occurrence = &applied.document.occurrences[0];
    let OccurrenceTarget::Candidates {
        symbols,
        total_count,
        completeness,
    } = &occurrence.target
    else {
        panic!("ambiguous call must remain a candidate target");
    };
    let mut expected = vec![first, second];
    expected.sort_unstable();
    assert_eq!(symbols, &expected);
    assert_eq!(*total_count, 2);
    assert_eq!(*completeness, CoverageStatus::Complete);
    assert!(
        !applied
            .document
            .relations
            .iter()
            .any(|relation| relation.predicate == RelationPredicate::Calls)
    );
    let mut dispatch_targets = applied
        .document
        .relations
        .iter()
        .filter_map(|relation| {
            (relation.predicate == RelationPredicate::DispatchCandidate).then_some(relation.object)
        })
        .collect::<Vec<_>>();
    dispatch_targets.sort_unstable();
    let mut expected_targets = expected
        .into_iter()
        .map(RelationEndpoint::Entity)
        .collect::<Vec<_>>();
    expected_targets.sort_unstable();
    assert_eq!(dispatch_targets, expected_targets);
}

#[test]
fn resolves_aliases_and_type_parameters_as_type_candidates() {
    let mut fixture = Fixture::new();
    let alias = fixture.add_entity(
        120,
        "Alias",
        fixture.primary_file,
        EntityKind::TypeAlias,
        None,
    );
    let parameter = fixture.add_entity(
        121,
        "T",
        fixture.primary_file,
        EntityKind::TypeParameter,
        None,
    );
    fixture.add_occurrence(
        122,
        "Alias",
        fixture.primary_file,
        OccurrenceRole::TypeUse,
        None,
    );
    fixture.add_occurrence(
        123,
        "T",
        fixture.primary_file,
        OccurrenceRole::TypeUse,
        None,
    );
    fixture.validate();

    let applied = ResolutionEngine::default()
        .apply(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .expect("type candidates apply");
    let resolved_targets = applied
        .document
        .occurrences
        .iter()
        .filter_map(|occurrence| {
            if let OccurrenceTarget::Resolved { symbol } = occurrence.target {
                Some(symbol)
            } else {
                None
            }
        })
        .collect::<Vec<_>>();

    assert!(resolved_targets.contains(&alias));
    assert!(resolved_targets.contains(&parameter));
    assert_eq!(
        applied
            .document
            .relations
            .iter()
            .filter(|relation| relation.predicate == RelationPredicate::UsesType)
            .count(),
        2
    );
}

#[test]
fn anchors_hierarchy_relations_on_the_enclosing_type() {
    let mut fixture = Fixture::new();
    let child = fixture.add_entity(130, "Child", fixture.primary_file, EntityKind::Class, None);
    let base = fixture.add_entity(131, "Base", fixture.primary_file, EntityKind::Class, None);
    let interface = fixture.add_entity(
        132,
        "Contract",
        fixture.primary_file,
        EntityKind::Interface,
        None,
    );
    fixture.add_occurrence(
        133,
        "Base",
        fixture.primary_file,
        OccurrenceRole::InheritanceUse,
        Some(child),
    );
    fixture.add_occurrence(
        134,
        "Contract",
        fixture.primary_file,
        OccurrenceRole::ImplementationUse,
        Some(child),
    );
    fixture.validate();

    let applied = ResolutionEngine::default()
        .apply(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .expect("hierarchy candidates apply");

    assert!(applied.document.relations.iter().any(|relation| {
        relation.subject == RelationEndpoint::Entity(child)
            && relation.predicate == RelationPredicate::Extends
            && relation.object == RelationEndpoint::Entity(base)
    }));
    assert!(applied.document.relations.iter().any(|relation| {
        relation.subject == RelationEndpoint::Entity(child)
            && relation.predicate == RelationPredicate::Implements
            && relation.object == RelationEndpoint::Entity(interface)
    }));
}

#[test]
fn resolves_import_aliases_and_qualified_names() {
    let mut fixture = Fixture::new();
    let module = fixture.add_entity(
        140,
        "canonical_module",
        fixture.primary_file,
        EntityKind::Module,
        None,
    );
    let entity = fixture
        .document
        .entities
        .iter_mut()
        .find(|entity| entity.id == module)
        .expect("fixture module exists");
    entity.display_name = "module_alias".to_owned();
    entity.qualified_name = "workspace::canonical_module".to_owned();
    fixture.add_occurrence(
        141,
        "module_alias",
        fixture.primary_file,
        OccurrenceRole::ImportUse,
        None,
    );
    fixture.add_occurrence(
        142,
        "workspace::canonical_module",
        fixture.primary_file,
        OccurrenceRole::ImportUse,
        None,
    );
    fixture.validate();

    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .expect("alias fixture resolves");

    assert_eq!(batch.decisions.len(), 2);
    assert!(batch.decisions.iter().all(|decision| {
        matches!(
            decision.outcome,
            ResolutionOutcome::Resolved { symbol, .. } if symbol == module
        )
    }));
}

#[test]
fn scores_direct_ambiguous_and_unresolved_call_outcomes() {
    let mut fixture = Fixture::new();
    let exact_target = fixture.add_entity(
        150,
        "direct",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    let first_candidate = fixture.add_entity(
        151,
        "dynamic",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    fixture.add_entity(
        152,
        "dynamic",
        fixture.primary_file,
        EntityKind::Method,
        None,
    );
    let direct_call = fixture.add_occurrence(
        153,
        "direct",
        fixture.primary_file,
        OccurrenceRole::CallSite,
        None,
    );
    let ambiguous_call = fixture.add_occurrence(
        154,
        "dynamic",
        fixture.primary_file,
        OccurrenceRole::CallSite,
        None,
    );
    let unresolved_call = fixture.add_occurrence(
        155,
        "reflective",
        fixture.primary_file,
        OccurrenceRole::CallSite,
        None,
    );
    fixture.validate();
    let engine = ResolutionEngine::default();
    let batch = engine
        .resolve(&fixture.document, &Cancellation::new())
        .expect("call fixture resolves");
    let report = evaluate_resolution_quality(
        &batch,
        &[
            ResolutionExpectation {
                occurrence: direct_call,
                expected: ExpectedResolution::Exact(exact_target),
            },
            ResolutionExpectation {
                occurrence: ambiguous_call,
                expected: ExpectedResolution::CandidateContains(first_candidate),
            },
            ResolutionExpectation {
                occurrence: unresolved_call,
                expected: ExpectedResolution::Unresolved,
            },
        ],
    )
    .expect("quality corpus is valid");

    assert_eq!(report.exact_precision.basis_points(), Some(10_000));
    assert_eq!(report.exact_recall.basis_points(), Some(10_000));
    assert_eq!(report.candidate_recall.basis_points(), Some(10_000));
    assert_eq!(report.ambiguous_hidden_exact, 0);
    assert_eq!(report.unresolved_correct, 1);

    let applied = engine
        .apply(
            fixture.document,
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .expect("call fixture applies");
    assert_eq!(
        applied
            .document
            .relations
            .iter()
            .filter(|relation| relation.predicate == RelationPredicate::Calls)
            .count(),
        1
    );
}

#[test]
fn dynamic_calls_require_calibrated_exact_promotion() {
    let mut fixture = Fixture::new();
    let target = fixture.add_entity(
        160,
        "dynamic_target",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    fixture.add_occurrence(
        161,
        "dynamic_target",
        fixture.primary_file,
        OccurrenceRole::CallSite,
        None,
    );
    fixture.document.files[0].language = "python".to_owned();
    fixture.document.entities[0].language = "python".to_owned();
    fixture.document.provenance[0].language = "python".to_owned();
    fixture.validate();

    let conservative = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .expect("dynamic fixture resolves conservatively");
    assert_eq!(
        conservative.decisions[0].outcome,
        ResolutionOutcome::Candidates {
            symbols: vec![target],
            total_count: 1,
            completeness: CoverageStatus::Complete,
            confidence: Confidence::new(899).expect("dynamic ceiling is valid"),
        }
    );
    assert!(
        conservative.decisions[0].explanation.candidates[0]
            .penalties
            .contains(&ResolutionPenalty::DynamicCallUncalibrated)
    );

    assert!(DynamicCallCalibration::new("python", 8_999, 100, 0).is_err());
    let calibration = DynamicCallCalibration::new("python", 9_000, 100, 0)
        .expect("quality floor admits exact promotion");
    let policy = ResolutionPolicy::default().with_dynamic_call_calibration(calibration);
    let calibrated = ResolutionEngine::with_policy(ResolutionLimits::default(), policy)
        .resolve(&fixture.document, &Cancellation::new())
        .expect("calibrated dynamic fixture resolves");
    assert_eq!(
        calibrated.decisions[0].outcome,
        ResolutionOutcome::Resolved {
            symbol: target,
            confidence: Confidence::new(900).expect("fixture confidence is valid"),
        }
    );
}

#[test]
fn tcl_command_spelling_never_proves_uncalibrated_binding() {
    let mut fixture = Fixture::new();
    let target = fixture.add_entity(
        162,
        "literal_command",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    fixture.add_occurrence(
        163,
        "literal_command",
        fixture.primary_file,
        OccurrenceRole::CallSite,
        None,
    );
    fixture.document.files[0].language = "tcl".to_owned();
    fixture.document.entities[0].language = "tcl".to_owned();
    fixture.document.provenance[0].language = "tcl".to_owned();
    fixture.validate();

    let resolved = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .expect("literal Tcl command has bounded candidates");
    assert_eq!(
        resolved.decisions[0].outcome,
        ResolutionOutcome::Candidates {
            symbols: vec![target],
            total_count: 1,
            completeness: CoverageStatus::Complete,
            confidence: Confidence::new(899).expect("dynamic ceiling is valid"),
        }
    );
    assert!(
        resolved.decisions[0].explanation.candidates[0]
            .penalties
            .contains(&ResolutionPenalty::DynamicCallUncalibrated)
    );
}

#[test]
fn typed_foreign_links_retain_protocol_evidence_and_confidence() {
    let mut fixture = Fixture::new();
    let caller = fixture.add_entity(
        170,
        "caller",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    let target = fixture.add_entity(
        171,
        "native_target",
        fixture.primary_file,
        EntityKind::ExternalSymbol,
        None,
    );
    fixture.validate();
    let source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        32,
        40,
    );
    let protocol_key = content_hash(b"ffi:c:rootlight_target:v1");
    let link = ForeignLinkInput::new(
        RelationEndpoint::Entity(caller),
        target,
        RelationPredicate::CallsForeign,
        ForeignLinkNamespace::ForeignFunction,
        protocol_key,
        Confidence::new(950).expect("fixture confidence is valid"),
        source,
        fixture.provenance,
    )
    .expect("typed FFI link is valid");

    let applied = ForeignLinkEngine::default()
        .apply(
            fixture.document,
            &[link],
            ResolverFactContext::new(content_hash(b"foreign-link-binary")),
            &Cancellation::new(),
        )
        .expect("typed foreign link applies");
    assert_eq!(
        applied.batch.decisions[0].outcome,
        ForeignLinkOutcome::Exact {
            target,
            confidence: Confidence::new(950).expect("fixture confidence is valid"),
        }
    );
    let relation = applied
        .document
        .relations
        .iter()
        .find(|relation| relation.predicate == RelationPredicate::CallsForeign)
        .expect("exact FFI relation is persisted");
    assert_eq!(relation.confidence.get(), 950);
    assert_eq!(relation.object, RelationEndpoint::Entity(target));
    let provenance = applied
        .document
        .provenance
        .iter()
        .find(|record| record.id == relation.provenance)
        .expect("derived relation provenance exists");
    assert_eq!(
        provenance.rule.as_deref(),
        Some("foreign-v1.foreign_function.calls_foreign")
    );
    assert_eq!(
        provenance.evidence_sources,
        vec![
            relation
                .evidence
                .source
                .clone()
                .expect("relation retains source evidence")
        ]
    );
}

#[test]
fn foreign_links_reject_preseeded_derived_fact_ids() {
    let mut fixture = Fixture::new();
    let caller = fixture.add_entity(
        172,
        "caller",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    let target = fixture.add_entity(
        173,
        "native_target",
        fixture.primary_file,
        EntityKind::ExternalSymbol,
        None,
    );
    fixture.validate();
    let source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        32,
        40,
    );
    let link = ForeignLinkInput::new(
        RelationEndpoint::Entity(caller),
        target,
        RelationPredicate::CallsForeign,
        ForeignLinkNamespace::ForeignFunction,
        content_hash(b"ffi:c:rootlight_target:v1"),
        Confidence::new(950).expect("fixture confidence is valid"),
        source,
        fixture.provenance,
    )
    .expect("typed FFI link is valid");
    let context = ResolverFactContext::new(content_hash(b"foreign-link-binary"));
    let expected = ForeignLinkEngine::default()
        .apply(
            fixture.document.clone(),
            std::slice::from_ref(&link),
            context,
            &Cancellation::new(),
        )
        .expect("clean foreign link applies");
    let expected_relation = expected
        .document
        .relations
        .iter()
        .find(|relation| relation.predicate == RelationPredicate::CallsForeign)
        .expect("derived relation exists")
        .clone();
    let expected_provenance = expected
        .document
        .provenance
        .iter()
        .find(|record| record.id == expected_relation.provenance)
        .expect("derived provenance exists")
        .clone();
    let reapplied = ForeignLinkEngine::default()
        .apply(
            expected.document.clone(),
            std::slice::from_ref(&link),
            context,
            &Cancellation::new(),
        )
        .expect("canonical foreign links are idempotent");
    assert_eq!(reapplied.document, expected.document);

    let mut provenance_poisoned = fixture.document.clone();
    let mut forged_provenance = expected_provenance;
    forged_provenance.rule = Some("attacker-controlled-rule".to_owned());
    provenance_poisoned.provenance.push(forged_provenance);
    validate_ir_document(
        &provenance_poisoned,
        &IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .expect("single forged provenance ID remains schema-valid");
    assert!(matches!(
        ForeignLinkEngine::default().apply(
            provenance_poisoned,
            std::slice::from_ref(&link),
            context,
            &Cancellation::new(),
        ),
        Err(ForeignLinkError::InvalidDocument(_))
    ));

    let mut relation_poisoned = fixture.document;
    let mut forged_relation = expected_relation;
    forged_relation.provenance = fixture.provenance;
    relation_poisoned.relations.push(forged_relation);
    validate_ir_document(
        &relation_poisoned,
        &IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .expect("single forged relation ID remains schema-valid");
    assert!(matches!(
        ForeignLinkEngine::default().apply(
            relation_poisoned,
            &[link],
            context,
            &Cancellation::new(),
        ),
        Err(ForeignLinkError::InvalidDocument(_))
    ));
}

#[test]
fn foreign_link_ambiguity_never_becomes_an_exact_service_relation() {
    let mut fixture = Fixture::new();
    let client = fixture.add_entity(
        180,
        "client",
        fixture.primary_file,
        EntityKind::Function,
        None,
    );
    let first = fixture.add_entity(
        181,
        "first_route",
        fixture.primary_file,
        EntityKind::Route,
        None,
    );
    let second = fixture.add_entity(
        182,
        "second_route",
        fixture.primary_file,
        EntityKind::Route,
        None,
    );
    fixture.validate();
    let source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        40,
        48,
    );
    let key = content_hash(b"http:GET:service:/users/{id}");
    let inputs = [
        ForeignLinkInput::new(
            RelationEndpoint::Entity(client),
            second,
            RelationPredicate::CallsRoute,
            ForeignLinkNamespace::Http,
            key,
            Confidence::new(920).expect("fixture confidence is valid"),
            source.clone(),
            fixture.provenance,
        )
        .expect("second route candidate is valid"),
        ForeignLinkInput::new(
            RelationEndpoint::Entity(client),
            first,
            RelationPredicate::CallsRoute,
            ForeignLinkNamespace::Http,
            key,
            Confidence::new(940).expect("fixture confidence is valid"),
            source,
            fixture.provenance,
        )
        .expect("first route candidate is valid"),
    ];

    let limited_document = fixture.document.clone();
    let applied = ForeignLinkEngine::default()
        .apply(
            fixture.document,
            &inputs,
            ResolverFactContext::new(content_hash(b"foreign-link-binary")),
            &Cancellation::new(),
        )
        .expect("ambiguous HTTP links remain candidates");
    assert_eq!(
        applied.batch.decisions[0].outcome,
        ForeignLinkOutcome::Candidates {
            targets: vec![first, second],
            total_count: 2,
            completeness: CoverageStatus::Complete,
            confidence: Confidence::new(940).expect("fixture confidence is valid"),
        }
    );
    assert!(
        applied
            .document
            .relations
            .iter()
            .all(|relation| relation.predicate != RelationPredicate::CallsRoute)
    );
    assert!(
        ForeignLinkInput::new(
            RelationEndpoint::Entity(client),
            first,
            RelationPredicate::ReadsTable,
            ForeignLinkNamespace::Http,
            key,
            Confidence::new(940).expect("fixture confidence is valid"),
            applied.document.files[0]
                .evidence
                .source
                .clone()
                .expect("fixture file source exists"),
            fixture.provenance,
        )
        .is_err()
    );

    assert!(ForeignLinkLimits::new(0, 2).is_err());
    let limited = ForeignLinkEngine::new(
        ForeignLinkLimits::new(1, 2).expect("fixture foreign-link limits are valid"),
    )
    .apply(
        limited_document,
        &inputs,
        ResolverFactContext::new(content_hash(b"foreign-link-binary")),
        &Cancellation::new(),
    )
    .expect("bounded candidates apply");
    assert_eq!(
        limited.batch.decisions[0].outcome,
        ForeignLinkOutcome::Candidates {
            targets: vec![first],
            total_count: 2,
            completeness: CoverageStatus::Bounded,
            confidence: Confidence::new(940).expect("fixture confidence is valid"),
        }
    );
}

struct Fixture {
    document: NormalizedIrDocument,
    primary_file: FileId,
    provenance: FactId,
    content_hash: ContentHash,
}

fn bounded_repeated_fixture() -> Fixture {
    let mut fixture = ordinary_repeated_fixture("python");
    fixture.document.occurrences.clear();
    for (index, entity) in fixture.document.entities.iter_mut().enumerate() {
        entity.qualified_name = format!("fixture::{index}::shared");
    }
    for group in 0..3u8 {
        let scope = fixture.add_entity(
            50 + group,
            &format!("scope{group}"),
            fixture.primary_file,
            EntityKind::Function,
            None,
        );
        for site in 0..6u8 {
            fixture.add_occurrence(
                80 + group * 6 + site,
                "shared",
                fixture.primary_file,
                OccurrenceRole::Reference,
                Some(scope),
            );
            let occurrence = fixture.document.occurrences.last_mut().unwrap();
            let start = 16 + u64::from(group) * 16 + u64::from(site);
            occurrence.source = source_ref(
                fixture.document.repository,
                fixture.document.generation,
                fixture.primary_file,
                fixture.content_hash,
                start,
                start + 1,
            );
            occurrence.evidence.source = Some(occurrence.source.clone());
            occurrence.syntax_kind = "python.identifier.reference".to_owned();
        }
    }
    for entity in &mut fixture.document.entities[5..] {
        entity.language = "python".to_owned();
    }
    fixture.validate();
    fixture
}

fn ordinary_repeated_fixture(language: &str) -> Fixture {
    let mut fixture = Fixture::new();
    for identity in 10..15 {
        fixture.add_entity(
            identity,
            "shared",
            fixture.primary_file,
            if identity == 14 {
                EntityKind::Function
            } else {
                EntityKind::Module
            },
            None,
        );
    }
    for identity in 20..23 {
        fixture.add_occurrence(
            identity,
            "shared",
            fixture.primary_file,
            OccurrenceRole::ImportUse,
            None,
        );
    }
    fixture.document.files[0].language = language.to_owned();
    fixture.document.provenance[0].language = language.to_owned();
    for (index, entity) in fixture.document.entities.iter_mut().enumerate() {
        entity.language = if matches!(index, 2 | 3) {
            "fixture-foreign"
        } else {
            language
        }
        .to_owned();
    }
    for (index, occurrence) in fixture.document.occurrences.iter_mut().enumerate() {
        let start = 16 + u64::try_from(index).unwrap() * 8;
        occurrence.source = source_ref(
            fixture.document.repository,
            fixture.document.generation,
            fixture.primary_file,
            fixture.content_hash,
            start,
            start + 8,
        );
        occurrence.evidence.source = Some(occurrence.source.clone());
        occurrence.syntax_kind = format!("{language}.import");
    }
    fixture
}

impl Fixture {
    fn new() -> Self {
        let repository = RepositoryId::from_bytes([1; 16]);
        let generation = GenerationId::from_bytes([2; 20]);
        let provenance = FactId::from_bytes([3; 20]);
        let primary_file = FileId::from_bytes([1; 20]);
        let content_hash = content_hash(&[0; 64]);
        let source = source_ref(
            repository,
            generation,
            primary_file,
            content_hash,
            0,
            SOURCE_BYTES,
        );
        let mut document = NormalizedIrDocument::empty(repository, generation);
        document.provenance.push(ProvenanceRecord {
            id: provenance,
            repository,
            generation,
            producer_kind: ProducerKind::Parser,
            producer: ProducerIdentity::new("rootlight-resolve-fixture", "1.0", content_hash)
                .expect("fixture producer is valid"),
            binary_digest: content_hash,
            frontend_version: Some("fixture-1".to_owned()),
            language: "rust".to_owned(),
            tier: AnalysisTier::TierB,
            build_context: BuildContextIdentity::new(content_hash),
            input_sources: vec![source.clone()],
            evidence_sources: vec![source],
            derivation_parents: Vec::new(),
            rule: None,
        });
        document.files.push(file_record(
            repository,
            generation,
            primary_file,
            provenance,
            content_hash,
            "src/lib.rs",
        ));
        Self {
            document,
            primary_file,
            provenance,
            content_hash,
        }
    }

    fn add_file(&mut self, identity: u8, path: &str) -> FileId {
        let file = FileId::from_bytes([identity; 20]);
        self.document.files.push(file_record(
            self.document.repository,
            self.document.generation,
            file,
            self.provenance,
            self.content_hash,
            path,
        ));
        file
    }

    fn add_entity(
        &mut self,
        identity: u8,
        name: &str,
        file: FileId,
        kind: EntityKind,
        enclosing: Option<SymbolId>,
    ) -> SymbolId {
        let symbol = SymbolId::from_bytes([identity; 20]);
        let source = source_ref(
            self.document.repository,
            self.document.generation,
            file,
            self.content_hash,
            0,
            8,
        );
        self.document.entities.push(EntityRecord {
            id: symbol,
            repository: self.document.repository,
            generation: self.document.generation,
            kind,
            language: "rust".to_owned(),
            tier: AnalysisTier::TierB,
            canonical_name: name.to_owned(),
            display_name: name.to_owned(),
            qualified_name: format!("fixture::{name}"),
            container: enclosing
                .map(ContainerRef::Entity)
                .or(Some(ContainerRef::File(file))),
            visibility: EntityVisibility::Private,
            flags: Vec::<EntityFlag>::new(),
            provenance: self.provenance,
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        });
        symbol
    }

    fn add_occurrence(
        &mut self,
        identity: u8,
        spelling: &str,
        file: FileId,
        role: OccurrenceRole,
        enclosing: Option<SymbolId>,
    ) -> FactId {
        let occurrence = FactId::from_bytes([identity; 20]);
        let source = source_ref(
            self.document.repository,
            self.document.generation,
            file,
            self.content_hash,
            16,
            24,
        );
        let text_hash = content_hash(spelling.as_bytes());
        self.document.occurrences.push(OccurrenceRecord {
            id: occurrence,
            repository: self.document.repository,
            generation: self.document.generation,
            file,
            source: source.clone(),
            role,
            enclosing,
            target: OccurrenceTarget::Unresolved { text_hash },
            syntactic_text_hash: text_hash,
            syntax_kind: "identifier".to_owned(),
            provenance: self.provenance,
            confidence: Confidence::new(0).expect("zero confidence is valid"),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        });
        occurrence
    }

    fn validate(&self) {
        validate_ir_document(
            &self.document,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .expect("resolution fixture is valid");
    }
}

fn file_record(
    repository: RepositoryId,
    generation: GenerationId,
    file: FileId,
    provenance: FactId,
    content_hash: ContentHash,
    path: &str,
) -> FileRecord {
    let source = source_ref(repository, generation, file, content_hash, 0, SOURCE_BYTES);
    FileRecord {
        id: file,
        repository,
        generation,
        path: path.to_owned(),
        path_locator: None,
        content_hash,
        byte_length: SOURCE_BYTES,
        language: "rust".to_owned(),
        encoding: "utf-8".to_owned(),
        generated: false,
        provenance,
        evidence: FactEvidence {
            source: Some(source),
            derivation: Vec::new(),
        },
    }
}

fn source_ref(
    repository: RepositoryId,
    generation: GenerationId,
    file: FileId,
    content_hash: ContentHash,
    start: u64,
    end: u64,
) -> SourceRef {
    SourceRef::new(
        repository,
        generation,
        SourceSpan::new(file, start, end).expect("fixture span is ordered"),
        content_hash,
        None,
    )
}

#[path = "scope_resolution/jsx_markup.rs"]
mod jsx_markup;

#[test]
fn flux_native_targets_and_unproved_reads_survive_all_resolution_paths() {
    let source = "written = (value) => value\n";
    let declaration = source.find("value").unwrap();
    let reference = source.rfind("value").unwrap();
    assert_ne!(declaration, reference);
    for syntax in [
        "flux.unresolved_read.reference",
        "flux.parameter_read.reference",
    ] {
        for state in 0..3 {
            let mut fixture = Fixture::new();
            fixture.content_hash = content_hash(source.as_bytes());
            let full = source_ref(
                fixture.document.repository,
                fixture.document.generation,
                fixture.primary_file,
                fixture.content_hash,
                0,
                u64::try_from(source.len()).unwrap(),
            );
            let file = &mut fixture.document.files[0];
            file.language = "flux".to_owned();
            file.path = "written.flux".to_owned();
            file.content_hash = fixture.content_hash;
            file.byte_length = u64::try_from(source.len()).unwrap();
            file.evidence.source = Some(full.clone());
            let provenance = &mut fixture.document.provenance[0];
            provenance.language = "flux".to_owned();
            provenance.input_sources = vec![full.clone()];
            provenance.evidence_sources = vec![full.clone()];
            let owner = fixture.add_entity(
                10,
                "written",
                fixture.primary_file,
                EntityKind::Function,
                None,
            );
            let target = fixture.add_entity(
                11,
                "value",
                fixture.primary_file,
                EntityKind::Parameter,
                Some(owner),
            );
            fixture.document.entities[0].language = "flux".to_owned();
            fixture.document.entities[0].evidence.source = Some(full);
            fixture.document.entities[1].language = "flux".to_owned();
            fixture.document.entities[1].evidence.source = Some(source_ref(
                fixture.document.repository,
                fixture.document.generation,
                fixture.primary_file,
                fixture.content_hash,
                u64::try_from(declaration).unwrap(),
                u64::try_from(declaration + "value".len()).unwrap(),
            ));
            fixture.add_occurrence(
                20,
                "value",
                fixture.primary_file,
                OccurrenceRole::Read,
                Some(owner),
            );
            let site = &mut fixture.document.occurrences[0];
            site.syntax_kind = syntax.to_owned();
            site.source = source_ref(
                fixture.document.repository,
                fixture.document.generation,
                fixture.primary_file,
                fixture.content_hash,
                u64::try_from(reference).unwrap(),
                u64::try_from(reference + "value".len()).unwrap(),
            );
            site.evidence.source = Some(site.source.clone());
            site.target = match state {
                0 => OccurrenceTarget::Unresolved {
                    text_hash: content_hash(b"value"),
                },
                1 => OccurrenceTarget::Candidates {
                    symbols: vec![target],
                    total_count: 1,
                    completeness: CoverageStatus::Complete,
                },
                _ => OccurrenceTarget::Resolved { symbol: target },
            };
            site.confidence = Confidence::new(850).unwrap();
            site.evidence.derivation = vec![FactRef::Entity(owner), FactRef::Entity(target)];
            fixture.validate();
            let expected = fixture.document.clone();
            let context = ResolverFactContext::new(fixture.content_hash);
            let cancellation = Cancellation::new();
            let engine = ResolutionEngine::default();
            let estimate = engine
                .estimate_work(&fixture.document, &cancellation)
                .unwrap();
            assert_eq!(estimate.required, 0, "{syntax}:state{state}");
            let applied = engine
                .apply(fixture.document.clone(), context, &cancellation)
                .unwrap();
            assert!(applied.batch.decisions.is_empty(), "{syntax}:state{state}");
            assert_eq!(applied.document, expected, "{syntax}:state{state}");
            let streamed = engine
                .apply_document(fixture.document.clone(), context, &cancellation)
                .unwrap();
            assert_eq!(streamed, expected, "{syntax}:state{state}");
            let (bounded, bounded_estimate) = engine
                .apply_document_bounded(fixture.document, context, &cancellation)
                .unwrap();
            assert_eq!(bounded_estimate, estimate);
            assert_eq!(bounded, expected, "{syntax}:state{state}");
        }
    }
}

#[test]
fn hare_native_calls_and_unproved_sites_survive_all_resolution_paths() {
    let source = "fn target() void = {}; fn caller() void = { target(); };\n";
    let declaration = source.find("target").unwrap();
    let reference = source.rfind("target").unwrap();
    let caller_start = source.find("fn caller").unwrap();
    let target_end = source.find(';').unwrap() + 1;
    assert_eq!(&source[declaration..declaration + 6], "target");
    assert_eq!(&source[reference..reference + 6], "target");
    assert!(declaration < caller_start && caller_start < reference);
    for syntax in [
        "hare.unresolved_call.reference",
        "hare.direct_file_function.reference",
    ] {
        for state in 0..3 {
            let mut fixture = Fixture::new();
            fixture.content_hash = content_hash(source.as_bytes());
            let full = source_ref(
                fixture.document.repository,
                fixture.document.generation,
                fixture.primary_file,
                fixture.content_hash,
                0,
                u64::try_from(source.len()).unwrap(),
            );
            let file = &mut fixture.document.files[0];
            file.language = "hare".to_owned();
            file.path = "written.ha".to_owned();
            file.content_hash = fixture.content_hash;
            file.byte_length = u64::try_from(source.len()).unwrap();
            file.evidence.source = Some(full.clone());
            let provenance = &mut fixture.document.provenance[0];
            provenance.language = "hare".to_owned();
            provenance.input_sources = vec![full.clone()];
            provenance.evidence_sources = vec![full.clone()];
            let module = fixture.add_entity(
                9,
                "written.ha",
                fixture.primary_file,
                EntityKind::Module,
                None,
            );
            let owner = fixture.add_entity(
                10,
                "caller",
                fixture.primary_file,
                EntityKind::Function,
                Some(module),
            );
            let target = fixture.add_entity(
                11,
                "target",
                fixture.primary_file,
                EntityKind::Function,
                Some(module),
            );
            for entity in &mut fixture.document.entities {
                entity.language = "hare".to_owned();
            }
            fixture.document.entities[0].evidence.source = Some(full);
            fixture.document.entities[1].evidence.source = Some(source_ref(
                fixture.document.repository,
                fixture.document.generation,
                fixture.primary_file,
                fixture.content_hash,
                u64::try_from(caller_start).unwrap(),
                u64::try_from(source.len()).unwrap(),
            ));
            fixture.document.entities[2].evidence.source = Some(source_ref(
                fixture.document.repository,
                fixture.document.generation,
                fixture.primary_file,
                fixture.content_hash,
                0,
                u64::try_from(target_end).unwrap(),
            ));
            fixture.add_occurrence(
                20,
                "target",
                fixture.primary_file,
                OccurrenceRole::CallSite,
                Some(owner),
            );
            let site = &mut fixture.document.occurrences[0];
            site.syntax_kind = syntax.to_owned();
            site.source = source_ref(
                fixture.document.repository,
                fixture.document.generation,
                fixture.primary_file,
                fixture.content_hash,
                u64::try_from(reference).unwrap(),
                u64::try_from(reference + "target".len()).unwrap(),
            );
            site.evidence.source = Some(site.source.clone());
            site.target = match state {
                0 => OccurrenceTarget::Unresolved {
                    text_hash: content_hash(b"target"),
                },
                1 => OccurrenceTarget::Candidates {
                    symbols: vec![target],
                    total_count: 1,
                    completeness: CoverageStatus::Complete,
                },
                _ => OccurrenceTarget::Resolved { symbol: target },
            };
            site.confidence = Confidence::new(850).unwrap();
            if state == 2 {
                let mut proofs = vec![
                    FactRef::Entity(owner),
                    FactRef::Fact(site.id),
                    FactRef::Entity(target),
                ];
                proofs.sort_unstable();
                let mut relation = RelationRecord {
                    id: FactId::from_bytes([21; 20]),
                    repository: fixture.document.repository,
                    generation: fixture.document.generation,
                    subject: RelationEndpoint::Entity(owner),
                    predicate: RelationPredicate::Calls,
                    object: RelationEndpoint::Entity(target),
                    confidence: site.confidence,
                    evidence_kind: EvidenceKind::Syntax,
                    provenance: fixture.provenance,
                    evidence: FactEvidence {
                        source: Some(site.source.clone()),
                        derivation: proofs,
                    },
                };
                relation.id = rootlight_ir::derive_relation_record_id(&relation).unwrap();
                fixture.document.relations.push(relation);
            }
            fixture.validate();
            let expected = fixture.document.clone();
            let context = ResolverFactContext::new(fixture.content_hash);
            let cancellation = Cancellation::new();
            let engine = ResolutionEngine::default();
            let estimate = engine
                .estimate_work(&fixture.document, &cancellation)
                .unwrap();
            assert_eq!(estimate.required, 0, "{syntax}:state{state}");
            let applied = engine
                .apply(fixture.document.clone(), context, &cancellation)
                .unwrap();
            assert!(applied.batch.decisions.is_empty(), "{syntax}:state{state}");
            assert_eq!(applied.document, expected, "{syntax}:state{state}");
            let streamed = engine
                .apply_document(fixture.document.clone(), context, &cancellation)
                .unwrap();
            assert_eq!(streamed, expected, "{syntax}:state{state}");
            let (bounded, bounded_estimate) = engine
                .apply_document_bounded(fixture.document, context, &cancellation)
                .unwrap();
            assert_eq!(bounded_estimate, estimate);
            assert_eq!(bounded, expected, "{syntax}:state{state}");
        }
    }
}

#[test]
fn c_formal_certificates_cannot_be_repaired_by_generic_resolution() {
    for syntax in [
        "c.formal_value.reference",
        "c.unproven_formal_value.reference",
    ] {
        let role = OccurrenceRole::Reference;
        let kind = EntityKind::Parameter;
        for cross_file in [false, true] {
            for state in 0..3 {
                let mut fixture = Fixture::new();
                let file = if cross_file {
                    fixture.add_file(2, "src/other.c")
                } else {
                    fixture.primary_file
                };
                let symbol = fixture.add_entity(10, "target", file, kind, None);
                fixture.add_occurrence(20, "target", fixture.primary_file, role, None);
                for record in &mut fixture.document.files {
                    record.language = "c".to_owned();
                }
                fixture.document.provenance[0].language = "c".to_owned();
                fixture.document.entities[0].language = "c".to_owned();
                fixture.document.entities[0].qualified_name = "target".to_owned();
                let occurrence = &mut fixture.document.occurrences[0];
                occurrence.syntax_kind = syntax.to_owned();
                occurrence.target = match state {
                    0 => OccurrenceTarget::Unresolved {
                        text_hash: content_hash(b"target"),
                    },
                    1 => OccurrenceTarget::Candidates {
                        symbols: vec![symbol],
                        total_count: 1,
                        completeness: CoverageStatus::Complete,
                    },
                    _ => OccurrenceTarget::Resolved { symbol },
                };
                let original = occurrence.clone();
                fixture.validate();
                let engine = ResolutionEngine::default();
                let cancellation = Cancellation::new();
                let estimate = engine
                    .estimate_work(&fixture.document, &cancellation)
                    .unwrap();
                assert_eq!(
                    estimate.required, 0,
                    "{syntax}: cross_file={cross_file}, state={state}"
                );
                assert!(
                    engine
                        .resolve(&fixture.document, &cancellation)
                        .unwrap()
                        .decisions
                        .is_empty()
                );
                let context = ResolverFactContext::new(fixture.content_hash);
                let applied = engine
                    .apply(fixture.document.clone(), context, &cancellation)
                    .unwrap();
                let streamed = engine
                    .apply_document(fixture.document.clone(), context, &cancellation)
                    .unwrap();
                let (bounded, bounded_estimate) = engine
                    .apply_document_bounded(fixture.document, context, &cancellation)
                    .unwrap();
                assert_eq!(bounded_estimate, estimate);
                assert_eq!(bounded, streamed);
                assert_eq!(streamed, applied.document);
                assert_eq!(bounded.occurrences, [original]);
                assert!(bounded.relations.is_empty());
            }
        }
    }
}

#[test]
fn python_instance_fields_do_not_supply_spelling_candidates() {
    let mut fixture = Fixture::new();
    let file = fixture.primary_file;
    let owner = fixture.add_entity(10, "Board", file, EntityKind::Class, None);
    let field = fixture.add_entity(11, "score", file, EntityKind::Field, Some(owner));
    let consumer = fixture.add_entity(12, "inspect", file, EntityKind::Function, None);
    fixture.add_occurrence(20, "score", file, OccurrenceRole::Reference, Some(consumer));
    fixture.document.files[0].language = "python".to_owned();
    fixture.document.provenance[0].language = "python".to_owned();
    for entity in &mut fixture.document.entities {
        entity.language = "python".to_owned();
    }
    fixture.document.occurrences[0].syntax_kind = "python.identifier.reference".to_owned();
    fixture.validate();
    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    let batch = engine.resolve(&fixture.document, &cancellation).unwrap();
    let [decision] = batch.decisions.as_slice() else {
        panic!("expected one resolution decision");
    };
    assert!(matches!(
        decision.outcome,
        ResolutionOutcome::Unresolved { .. }
    ));
    let [rejected] = decision.explanation.rejected_candidates.as_slice() else {
        panic!("expected the same-spelled field to be rejected");
    };
    assert_eq!(rejected.symbol, field);
    assert_eq!(rejected.reason, RejectionReason::MissingLexicalEvidence);

    fixture.document.occurrences[0].target = OccurrenceTarget::Resolved { symbol: field };
    fixture.document.occurrences[0].syntax_kind =
        "python.receiver_field_reference.reference".to_owned();
    let resolved = fixture.document.occurrences[0].clone();
    let applied = engine
        .apply_document(
            fixture.document.clone(),
            ResolverFactContext::new(fixture.content_hash),
            &cancellation,
        )
        .unwrap();
    assert_eq!(applied.occurrences, [resolved]);
}

#[test]
fn csharp_parameters_cannot_donate_spelling_candidates_without_native_owner_proof() {
    let mut fixture = Fixture::new();
    let file = fixture.primary_file;
    let owner = fixture.add_entity(10, "Owned", file, EntityKind::Method, None);
    let parameter = fixture.add_entity(11, "value", file, EntityKind::Parameter, Some(owner));
    let other = fixture.add_entity(12, "Other", file, EntityKind::Method, None);
    fixture.add_occurrence(20, "value", file, OccurrenceRole::Reference, Some(other));
    fixture.document.files[0].language = "csharp".to_owned();
    fixture.document.provenance[0].language = "csharp".to_owned();
    fixture.document.provenance[0].tier = AnalysisTier::TierD;
    for entity in &mut fixture.document.entities {
        entity.language = "csharp".to_owned();
        entity.tier = AnalysisTier::TierD;
    }
    fixture.document.occurrences[0].syntax_kind = "csharp.identifier.reference".to_owned();
    fixture.validate();
    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .unwrap();
    assert_eq!(batch.decisions.len(), 1);
    assert!(matches!(
        batch.decisions[0].outcome,
        ResolutionOutcome::Unresolved { .. }
    ));
    assert_eq!(
        batch.decisions[0].explanation.rejected_candidates[0].reason,
        RejectionReason::MissingLexicalEvidence
    );
    fixture.document.occurrences[0].target = OccurrenceTarget::Resolved { symbol: parameter };
    let exact = fixture.document.occurrences[0].clone();
    let applied = ResolutionEngine::default()
        .apply_document(
            fixture.document.clone(),
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .unwrap();
    assert_eq!(
        applied.occurrences[0], exact,
        "the native target is preserved"
    );
    fixture.document.occurrences[0].target = OccurrenceTarget::Unresolved {
        text_hash: fixture.document.occurrences[0].syntactic_text_hash,
    };
    fixture
        .document
        .entities
        .iter_mut()
        .find(|entity| entity.id == parameter)
        .unwrap()
        .kind = EntityKind::Variable;
    let ordinary = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .unwrap();
    assert!(matches!(&ordinary.decisions[0].outcome,
        ResolutionOutcome::Candidates { symbols, total_count: 1, .. } if symbols == &[parameter]));
}

#[test]
fn cpp_parameters_cannot_donate_spelling_candidates_without_native_owner_proof() {
    let mut fixture = Fixture::new();
    let file = fixture.primary_file;
    let owner = fixture.add_entity(10, "Owned", file, EntityKind::Function, None);
    let parameter = fixture.add_entity(11, "value", file, EntityKind::Parameter, Some(owner));
    let other = fixture.add_entity(12, "Other", file, EntityKind::Function, None);
    fixture.add_occurrence(20, "value", file, OccurrenceRole::Reference, Some(other));
    fixture.document.files[0].language = "cpp".to_owned();
    fixture.document.provenance[0].language = "cpp".to_owned();
    fixture.document.provenance[0].tier = AnalysisTier::TierD;
    for entity in &mut fixture.document.entities {
        entity.language = "cpp".to_owned();
        entity.tier = AnalysisTier::TierD;
    }
    fixture.document.occurrences[0].syntax_kind = "cpp.identifier.reference".to_owned();
    fixture.validate();
    let batch = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .unwrap();
    assert_eq!(batch.decisions.len(), 1);
    assert!(matches!(
        batch.decisions[0].outcome,
        ResolutionOutcome::Unresolved { .. }
    ));
    assert_eq!(
        batch.decisions[0].explanation.rejected_candidates[0].reason,
        RejectionReason::MissingLexicalEvidence
    );
    fixture.document.occurrences[0].target = OccurrenceTarget::Resolved { symbol: parameter };
    let exact = fixture.document.occurrences[0].clone();
    let applied = ResolutionEngine::default()
        .apply_document(
            fixture.document.clone(),
            ResolverFactContext::new(fixture.content_hash),
            &Cancellation::new(),
        )
        .unwrap();
    assert_eq!(
        applied.occurrences[0], exact,
        "the native target is preserved"
    );
    fixture.document.occurrences[0].target = OccurrenceTarget::Unresolved {
        text_hash: fixture.document.occurrences[0].syntactic_text_hash,
    };
    fixture
        .document
        .entities
        .iter_mut()
        .find(|entity| entity.id == parameter)
        .unwrap()
        .kind = EntityKind::Variable;
    let ordinary = ResolutionEngine::default()
        .resolve(&fixture.document, &Cancellation::new())
        .unwrap();
    assert!(matches!(&ordinary.decisions[0].outcome,
        ResolutionOutcome::Candidates { symbols, total_count: 1, .. } if symbols == &[parameter]));
}

#[path = "scope_resolution/bash_module_references.rs"]
mod bash_module_references;

#[test]
fn typescript_unresolved_type_query_can_bind_import_alias() {
    let source = "import { target } from './dep'; type Query = typeof target;\n";
    let mut fixture = Fixture::new();
    fixture.content_hash = content_hash(source.as_bytes());
    let full_source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        0,
        u64::try_from(source.len()).unwrap(),
    );
    let file = &mut fixture.document.files[0];
    file.language = "typescript".to_owned();
    file.path = "src/query.ts".to_owned();
    file.content_hash = fixture.content_hash;
    file.byte_length = u64::try_from(source.len()).unwrap();
    file.evidence.source = Some(full_source.clone());
    let provenance = &mut fixture.document.provenance[0];
    provenance.language = "typescript".to_owned();
    provenance.input_sources = vec![full_source.clone()];
    provenance.evidence_sources = vec![full_source];
    assert_eq!(provenance.producer_kind, ProducerKind::Parser);

    let alias = fixture.add_entity(10, "target", fixture.primary_file, EntityKind::Import, None);
    let alias_start = u64::try_from(source.find("target").unwrap()).unwrap();
    let alias_source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        alias_start,
        alias_start + 6,
    );
    let entity = &mut fixture.document.entities[0];
    entity.language = "typescript".to_owned();
    entity.evidence.source = Some(alias_source.clone());
    fixture.add_occurrence(
        20,
        "target",
        fixture.primary_file,
        OccurrenceRole::Definition,
        None,
    );
    let definition = &mut fixture.document.occurrences[0];
    definition.syntax_kind = "typescript.import_binding.identifier.definition".to_owned();
    definition.target = OccurrenceTarget::Resolved { symbol: alias };
    definition.source = alias_source.clone();
    definition.evidence.source = Some(alias_source);
    definition.id = rootlight_ir::derive_occurrence_record_id(definition).unwrap();
    let original_definition = definition.clone();
    fixture.add_occurrence(
        21,
        "target",
        fixture.primary_file,
        OccurrenceRole::Reference,
        None,
    );
    let reference = &mut fixture.document.occurrences[1];
    let start = u64::try_from(source.rfind("target").unwrap()).unwrap();
    reference.syntax_kind = "typescript.type_query_value.reference".to_owned();
    reference.source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        start,
        start + 6,
    );
    reference.evidence.source = Some(reference.source.clone());
    reference.id = rootlight_ir::derive_occurrence_record_id(reference).unwrap();
    assert!(matches!(
        reference.target,
        OccurrenceTarget::Unresolved { .. }
    ));
    let query_source = reference.source.clone();
    fixture.validate();

    let engine = ResolutionEngine::default();
    let cancellation = Cancellation::new();
    let context = ResolverFactContext::new(fixture.content_hash);
    let applied = engine
        .apply_document(fixture.document, context, &cancellation)
        .unwrap();
    let query = applied
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::Reference && site.source == query_source)
        .unwrap();
    assert_eq!(query.target, OccurrenceTarget::Resolved { symbol: alias });
    assert!(applied.occurrences.contains(&original_definition));
    assert!(applied.relations.iter().any(|edge| {
        edge.subject == RelationEndpoint::Occurrence(query.id)
            && edge.predicate == RelationPredicate::RefersTo
            && edge.object == RelationEndpoint::Entity(alias)
            && edge.evidence.source.as_ref() == Some(&query_source)
    }));
}
