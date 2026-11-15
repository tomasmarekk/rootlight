//! Compiler-module authority stays coupled to native source and complete packets.
//! Fixture compiler records model the admitted first-party projector; they grant
//! module selection only, with no imported-name or runtime dispatch claim.

use super::*;
use rootlight_ir::{
    ExtensionEnvelope, TypeScriptCompilerModule, TypeScriptCompilerModuleLookup,
    TypeScriptCompilerModuleLookupOutcome, TypeScriptCompilerModuleProfile,
    TypeScriptProgramCaptureChunk, TypeScriptProgramCaptureKind,
};
use rootlight_resolve::ResolutionRule;

const STRONG: &str = "typescript-compiler-module-v1.host-selected-programs";

#[path = "keys.rs"]
pub(crate) mod keys;

fn add_certificate(fixture: &mut Fixture) {
    let config = add_config(
        fixture,
        60,
        "tsconfig.json",
        b"{\"files\":[\"src/core/lifecycle.ts\"]}",
    );
    let native = fixture
        .document
        .extensions
        .iter()
        .find(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
        .unwrap()
        .clone();
    let import = rootlight_ir::decode_typescript_module_import_envelope(&native).unwrap();
    let context = content_hash(b"host-selected-ts-programs");
    let bundle = content_hash(b"authenticated-node-driver-compiler-libraries");
    let mut producer = fixture.document.provenance[0].clone();
    producer.producer_kind = ProducerKind::Compiler;
    producer.producer =
        ProducerIdentity::new("rootlight-typescript-program", "1", context).unwrap();
    producer.frontend_version = Some("4.9.5".to_owned());
    producer.binary_digest = bundle;
    producer.build_context = BuildContextIdentity::new(context);
    producer.rule = Some("typescript.compiler-program-capture/1".to_owned());
    producer.input_sources = fixture
        .document
        .files
        .iter()
        .map(|file| file.evidence.source.clone().unwrap())
        .collect();
    producer.input_sources.sort_unstable();
    producer.input_sources.dedup();
    producer.evidence_sources.clear();
    producer.id = rootlight_ir::derive_provenance_record_id(&producer).unwrap();
    let provenance = producer.id;
    fixture.document.provenance.push(producer);
    let mut parents = vec![FactRef::Fact(provenance)];
    for (kind, text) in [
        (
            TypeScriptProgramCaptureKind::Request,
            "{\"capture\":\"request\"}",
        ),
        (
            TypeScriptProgramCaptureKind::Response,
            "{\"capture\":\"response\"}",
        ),
    ] {
        let envelope = rootlight_ir::new_typescript_program_capture_envelope(
            fixture.document.repository,
            fixture.document.generation,
            provenance,
            context,
            &TypeScriptProgramCaptureChunk {
                kind,
                provider: context,
                packet_hash: content_hash(text.as_bytes()),
                packet_bytes: text.len(),
                index: 0,
                text: text.to_owned(),
            },
        )
        .unwrap();
        parents.push(FactRef::Fact(envelope.id));
        fixture.document.extensions.push(envelope);
    }
    let target = &fixture.document.files[1];
    let configuration = fixture
        .document
        .files
        .iter()
        .find(|file| file.id == config)
        .unwrap();
    let proof = TypeScriptCompilerModule {
        literal: import.literal,
        module: import.module,
        target: target.evidence.source.clone().unwrap(),
        inventory: rootlight_ir::typescript_compiler_module_inventory(
            &fixture.document.files,
            || true,
        )
        .unwrap(),
        context,
        bundle,
        profiles: vec![TypeScriptCompilerModuleProfile {
            id: "root".to_owned(),
            configuration_sources: vec![configuration.evidence.source.clone().unwrap()],
            effective_options: content_hash(b"{\"moduleResolution\":2}"),
            lookups: vec![
                TypeScriptCompilerModuleLookup {
                    path: "/__rootlight_project__/tsconfig.json".to_owned(),
                    operation: "read_file".to_owned(),
                    outcome: TypeScriptCompilerModuleLookupOutcome::Present,
                    source: configuration.evidence.source.clone(),
                    content_hash: Some(configuration.content_hash),
                },
                TypeScriptCompilerModuleLookup {
                    path: "/__rootlight_project__/src/core".to_owned(),
                    operation: "directory_exists".to_owned(),
                    outcome: TypeScriptCompilerModuleLookupOutcome::Present,
                    source: None,
                    content_hash: None,
                },
                TypeScriptCompilerModuleLookup {
                    path: format!("/__rootlight_project__/{}", target.path),
                    operation: "file_exists".to_owned(),
                    outcome: TypeScriptCompilerModuleLookupOutcome::Present,
                    source: target.evidence.source.clone(),
                    content_hash: Some(target.content_hash),
                },
            ],
        }],
    };
    fixture.document.extensions.push(
        rootlight_ir::new_typescript_compiler_module_envelope(
            fixture.document.repository,
            fixture.document.generation,
            provenance,
            native.evidence.source.unwrap(),
            &proof,
            &parents,
        )
        .unwrap(),
    );
    fixture.validate();
}

fn certificate(document: &NormalizedIrDocument) -> &ExtensionEnvelope {
    document
        .extensions
        .iter()
        .find(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE)
        .unwrap()
}

fn replace_certificate(
    document: &mut NormalizedIrDocument,
    mutate: impl FnOnce(&mut TypeScriptCompilerModule, &mut Vec<FactRef>),
) {
    let position = document
        .extensions
        .iter()
        .position(|envelope| {
            envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE
        })
        .unwrap();
    let envelope = &document.extensions[position];
    let mut proof = rootlight_ir::decode_typescript_compiler_module_envelope(envelope).unwrap();
    let mut parents = envelope.evidence.derivation.clone();
    mutate(&mut proof, &mut parents);
    document.extensions[position] = rootlight_ir::new_typescript_compiler_module_envelope(
        document.repository,
        document.generation,
        envelope.provenance,
        envelope.evidence.source.clone().unwrap(),
        &proof,
        &parents,
    )
    .unwrap();
}

fn apply(document: NormalizedIrDocument) -> NormalizedIrDocument {
    ResolutionEngine::default()
        .apply_document(
            document,
            ResolverFactContext::new(content_hash(b"resolver")),
            &Cancellation::new(),
        )
        .unwrap()
}

fn is_strong(document: &NormalizedIrDocument) -> bool {
    let site = document
        .occurrences
        .iter()
        .find(|site| site.syntax_kind == "typescript.native_import.import")
        .unwrap();
    document
        .provenance
        .iter()
        .find(|record| record.id == site.provenance)
        .unwrap()
        .rule
        .as_deref()
        == Some(STRONG)
}

fn assert_weak_gap(document: &NormalizedIrDocument) {
    assert!(!is_strong(document));
    assert!(document.skipped_regions.iter().any(|gap| gap.detail
        == "typescript-module-import-build-context-unverified"
        || gap.detail == "unresolved-import-target"));
}

#[test]
fn compiler_module_selection_closes_only_its_source_gap_in_all_apply_paths() {
    let mut fixture = fixture("./events", &["src/core/events.ts"]);
    add_certificate(&mut fixture);
    let mut other = fixture.document.skipped_regions[0].clone();
    other.source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        31,
        32,
    );
    other.evidence.source = Some(other.source.clone());
    other.detail = "typescript-module-import-build-context-unverified".to_owned();
    other.reason = SkippedRegionReason::MissingBuildContext;
    other.id = derive_skipped_region_id(&other).unwrap();
    fixture.document.skipped_regions.push(other.clone());
    let engine = ResolutionEngine::default();
    let context = ResolverFactContext::new(content_hash(b"resolver"));
    let cancellation = Cancellation::new();
    let full = engine
        .apply(fixture.document.clone(), context, &cancellation)
        .unwrap();
    assert_eq!(
        full.batch.decisions[0].explanation.rule,
        ResolutionRule::TypeScriptCompilerModule
    );
    assert!(
        full.batch.decisions[0]
            .explanation
            .completeness_assumptions
            .contains(&CompletenessAssumption::HostSelectedCompilerPrograms)
    );
    assert!(
        full.batch.decisions[0].explanation.candidates[0]
            .positive_signals
            .contains(&ResolutionSignal::TypeScriptCompilerModule)
    );
    let streamed = engine
        .apply_document(fixture.document.clone(), context, &cancellation)
        .unwrap();
    let (bounded, work) = engine
        .apply_document_bounded(fixture.document, context, &cancellation)
        .unwrap();
    assert!(work.fits());
    assert_eq!(full.document, streamed);
    assert_eq!(streamed, bounded);
    assert!(is_strong(&bounded));
    assert_eq!(bounded.skipped_regions, vec![other]);
    let site = &bounded.occurrences[0];
    let provenance = bounded
        .provenance
        .iter()
        .find(|record| record.id == site.provenance)
        .unwrap();
    assert!(
        provenance
            .derivation_parents
            .contains(&FactRef::Fact(certificate(&bounded).id))
    );
    assert!(
        provenance
            .derivation_parents
            .contains(&FactRef::Entity(SymbolId::from_bytes([11; 20])))
    );
    assert!(
        bounded
            .relations
            .iter()
            .all(|relation| relation.predicate != RelationPredicate::Calls)
    );
    assert_eq!(apply(bounded.clone()), bounded);
}

#[test]
fn compiler_modules_can_select_configured_and_competing_physical_targets() {
    for (module, targets) in [
        ("v3/events", vec!["src/core/events.ts"]),
        (
            "./events",
            vec!["src/core/events.ts", "src/core/events.tsx"],
        ),
    ] {
        let mut fixture = fixture(module, &targets);
        add_certificate(&mut fixture);
        let output = apply(fixture.document);
        assert!(is_strong(&output));
        assert!(output.skipped_regions.is_empty());
        assert_eq!(
            output.occurrences[0].target,
            OccurrenceTarget::Resolved {
                symbol: SymbolId::from_bytes([11; 20])
            }
        );
    }
}

#[test]
fn duplicate_stale_inventory_and_incomplete_capture_claims_keep_the_gap() {
    let mut fixture = fixture("./events", &["src/core/events.ts"]);
    fixture.add_file(70, "unrelated.txt");
    fixture.document.files.last_mut().unwrap().language = "typescript".to_owned();
    add_certificate(&mut fixture);
    let base = fixture.document;
    let mut duplicate = base.clone();
    replace_certificate(&mut duplicate, |proof, _| {
        proof.profiles[0].id = "another-profile".to_owned()
    });
    duplicate.extensions.push(certificate(&base).clone());
    assert_weak_gap(&apply(duplicate));
    let mut stale = base.clone();
    replace_certificate(&mut stale, |proof, _| {
        proof.bundle = content_hash(b"other-bundle")
    });
    assert_weak_gap(&apply(stale));
    let mut changed = base.clone();
    changed
        .files
        .iter_mut()
        .find(|file| file.path == "unrelated.txt")
        .unwrap()
        .path = "renamed.txt".to_owned();
    assert_weak_gap(&apply(changed));
    let mut missing_parent = base.clone();
    let packet = missing_parent
        .extensions
        .iter()
        .find(|envelope| {
            rootlight_ir::decode_typescript_program_capture_envelope(envelope)
                .is_ok_and(|chunk| chunk.kind == TypeScriptProgramCaptureKind::Response)
        })
        .unwrap()
        .id;
    replace_certificate(&mut missing_parent, |_, parents| {
        parents.retain(|parent| *parent != FactRef::Fact(packet))
    });
    assert_weak_gap(&apply(missing_parent));
    let mut missing_packet = base;
    missing_packet
        .extensions
        .retain(|envelope| envelope.id != packet);
    replace_certificate(&mut missing_packet, |_, parents| {
        parents.retain(|parent| *parent != FactRef::Fact(packet))
    });
    assert_weak_gap(&apply(missing_packet));
}

#[test]
fn removed_proofs_and_exhausted_work_cannot_retain_compiler_certainty() {
    let mut fixture = fixture("./events", &["src/core/events.ts"]);
    add_certificate(&mut fixture);
    let strong = apply(fixture.document.clone());
    let short = ResolutionEngine::new(ResolutionLimits::with_work_limit(1, 1).unwrap());
    let (output, work) = short
        .apply_document_bounded(
            strong,
            ResolverFactContext::new(content_hash(b"short")),
            &Cancellation::new(),
        )
        .unwrap();
    assert!(!work.fits());
    assert!(matches!(
        output.occurrences[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert_weak_gap(&output);
    fixture.document.extensions.retain(|envelope| {
        envelope.namespace != rootlight_ir::TYPESCRIPT_COMPILER_MODULE_NAMESPACE
    });
    assert_weak_gap(&apply(fixture.document));
}

fn rewrite_source(
    fixture: &mut Fixture,
    start: u64,
    end: u64,
    literal_start: u64,
    literal_end: u64,
) {
    let old = fixture
        .document
        .extensions
        .iter()
        .position(|envelope| envelope.namespace == rootlight_ir::TYPESCRIPT_MODULE_IMPORT_NAMESPACE)
        .unwrap();
    let mut import =
        rootlight_ir::decode_typescript_module_import_envelope(&fixture.document.extensions[old])
            .unwrap();
    import.literal = SourceSpan::new(fixture.primary_file, literal_start, literal_end).unwrap();
    let source = source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        start,
        end,
    );
    let site = &mut fixture.document.occurrences[0];
    site.source = source.clone();
    site.evidence.source = Some(source.clone());
    site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
    fixture.document.extensions[old] = rootlight_ir::new_typescript_module_import_envelope(
        fixture.document.repository,
        fixture.document.generation,
        fixture.provenance,
        source.clone(),
        &import,
    )
    .unwrap();
    let gap = &mut fixture.document.skipped_regions[0];
    gap.source = source.clone();
    gap.evidence.source = Some(source);
    gap.id = derive_skipped_region_id(gap).unwrap();
}

#[test]
fn physical_utf16_and_side_effect_statements_keep_exact_native_literal_ranges() {
    for (start, end, literal_start, literal_end, encoding) in
        [(2, 62, 42, 60, "utf-16le"), (0, 18, 7, 17, "utf-8")]
    {
        let mut fixture = fixture("./events", &["src/core/events.ts"]);
        fixture.document.files[0].encoding = encoding.to_owned();
        rewrite_source(&mut fixture, start, end, literal_start, literal_end);
        add_certificate(&mut fixture);
        let output = apply(fixture.document.clone());
        assert!(is_strong(&output));
        assert!(output.skipped_regions.is_empty());
        if encoding == "utf-16le" {
            replace_certificate(&mut fixture.document, |proof, _| {
                proof.literal = SourceSpan::new(proof.literal.file(), 20, 29).unwrap()
            });
            assert_weak_gap(&apply(fixture.document));
        }
    }
}

#[test]
fn multiple_capture_producers_and_wrong_lookup_sources_refuse_promotion() {
    let mut fixture = fixture("./events", &["src/core/events.ts"]);
    add_certificate(&mut fixture);
    let mut ambiguous = fixture.document.clone();
    let mut second = ambiguous
        .provenance
        .iter()
        .find(|record| record.producer_kind == ProducerKind::Compiler)
        .unwrap()
        .clone();
    second.binary_digest = content_hash(b"second-compiler");
    second.id = rootlight_ir::derive_provenance_record_id(&second).unwrap();
    ambiguous.provenance.push(second);
    assert_weak_gap(&apply(ambiguous));
    let mut wrong_source = fixture.document;
    replace_certificate(&mut wrong_source, |proof, _| {
        proof.profiles[0].lookups[1].path = "/__rootlight_project__/absent-directory".to_owned()
    });
    assert_weak_gap(&apply(wrong_source));
}
