//! Typed JSX application requires exact captured checker and native declarations.
//! Fixtures model the first-party projector without imports, repository execution
//! or runtime JSX calls, and retain gaps when any authority is missing.

use super::*;
use rootlight_ir::{
    TypeScriptCompilerJsx, TypeScriptCompilerJsxKind, TypeScriptCompilerJsxProfile,
    TypeScriptProgramCaptureChunk, TypeScriptProgramCaptureKind,
};
use serde_json::json;

const REFERENCE: &str = "typescript.jsx_compiler_tag.reference";
const RULE: &str = "typescript-compiler-jsx-v1.host-selected-programs";
const GAP: &str = "jsx-runtime-and-component-binding-unavailable";

pub(super) fn fixture(kind: TypeScriptCompilerJsxKind) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.document.version = rootlight_ir::NormalizedIrVersion::V1_3;
    let (main, name, declaration, name_start, target_kind) = match kind {
        TypeScriptCompilerJsxKind::Component => (
            "const Card = 1;\nconst view = <Card />;\n",
            "Card",
            (6, 14),
            6,
            EntityKind::Variable,
        ),
        TypeScriptCompilerJsxKind::Intrinsic => (
            "interface Intrinsic { div: unknown }\nconst view = <div />;\n",
            "div",
            (22, 34),
            22,
            EntityKind::Field,
        ),
    };
    let config = "{\"files\":[\"view.tsx\"]}";
    let config_file = fixture.add_file(2, "tsconfig.json");
    fixture.content_hash = content_hash(main.as_bytes());
    for (file, text, path, language) in [
        (fixture.primary_file, main, "view.tsx", "typescript"),
        (config_file, config, "tsconfig.json", "json"),
    ] {
        let record = fixture
            .document
            .files
            .iter_mut()
            .find(|f| f.id == file)
            .unwrap();
        record.path = path.to_owned();
        record.language = language.to_owned();
        record.byte_length = u64::try_from(text.len()).unwrap();
        record.content_hash = content_hash(text.as_bytes());
        record.evidence.source = Some(source_ref(
            fixture.document.repository,
            fixture.document.generation,
            file,
            record.content_hash,
            0,
            record.byte_length,
        ));
    }
    let parser = &mut fixture.document.provenance[0];
    parser.language = "typescript".to_owned();
    parser.input_sources = fixture
        .document
        .files
        .iter()
        .map(|f| f.evidence.source.clone().unwrap())
        .collect();
    parser.evidence_sources = parser.input_sources.clone();
    let target = fixture.add_entity(10, name, fixture.primary_file, target_kind, None);
    let element = fixture.add_entity(
        11,
        name,
        fixture.primary_file,
        EntityKind::MarkupElement,
        None,
    );
    let opening = main.find(&format!("<{name}")).unwrap();
    let closing = main[opening..].find('>').unwrap() + opening + 1;
    let source = |start, end| {
        source_ref(
            fixture.document.repository,
            fixture.document.generation,
            fixture.primary_file,
            fixture.content_hash,
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
    };
    for entity in &mut fixture.document.entities {
        entity.language = "typescript".to_owned();
        entity.evidence.source = Some(if entity.id == target {
            source(declaration.0, declaration.1)
        } else {
            source(opening, closing)
        });
    }
    for (symbol, start, end, syntax) in [
        (
            target,
            name_start,
            name_start + name.len(),
            "typescript.identifier.definition",
        ),
        (
            element,
            opening + 1,
            opening + 1 + name.len(),
            "typescript.jsx_name.definition",
        ),
    ] {
        let full = fixture
            .document
            .entities
            .iter()
            .find(|e| e.id == symbol)
            .unwrap()
            .evidence
            .source
            .clone()
            .unwrap();
        let mut occurrence = OccurrenceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: fixture.document.repository,
            generation: fixture.document.generation,
            file: fixture.primary_file,
            source: source(start, end),
            role: OccurrenceRole::Definition,
            enclosing: None,
            target: OccurrenceTarget::Resolved { symbol },
            syntactic_text_hash: content_hash(name.as_bytes()),
            syntax_kind: syntax.to_owned(),
            provenance: fixture.provenance,
            confidence: Confidence::new(1000).unwrap(),
            evidence: FactEvidence {
                source: Some(full),
                derivation: Vec::new(),
            },
        };
        occurrence.id = rootlight_ir::derive_occurrence_record_id(&occurrence).unwrap();
        fixture.document.occurrences.push(occurrence);
    }
    let context = content_hash(b"selected-jsx-context");
    let bundle = ContentHash::from_bytes([0xab; 32]);
    let mut compiler = fixture.document.provenance[0].clone();
    compiler.producer_kind = ProducerKind::Compiler;
    compiler.producer =
        ProducerIdentity::new("rootlight-typescript-program", "1", context).unwrap();
    compiler.frontend_version = Some("4.9.5".to_owned());
    compiler.binary_digest = bundle;
    compiler.build_context = BuildContextIdentity::new(context);
    compiler.rule = Some("typescript.compiler-program-capture/1".to_owned());
    compiler.evidence_sources.clear();
    compiler.id = rootlight_ir::derive_provenance_record_id(&compiler).unwrap();
    let provenance = compiler.id;
    fixture.document.provenance.push(compiler);
    let config_record = fixture
        .document
        .files
        .iter()
        .find(|f| f.id == config_file)
        .unwrap();
    let request = json!({"schema":"rootlight.typescript_program_request/1", "request_id":"jsx-fixture",
        "compiler":{"version":"4.9.5","bundle_digest":"ab".repeat(32)},
        "profiles":[{"id":"root","config_path":"tsconfig.json"}], "sources": fixture.document.files.iter().map(|f| json!({
            "path":f.path,"file_id":f.id.to_string(),"content_hash":f.content_hash.to_string(),"text":if f.id == config_file {config} else {main}
        })).collect::<Vec<_>>()});
    let options = json!({"jsx":1,"noEmit":true});
    let response = json!({"schema":"rootlight.typescript_program_result/1","request_id":"jsx-fixture",
    "compiler_version":"4.9.5","bundle_digest":"ab".repeat(32),"scope":"compiler_program_only",
    "lookups":[{"operation":"read_file","outcome":"present","path":"/__rootlight_project__/tsconfig.json","content_hash":config_record.content_hash.to_string()}],
    "programs":[{"id":"root","config_path":"tsconfig.json","effective_options":options,"source_files":[{
        "path":"/__rootlight_project__/view.tsx","origin":"project","file_id":fixture.primary_file.to_string(),"content_hash":fixture.content_hash.to_string()}],
        "lookup_start":0,"configuration_lookup_end":1,"configuration_diagnostics":[],"jsx_bindings":[{
            "source":"/__rootlight_project__/view.tsx","element":{"start":opening,"end":closing},"tag":{"start":opening+1,"end":opening+1+name.len()},
            "kind":match kind {TypeScriptCompilerJsxKind::Component=>"component",TypeScriptCompilerJsxKind::Intrinsic=>"intrinsic"},"name":name,
            "target":{"path":"/__rootlight_project__/view.tsx","declaration":{"start":declaration.0,"end":declaration.1},"name":{"start":name_start,"end":name_start+name.len()}}
        }]}]});
    let mut parents = vec![FactRef::Fact(provenance)];
    for (kind, packet) in [
        (TypeScriptProgramCaptureKind::Request, request),
        (TypeScriptProgramCaptureKind::Response, response),
    ] {
        let text = serde_json::to_string(&packet).unwrap();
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
                text,
            },
        )
        .unwrap();
        parents.push(FactRef::Fact(envelope.id));
        fixture.document.extensions.push(envelope);
    }
    let full = source(opening, closing);
    let envelope = rootlight_ir::new_typescript_compiler_jsx_envelope(
        fixture.document.repository,
        fixture.document.generation,
        provenance,
        full.clone(),
        &TypeScriptCompilerJsx {
            element,
            tag: source(opening + 1, opening + 1 + name.len()).span(),
            name: name.to_owned(),
            kind,
            target,
            declaration: source(declaration.0, declaration.1),
            declaration_name: source(name_start, name_start + name.len()),
            inventory: rootlight_ir::typescript_compiler_module_inventory(
                &fixture.document.files,
                || true,
            )
            .unwrap(),
            context,
            bundle,
            profiles: vec![TypeScriptCompilerJsxProfile {
                id: "root".to_owned(),
                configuration_sources: vec![config_record.evidence.source.clone().unwrap()],
                effective_options: content_hash(&serde_json::to_vec(&options).unwrap()),
            }],
        },
        &parents,
    )
    .unwrap();
    fixture.document.extensions.push(envelope);
    let mut gap = rootlight_ir::SkippedRegion {
        id: FactId::from_bytes([0; 20]),
        repository: fixture.document.repository,
        generation: fixture.document.generation,
        source: full.clone(),
        domain: rootlight_ir::FactDomain::Relations,
        reason: rootlight_ir::SkippedRegionReason::UnsupportedConstruct,
        detail: GAP.to_owned(),
        provenance: fixture.provenance,
        evidence: FactEvidence {
            source: Some(full),
            derivation: Vec::new(),
        },
    };
    gap.id = rootlight_ir::derive_skipped_region_id(&gap).unwrap();
    fixture.document.skipped_regions.push(gap);
    fixture.validate();
    fixture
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
fn assert_unqualified(document: &NormalizedIrDocument) {
    assert!(
        !document
            .occurrences
            .iter()
            .any(|o| o.syntax_kind == REFERENCE)
    );
    assert!(!document.relations.iter().any(|r| matches!(
        r.predicate,
        RelationPredicate::Calls | RelationPredicate::RefersTo
    )));
    assert_eq!(
        document
            .skipped_regions
            .iter()
            .filter(|g| g.detail == GAP)
            .count(),
        1
    );
}
fn change_proof(
    document: &mut NormalizedIrDocument,
    mutate: impl FnOnce(&mut TypeScriptCompilerJsx),
) {
    let envelope = document
        .extensions
        .iter_mut()
        .find(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE)
        .unwrap();
    let mut proof = rootlight_ir::decode_typescript_compiler_jsx_envelope(envelope).unwrap();
    mutate(&mut proof);
    *envelope = rootlight_ir::new_typescript_compiler_jsx_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope.evidence.source.clone().unwrap(),
        &proof,
        &envelope.evidence.derivation,
    )
    .unwrap();
}

#[test]
fn compiler_jsx_binds_component_and_intrinsic_without_imports_or_runtime_calls() {
    for kind in [
        TypeScriptCompilerJsxKind::Component,
        TypeScriptCompilerJsxKind::Intrinsic,
    ] {
        let fixture = fixture(kind);
        let entities = fixture.document.entities.clone();
        let definitions = fixture.document.occurrences.clone();
        let expected = apply(fixture.document.clone());
        assert_eq!(expected.entities, entities);
        for definition in &definitions {
            assert!(expected.occurrences.contains(definition));
        }
        let references = expected
            .occurrences
            .iter()
            .filter(|o| o.syntax_kind == REFERENCE)
            .collect::<Vec<_>>();
        assert_eq!(references.len(), 1);
        assert_eq!(references[0].source.span(), definitions[1].source.span());
        assert_eq!(references[0].target, definitions[0].target);
        let provenance = expected
            .provenance
            .iter()
            .find(|p| p.id == references[0].provenance)
            .unwrap();
        assert_eq!(provenance.rule.as_deref(), Some(RULE));
        assert_eq!(
            expected
                .relations
                .iter()
                .filter(|r| r.predicate == RelationPredicate::RefersTo)
                .count(),
            1
        );
        assert!(
            !expected
                .relations
                .iter()
                .any(|r| r.predicate == RelationPredicate::Calls)
        );
        assert!(!expected.skipped_regions.iter().any(|g| g.detail == GAP));
        assert_eq!(apply(expected.clone()), expected);
        let full = ResolutionEngine::default()
            .apply(
                fixture.document.clone(),
                ResolverFactContext::new(content_hash(b"resolver")),
                &Cancellation::new(),
            )
            .unwrap();
        assert_eq!(full.document, expected);
        let (bounded, estimate) = ResolutionEngine::default()
            .apply_document_bounded(
                fixture.document,
                ResolverFactContext::new(content_hash(b"resolver")),
                &Cancellation::new(),
            )
            .unwrap();
        assert!(estimate.fits());
        assert_eq!(bounded, expected);
    }
}

#[test]
fn compiler_jsx_rejects_wrong_native_definition_profile_capture_and_kind() {
    let original = fixture(TypeScriptCompilerJsxKind::Component).document;
    for mutate in [
        |p: &mut TypeScriptCompilerJsx| {
            p.declaration_name = SourceRef::new(
                p.declaration_name.repository(),
                p.declaration_name.generation(),
                SourceSpan::new(p.declaration_name.span().file(), 7, 11).unwrap(),
                p.declaration_name.content_hash(),
                None,
            )
        },
        |p: &mut TypeScriptCompilerJsx| {
            p.profiles[0].effective_options = content_hash(b"stale-options")
        },
        |p: &mut TypeScriptCompilerJsx| p.kind = TypeScriptCompilerJsxKind::Intrinsic,
        |p: &mut TypeScriptCompilerJsx| p.inventory = content_hash(b"stale-inventory"),
    ] {
        let mut changed = original.clone();
        change_proof(&mut changed, mutate);
        assert_unqualified(&apply(changed));
    }
    let mut wrong_definition = original.clone();
    wrong_definition.occurrences[1].syntax_kind = "typescript.identifier.definition".to_owned();
    wrong_definition.occurrences[1].id =
        rootlight_ir::derive_occurrence_record_id(&wrong_definition.occurrences[1]).unwrap();
    assert_unqualified(&apply(wrong_definition));
    let mut wrong_compiler = original;
    let compiler = wrong_compiler
        .provenance
        .iter_mut()
        .find(|p| p.producer_kind == ProducerKind::Compiler)
        .unwrap();
    compiler.frontend_version = Some("5.0".to_owned());
    assert_unqualified(&apply(wrong_compiler));
}

#[test]
fn removed_jsx_proof_and_exhausted_work_retract_only_owned_binding_records() {
    let original = fixture(TypeScriptCompilerJsxKind::Component).document;
    let strong = apply(original);
    let entities = strong.entities.clone();
    let (short, estimate) = ResolutionEngine::new(ResolutionLimits::with_work_limit(1, 1).unwrap())
        .apply_document_bounded(
            strong.clone(),
            ResolverFactContext::new(content_hash(b"short")),
            &Cancellation::new(),
        )
        .unwrap();
    assert!(!estimate.fits());
    assert_unqualified(&short);
    assert_eq!(short.entities, entities);
    let mut missing = strong;
    missing
        .extensions
        .retain(|e| e.namespace != rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE);
    assert_unqualified(&apply(missing));
}

fn change_options(document: &mut NormalizedIrDocument, options: serde_json::Value) {
    let position = document
        .extensions
        .iter()
        .position(|e| {
            rootlight_ir::decode_typescript_program_capture_envelope(e)
                .is_ok_and(|c| c.kind == TypeScriptProgramCaptureKind::Response)
        })
        .unwrap();
    let previous = document.extensions[position].clone();
    let mut chunk = rootlight_ir::decode_typescript_program_capture_envelope(&previous).unwrap();
    let mut packet: serde_json::Value = serde_json::from_str(&chunk.text).unwrap();
    packet["programs"][0]["effective_options"] = options.clone();
    chunk.text = serde_json::to_string(&packet).unwrap();
    chunk.packet_bytes = chunk.text.len();
    chunk.packet_hash = content_hash(chunk.text.as_bytes());
    let replacement = rootlight_ir::new_typescript_program_capture_envelope(
        previous.repository,
        previous.generation,
        previous.provenance,
        chunk.provider,
        &chunk,
    )
    .unwrap();
    let new_id = replacement.id;
    document.extensions[position] = replacement;
    let envelope = document
        .extensions
        .iter_mut()
        .find(|e| e.namespace == rootlight_ir::TYPESCRIPT_COMPILER_JSX_NAMESPACE)
        .unwrap();
    let mut proof = rootlight_ir::decode_typescript_compiler_jsx_envelope(envelope).unwrap();
    proof.profiles[0].effective_options = content_hash(&serde_json::to_vec(&options).unwrap());
    let parents = envelope
        .evidence
        .derivation
        .iter()
        .map(|p| {
            if *p == FactRef::Fact(previous.id) {
                FactRef::Fact(new_id)
            } else {
                *p
            }
        })
        .collect::<Vec<_>>();
    *envelope = rootlight_ir::new_typescript_compiler_jsx_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope.evidence.source.clone().unwrap(),
        &proof,
        &parents,
    )
    .unwrap();
}

#[test]
fn compiler_jsx_requires_no_emit_and_preserves_name_agreement_when_jsx_is_unset() {
    let original = fixture(TypeScriptCompilerJsxKind::Component).document;
    let mut unspecified = original.clone();
    change_options(&mut unspecified, json!({"noEmit":true}));
    assert_eq!(
        apply(unspecified)
            .occurrences
            .iter()
            .filter(|o| o.syntax_kind == REFERENCE)
            .count(),
        1
    );
    for options in [
        json!({"jsx":2,"noEmit":true}),
        json!({"jsx":1,"noEmit":false}),
        json!({"jsx":null,"noEmit":true}),
    ] {
        let mut changed = original.clone();
        change_options(&mut changed, options);
        assert_unqualified(&apply(changed));
    }
}

#[test]
fn certified_jsx_precedes_expensive_generic_candidates_within_the_same_budget() {
    let mut fixture = fixture(TypeScriptCompilerJsxKind::Component);
    for index in 0..100_u8 {
        fixture.add_entity(
            100 + index,
            "expensive",
            fixture.primary_file,
            EntityKind::Function,
            None,
        );
        fixture.document.entities.last_mut().unwrap().language = "typescript".to_owned();
        fixture.add_occurrence(
            100 + index,
            "expensive",
            fixture.primary_file,
            OccurrenceRole::Reference,
            None,
        );
        let reference = fixture.document.occurrences.last_mut().unwrap();
        reference.syntax_kind = "typescript.identifier.reference".to_owned();
        reference.source = source_ref(
            fixture.document.repository,
            fixture.document.generation,
            fixture.primary_file,
            fixture.content_hash,
            u64::from(index / 10),
            u64::from(index / 10) + 1 + u64::from(index % 10),
        );
        reference.evidence.source = Some(reference.source.clone());
        reference.id = rootlight_ir::derive_occurrence_record_id(reference).unwrap();
    }
    fixture.validate();
    let engine = ResolutionEngine::new(ResolutionLimits::with_work_limit(256, 256).unwrap());
    let (document, estimate) = engine
        .apply_document_bounded(
            fixture.document,
            ResolverFactContext::new(content_hash(b"shared-budget")),
            &Cancellation::new(),
        )
        .unwrap();
    assert!(!estimate.fits());
    assert_eq!(estimate.limit, 256);
    let references = document
        .occurrences
        .iter()
        .filter(|o| o.syntax_kind == REFERENCE)
        .collect::<Vec<_>>();
    assert_eq!(
        references.len(),
        1,
        "certified JSX work fits before the unrelated generic cohort"
    );
    assert!(matches!(
        references[0].target,
        OccurrenceTarget::Resolved { .. }
    ));
    assert_eq!(
        document
            .relations
            .iter()
            .filter(|r| r.predicate == RelationPredicate::RefersTo
                && r.subject == RelationEndpoint::Occurrence(references[0].id))
            .count(),
        1
    );
    assert!(!document.skipped_regions.iter().any(|g| g.detail == GAP));
    assert!(
        !document
            .relations
            .iter()
            .any(|r| r.predicate == RelationPredicate::Calls)
    );
    assert!(
        document
            .occurrences
            .iter()
            .filter(|o| o.syntax_kind == "typescript.identifier.reference")
            .any(|o| !matches!(o.target, OccurrenceTarget::Resolved { .. }))
    );
}
