//! Compiler-library certificates close only exact native computed-key gaps.
//! Fixtures authenticate retained packets and external bytes without creating
//! library entities or changing source-owned key/value occurrences.

use super::*;
use rootlight_ir::{
    SymbolIdentityClaim, TypeScriptCompilerLibraryKey, TypeScriptCompilerLibraryKeyProfile,
    TypeScriptCompilerLibrarySpan, TypeScriptProgramCaptureChunk, TypeScriptProgramCaptureKind,
};
use serde_json::{Value, json};

const MAIN: &str = "const object = { [Symbol.iterator]: value };\n";
const CONFIG: &str = "{\"files\":[\"object.ts\"]}";
const RECEIVER: &str = "declare var Symbol: SymbolConstructor;";
const LIBRARY: &str = "interface SymbolConstructor { readonly iterator: unique symbol; }";
const RULE: &str = "typescript-compiler-library-key-v1.host-selected-programs";
const GAP: &str = "typescript-computed-key-identity-unavailable";

fn range(text: &str, fragment: &str) -> (usize, usize) {
    let start = text.find(fragment).unwrap();
    (start, start + fragment.len())
}
pub(super) fn library(path: &str, text: &str, fragment: &str) -> TypeScriptCompilerLibrarySpan {
    let (start, end) = range(text, fragment);
    TypeScriptCompilerLibrarySpan {
        path: format!("/__rootlight_tool__/lib/{path}"),
        content_hash: content_hash(text.as_bytes()),
        start: u64::try_from(start).unwrap(),
        end: u64::try_from(end).unwrap(),
    }
}
fn site(fixture: &Fixture, start: usize, end: usize) -> SourceRef {
    source_ref(
        fixture.document.repository,
        fixture.document.generation,
        fixture.primary_file,
        fixture.content_hash,
        u64::try_from(start).unwrap(),
        u64::try_from(end).unwrap(),
    )
}

pub(super) fn native_entity(
    fixture: &mut Fixture,
    name: &str,
    kind: EntityKind,
    owner: Option<SymbolId>,
    full: SourceRef,
) -> SymbolId {
    fixture.add_entity(10, name, fixture.primary_file, kind, owner);
    let entity = fixture.document.entities.last_mut().unwrap();
    entity.language = "typescript".to_owned();
    entity.flags = vec![EntityFlag::Synthetic];
    entity.evidence.source = Some(full.clone());
    let mut claim = SymbolIdentityClaim {
        symbol: entity.id,
        repository: entity.repository,
        language: entity.language.clone(),
        kind,
        container: entity.container,
        container_identity: owner.map_or_else(
            || fixture.primary_file.as_bytes().to_vec(),
            |owner| owner.as_bytes().to_vec(),
        ),
        declared_identity: name.to_owned(),
        signature_discriminator: b"source-slot-0".to_vec(),
        build_context_discriminator: b"source-profile".to_vec(),
    };
    claim.symbol = claim.derived_symbol();
    entity.id = claim.symbol;
    fixture.document.extensions.push(
        rootlight_ir::new_symbol_identity_claim_envelope(
            &claim,
            fixture.document.generation,
            fixture.provenance,
            full,
        )
        .unwrap(),
    );
    claim.symbol
}

fn fixture() -> Fixture {
    let mut fixture = Fixture::new();
    fixture.document.version = rootlight_ir::NormalizedIrVersion::V1_3;
    let config = fixture.add_file(2, "tsconfig.json");
    fixture.content_hash = content_hash(MAIN.as_bytes());
    for (file, text, path, language) in [
        (fixture.primary_file, MAIN, "object.ts", "typescript"),
        (config, CONFIG, "tsconfig.json", "json"),
    ] {
        let record = fixture
            .document
            .files
            .iter_mut()
            .find(|record| record.id == file)
            .unwrap();
        record.path = path.to_owned();
        record.language = language.to_owned();
        record.content_hash = content_hash(text.as_bytes());
        record.byte_length = u64::try_from(text.len()).unwrap();
        record.evidence.source = Some(source_ref(
            fixture.document.repository,
            fixture.document.generation,
            file,
            record.content_hash,
            0,
            record.byte_length,
        ));
    }
    fixture.document.provenance[0].language = "typescript".to_owned();
    fixture.document.provenance[0].input_sources = fixture
        .document
        .files
        .iter()
        .map(|file| file.evidence.source.clone().unwrap())
        .collect();
    fixture.document.provenance[0].evidence_sources =
        fixture.document.provenance[0].input_sources.clone();
    let (start, end) = range(MAIN, "{ [Symbol.iterator]: value }");
    let shape_source = site(&fixture, start, end);
    let shape = native_entity(
        &mut fixture,
        "<object-literal>",
        EntityKind::Struct,
        None,
        shape_source.clone(),
    );
    let (start, end) = range(MAIN, "[Symbol.iterator]: value");
    let full = site(&fixture, start, end);
    let field = native_entity(
        &mut fixture,
        "<computed-property>",
        EntityKind::Field,
        Some(shape),
        full.clone(),
    );
    let name = site(&fixture, start, start + "[Symbol.iterator]".len());
    fixture
        .document
        .entities
        .iter_mut()
        .find(|entity| entity.id == field)
        .unwrap()
        .display_name = "[Symbol.iterator]".to_owned();
    for (symbol, source, evidence, enclosing, label) in [
        (
            shape,
            shape_source.clone(),
            shape_source.clone(),
            None,
            "typescript.source_object_shape.definition",
        ),
        (
            field,
            name.clone(),
            full.clone(),
            Some(shape),
            "typescript.source_object_computed_field.definition",
        ),
    ] {
        let raw = &MAIN[usize::try_from(source.span().start_byte()).unwrap()
            ..usize::try_from(source.span().end_byte()).unwrap()];
        let mut definition = OccurrenceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: fixture.document.repository,
            generation: fixture.document.generation,
            file: fixture.primary_file,
            source,
            role: OccurrenceRole::Definition,
            enclosing,
            target: OccurrenceTarget::Resolved { symbol },
            syntactic_text_hash: content_hash(raw.as_bytes()),
            syntax_kind: label.to_owned(),
            provenance: fixture.provenance,
            confidence: Confidence::new(900).unwrap(),
            evidence: FactEvidence {
                source: Some(evidence),
                derivation: Vec::new(),
            },
        };
        definition.id = rootlight_ir::derive_occurrence_record_id(&definition).unwrap();
        fixture.document.occurrences.push(definition);
    }
    for spelling in ["Symbol", "iterator", "value"] {
        let (start, end) = range(MAIN, spelling);
        let source = site(&fixture, start, end);
        let hash = content_hash(spelling.as_bytes());
        let mut reference = OccurrenceRecord {
            id: FactId::from_bytes([0; 20]),
            repository: fixture.document.repository,
            generation: fixture.document.generation,
            file: fixture.primary_file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: None,
            target: OccurrenceTarget::Unresolved { text_hash: hash },
            syntactic_text_hash: hash,
            syntax_kind: if spelling == "iterator" {
                "typescript.property_identifier.reference"
            } else {
                "typescript.identifier.reference"
            }
            .to_owned(),
            provenance: fixture.provenance,
            confidence: Confidence::new(399).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        reference.id = rootlight_ir::derive_occurrence_record_id(&reference).unwrap();
        fixture.document.occurrences.push(reference);
    }
    for (parent, child, source) in [
        (
            RelationEndpoint::File(fixture.primary_file),
            shape,
            shape_source,
        ),
        (RelationEndpoint::Entity(shape), field, full.clone()),
    ] {
        let mut edge = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository: fixture.document.repository,
            generation: fixture.document.generation,
            subject: parent,
            predicate: RelationPredicate::Contains,
            object: RelationEndpoint::Entity(child),
            provenance: fixture.provenance,
            confidence: Confidence::new(900).unwrap(),
            evidence_kind: EvidenceKind::Syntax,
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        edge.id = rootlight_ir::derive_relation_record_id(&edge).unwrap();
        fixture.document.relations.push(edge);
    }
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
            source: Some(full.clone()),
            derivation: Vec::new(),
        },
    };
    gap.id = rootlight_ir::derive_skipped_region_id(&gap).unwrap();
    fixture.document.skipped_regions.push(gap);
    let context = content_hash(b"library-selected-context");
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
    let config_source = fixture
        .document
        .files
        .iter()
        .find(|file| file.id == config)
        .unwrap()
        .evidence
        .source
        .clone()
        .unwrap();
    let external = library("lib.symbol.d.ts", RECEIVER, "Symbol: SymbolConstructor");
    let receiver_name = library("lib.symbol.d.ts", RECEIVER, "Symbol");
    let receiver_type = library("lib.symbol.d.ts", RECEIVER, "SymbolConstructor");
    let declaration = library(
        "lib.iterable.d.ts",
        LIBRARY,
        "readonly iterator: unique symbol",
    );
    let declaration_name = library("lib.iterable.d.ts", LIBRARY, "iterator");
    let annotation = library("lib.iterable.d.ts", LIBRARY, "unique symbol");
    let options = json!({"noEmit":true});
    let request = json!({"schema":"rootlight.typescript_program_request/1","request_id":"library-fixture","compiler":{"version":"4.9.5","bundle_digest":"ab".repeat(32)},"profiles":[{"id":"root","config_path":"tsconfig.json"}],"sources":fixture.document.files.iter().map(|file|json!({"path":file.path,"file_id":file.id.to_string(),"content_hash":file.content_hash.to_string(),"text":if file.id==config {CONFIG}else{MAIN}})).collect::<Vec<_>>(),"libraries":[{"path":"lib/lib.symbol.d.ts","text":RECEIVER,"content_hash":content_hash(RECEIVER.as_bytes()).to_string()},{"path":"lib/lib.iterable.d.ts","text":LIBRARY,"content_hash":content_hash(LIBRARY.as_bytes()).to_string()}]});
    let range_json = |start: u64, end: u64| json!({"start":start,"end":end});
    let response = json!({"schema":"rootlight.typescript_program_result/1","request_id":"library-fixture","compiler_version":"4.9.5","bundle_digest":"ab".repeat(32),"scope":"compiler_program_only","lookups":[{"operation":"read_file","outcome":"present","path":"/__rootlight_project__/tsconfig.json","content_hash":config_source.content_hash().to_string()}],"programs":[{"id":"root","config_path":"tsconfig.json","effective_options":options,"lookup_start":0,"configuration_lookup_end":1,"configuration_diagnostics":[],"source_files":[{"path":"/__rootlight_project__/object.ts","origin":"project","file_id":fixture.primary_file.to_string(),"content_hash":fixture.content_hash.to_string()},{"path":external.path,"origin":"compiler_library","content_hash":external.content_hash.to_string()},{"path":declaration.path,"origin":"compiler_library","content_hash":declaration.content_hash.to_string()}],"library_keys":[{"source":"/__rootlight_project__/object.ts","property":range_json(full.span().start_byte(),full.span().end_byte()),"bracketed_name":range_json(name.span().start_byte(),name.span().end_byte()),"receiver":range_json(name.span().start_byte()+1,name.span().start_byte()+7),"member":range_json(name.span().start_byte()+8,name.span().end_byte()-1),"name":"iterator","receiver_target":{"path":external.path,"declaration":range_json(external.start,external.end),"name":range_json(receiver_name.start,receiver_name.end),"annotation":range_json(receiver_type.start,receiver_type.end)},"target":{"path":declaration.path,"declaration":range_json(declaration.start,declaration.end),"name":range_json(declaration_name.start,declaration_name.end),"annotation":range_json(annotation.start,annotation.end)}}]}]});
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
    let certificate = TypeScriptCompilerLibraryKey {
        field,
        bracketed_name: name.span(),
        receiver: SourceSpan::new(
            fixture.primary_file,
            name.span().start_byte() + 1,
            name.span().start_byte() + 7,
        )
        .unwrap(),
        member: SourceSpan::new(
            fixture.primary_file,
            name.span().start_byte() + 8,
            name.span().end_byte() - 1,
        )
        .unwrap(),
        name: "iterator".to_owned(),
        receiver_declaration: external,
        receiver_name,
        receiver_type,
        declaration,
        declaration_name,
        unique_symbol_annotation: annotation,
        inventory: rootlight_ir::typescript_compiler_module_inventory(
            &fixture.document.files,
            || true,
        )
        .unwrap(),
        context,
        bundle,
        profiles: vec![TypeScriptCompilerLibraryKeyProfile {
            id: "root".to_owned(),
            configuration_sources: vec![config_source],
            effective_options: content_hash(&serde_json::to_vec(&options).unwrap()),
        }],
    };
    fixture.document.extensions.push(
        rootlight_ir::new_typescript_compiler_library_key_envelope(
            fixture.document.repository,
            fixture.document.generation,
            provenance,
            full,
            &certificate,
            &parents,
        )
        .unwrap(),
    );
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
fn gaps(document: &NormalizedIrDocument) -> usize {
    document
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == GAP)
        .count()
}
fn change_proof(
    document: &mut NormalizedIrDocument,
    mutate: impl FnOnce(&mut TypeScriptCompilerLibraryKey),
) {
    let envelope = document
        .extensions
        .iter_mut()
        .find(|envelope| {
            envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE
        })
        .unwrap();
    let mut proof =
        rootlight_ir::decode_typescript_compiler_library_key_envelope(envelope).unwrap();
    mutate(&mut proof);
    *envelope = rootlight_ir::new_typescript_compiler_library_key_envelope(
        envelope.repository,
        envelope.generation,
        envelope.provenance,
        envelope.evidence.source.clone().unwrap(),
        &proof,
        &envelope.evidence.derivation,
    )
    .unwrap();
}
fn change_response(document: &mut NormalizedIrDocument, mutate: impl FnOnce(&mut Value)) {
    let index = document
        .extensions
        .iter()
        .position(|envelope| {
            rootlight_ir::decode_typescript_program_capture_envelope(envelope)
                .is_ok_and(|chunk| chunk.kind == TypeScriptProgramCaptureKind::Response)
        })
        .unwrap();
    let old = document.extensions[index].clone();
    let mut chunk = rootlight_ir::decode_typescript_program_capture_envelope(&old).unwrap();
    let mut response: Value = serde_json::from_str(&chunk.text).unwrap();
    mutate(&mut response);
    chunk.text = serde_json::to_string(&response).unwrap();
    chunk.packet_bytes = chunk.text.len();
    chunk.packet_hash = content_hash(chunk.text.as_bytes());
    let replacement = rootlight_ir::new_typescript_program_capture_envelope(
        old.repository,
        old.generation,
        old.provenance,
        chunk.provider,
        &chunk,
    )
    .unwrap();
    let id = replacement.id;
    document.extensions[index] = replacement;
    let envelope = document
        .extensions
        .iter_mut()
        .find(|envelope| {
            envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE
        })
        .unwrap();
    let proof = rootlight_ir::decode_typescript_compiler_library_key_envelope(envelope).unwrap();
    let parents = envelope
        .evidence
        .derivation
        .iter()
        .map(|parent| {
            if *parent == FactRef::Fact(old.id) {
                FactRef::Fact(id)
            } else {
                *parent
            }
        })
        .collect::<Vec<_>>();
    *envelope = rootlight_ir::new_typescript_compiler_library_key_envelope(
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
fn compiler_library_key_closes_only_the_full_gap_and_preserves_every_native_record() {
    let fixture = fixture();
    let original = fixture.document.clone();
    let result = apply(original.clone());
    assert_eq!(gaps(&result), 0);
    assert_eq!(
        result.entities,
        rootlight_ir::canonicalize_ir_document(
            original.clone(),
            &IrLimits::default(),
            &ExtensionSupport::default()
        )
        .unwrap()
        .entities
    );
    for site in &original.occurrences {
        assert!(result.occurrences.contains(site));
    }
    for edge in &original.relations {
        assert!(result.relations.contains(edge));
    }
    assert_eq!(result.occurrences.len(), original.occurrences.len());
    assert_eq!(result.relations.len(), original.relations.len());
    assert_eq!(result.files.len(), 2);
    assert_eq!(
        result
            .provenance
            .iter()
            .filter(|record| record.rule.as_deref() == Some(RULE))
            .count(),
        1
    );
    assert_eq!(apply(result.clone()), result);
    assert_eq!(
        ResolutionEngine::default()
            .apply(
                original.clone(),
                ResolverFactContext::new(content_hash(b"resolver")),
                &Cancellation::new()
            )
            .unwrap()
            .document,
        result
    );
    assert_eq!(
        ResolutionEngine::default()
            .apply_document_bounded(
                original,
                ResolverFactContext::new(content_hash(b"resolver")),
                &Cancellation::new()
            )
            .unwrap()
            .0,
        result
    );
}

#[test]
fn library_key_refuses_missing_conflicting_forged_and_unselected_witnesses() {
    let original = fixture().document;
    for mutate in [
        |proof: &mut TypeScriptCompilerLibraryKey| proof.inventory = content_hash(b"stale"),
        |proof: &mut TypeScriptCompilerLibraryKey| {
            proof.profiles[0].effective_options = content_hash(b"different")
        },
        |proof: &mut TypeScriptCompilerLibraryKey| {
            for span in [
                &mut proof.declaration,
                &mut proof.declaration_name,
                &mut proof.unique_symbol_annotation,
            ] {
                span.content_hash = content_hash(b"forged-library");
            }
        },
    ] {
        let mut changed = original.clone();
        change_proof(&mut changed, mutate);
        assert_eq!(gaps(&apply(changed)), 1);
    }
    for mutate in [
        |packet: &mut Value| {
            packet["programs"][0]
                .as_object_mut()
                .unwrap()
                .remove("library_keys");
        },
        |packet: &mut Value| {
            let row = packet["programs"][0]["library_keys"][0].clone();
            packet["programs"][0]["library_keys"]
                .as_array_mut()
                .unwrap()
                .push(row);
        },
        |packet: &mut Value| {
            packet["programs"][0]["library_keys"][0]["target"]["annotation"]["end"] = json!(1)
        },
        |packet: &mut Value| {
            packet["programs"][0]["source_files"][1]["content_hash"] =
                json!(content_hash(b"wrong").to_string())
        },
        |packet: &mut Value| {
            let mut profile = packet["programs"][0].clone();
            profile["id"] = json!("missing-profile");
            packet["programs"].as_array_mut().unwrap().push(profile);
        },
    ] {
        let mut changed = original.clone();
        change_response(&mut changed, mutate);
        assert_eq!(gaps(&apply(changed)), 1);
    }
    let mut missing_claim = original;
    let mut duplicate = missing_claim.clone();
    let prior = duplicate
        .extensions
        .iter()
        .find(|envelope| {
            envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE
        })
        .unwrap()
        .clone();
    change_proof(&mut duplicate, |proof| {
        proof.profiles[0].effective_options = content_hash(b"competitor")
    });
    duplicate.extensions.push(prior);
    assert_eq!(gaps(&apply(duplicate)), 1);
    missing_claim
        .extensions
        .retain(|envelope| envelope.namespace != rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE);
    assert_eq!(gaps(&apply(missing_claim)), 1);
}

#[test]
fn removed_proof_capture_and_exhausted_work_reopen_the_parser_gap_before_admission() {
    let original = fixture().document;
    let strong = apply(original.clone());
    let mut replaced = strong.clone();
    change_response(&mut replaced, |response| {
        response["programs"][0]["library_keys"] = json!([])
    });
    let replaced = apply(replaced);
    assert_eq!(gaps(&replaced), 1);
    assert_eq!(replaced.occurrences, strong.occurrences);
    for capture in [false, true] {
        let mut missing = strong.clone();
        missing.extensions.retain(|envelope| {
            envelope.namespace != rootlight_ir::TYPESCRIPT_COMPILER_LIBRARY_KEY_NAMESPACE
                && (!capture
                    || envelope.namespace != rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE)
        });
        let result = apply(missing);
        assert_eq!(gaps(&result), 1);
        assert_eq!(result.occurrences, strong.occurrences);
        assert_eq!(result.entities, strong.entities);
        assert!(
            !result
                .provenance
                .iter()
                .any(|record| record.rule.as_deref() == Some(RULE))
        );
    }
    let required = ResolutionEngine::default()
        .estimate_work(&original, &Cancellation::new())
        .unwrap()
        .required;
    let exact = ResolutionEngine::new(ResolutionLimits::with_work_limit(256, required).unwrap());
    let (result, estimate) = exact
        .apply_document_bounded(
            original.clone(),
            ResolverFactContext::new(content_hash(b"exact")),
            &Cancellation::new(),
        )
        .unwrap();
    assert!(estimate.fits());
    assert_eq!(gaps(&result), 0);
    // Reporting counts all three unrelated unresolved lexical sites.
    // Document application skips the bare Symbol and value references,
    // leaving one property reference after the certified stage floor.
    let stage_required = required - 3;
    let stage =
        ResolutionEngine::new(ResolutionLimits::with_work_limit(256, stage_required).unwrap());
    let (stage_result, estimate) = stage
        .apply_document_bounded(
            original.clone(),
            ResolverFactContext::new(content_hash(b"stage-floor")),
            &Cancellation::new(),
        )
        .unwrap();
    assert!(!estimate.fits());
    assert_eq!(estimate.required, stage_required + 1);
    assert_eq!(gaps(&stage_result), 0);
    let short =
        ResolutionEngine::new(ResolutionLimits::with_work_limit(256, stage_required - 1).unwrap());
    let (result, estimate) = short
        .apply_document_bounded(
            strong,
            ResolverFactContext::new(content_hash(b"short")),
            &Cancellation::new(),
        )
        .unwrap();
    assert!(!estimate.fits());
    assert_eq!(gaps(&result), 1);
    let cancellation = Cancellation::new();
    cancellation.cancel(rootlight_cancel::CancellationReason::ClientRequest);
    assert!(matches!(
        ResolutionEngine::default().apply_document(
            original,
            ResolverFactContext::new(content_hash(b"cancel")),
            &cancellation
        ),
        Err(ResolutionError::Cancelled(_))
    ));
}
