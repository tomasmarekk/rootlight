//! Local computed-key authority binds only one exact existing lexical Reference.
//! Captured const/Symbol evidence remains retractable without changing native
//! Field identities, value reads, or declaration ownership.

use super::*;
use rootlight_ir::{
    TypeScriptCompilerLibraryKeyProfile, TypeScriptCompilerLocalKey, TypeScriptProgramCaptureChunk,
    TypeScriptProgramCaptureKind,
};
use serde_json::{Value, json};

const MAIN: &str = "const key = Symbol('key');\nconst object = { [key]: value };\n";
const LIB: &str = "declare var Symbol: SymbolConstructor;";
const RULE: &str = "typescript-compiler-local-key-v1.host-selected-programs";
const GAP: &str = "typescript-computed-key-identity-unavailable";

fn range(text: &str, fragment: &str) -> (usize, usize) {
    let start = text.find(fragment).unwrap();
    (start, start + fragment.len())
}

fn fixture(text: &str, utf16: bool) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.document.version = rootlight_ir::NormalizedIrVersion::V1_3;
    let config = fixture.add_file(2, "tsconfig.json");
    let config_text = "{\"files\":[\"local.ts\"]}";
    let bytes = if utf16 {
        std::iter::once(0xfeff)
            .chain(text.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>()
    } else {
        text.as_bytes().to_vec()
    };
    fixture.content_hash = content_hash(&bytes);
    for (id, path, language, encoding, raw) in [
        (
            fixture.primary_file,
            "local.ts",
            "typescript",
            if utf16 { "utf-16le" } else { "utf-8" },
            bytes.as_slice(),
        ),
        (
            config,
            "tsconfig.json",
            "json",
            "utf-8",
            config_text.as_bytes(),
        ),
    ] {
        let file = fixture
            .document
            .files
            .iter_mut()
            .find(|file| file.id == id)
            .unwrap();
        file.path = path.to_owned();
        file.language = language.to_owned();
        file.encoding = encoding.to_owned();
        file.content_hash = content_hash(raw);
        file.byte_length = u64::try_from(raw.len()).unwrap();
        file.evidence.source = Some(source_ref(
            fixture.document.repository,
            fixture.document.generation,
            id,
            file.content_hash,
            0,
            file.byte_length,
        ));
    }
    fixture.document.provenance[0].language = "typescript".to_owned();
    fixture.document.provenance[0].tier = AnalysisTier::TierD;
    fixture.document.provenance[0].input_sources = fixture
        .document
        .files
        .iter()
        .map(|file| file.evidence.source.clone().unwrap())
        .collect();
    fixture.document.provenance[0].evidence_sources =
        fixture.document.provenance[0].input_sources.clone();
    let repository = fixture.document.repository;
    let generation = fixture.document.generation;
    let file = fixture.primary_file;
    let hash = fixture.content_hash;
    let source = |start: usize, end: usize| {
        let physical = |offset| {
            u64::try_from(if utf16 {
                2 + text[..offset].encode_utf16().count() * 2
            } else {
                offset
            })
            .unwrap()
        };
        source_ref(
            repository,
            generation,
            file,
            hash,
            physical(start),
            physical(end),
        )
    };
    let mut declarations = Vec::new();
    let lexical = if text.starts_with("function make") {
        let full = source(0, text.trim_end().len());
        let symbol = super::typescript_library_keys::native_entity(
            &mut fixture,
            "make",
            EntityKind::Function,
            None,
            full.clone(),
        );
        fixture.document.entities.last_mut().unwrap().flags.clear();
        let (start, end) = range(text, "make");
        declarations.push((
            symbol,
            source(start, end),
            full,
            None,
            "typescript.identifier.definition",
        ));
        Some(symbol)
    } else {
        None
    };
    let (start, end) = range(text, "key = Symbol('key')");
    let declaration = source(start, end);
    let declaration_name = source(start, start + 3);
    let target = super::typescript_library_keys::native_entity(
        &mut fixture,
        "key",
        EntityKind::Variable,
        lexical,
        declaration.clone(),
    );
    fixture.document.entities.last_mut().unwrap().flags.clear();
    declarations.push((
        target,
        declaration_name.clone(),
        declaration.clone(),
        lexical,
        "typescript.identifier.definition",
    ));
    let (start, end) = range(text, "{ [key]: value }");
    let object_source = source(start, end);
    let object = super::typescript_library_keys::native_entity(
        &mut fixture,
        "<object-literal>",
        EntityKind::Struct,
        None,
        object_source.clone(),
    );
    declarations.push((
        object,
        object_source.clone(),
        object_source.clone(),
        None,
        "typescript.source_object_shape.definition",
    ));
    let (start, end) = range(text, "[key]: value");
    let property = source(start, end);
    let bracket = source(start, start + 5);
    let use_source = source(start + 1, start + 4);
    let field = super::typescript_library_keys::native_entity(
        &mut fixture,
        "<computed-property>",
        EntityKind::Field,
        Some(object),
        property.clone(),
    );
    fixture.document.entities.last_mut().unwrap().display_name = "[key]".to_owned();
    declarations.push((
        field,
        bracket.clone(),
        property.clone(),
        Some(object),
        "typescript.source_object_computed_field.definition",
    ));
    for entity in &mut fixture.document.entities {
        entity.tier = AnalysisTier::TierD;
    }
    for (symbol, name, full, enclosing, label) in declarations {
        let mut definition = OccurrenceRecord {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            file,
            source: name.clone(),
            role: OccurrenceRole::Definition,
            enclosing,
            target: OccurrenceTarget::Resolved { symbol },
            syntactic_text_hash: if label == "typescript.source_object_computed_field.definition" {
                content_hash(b"[key]")
            } else if symbol == target {
                content_hash(b"key")
            } else if Some(symbol) == lexical {
                content_hash(b"make")
            } else {
                content_hash(b"{ [key]: value }")
            },
            syntax_kind: label.to_owned(),
            provenance: fixture.provenance,
            confidence: Confidence::new(900).unwrap(),
            evidence: FactEvidence {
                source: Some(full),
                derivation: Vec::new(),
            },
        };
        definition.id = rootlight_ir::derive_occurrence_record_id(&definition).unwrap();
        fixture.document.occurrences.push(definition);
    }
    for (name, source) in [
        ("key", use_source.clone()),
        ("value", source(start + 7, end)),
    ] {
        let mut reference = OccurrenceRecord {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            file,
            source: source.clone(),
            role: OccurrenceRole::Reference,
            enclosing: lexical,
            target: OccurrenceTarget::Unresolved {
                text_hash: content_hash(name.as_bytes()),
            },
            syntactic_text_hash: content_hash(name.as_bytes()),
            syntax_kind: "typescript.identifier.reference".to_owned(),
            provenance: fixture.provenance,
            confidence: Confidence::new(900).unwrap(),
            evidence: FactEvidence {
                source: Some(source),
                derivation: Vec::new(),
            },
        };
        reference.id = rootlight_ir::derive_occurrence_record_id(&reference).unwrap();
        fixture.document.occurrences.push(reference);
    }
    for (parent, child, source) in [
        (RelationEndpoint::File(file), object, object_source),
        (RelationEndpoint::Entity(object), field, property.clone()),
    ] {
        let mut edge = RelationRecord {
            id: FactId::from_bytes([0; 20]),
            repository,
            generation,
            subject: parent,
            predicate: RelationPredicate::Contains,
            object: RelationEndpoint::Entity(child),
            confidence: Confidence::new(900).unwrap(),
            evidence_kind: EvidenceKind::Syntax,
            provenance: fixture.provenance,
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
        repository,
        generation,
        source: property.clone(),
        domain: rootlight_ir::FactDomain::Relations,
        reason: rootlight_ir::SkippedRegionReason::UnsupportedConstruct,
        detail: GAP.to_owned(),
        provenance: fixture.provenance,
        evidence: FactEvidence {
            source: Some(property.clone()),
            derivation: Vec::new(),
        },
    };
    gap.id = rootlight_ir::derive_skipped_region_id(&gap).unwrap();
    fixture.document.skipped_regions.push(gap);
    let context = content_hash(b"local-key-context");
    let mut compiler = fixture.document.provenance[0].clone();
    compiler.producer_kind = ProducerKind::Compiler;
    compiler.producer =
        ProducerIdentity::new("rootlight-typescript-program", "1", context).unwrap();
    compiler.binary_digest = ContentHash::from_bytes([0xab; 32]);
    compiler.frontend_version = Some("4.9.5".to_owned());
    compiler.build_context = BuildContextIdentity::new(context);
    compiler.rule = Some("typescript.compiler-program-capture/1".to_owned());
    compiler.evidence_sources.clear();
    compiler.id = rootlight_ir::derive_provenance_record_id(&compiler).unwrap();
    let compiler_id = compiler.id;
    fixture.document.provenance.push(compiler);
    let receiver = super::typescript_library_keys::library(
        "lib.symbol.d.ts",
        LIB,
        "Symbol: SymbolConstructor",
    );
    let receiver_name = super::typescript_library_keys::library("lib.symbol.d.ts", LIB, "Symbol");
    let receiver_type =
        super::typescript_library_keys::library("lib.symbol.d.ts", LIB, "SymbolConstructor");
    let options = json!({"noEmit":true});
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
    let (initializer_start, initializer_end) = range(text, "Symbol('key')");
    let initializer = source(initializer_start, initializer_end);
    let callee = source(initializer_start, initializer_start + 6);
    let range_json = |start: usize, end: usize| json!({"start":start,"end":end});
    let (prop_start, prop_end) = range(text, "[key]: value");
    let (decl_start, decl_end) = range(text, "key = Symbol('key')");
    let request = json!({"schema":"rootlight.typescript_program_request/1","request_id":"local-key","compiler":{"version":"4.9.5","bundle_digest":"ab".repeat(32)},"profiles":[{"id":"root","config_path":"tsconfig.json"}],"sources":fixture.document.files.iter().map(|file|json!({"path":file.path,"file_id":file.id.to_string(),"content_hash":file.content_hash.to_string(),"text":if file.id==config{config_text}else{text}})).collect::<Vec<_>>(),"libraries":[{"path":"lib/lib.symbol.d.ts","text":LIB,"content_hash":content_hash(LIB.as_bytes()).to_string()}]});
    let response = json!({"schema":"rootlight.typescript_program_result/1","request_id":"local-key","compiler_version":"4.9.5","bundle_digest":"ab".repeat(32),"scope":"compiler_program_only","lookups":[{"operation":"read_file","outcome":"present","path":"/__rootlight_project__/tsconfig.json","content_hash":config_source.content_hash().to_string()}],"programs":[{"id":"root","config_path":"tsconfig.json","effective_options":options,"lookup_start":0,"configuration_lookup_end":1,"configuration_diagnostics":[],"source_files":[{"path":"/__rootlight_project__/local.ts","origin":"project","file_id":file.to_string(),"content_hash":hash.to_string()},{"path":receiver.path,"origin":"compiler_library","content_hash":receiver.content_hash.to_string()}],"local_keys":[{"source":"/__rootlight_project__/local.ts","name":"key","property":range_json(prop_start,prop_end),"bracketed_name":range_json(prop_start,prop_start+5),"key_use":range_json(prop_start+1,prop_start+4),"declaration":range_json(decl_start,decl_end),"declaration_name":range_json(decl_start,decl_start+3),"initializer":range_json(initializer_start,initializer_end),"callee":range_json(initializer_start,initializer_start+6),"receiver_target":{"path":receiver.path,"declaration":{"start":receiver.start,"end":receiver.end},"name":{"start":receiver_name.start,"end":receiver_name.end},"annotation":{"start":receiver_type.start,"end":receiver_type.end}}}]}]});
    let mut parents = vec![FactRef::Fact(compiler_id)];
    for (kind, packet) in [
        (TypeScriptProgramCaptureKind::Request, request),
        (TypeScriptProgramCaptureKind::Response, response),
    ] {
        let text = serde_json::to_string(&packet).unwrap();
        let envelope = rootlight_ir::new_typescript_program_capture_envelope(
            repository,
            generation,
            compiler_id,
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
    fixture.document.extensions.push(
        rootlight_ir::new_typescript_compiler_local_key_envelope(
            repository,
            generation,
            compiler_id,
            property,
            &TypeScriptCompilerLocalKey {
                field,
                target,
                bracketed_name: bracket.span(),
                key_use: use_source.span(),
                name: "key".to_owned(),
                declaration,
                declaration_name,
                initializer,
                callee,
                receiver_declaration: receiver,
                receiver_name,
                receiver_type,
                inventory: rootlight_ir::typescript_compiler_module_inventory(
                    &fixture.document.files,
                    || true,
                )
                .unwrap(),
                context,
                bundle: ContentHash::from_bytes([0xab; 32]),
                profiles: vec![TypeScriptCompilerLibraryKeyProfile {
                    id: "root".to_owned(),
                    configuration_sources: vec![config_source],
                    effective_options: content_hash(&serde_json::to_vec(&options).unwrap()),
                }],
            },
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
fn proof(document: &NormalizedIrDocument) -> TypeScriptCompilerLocalKey {
    rootlight_ir::decode_typescript_compiler_local_key_envelope(
        document
            .extensions
            .iter()
            .find(|envelope| {
                envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE
            })
            .unwrap(),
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
    mutate: impl FnOnce(&mut TypeScriptCompilerLocalKey),
) {
    let envelope = document
        .extensions
        .iter_mut()
        .find(|envelope| {
            envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE
        })
        .unwrap();
    let mut proof = rootlight_ir::decode_typescript_compiler_local_key_envelope(envelope).unwrap();
    mutate(&mut proof);
    *envelope = rootlight_ir::new_typescript_compiler_local_key_envelope(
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
    let mut packet: Value = serde_json::from_str(&chunk.text).unwrap();
    mutate(&mut packet);
    chunk.text = serde_json::to_string(&packet).unwrap();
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
    let new_id = replacement.id;
    document.extensions[index] = replacement;
    let envelope = document
        .extensions
        .iter_mut()
        .find(|envelope| {
            envelope.namespace == rootlight_ir::TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE
        })
        .unwrap();
    let proof = rootlight_ir::decode_typescript_compiler_local_key_envelope(envelope).unwrap();
    let parents = envelope
        .evidence
        .derivation
        .iter()
        .map(|parent| {
            if *parent == FactRef::Fact(old.id) {
                FactRef::Fact(new_id)
            } else {
                *parent
            }
        })
        .collect::<Vec<_>>();
    *envelope = rootlight_ir::new_typescript_compiler_local_key_envelope(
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
fn local_key_binds_exact_reference_in_file_closure_and_encoded_source_without_runtime_calls() {
    for (text, utf16) in [
        (MAIN.to_owned(), false),
        (
            "function make() { const key = Symbol('key'); return { [key]: value }; }\n".to_owned(),
            false,
        ),
        (format!("// λ😀\n{MAIN}"), true),
        (
            "const object = { [key]: value };\nconst key = Symbol('key');\n".to_owned(),
            false,
        ),
    ] {
        let fixture = fixture(&text, utf16);
        let certificate = proof(&fixture.document);
        let entities = fixture.document.entities.clone();
        let original = fixture
            .document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Reference && site.source.span() == certificate.key_use
            })
            .unwrap()
            .clone();
        let result = apply(fixture.document.clone());
        assert_eq!(gaps(&result), 0);
        for entity in entities {
            assert!(result.entities.contains(&entity));
        }
        let reference = result
            .occurrences
            .iter()
            .find(|site| site.source == original.source && site.role == OccurrenceRole::Reference)
            .unwrap();
        assert_eq!(
            reference.target,
            OccurrenceTarget::Resolved {
                symbol: certificate.target
            }
        );
        assert_eq!(reference.enclosing, original.enclosing);
        assert_eq!(reference.syntax_kind, original.syntax_kind);
        assert_eq!(reference.evidence, original.evidence);
        assert_eq!(reference.confidence.get(), 900);
        assert_eq!(
            result
                .relations
                .iter()
                .filter(|edge| edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(reference.id)
                    && edge.object == RelationEndpoint::Entity(certificate.target))
                .count(),
            1
        );
        assert!(
            !result
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls)
        );
        assert_eq!(apply(result.clone()), result);
        assert_eq!(
            ResolutionEngine::default()
                .apply(
                    fixture.document.clone(),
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
                    fixture.document,
                    ResolverFactContext::new(content_hash(b"resolver")),
                    &Cancellation::new()
                )
                .unwrap()
                .0,
            result
        );
    }
}

#[test]
fn local_key_refuses_competing_profiles_native_shadow_and_missing_checker_observation() {
    let original = fixture(MAIN, false).document;
    for mutate in [
        |proof: &mut TypeScriptCompilerLocalKey| proof.inventory = content_hash(b"stale"),
        |proof: &mut TypeScriptCompilerLocalKey| {
            proof.profiles[0].effective_options = content_hash(b"other-options")
        },
        |proof: &mut TypeScriptCompilerLocalKey| {
            for span in [
                &mut proof.receiver_declaration,
                &mut proof.receiver_name,
                &mut proof.receiver_type,
            ] {
                span.content_hash = content_hash(b"other-library")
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
                .remove("local_keys");
        },
        |packet: &mut Value| packet["programs"][0]["local_keys"] = json!([]),
        |packet: &mut Value| {
            let duplicate = packet["programs"][0]["local_keys"][0].clone();
            packet["programs"][0]["local_keys"]
                .as_array_mut()
                .unwrap()
                .push(duplicate);
        },
        |packet: &mut Value| packet["lookups"][0]["outcome"] = json!("not_admitted"),
        |packet: &mut Value| packet["programs"][0]["local_keys"][0]["callee"]["end"] = json!(1),
    ] {
        let mut changed = original.clone();
        change_response(&mut changed, mutate);
        assert_eq!(gaps(&apply(changed)), 1);
    }
    let mut shadow = original;
    let certificate = proof(&shadow);
    let definition = shadow
        .occurrences
        .iter_mut()
        .find(|site| {
            site.role == OccurrenceRole::Definition
                && site.target
                    == OccurrenceTarget::Resolved {
                        symbol: certificate.target,
                    }
        })
        .unwrap();
    definition.source = SourceRef::new(
        definition.source.repository(),
        definition.source.generation(),
        SourceSpan::new(definition.file, 0, 3).unwrap(),
        definition.source.content_hash(),
        None,
    );
    definition.id = rootlight_ir::derive_occurrence_record_id(definition).unwrap();
    assert_eq!(gaps(&apply(shadow)), 1);
}

#[test]
fn removed_or_replaced_local_proof_retracts_owned_binding_and_reopens_native_gap() {
    let original = fixture(MAIN, false).document;
    let strong = apply(original.clone());
    for capture in [false, true] {
        let mut missing = strong.clone();
        missing.extensions.retain(|envelope| {
            envelope.namespace != rootlight_ir::TYPESCRIPT_COMPILER_LOCAL_KEY_NAMESPACE
                && (!capture
                    || envelope.namespace != rootlight_ir::TYPESCRIPT_PROGRAM_CAPTURE_NAMESPACE)
        });
        let result = apply(missing);
        assert_eq!(gaps(&result), 1);
        assert!(
            !result
                .provenance
                .iter()
                .any(|record| record.rule.as_deref() == Some(RULE))
        );
        assert_eq!(result.entities, strong.entities);
    }
    let mut replaced = strong;
    change_response(&mut replaced, |packet| {
        packet["programs"][0]["local_keys"] = json!([])
    });
    assert_eq!(gaps(&apply(replaced)), 1);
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
    let (short, estimate) =
        ResolutionEngine::new(ResolutionLimits::with_work_limit(256, 1).unwrap())
            .apply_document_bounded(
                original.clone(),
                ResolverFactContext::new(content_hash(b"short")),
                &Cancellation::new(),
            )
            .unwrap();
    assert!(!estimate.fits());
    assert_eq!(gaps(&short), 1);
    let cancellation = Cancellation::new();
    cancellation.cancel(CancellationReason::ClientRequest);
    assert!(matches!(
        ResolutionEngine::default().apply_document(
            original,
            ResolverFactContext::new(content_hash(b"cancel")),
            &cancellation
        ),
        Err(ResolutionError::Cancelled(_))
    ));
}
