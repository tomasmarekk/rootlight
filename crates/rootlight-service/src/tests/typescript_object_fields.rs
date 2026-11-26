//! Written object bundles survive ordinary indexing, edits, and durable reopen.
//! Public queries and byte reads distinguish declared Fields from spread operations.

use super::*;
use rootlight_ir::{ContainerRef, EntityFlag, RelationEndpoint};
use std::collections::{BTreeMap, BTreeSet};

const PATH: &str = "objects.ts";
const SOURCE: &str = concat!(
    "// λ😀 physical source\r\n",
    "const value = 1;\r\nconst shorthand = value;\r\nconst spread = {};\r\n",
    "export const object = {\r\n",
    "  plain: value,\r\n  'quoted-key': value,\r\n  4: value,\r\n",
    "  nested: { child: value },\r\n",
    "  [value]: value,\r\n  shorthand,\r\n  ...spread\r\n};\r\n",
    "const bare = plain;\r\n",
);

#[test]
fn default_object_binding_preserves_the_written_shape_in_deep_indexing() {
    const OPERAND: &str = "{ value: 1 }";
    let source = durable_test_tempdir();
    let file = source.path().join("object.ts");
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        2,
        paths.state_dir(),
        super::typescript_computed_methods::source_project(),
        &deadline(),
    )
    .unwrap();
    for body in [
        "export default { value: 1 };",
        "export default ({ value: 1 }) as { value: number };",
    ] {
        fs::write(&file, body).unwrap();
        let receipt = service
            .index_repository_with_mode(source.path(), FirstSliceIndexMode::Deep, &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(receipt.generation)
            .unwrap();
        let document = snapshot.document();
        let lo = u64::try_from(body.find(OPERAND).unwrap()).unwrap();
        let hi = lo + u64::try_from(OPERAND.len()).unwrap();
        let operand_rows = document
            .entities
            .iter()
            .filter(|entity| {
                entity.evidence.source.as_ref().is_some_and(|source| {
                    let span = source.span();
                    span.start_byte() == lo && span.end_byte() == hi
                }) && matches!(entity.kind, EntityKind::Struct | EntityKind::Export)
            })
            .collect::<Vec<_>>();
        let [shape, export] = [EntityKind::Struct, EntityKind::Export].map(|kind| {
            let matches = operand_rows
                .iter()
                .copied()
                .filter(|entity| entity.kind == kind)
                .collect::<Vec<_>>();
            let [exact] = matches.as_slice() else {
                panic!("expected one {kind:?} at the written operand: {matches:?}");
            };
            *exact
        });
        assert_eq!(shape.canonical_name, "<object-literal>");
        assert_eq!(export.canonical_name, "default");
        assert_eq!(export.tier, rootlight_ir::AnalysisTier::TierB);
        let field = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Field
                    && entity.canonical_name == "value"
                    && entity.container == Some(ContainerRef::Entity(shape.id))
            })
            .unwrap();
        assert!(document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(shape.id)
                && edge.object == RelationEndpoint::Entity(field.id)
        }));
    }
}

fn encoded(text: &str) -> Vec<u8> {
    std::iter::once(0xfeff)
        .chain(text.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn inspect(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    text: &str,
) -> BTreeMap<String, SymbolId> {
    let raw = encoded(text);
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    let file = document
        .files
        .iter()
        .find(|file| file.path == PATH)
        .unwrap();
    assert_eq!(file.encoding, "utf-16le");
    assert_eq!(file.content_hash, content_hash(&raw));
    assert_eq!(file.byte_length, u64::try_from(raw.len()).unwrap());
    let reference = |start: usize, end: usize| {
        let physical =
            |offset: usize| u64::try_from(2 + text[..offset].encode_utf16().count() * 2).unwrap();
        SourceRef::new(
            receipt.repository,
            receipt.generation,
            SourceSpan::new(file.id, physical(start), physical(end)).unwrap(),
            content_hash(&raw),
            None,
        )
    };
    let mut reads = vec![file.evidence.source.clone().unwrap()];
    let mut identities = BTreeMap::new();
    let mut shapes = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Struct && entity.canonical_name == "<object-literal>"
        })
        .collect::<Vec<_>>();
    shapes.sort_by_key(|shape| shape.evidence.source.as_ref().unwrap().span());
    assert_eq!(shapes.len(), 3);
    for (ordinal, shape) in shapes.into_iter().enumerate() {
        assert_eq!(shape.flags, [EntityFlag::Synthetic]);
        assert_eq!(shape.container, Some(ContainerRef::File(file.id)));
        let full = shape.evidence.source.as_ref().unwrap();
        assert_eq!(full.generation(), receipt.generation);
        assert_eq!(full.content_hash(), file.content_hash);
        let explained = service
            .symbol_explain(receipt.generation, shape.id, &deadline())
            .unwrap();
        assert!(explained.data.execution.is_complete());
        assert_eq!(&explained.data.entity, shape);
        assert!(explained.data.signature.is_none());
        let definitions = explained
            .data
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol: shape.id })
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert_eq!(
            definitions[0].syntax_kind,
            "typescript.source_object_shape.definition"
        );
        assert_eq!(&definitions[0].source, full);
        assert_eq!(definitions[0].enclosing, None);
        assert_eq!(definitions[0].evidence.source.as_ref(), Some(full));
        assert_eq!(
            explained
                .data
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::File(file.id)
                        && edge.object == RelationEndpoint::Entity(shape.id)
                        && edge.evidence.source.as_ref() == Some(full)
                })
                .count(),
            1
        );
        identities.insert(format!("shape:{ordinal}"), shape.id);
        reads.push(full.clone());
    }
    let nested_start = text.find("nested: ").unwrap();
    let nested_end = nested_start + text[nested_start..].find("},").unwrap() + 1;
    let nested = &text[nested_start..nested_end];
    for (canonical, name, pair) in [
        ("plain", "plain", "plain: value"),
        ("quoted-key", "'quoted-key'", "'quoted-key': value"),
        ("4", "4", "4: value"),
        ("nested", "nested", nested),
        ("child", "child", "child: value"),
        ("shorthand", "shorthand", "shorthand,"),
        ("<computed-property>", "[value]", "[value]: value"),
    ] {
        let shorthand = canonical == "shorthand";
        let computed = canonical == "<computed-property>";
        let start = if shorthand {
            text.rfind(pair).unwrap()
        } else {
            text.find(pair).unwrap()
        };
        let name_source = reference(start, start + name.len());
        let full = reference(
            start,
            start + if shorthand { name.len() } else { pair.len() },
        );
        let fields = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Field
                    && entity.canonical_name == canonical
                    && entity.evidence.source.as_ref() == Some(&full)
            })
            .collect::<Vec<_>>();
        assert_eq!(fields.len(), 1, "one exact object Field for {canonical}");
        let field = fields[0];
        assert_eq!(field.flags.contains(&EntityFlag::Synthetic), computed);
        assert_eq!(field.display_name, name);
        let Some(ContainerRef::Entity(owner)) = field.container else {
            panic!("Field has its exact source shape")
        };
        let explained = service
            .symbol_explain(receipt.generation, field.id, &deadline())
            .unwrap();
        assert!(explained.data.execution.is_complete());
        assert_eq!(&explained.data.entity, field);
        assert!(explained.data.signature.is_none());
        let definitions = explained
            .data
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol: field.id })
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0].source, name_source);
        assert_eq!(definitions[0].enclosing, Some(owner));
        assert_eq!(definitions[0].evidence.source.as_ref(), Some(&full));
        assert_eq!(
            explained
                .data
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(owner)
                        && edge.object == RelationEndpoint::Entity(field.id)
                        && edge.evidence.source.as_ref() == Some(&full)
                })
                .count(),
            1
        );
        let value_reads = document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference && site.source == name_source)
            .collect::<Vec<_>>();
        if shorthand {
            assert_eq!(
                definitions[0].syntax_kind,
                "typescript.source_object_shorthand_field.definition"
            );
            assert_eq!(value_reads.len(), 1);
            assert_eq!(
                value_reads[0].syntax_kind,
                "typescript.identifier.reference"
            );
            assert_ne!(value_reads[0].enclosing, Some(owner));
            assert_ne!(value_reads[0].enclosing, Some(field.id));
        } else {
            assert!(value_reads.is_empty());
        }
        if computed {
            assert_eq!(field.flags, [EntityFlag::Synthetic]);
            assert_eq!(
                definitions[0].syntax_kind,
                "typescript.source_object_computed_field.definition"
            );
            assert!(document.skipped_regions.iter().any(|gap| {
                gap.domain == rootlight_ir::FactDomain::Relations
                    && gap.detail == "typescript-computed-key-identity-unavailable"
                    && gap.source == full
                    && gap.evidence.source.as_ref() == Some(&full)
            }));
        }
        identities.insert(format!("field:{canonical}"), field.id);
        reads.extend([name_source, full]);
    }
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field)
            .count(),
        7
    );
    let member_gaps = document
        .skipped_regions
        .iter()
        .filter(|gap| {
            gap.detail == "typescript-object-member-structure-unavailable"
                && gap.domain == rootlight_ir::FactDomain::Entities
        })
        .collect::<Vec<_>>();
    assert!(member_gaps.is_empty());
    {
        let member = "...spread";
        let start = text.find(member).unwrap();
        let full = reference(start, start + member.len());
        let envelopes = document
            .extensions
            .iter()
            .filter(|row| {
                row.namespace == rootlight_ir::TYPESCRIPT_OBJECT_SPREAD_NAMESPACE
                    && row.evidence.source.as_ref() == Some(&full)
            })
            .collect::<Vec<_>>();
        assert_eq!(envelopes.len(), 1);
        let spread = rootlight_ir::decode_typescript_object_spread_envelope(envelopes[0]).unwrap();
        assert_eq!(
            spread.properties,
            rootlight_ir::TypeScriptObjectSpreadProperties::Unexpanded
        );
        assert_eq!(
            spread.operand,
            reference(start + 3, start + member.len()).span()
        );
        let owner = document
            .entities
            .iter()
            .find(|entity| entity.id == spread.object)
            .unwrap();
        assert_eq!(owner.kind, EntityKind::Struct);
        assert_eq!(owner.canonical_name, "<object-literal>");
        let outer = owner.evidence.source.as_ref().unwrap().span();
        assert!(outer.start_byte() < full.span().start_byte());
        assert!(full.span().end_byte() < outer.end_byte());
        reads.push(full);
    }
    let bundle = identities.values().copied().collect::<BTreeSet<_>>();
    assert!(
        !document
            .occurrences
            .iter()
            .any(|site| site.role != OccurrenceRole::Definition
                && match &site.target {
                    OccurrenceTarget::Resolved { symbol } => bundle.contains(symbol),
                    OccurrenceTarget::Candidates { symbols, .. } =>
                        symbols.iter().any(|symbol| bundle.contains(symbol)),
                    _ => false,
                })
    );
    assert_eq!(
        document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Reference
                && site.syntactic_text_hash == content_hash(b"value"))
            .count(),
        7
    );
    assert!(
        !document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls)
    );
    for batch in reads.chunks(16) {
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                batch.to_vec(),
                SourceReadOptions::new()
                    .with_context_lines_before(0)
                    .with_context_lines_after(0)
                    .with_encoding(SourceEncoding::Bytes),
                FirstSliceBudget::default(),
                &deadline(),
            )
            .unwrap();
        assert!(read.data.execution.is_complete());
        assert_eq!(read.data.chunks.len(), batch.len());
        for (chunk, expected) in read.data.chunks.iter().zip(batch) {
            assert_eq!(&chunk.reference, expected);
            assert_eq!(
                chunk.bytes,
                raw[usize::try_from(expected.span().start_byte()).unwrap()
                    ..usize::try_from(expected.span().end_byte()).unwrap()]
            );
        }
    }
    identities
}

#[test]
fn object_fields_and_member_gaps_survive_noop_value_edits_restore_and_reopen() {
    let root = durable_test_tempdir();
    fs::write(root.path().join(PATH), encoded(SOURCE)).unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let policy = FirstSliceStoragePolicy::resolve_user_config(
        Some("version = \"1.3\"\n[storage]\nretained_generations = 4\n"),
        4,
    )
    .unwrap();
    let mut service =
        FirstSliceService::new_durable_with_policy(policy.clone(), paths.state_dir(), &deadline())
            .unwrap();
    let first = service.index_repository(root.path(), &deadline()).unwrap();
    let expected = inspect(&service, &first, SOURCE);
    let noop = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(noop.generation, first.generation);
    assert_eq!(inspect(&service, &noop, SOURCE), expected);
    let changed = SOURCE.replace("child: value", "/* body λ😀 */ child: value");
    fs::write(root.path().join(PATH), encoded(&changed)).unwrap();
    let edited = service.index_repository(root.path(), &deadline()).unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(inspect(&service, &edited, &changed), expected);
    fs::write(root.path().join(PATH), encoded(SOURCE)).unwrap();
    let restored = service.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(inspect(&service, &restored, SOURCE), expected);
    drop(service);
    let mut reopened =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    assert_eq!(
        reopened.active_generation_for(restored.repository),
        Some(restored.generation)
    );
    for (receipt, text) in [
        (&first, SOURCE),
        (&edited, changed.as_str()),
        (&restored, SOURCE),
    ] {
        assert_eq!(inspect(&reopened, receipt, text), expected);
    }
    let noop = reopened.index_repository(root.path(), &deadline()).unwrap();
    assert_eq!(noop.generation, restored.generation);
}

const JAVASCRIPT_STATIC_BUNDLE_SOURCE: &str = concat!(
    "const value = 1, key = 2, shorthand = 3, peer = {}, lexical = 4;\n",
    "export const object = { token: value, 'quoted-key': value, 4: value, ",
    "nested: { inner: value }, token: value, lexical: value, [key]: value, ",
    "shorthand, ...peer, render(argument) { return argument } };\n",
    "export const bare = token; export const actual = lexical;\n",
);

fn javascript_static_bundle_fixture() -> (NormalizedIrDocument, NormalizedIrDocument) {
    use rootlight_adapter_sdk::{
        AnalysisUnitId, BuildTargetId, EncodingId, GenerationBoundSnapshot, LanguageId,
        MemoryAdmissionPolicy, ParseProvider, ProjectAnalysisLimits, ProjectSourceInput,
        execute_project_analysis,
    };
    let source = JAVASCRIPT_STATIC_BUNDLE_SOURCE;
    let (native, _) = structural_refinement_fixture("js", source);
    let file = &native.files[0];
    let snapshot = SourceSnapshot::from_persisted(
        native.repository,
        RelativePath::parse(Path::new(&file.path)).unwrap(),
        file.id,
        file.content_hash,
        source.as_bytes().to_vec(),
    )
    .unwrap();
    let full = SourceRef::new(
        native.repository,
        native.generation,
        SourceSpan::new(file.id, 0, file.byte_length).unwrap(),
        file.content_hash,
        None,
    );
    let input = ProjectSourceInput::new(
        GenerationBoundSnapshot::new(&snapshot, &full).unwrap(),
        LanguageId::new("javascript").unwrap(),
        EncodingId::utf8(),
        false,
        Vec::new(),
    );
    let parser = TreeSitterProvider::new(parser_config(64 * 1024).unwrap()).unwrap();
    let limits =
        provider_analysis_limits(&analysis_limits(64 * 1024).unwrap(), parser.capabilities())
            .unwrap()
            .with_project_limits(
                ProjectAnalysisLimits::new(1, 256 * 1024, 64 * 1024, 64, 128 * 1024, 128, 128)
                    .unwrap(),
            );
    let context = BuildContextIdentity::new(first_slice_build_context());
    let manifest = b"javascript-static-object-service-fixture";
    let config = content_hash(manifest);
    let analyzer = rootlight_adapters::SemanticProjectAnalyzer::new(
        SemanticProjectLanguage::JavaScript,
        Arc::new(parser),
        ProducerIdentity::new("rootlight-javascript-object-test", "1.0.0", config).unwrap(),
        content_hash(b"javascript-static-object-test-binary"),
        context,
    )
    .unwrap();
    let request = rootlight_adapter_sdk::ProjectAnalysisRequest::new(
        AnalysisUnitId::new("fixture.javascript-static-object").unwrap(),
        BuildTargetId::new("//fixture:javascript-static-object").unwrap(),
        context,
        config,
        manifest,
        vec![input],
        AnalysisTier::TierB,
        &limits,
    )
    .unwrap();
    let project = execute_project_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap()
    .document()
    .clone();
    (native, project)
}

#[test]
fn javascript_static_bundles_survive_project_refinement_and_final_resolution() {
    let (native, project) = javascript_static_bundle_fixture();
    let documents = std::slice::from_ref(&native);
    let certified =
        crate::native_type_shapes::NativeTypeShapes::collect(documents, &deadline()).unwrap();
    let fields = native
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Field)
        .map(|entity| entity.id)
        .collect::<BTreeSet<_>>();
    assert_eq!(fields.len(), 8);
    assert_eq!(certified.declarations(), &fields);
    assert!(
        !project
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field
                || entity.canonical_name == "<object-literal>")
    );
    assert!(
        crate::missing_structural_declaration_count_excluding(
            documents,
            &project,
            true,
            &BTreeSet::new(),
        )
        .unwrap()
            > 0
    );
    assert_eq!(
        crate::missing_structural_declaration_count_excluding(
            documents,
            &project,
            true,
            certified.declarations(),
        )
        .unwrap(),
        0
    );
    certified
        .validate_project_owners(&project, &deadline())
        .unwrap();
    let refined = crate::refinement::retain_structural_occurrences(
        project,
        documents,
        &IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    let bundle = native
        .entities
        .iter()
        .filter(|entity| fields.contains(&entity.id) || entity.canonical_name == "<object-literal>")
        .map(|entity| entity.id)
        .collect::<BTreeSet<_>>();
    let contains = native.relations.iter().filter(|edge| {
        edge.predicate == RelationPredicate::Contains
            && matches!(edge.object, RelationEndpoint::Entity(symbol) if bundle.contains(&symbol))
    }).collect::<Vec<_>>();
    assert!(
        contains
            .iter()
            .any(|edge| matches!(edge.subject, RelationEndpoint::Entity(_))
                && !refined.relations.contains(edge)),
        "generic occurrence refinement cannot replace bundle retention"
    );
    let gaps = native
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "javascript-object-member-structure-unavailable")
        .collect::<Vec<_>>();
    assert_eq!(gaps.len(), 2);
    assert!(
        gaps.iter()
            .all(|gap| !refined.skipped_regions.contains(gap))
    );
    let composed = certified
        .retain(refined, &IrLimits::default(), &deadline())
        .unwrap();
    for entity in native
        .entities
        .iter()
        .filter(|entity| bundle.contains(&entity.id))
    {
        assert!(composed.entities.contains(entity));
        let definitions = native
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol: entity.id })
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert!(composed.occurrences.contains(definitions[0]));
        let claims = native
            .extensions
            .iter()
            .filter(|envelope| {
                envelope.namespace == rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE
                    && envelope.evidence.derivation == [rootlight_ir::FactRef::Entity(entity.id)]
            })
            .collect::<Vec<_>>();
        assert_eq!(claims.len(), 1);
        assert!(composed.extensions.contains(claims[0]));
    }
    assert!(
        contains
            .into_iter()
            .all(|edge| composed.relations.contains(edge))
    );
    assert!(
        gaps.into_iter()
            .all(|gap| composed.skipped_regions.contains(gap))
    );
    let source = JAVASCRIPT_STATIC_BUNDLE_SOURCE;
    for (marker, skip, name) in [
        ("[key]", 1, "key"),
        ("shorthand,", 0, "shorthand"),
        ("...peer", 3, "peer"),
    ] {
        let start = u64::try_from(source.find(marker).unwrap() + skip).unwrap();
        assert_eq!(
            composed
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Reference
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + u64::try_from(name.len()).unwrap())
                .count(),
            1
        );
    }
    let bare_start = u64::try_from(source.rfind("token;").unwrap()).unwrap();
    let bare_source = composed
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Reference && site.source.span().start_byte() == bare_start
        })
        .unwrap()
        .source
        .clone();
    let final_document = crate::apply_bounded_resolution(
        composed.clone(),
        ResolutionLimits::default(),
        ResolverFactContext::new(content_hash(RESOLVER_BINARY_SEED)),
        &deadline(),
    )
    .unwrap();
    let shorthand_start = u64::try_from(source.find("shorthand,").unwrap()).unwrap();
    let shorthand = final_document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "shorthand")
        .unwrap();
    assert!(final_document.occurrences.iter().any(|site| {
        site.role == OccurrenceRole::Reference
            && site.source.span().start_byte() == shorthand_start
            && site.source.span().end_byte() == shorthand_start + 9
            && site.target
                == (OccurrenceTarget::Resolved {
                    symbol: shorthand.id,
                })
    }));
    let bare = final_document
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::Reference && site.source == bare_source)
        .unwrap();
    assert!(matches!(bare.target, OccurrenceTarget::Unresolved { .. }));
    assert!(!final_document.relations.iter().any(|edge| edge.predicate == RelationPredicate::RefersTo
        && edge.subject == RelationEndpoint::Occurrence(bare.id)
        && matches!(edge.object, RelationEndpoint::Entity(symbol) if fields.contains(&symbol))));
    let actual_start = u64::try_from(source.rfind("lexical;").unwrap()).unwrap();
    let lexical = final_document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "lexical")
        .unwrap();
    let actual = final_document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Reference
                && site.source.span().start_byte() == actual_start
        })
        .unwrap();
    assert_eq!(
        actual.target,
        OccurrenceTarget::Resolved { symbol: lexical.id }
    );
    assert!(
        !final_document
            .occurrences
            .iter()
            .any(|site| site.role != OccurrenceRole::Definition
                && match &site.target {
                    OccurrenceTarget::Resolved { symbol } => bundle.contains(symbol),
                    OccurrenceTarget::Candidates { symbols, .. } =>
                        symbols.iter().any(|symbol| bundle.contains(symbol)),
                    OccurrenceTarget::Unresolved { .. } => false,
                })
    );
    assert!(!final_document.extensions.iter().any(|envelope| matches!(
        envelope.namespace.as_str(),
        rootlight_ir::TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE
            | rootlight_ir::TYPESCRIPT_OBJECT_SPREAD_NAMESPACE
    )));
    rootlight_ir::validate_ir_document(
        &final_document,
        &IrLimits::default(),
        &ExtensionSupport::default(),
    )
    .unwrap();
    let repeated = certified
        .retain(composed.clone(), &IrLimits::default(), &deadline())
        .unwrap();
    assert_eq!(repeated, composed);
}

#[test]
fn javascript_static_bundles_reject_cross_language_and_wrong_owner_proofs() {
    let (original, _) = javascript_static_bundle_fixture();
    let shape = original
        .entities
        .iter()
        .find(|entity| entity.canonical_name == "<object-literal>")
        .unwrap()
        .id;
    let field = original
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "token")
        .unwrap()
        .id;
    for mutation in 0..7 {
        let mut native = original.clone();
        match mutation {
            0 | 1 => {
                let symbol = if mutation == 0 { shape } else { field };
                let site = native
                    .occurrences
                    .iter_mut()
                    .find(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.target == (OccurrenceTarget::Resolved { symbol })
                    })
                    .unwrap();
                site.syntax_kind = if mutation == 0 {
                    "typescript.source_object_shape.definition"
                } else {
                    "typescript.source_object_field.property_identifier.definition"
                }
                .to_owned();
                site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
            }
            2 => {
                let edge = native
                    .relations
                    .iter_mut()
                    .find(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.object == RelationEndpoint::Entity(field)
                    })
                    .unwrap();
                edge.subject = RelationEndpoint::File(native.files[0].id);
                edge.id = rootlight_ir::derive_relation_record_id(edge).unwrap();
            }
            3 => native.files[0].content_hash = content_hash(b"stale native file"),
            4 => {
                let producer = native
                    .entities
                    .iter()
                    .find(|entity| entity.id == field)
                    .unwrap()
                    .provenance;
                native
                    .provenance
                    .iter_mut()
                    .find(|row| row.id == producer)
                    .unwrap()
                    .language = "typescript".to_owned();
            }
            5 => {
                let gap = native
                    .skipped_regions
                    .iter_mut()
                    .find(|gap| gap.detail == "javascript-object-member-structure-unavailable")
                    .unwrap();
                gap.detail = "typescript-object-member-structure-unavailable".to_owned();
                gap.id = rootlight_ir::derive_skipped_region_id(gap).unwrap();
            }
            6 => {
                let entity = native
                    .entities
                    .iter_mut()
                    .find(|entity| entity.id == field)
                    .unwrap();
                entity.flags = vec![EntityFlag::Synthetic];
            }
            _ => unreachable!(),
        }
        assert!(
            matches!(
                crate::native_type_shapes::NativeTypeShapes::collect(&[native], &deadline()),
                Err(FirstSliceError::Identity)
            ),
            "mutation {mutation}"
        );
    }
}

#[test]
fn javascript_static_bundle_retention_checks_edge_gap_quotas_and_cancellation() {
    let (native, project) = javascript_static_bundle_fixture();
    let documents = std::slice::from_ref(&native);
    let certified =
        crate::native_type_shapes::NativeTypeShapes::collect(documents, &deadline()).unwrap();
    let refined = crate::refinement::retain_structural_occurrences(
        project,
        documents,
        &IrLimits::default(),
        &deadline(),
    )
    .unwrap();
    let unchanged = refined.clone();
    for resource in 0..2 {
        let mut limits = IrLimits::default();
        if resource == 0 {
            limits.max_relations = refined.relations.len();
        } else {
            limits.max_skipped_regions = refined.skipped_regions.len();
        }
        assert!(matches!(
            certified.retain(refined.clone(), &limits, &deadline()),
            Err(FirstSliceError::ResourceLimit { .. })
        ));
        assert_eq!(refined, unchanged);
    }
    let cancelled = Cancellation::new();
    cancelled.cancel(rootlight_cancel::CancellationReason::ClientRequest);
    assert!(matches!(
        certified.retain(refined.clone(), &IrLimits::default(), &cancelled),
        Err(FirstSliceError::Cancelled(_))
    ));
    assert_eq!(refined, unchanged);
}
