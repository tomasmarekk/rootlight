//! Exact named-import bindings recovered from overlapping project partitions.
//! Primary partitions own declarations and occurrences; the complete supplemental
//! pair may repair a statement field only with matching retained source custody.

use super::*;

struct PartitionFixture {
    primary: FirstSliceProjectAnalysis,
    supplemental: NormalizedIrDocument,
    imported: SourceSpan,
    local: SourceSpan,
    origin: FileId,
    targets: BTreeSet<SymbolId>,
}

#[derive(Clone, Copy)]
enum BindingKind {
    Function,
    SingletonFunction,
    Interface,
}

fn fixture(
    prefix: &str,
    original: &str,
    alias: &str,
    exported: bool,
    mapped: bool,
) -> PartitionFixture {
    fixture_kind(
        prefix,
        original,
        alias,
        exported,
        mapped,
        BindingKind::Function,
    )
}

fn fixture_kind(
    prefix: &str,
    original: &str,
    alias: &str,
    exported: bool,
    mapped: bool,
    kind: BindingKind,
) -> PartitionFixture {
    fixture_kind_with_body(prefix, original, alias, exported, mapped, kind, "")
}

fn fixture_kind_with_body(
    prefix: &str,
    original: &str,
    alias: &str,
    exported: bool,
    mapped: bool,
    kind: BindingKind,
    body: &str,
) -> PartitionFixture {
    let directory = TempDir::new().unwrap();
    let visibility = if exported { "export " } else { "" };
    let provider = match kind {
        BindingKind::Function => format!(
            "{prefix}{visibility}function {original}(value: number): number;\n\
         {visibility}function {original}(value: string): string;\n\
         {visibility}function {original}(value: any): any {{ return value; }}\n"
        ),
        BindingKind::SingletonFunction => format!(
            "{prefix}{visibility}function {original}(value: number): number {{ return value; }}\n"
        ),
        BindingKind::Interface => {
            format!("{prefix}{visibility}interface {original} {{ value: number }}\n")
        }
    };
    let type_only = if matches!(kind, BindingKind::Interface) {
        "type "
    } else {
        ""
    };
    let consumer = format!(
        "{prefix}import {type_only}{{ {original} as {alias} }} from 'engine/origin';\n{body}"
    );
    let root = if mapped {
        r#"{"compilerOptions":{"baseUrl":".","paths":{"engine/*":["src/engine/*"]}}}"#
    } else {
        r#"{"compilerOptions":{"baseUrl":".","paths":{"engine/*":["absent/*"]}}}"#
    };
    let child = r#"{"extends":"../tsconfig.json","compilerOptions":{"types":["node"]}}"#;
    let decoy = format!("export function {alias}(value: number): number {{ return value + 1; }}\n");
    let mut sources = vec![
        ("src/engine/origin.ts", provider.as_str()),
        ("test/client.ts", consumer.as_str()),
        ("tsconfig.json", root),
        ("test/tsconfig.json", child),
    ];
    if matches!(kind, BindingKind::SingletonFunction) {
        sources.push(("src/decoy.ts", decoy.as_str()));
    }
    write_language_fixture(directory.path(), &sources);
    let mut service = FirstSliceService::new(4).unwrap();
    let receipt = service
        .index_repository(directory.path(), &deadline())
        .unwrap();
    let native = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap()
        .document()
        .clone();
    let encoded = serde_json::json!({"configs": [
        {"path": "tsconfig.json", "content_hash": content_hash(root.as_bytes()), "content": root},
        {"path": "test/tsconfig.json", "content_hash": content_hash(child.as_bytes()), "content": child},
    ]});
    let mut manifest = b"named-import-partition-fixture".to_vec();
    manifest.extend_from_slice(PROJECT_MODULE_RESOLUTION_MARKER);
    manifest.extend_from_slice(&serde_json::to_vec(&encoded).unwrap());
    let analyze = |paths: &[&str]| {
        let mut inputs = native
            .files
            .iter()
            .filter(|file| paths.contains(&file.path.as_str()))
            .map(|file| {
                let bytes = sources
                    .iter()
                    .find(|(path, _)| *path == file.path)
                    .unwrap()
                    .1;
                FirstSliceProjectInput {
                    file: file.id,
                    path: file.path.as_str(),
                    content_hash: file.content_hash,
                    source: bytes.as_bytes(),
                    generated: false,
                    origins: &[],
                }
            })
            .collect::<Vec<_>>();
        inputs.sort_unstable_by(|left, right| left.path().cmp(right.path()));
        SourceBackedModuleNamesProject
            .analyze(
                FirstSliceProjectAnalysisRequest {
                    repository: native.repository,
                    generation: native.generation,
                    language: "typescript",
                    build_context: first_slice_build_context(),
                    context_manifest: &manifest,
                    inputs: &inputs,
                    typescript_routes: None,
                },
                &deadline(),
            )
            .unwrap()
            .into_parts()
            .0
            .remove(0)
    };
    let provider_document = analyze(&["src/engine/origin.ts"]);
    let consumer_document = analyze(&["test/client.ts"]);
    let mut complete_paths = vec!["src/engine/origin.ts", "test/client.ts"];
    if matches!(kind, BindingKind::SingletonFunction) {
        complete_paths.push("src/decoy.ts");
    }
    let supplemental = analyze(&complete_paths);
    let origin = provider_document.files[0].id;
    let current = &consumer_document.files[0];
    let start = consumer.find(original).unwrap();
    let local_start = consumer.find(alias).unwrap();
    let imported = SourceSpan::new(
        current.id,
        u64::try_from(start).unwrap(),
        u64::try_from(start + original.len()).unwrap(),
    )
    .unwrap();
    let local = SourceSpan::new(
        current.id,
        u64::try_from(local_start).unwrap(),
        u64::try_from(local_start + alias.len()).unwrap(),
    )
    .unwrap();
    let (entity_kind, header, expected_count) = match kind {
        BindingKind::Function => (EntityKind::Function, format!("function {original}("), 3),
        BindingKind::SingletonFunction => {
            (EntityKind::Function, format!("function {original}("), 1)
        }
        BindingKind::Interface => (EntityKind::Interface, format!("interface {original} "), 1),
    };
    let targets = provider_document
        .entities
        .iter()
        .filter(|entity| entity.kind == entity_kind && entity.canonical_name == original)
        .map(|entity| {
            let source = entity.evidence.source.as_ref().unwrap();
            assert_eq!(source.span().file(), origin);
            assert_eq!(source.content_hash(), content_hash(provider.as_bytes()));
            let start = usize::try_from(source.span().start_byte()).unwrap();
            assert!(provider[start..].starts_with(&header));
            entity.id
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(targets.len(), expected_count);
    let mut primary = FirstSliceProjectAnalysis::new(provider_document, true);
    primary.append_partition(consumer_document, true).unwrap();
    if matches!(kind, BindingKind::SingletonFunction) {
        primary
            .append_partition(analyze(&["src/decoy.ts"]), true)
            .unwrap();
    }
    PartitionFixture {
        primary,
        supplemental,
        imported,
        local,
        origin,
        targets,
    }
}

fn sites(document: &NormalizedIrDocument, span: SourceSpan) -> Vec<&OccurrenceRecord> {
    let mut found = document
        .occurrences
        .iter()
        .filter(|site| {
            site.source.span() == span
                && site.syntax_kind == "typescript.import_name.reference"
                && matches!(
                    site.role,
                    OccurrenceRole::Reference | OccurrenceRole::ImportUse
                )
        })
        .collect::<Vec<_>>();
    found.sort_unstable_by_key(|site| site.role);
    assert_eq!(found.len(), 2);
    assert_ne!(found[0].role, found[1].role);
    found
}

fn assert_bindings(
    document: &NormalizedIrDocument,
    span: SourceSpan,
    expected: &BTreeSet<SymbolId>,
) {
    for site in sites(document, span) {
        let actual = match &site.target {
            OccurrenceTarget::Unresolved { .. } => BTreeSet::new(),
            OccurrenceTarget::Candidates {
                symbols,
                total_count,
                completeness,
            } => {
                assert_eq!(*total_count, u64::try_from(expected.len()).unwrap());
                assert_eq!(*completeness, CoverageStatus::Complete);
                assert_eq!(symbols.len(), expected.len());
                assert!(symbols.windows(2).all(|pair| pair[0] < pair[1]));
                symbols.iter().copied().collect()
            }
            OccurrenceTarget::Resolved { symbol } => BTreeSet::from([*symbol]),
        };
        assert_eq!(actual, *expected, "{:?} at {span:?}", site.role);
    }
}

fn assert_gap(document: &NormalizedIrDocument, span: SourceSpan, expected: usize) {
    assert_eq!(
        document
            .skipped_regions
            .iter()
            .filter(|gap| {
                gap.source.span() == span
                    && gap.detail == "ecmascript-import-name-target-unavailable"
            })
            .count(),
        expected
    );
}

fn assert_owners_and_definitions(
    before: &NormalizedIrDocument,
    after: &NormalizedIrDocument,
    fixture: &PartitionFixture,
) {
    let definitions = |document: &NormalizedIrDocument| {
        document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition)
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(definitions(before), definitions(after));
    assert_eq!(before.entities, after.entities);
    let local = after
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::Definition && site.source.span() == fixture.local)
        .unwrap();
    let OccurrenceTarget::Resolved { symbol } = local.target else {
        panic!("the local alias Definition retains its Import identity")
    };
    let alias = after
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(alias.kind, EntityKind::Import);
    assert!(!fixture.targets.contains(&symbol));
    for site in sites(after, fixture.imported) {
        let owner = after
            .entities
            .iter()
            .find(|entity| Some(entity.id) == site.enclosing)
            .unwrap();
        assert_eq!(owner.kind, EntityKind::Module);
        assert_ne!(owner.id, symbol);
        assert!(!fixture.targets.contains(&owner.id));
        assert_eq!(
            owner.container,
            Some(ContainerRef::File(fixture.imported.file()))
        );
        let source = owner.evidence.source.as_ref().unwrap();
        let file = after
            .files
            .iter()
            .find(|file| file.id == fixture.imported.file())
            .unwrap();
        assert_eq!(
            source.span(),
            SourceSpan::new(file.id, 0, file.byte_length).unwrap()
        );
        assert_eq!(source.content_hash(), file.content_hash);
    }
}

#[test]
fn supplemental_named_import_roles_recover_complete_origins_without_reowning_definitions() {
    for (prefix, original, alias) in [
        ("", "dispatch", "invoke"),
        ("// λ😀 source prefix\n", "deliver", "act"),
    ] {
        let mut fixture = self::fixture(prefix, original, alias, true, true);
        let before = fixture.primary.documents[0].clone();
        assert_bindings(&before, fixture.imported, &BTreeSet::new());
        assert_gap(&before, fixture.imported, 1);
        assert_bindings(&fixture.supplemental, fixture.imported, &fixture.targets);
        assert_gap(&fixture.supplemental, fixture.imported, 0);
        fixture
            .primary
            .append_supplemental_relations(fixture.supplemental.clone(), true)
            .unwrap();
        let after = &fixture.primary.documents[0];
        assert_bindings(after, fixture.imported, &fixture.targets);
        assert_gap(after, fixture.imported, 0);
        assert_owners_and_definitions(&before, after, &fixture);
        rootlight_ir::validate_ir_document(
            after,
            &IrLimits::default(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        for site in sites(after, fixture.imported) {
            assert_eq!(
                rootlight_ir::derive_occurrence_record_id(site).unwrap(),
                site.id
            );
            let references = after
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::RefersTo
                        && edge.subject == RelationEndpoint::Occurrence(site.id)
                })
                .map(|edge| {
                    assert_eq!(
                        rootlight_ir::derive_relation_record_id(edge).unwrap(),
                        edge.id
                    );
                    let RelationEndpoint::Entity(target) = edge.object else {
                        panic!("module references retain entity endpoints")
                    };
                    target
                })
                .collect::<Vec<_>>();
            assert_eq!(references.len(), fixture.targets.len());
            assert_eq!(
                references.into_iter().collect::<BTreeSet<_>>(),
                fixture.targets
            );
        }
        assert!(fixture.targets.iter().all(|target| {
            after.entities.iter().any(|entity| {
                entity.id == *target
                    && entity.evidence.source.as_ref().unwrap().span().file() == fixture.origin
            })
        }));
        let once = after.clone();
        fixture
            .primary
            .append_supplemental_relations(fixture.supplemental.clone(), true)
            .unwrap();
        assert_eq!(fixture.primary.documents[0], once);
    }
}

#[test]
fn supplemental_reexport_preserves_complete_pairs_while_recovering_unresolved_pairs() {
    let directory = TempDir::new().unwrap();
    let consumer = concat!(
        "import { preferred, missing } from './barrel';\n",
        "export { missing as exposed, preferred as exposedPreferred } from './barrel';\n",
    );
    let sources = BTreeMap::from([
        ("client.ts", consumer),
        (
            "barrel.ts",
            "export { preferred } from './choice';\nexport { missing } from './terminal';\n",
        ),
        ("choice.d.ts", "export declare const preferred: number;\n"),
        ("choice.ts", "export const preferred = 1;\n"),
        ("terminal.ts", "export const missing = 2;\n"),
    ]);
    write_language_fixture(
        directory.path(),
        &sources
            .iter()
            .map(|(&path, &text)| (path, text))
            .collect::<Vec<_>>(),
    );
    let mut service = FirstSliceService::new(4).unwrap();
    let receipt = service
        .index_repository(directory.path(), &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let native = snapshot.document();
    let analyze = |paths: &[&str]| {
        let mut inputs = native
            .files
            .iter()
            .filter(|file| paths.contains(&file.path.as_str()))
            .map(|file| FirstSliceProjectInput {
                file: file.id,
                path: &file.path,
                content_hash: file.content_hash,
                source: sources[file.path.as_str()].as_bytes(),
                generated: false,
                origins: &[],
            })
            .collect::<Vec<_>>();
        inputs.sort_unstable_by(|left, right| left.path().cmp(right.path()));
        SourceBackedModuleNamesProject
            .analyze(
                FirstSliceProjectAnalysisRequest {
                    repository: native.repository,
                    generation: native.generation,
                    language: "typescript",
                    build_context: first_slice_build_context(),
                    context_manifest: b"typescript-reexport-partition",
                    inputs: &inputs,
                    typescript_routes: None,
                },
                &deadline(),
            )
            .unwrap()
            .into_parts()
            .0
            .remove(0)
    };
    let fallback = analyze(&["barrel.ts", "choice.d.ts", "client.ts"]);
    let origins = analyze(&["choice.ts", "terminal.ts"]);
    let supplemental = analyze(&["barrel.ts", "choice.ts", "client.ts", "terminal.ts"]);
    let target = |document: &NormalizedIrDocument, path, name| {
        let file = document
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap();
        let entity = document
            .entities
            .iter()
            .find(|entity| {
                entity.canonical_name == name
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span().file() == file.id)
            })
            .unwrap();
        BTreeSet::from([entity.id])
    };
    let old = target(&fallback, "choice.d.ts", "preferred");
    let preferred = target(&origins, "choice.ts", "preferred");
    let recovered = target(&origins, "terminal.ts", "missing");
    let file = fallback
        .files
        .iter()
        .find(|file| file.path == "client.ts")
        .unwrap()
        .id;
    let span = |name: &str| {
        let start = u64::try_from(consumer.find(name).unwrap()).unwrap();
        SourceSpan::new(file, start, start + u64::try_from(name.len()).unwrap()).unwrap()
    };
    let complete = span("preferred");
    let unresolved = span("missing");
    let authored = span("exposed");
    let authored_complete = span("exposedPreferred");
    let assert_export = |document: &NormalizedIrDocument, source, expected: Option<SymbolId>| {
        let rows = document
            .occurrences
            .iter()
            .filter(|site| site.source.span() == source)
            .collect::<Vec<_>>();
        let [site] = rows.as_slice() else {
            panic!("expected one authored export Reference");
        };
        assert_eq!(site.role, OccurrenceRole::Reference);
        assert_eq!(site.syntax_kind, "typescript.export_name.reference");
        let edges = document
            .relations
            .iter()
            .filter(|edge| edge.subject == RelationEndpoint::Occurrence(site.id))
            .collect::<Vec<_>>();
        if let Some(symbol) = expected {
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol });
            let [edge] = edges.as_slice() else {
                panic!("expected one exact authored export edge");
            };
            assert_eq!(edge.predicate, RelationPredicate::RefersTo);
            assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
            assert_eq!(edge.evidence.source.as_ref(), Some(&site.source));
        } else {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            assert!(edges.is_empty());
        }
    };
    assert_bindings(&fallback, complete, &old);
    assert_bindings(&fallback, unresolved, &BTreeSet::new());
    assert_bindings(&supplemental, complete, &preferred);
    assert_bindings(&supplemental, unresolved, &recovered);
    assert_export(&fallback, authored, None);
    assert_export(&fallback, authored_complete, old.first().copied());
    assert_export(&supplemental, authored, recovered.first().copied());
    let mut primary = FirstSliceProjectAnalysis::new(fallback, true);
    primary.append_partition(origins, true).unwrap();
    let before = primary.documents[0].clone();
    primary
        .append_typescript_reexport_bindings(&supplemental, true, &deadline())
        .unwrap();
    let after = &primary.documents[0];
    assert_eq!(sites(&before, complete), sites(after, complete));
    assert_eq!(before.entities, after.entities);
    assert_bindings(after, complete, &old);
    assert_bindings(after, unresolved, &recovered);
    assert_export(after, authored, recovered.first().copied());
    assert_export(after, authored_complete, old.first().copied());
    assert_gap(after, unresolved, 0);
    for (span, expected) in [(complete, &old), (unresolved, &recovered)] {
        for site in sites(after, span) {
            let targets = after
                .relations
                .iter()
                .filter_map(|edge| {
                    if edge.predicate == RelationPredicate::RefersTo
                        && edge.subject == RelationEndpoint::Occurrence(site.id)
                        && let RelationEndpoint::Entity(target) = edge.object
                    {
                        Some(target)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>();
            assert_eq!(targets.len(), expected.len());
            assert_eq!(targets.into_iter().collect::<BTreeSet<_>>(), *expected);
        }
    }
    rootlight_ir::validate_ir_document(after, &IrLimits::default(), &ExtensionSupport::default())
        .unwrap();
}

#[test]
fn supplemental_named_import_roles_require_export_and_mapping_authority() {
    for (exported, mapped) in [(false, true), (true, false)] {
        let mut fixture = self::fixture("", "dispatch", "invoke", exported, mapped);
        let before = fixture.primary.documents[0].clone();
        assert_bindings(&fixture.supplemental, fixture.imported, &BTreeSet::new());
        fixture
            .primary
            .append_supplemental_relations(fixture.supplemental.clone(), true)
            .unwrap();
        let after = &fixture.primary.documents[0];
        assert_bindings(after, fixture.imported, &BTreeSet::new());
        assert_gap(after, fixture.imported, 1);
        assert_owners_and_definitions(&before, after, &fixture);
    }
}

#[test]
fn supplemental_named_import_roles_refuse_changed_source_or_provenance() {
    for tamper_source in [true, false] {
        let mut fixture = self::fixture("", "dispatch", "invoke", true, true);
        let before = fixture.primary.documents[0].clone();
        assert_bindings(&fixture.supplemental, fixture.imported, &fixture.targets);
        if tamper_source {
            for site in &mut fixture.supplemental.occurrences {
                if site.source.span() == fixture.imported {
                    site.source = SourceRef::new(
                        site.repository,
                        site.generation,
                        site.source.span(),
                        content_hash(b"different authored input"),
                        None,
                    );
                }
            }
        } else {
            let provenance = sites(&fixture.supplemental, fixture.imported)[0].provenance;
            let record = fixture
                .supplemental
                .provenance
                .iter_mut()
                .find(|row| row.id == provenance)
                .unwrap();
            record.binary_digest = content_hash(b"unrelated producer binary");
        }
        // Refusal may return an error or retain uncertainty; neither outcome may
        // install a target from bytes or authority absent from the primary frame.
        let _result = fixture
            .primary
            .append_supplemental_relations(fixture.supplemental.clone(), true);
        let after = &fixture.primary.documents[0];
        assert_bindings(after, fixture.imported, &BTreeSet::new());
        assert_gap(after, fixture.imported, 1);
        assert_owners_and_definitions(&before, after, &fixture);
    }
}

#[test]
fn supplemental_type_only_interface_fields_keep_non_callable_targets() {
    let mut fixture = fixture_kind(
        "// λ😀 type prefix\n",
        "Payload",
        "LocalPayload",
        true,
        true,
        BindingKind::Interface,
    );
    let before = fixture.primary.documents[0].clone();
    assert_bindings(&before, fixture.imported, &BTreeSet::new());
    assert_bindings(&fixture.supplemental, fixture.imported, &fixture.targets);
    fixture
        .primary
        .append_supplemental_relations(fixture.supplemental.clone(), true)
        .unwrap();
    let after = &fixture.primary.documents[0];
    assert_bindings(after, fixture.imported, &fixture.targets);
    assert_gap(after, fixture.imported, 0);
    assert_owners_and_definitions(&before, after, &fixture);
    assert!(after.skipped_regions.iter().all(|gap| {
        gap.source.span() != fixture.imported || gap.detail != "ecmascript-type-only-value-use"
    }));
}

fn type_body_fixture() -> (PartitionFixture, SourceSpan, SourceSpan, String) {
    let prefix = "// λ😀 typed body\n";
    let body = concat!(
        "export function accept(value: LocalPayload) {\n",
        "  const rejected = LocalPayload;\n  return value;\n}\n",
    );
    let fixture = fixture_kind_with_body(
        prefix,
        "Payload",
        "LocalPayload",
        true,
        true,
        BindingKind::Interface,
        body,
    );
    let consumer =
        format!("{prefix}import type {{ Payload as LocalPayload }} from 'engine/origin';\n{body}");
    let span = |needle: &str, offset: usize| {
        let start = consumer.find(needle).unwrap() + offset;
        SourceSpan::new(
            fixture.imported.file(),
            u64::try_from(start).unwrap(),
            u64::try_from(start + "LocalPayload".len()).unwrap(),
        )
        .unwrap()
    };
    let annotation = span(": LocalPayload", 2);
    let value = span("= LocalPayload", 2);
    (fixture, annotation, value, consumer)
}

fn body_site(
    document: &NormalizedIrDocument,
    span: SourceSpan,
    role: OccurrenceRole,
) -> &OccurrenceRecord {
    let sites = document
        .occurrences
        .iter()
        .filter(|site| site.role == role && site.source.span() == span)
        .collect::<Vec<_>>();
    let [site] = sites.as_slice() else {
        panic!("one exact {role:?} body occurrence at {span:?}");
    };
    let label = match role {
        OccurrenceRole::TypeUse => "typescript.type_identifier.reference",
        OccurrenceRole::Reference => "typescript.identifier.reference",
        _ => panic!("only the authored type and value uses are selected"),
    };
    assert_eq!(site.syntax_kind, label);
    assert_eq!(site.evidence.source.as_ref(), Some(&site.source));
    assert!(site.evidence.derivation.is_empty());
    assert_eq!(
        rootlight_ir::derive_occurrence_record_id(site).unwrap(),
        site.id
    );
    site
}

#[test]
fn supplemental_imported_type_body_recovers_exact_binding_without_value_authority() {
    let (mut fixture, annotation, value, consumer) = type_body_fixture();
    let before = fixture.primary.documents[0].clone();
    let original = body_site(&before, annotation, OccurrenceRole::TypeUse).clone();
    assert!(
        matches!(original.target, OccurrenceTarget::Unresolved { text_hash }
        if text_hash == original.syntactic_text_hash)
    );
    assert_eq!(original.syntactic_text_hash, content_hash(b"LocalPayload"));
    assert_eq!(
        original.source.content_hash(),
        content_hash(consumer.as_bytes())
    );
    assert_bindings(&before, fixture.imported, &BTreeSet::new());
    assert_gap(&before, fixture.imported, 1);
    let incoming = body_site(&fixture.supplemental, annotation, OccurrenceRole::TypeUse).clone();
    let target = *fixture.targets.iter().next().unwrap();
    assert_eq!(fixture.targets.len(), 1);
    assert_eq!(
        incoming.target,
        OccurrenceTarget::Resolved { symbol: target }
    );
    let mut physical = incoming.clone();
    physical.id = original.id;
    physical.target = original.target.clone();
    physical.confidence = original.confidence;
    assert_eq!(physical, original);
    let owner = before
        .entities
        .iter()
        .find(|entity| Some(entity.id) == original.enclosing)
        .unwrap();
    assert_eq!(owner.kind, EntityKind::Function);
    assert_eq!(owner.canonical_name, "accept");
    let rejected = body_site(&before, value, OccurrenceRole::Reference).clone();
    assert!(
        matches!(rejected.target, OccurrenceTarget::Unresolved { text_hash }
        if text_hash == rejected.syntactic_text_hash)
    );
    assert_eq!(
        body_site(&fixture.supplemental, value, OccurrenceRole::Reference),
        &rejected
    );
    assert_eq!(
        before
            .skipped_regions
            .iter()
            .filter(
                |gap| gap.source.span() == value && gap.detail == "ecmascript-type-only-value-use"
            )
            .count(),
        1
    );
    assert_bindings(&fixture.supplemental, fixture.imported, &fixture.targets);
    fixture
        .primary
        .append_supplemental_relations(fixture.supplemental.clone(), true)
        .unwrap();
    let after = &fixture.primary.documents[0];
    let recovered = body_site(after, annotation, OccurrenceRole::TypeUse);
    assert_eq!(recovered, &incoming);
    assert_ne!(recovered.id, original.id);
    assert!(after.occurrences.iter().all(|site| site.id != original.id));
    let edges = after
        .relations
        .iter()
        .filter(|edge| edge.subject == RelationEndpoint::Occurrence(recovered.id))
        .collect::<Vec<_>>();
    let [edge] = edges.as_slice() else {
        panic!("one owned TypeUse RefersTo")
    };
    assert_eq!(edge.predicate, RelationPredicate::RefersTo);
    assert_eq!(edge.object, RelationEndpoint::Entity(target));
    assert_eq!(edge.evidence_kind, rootlight_ir::EvidenceKind::Derived);
    assert_eq!(edge.evidence.source.as_ref(), Some(&recovered.source));
    assert!(edge.evidence.derivation.is_empty());
    assert_eq!(edge.provenance, recovered.provenance);
    assert_eq!(edge.confidence, recovered.confidence);
    assert_eq!(
        rootlight_ir::derive_relation_record_id(edge).unwrap(),
        edge.id
    );
    assert_bindings(after, fixture.imported, &fixture.targets);
    assert_gap(after, fixture.imported, 0);
    assert_owners_and_definitions(&before, after, &fixture);
    assert_eq!(
        body_site(after, value, OccurrenceRole::Reference),
        &rejected
    );
    assert!(after.relations.iter().all(|edge| edge.subject
        != RelationEndpoint::Occurrence(rejected.id)
        && edge.object != RelationEndpoint::Occurrence(rejected.id)));
    for body_span in [annotation, value] {
        let gaps = |document: &NormalizedIrDocument| {
            document
                .skipped_regions
                .iter()
                .filter(|gap| gap.source.span() == body_span)
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            gaps(&before),
            gaps(after),
            "body gaps are independent of the named-field gap"
        );
    }
    rootlight_ir::validate_ir_document(after, &IrLimits::default(), &ExtensionSupport::default())
        .unwrap();
    let once = after.clone();
    fixture
        .primary
        .append_supplemental_relations(fixture.supplemental.clone(), true)
        .unwrap();
    assert_eq!(fixture.primary.documents[0], once);
}

#[test]
fn supplemental_type_body_requires_its_exact_derived_reference() {
    let (mut fixture, annotation, value, _) = type_body_fixture();
    let before = fixture.primary.documents[0].clone();
    let incoming = body_site(&fixture.supplemental, annotation, OccurrenceRole::TypeUse).id;
    let count = fixture.supplemental.relations.len();
    fixture.supplemental.relations.retain(|edge| {
        !(edge.predicate == RelationPredicate::RefersTo
            && edge.subject == RelationEndpoint::Occurrence(incoming))
    });
    assert_eq!(count - fixture.supplemental.relations.len(), 1);
    fixture
        .primary
        .append_supplemental_relations(fixture.supplemental.clone(), true)
        .unwrap();
    let after = &fixture.primary.documents[0];
    assert_bindings(after, fixture.imported, &fixture.targets);
    assert_gap(after, fixture.imported, 0);
    assert_eq!(
        body_site(after, annotation, OccurrenceRole::TypeUse),
        body_site(&before, annotation, OccurrenceRole::TypeUse)
    );
    assert_eq!(
        body_site(after, value, OccurrenceRole::Reference),
        body_site(&before, value, OccurrenceRole::Reference)
    );
    assert_owners_and_definitions(&before, after, &fixture);
    rootlight_ir::validate_ir_document(after, &IrLimits::default(), &ExtensionSupport::default())
        .unwrap();
}

fn value_body_fixture() -> (PartitionFixture, SourceSpan, SourceSpan, String) {
    let prefix = "// λ😀 value body\n";
    let body = concat!(
        "export function readImported() { return invoke; }\n",
        "export function shadowed(invoke: number) { return invoke; }\n",
    );
    let fixture = fixture_kind_with_body(
        prefix,
        "dispatch",
        "invoke",
        true,
        true,
        BindingKind::SingletonFunction,
        body,
    );
    let consumer = format!("{prefix}import {{ dispatch as invoke }} from 'engine/origin';\n{body}");
    let span = |start: usize| {
        let start = start + "return ".len();
        SourceSpan::new(
            fixture.imported.file(),
            u64::try_from(start).unwrap(),
            u64::try_from(start + "invoke".len()).unwrap(),
        )
        .unwrap()
    };
    let imported = span(consumer.find("return invoke;").unwrap());
    let shadowed = span(consumer.rfind("return invoke;").unwrap());
    (fixture, imported, shadowed, consumer)
}

fn assert_value_body_edge(
    document: &NormalizedIrDocument,
    site: &OccurrenceRecord,
    target: SymbolId,
) {
    let edges = document
        .relations
        .iter()
        .filter(|edge| edge.subject == RelationEndpoint::Occurrence(site.id))
        .collect::<Vec<_>>();
    let [edge] = edges.as_slice() else {
        panic!("one owned value Reference RefersTo")
    };
    assert_eq!(edge.predicate, RelationPredicate::RefersTo);
    assert_eq!(edge.object, RelationEndpoint::Entity(target));
    assert_eq!(edge.evidence_kind, rootlight_ir::EvidenceKind::Derived);
    assert_eq!(edge.evidence.source.as_ref(), Some(&site.source));
    assert!(edge.evidence.derivation.is_empty());
    assert_eq!(edge.provenance, site.provenance);
    assert_eq!(edge.confidence, site.confidence);
    assert_eq!(
        rootlight_ir::derive_relation_record_id(edge).unwrap(),
        edge.id
    );
}

#[test]
fn supplemental_imported_value_body_recovers_exact_function_without_global_name_guessing() {
    let (mut fixture, imported, shadowed, consumer) = value_body_fixture();
    let before = fixture.primary.documents[0].clone();
    let original = body_site(&before, imported, OccurrenceRole::Reference).clone();
    assert!(
        matches!(original.target, OccurrenceTarget::Unresolved { text_hash }
        if text_hash == original.syntactic_text_hash)
    );
    assert_eq!(original.syntactic_text_hash, content_hash(b"invoke"));
    assert_eq!(
        original.source.content_hash(),
        content_hash(consumer.as_bytes())
    );
    assert_bindings(&before, fixture.imported, &BTreeSet::new());
    assert_gap(&before, fixture.imported, 1);
    let target = *fixture.targets.first().unwrap();
    assert_eq!(fixture.targets.len(), 1);
    let decoys = before
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "invoke")
        .collect::<Vec<_>>();
    let [decoy] = decoys.as_slice() else {
        panic!("one materialized same-name Function decoy")
    };
    assert_ne!(decoy.id, target);
    let decoy_file = before
        .files
        .iter()
        .find(|file| file.path == "src/decoy.ts")
        .unwrap();
    assert_eq!(
        decoy.evidence.source.as_ref().unwrap().span().file(),
        decoy_file.id
    );
    assert_eq!(
        decoy.evidence.source.as_ref().unwrap().content_hash(),
        decoy_file.content_hash
    );
    let shadow = body_site(&before, shadowed, OccurrenceRole::Reference).clone();
    let OccurrenceTarget::Resolved {
        symbol: shadow_target,
    } = shadow.target
    else {
        panic!("the authored parameter shadows the imported value")
    };
    let parameter = before
        .entities
        .iter()
        .find(|entity| entity.id == shadow_target)
        .unwrap();
    assert_eq!(parameter.kind, EntityKind::Parameter);
    assert_eq!(parameter.canonical_name, "invoke");
    let definition_start = consumer.find("shadowed(invoke:").unwrap() + "shadowed(".len();
    let definition_span = SourceSpan::new(
        fixture.imported.file(),
        u64::try_from(definition_start).unwrap(),
        u64::try_from(definition_start + "invoke".len()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        parameter.evidence.source.as_ref().unwrap().span(),
        definition_span
    );
    let definitions = before
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition && site.source.span() == definition_span
        })
        .collect::<Vec<_>>();
    let [definition] = definitions.as_slice() else {
        panic!("one own parameter Definition")
    };
    assert_eq!(
        definition.target,
        OccurrenceTarget::Resolved {
            symbol: shadow_target
        }
    );
    assert_ne!(shadow_target, target);
    assert_ne!(shadow_target, decoy.id);
    let incoming = body_site(&fixture.supplemental, imported, OccurrenceRole::Reference).clone();
    let candidates = match &incoming.target {
        OccurrenceTarget::Candidates { symbols, .. } => symbols.as_slice(),
        _ => &[],
    };
    let observed = fixture
        .supplemental
        .entities
        .iter()
        .filter(|entity| candidates.contains(&entity.id))
        .map(|entity| {
            (
                entity.id,
                entity.kind,
                entity.canonical_name.as_str(),
                entity.evidence.source.as_ref(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        incoming.target,
        OccurrenceTarget::Resolved { symbol: target },
        "supplemental imported-value candidates {observed:?}"
    );
    assert_value_body_edge(&fixture.supplemental, &incoming, target);
    let mut physical = incoming.clone();
    physical.id = original.id;
    physical.target = original.target.clone();
    physical.confidence = original.confidence;
    assert_eq!(physical, original);
    assert_eq!(
        body_site(&fixture.supplemental, shadowed, OccurrenceRole::Reference),
        &shadow
    );
    assert_bindings(&fixture.supplemental, fixture.imported, &fixture.targets);
    fixture
        .primary
        .append_supplemental_relations(fixture.supplemental.clone(), true)
        .unwrap();
    let after = &fixture.primary.documents[0];
    let recovered = body_site(after, imported, OccurrenceRole::Reference);
    assert_eq!(
        recovered, &incoming,
        "primary={:?}, supplemental={:?}, merged={:?}",
        original.target, incoming.target, recovered.target,
    );
    assert_ne!(recovered.id, original.id);
    assert!(after.occurrences.iter().all(|site| site.id != original.id));
    assert_value_body_edge(after, recovered, target);
    assert_eq!(
        body_site(after, shadowed, OccurrenceRole::Reference),
        &shadow
    );
    assert_bindings(after, fixture.imported, &fixture.targets);
    assert_gap(after, fixture.imported, 0);
    assert_owners_and_definitions(&before, after, &fixture);
    rootlight_ir::validate_ir_document(after, &IrLimits::default(), &ExtensionSupport::default())
        .unwrap();
    let once = after.clone();
    fixture
        .primary
        .append_supplemental_relations(fixture.supplemental.clone(), true)
        .unwrap();
    assert_eq!(fixture.primary.documents[0], once);
}

#[test]
fn supplemental_value_body_requires_its_exact_derived_reference() {
    let (mut fixture, imported, shadowed, _) = value_body_fixture();
    let before = fixture.primary.documents[0].clone();
    let incoming = body_site(&fixture.supplemental, imported, OccurrenceRole::Reference).clone();
    let target = *fixture.targets.first().unwrap();
    assert_eq!(
        incoming.target,
        OccurrenceTarget::Resolved { symbol: target }
    );
    assert_value_body_edge(&fixture.supplemental, &incoming, target);
    let count = fixture.supplemental.relations.len();
    fixture.supplemental.relations.retain(|edge| {
        !(edge.predicate == RelationPredicate::RefersTo
            && edge.subject == RelationEndpoint::Occurrence(incoming.id))
    });
    assert_eq!(count - fixture.supplemental.relations.len(), 1);
    fixture
        .primary
        .append_supplemental_relations(fixture.supplemental.clone(), true)
        .unwrap();
    let after = &fixture.primary.documents[0];
    assert_eq!(
        body_site(after, imported, OccurrenceRole::Reference),
        body_site(&before, imported, OccurrenceRole::Reference)
    );
    assert_eq!(
        body_site(after, shadowed, OccurrenceRole::Reference),
        body_site(&before, shadowed, OccurrenceRole::Reference)
    );
    assert!(
        after
            .relations
            .iter()
            .all(|edge| edge.subject != RelationEndpoint::Occurrence(incoming.id))
    );
    assert_bindings(after, fixture.imported, &fixture.targets);
    assert_gap(after, fixture.imported, 0);
    assert_owners_and_definitions(&before, after, &fixture);
    rootlight_ir::validate_ir_document(after, &IrLimits::default(), &ExtensionSupport::default())
        .unwrap();
}

fn plan(fixture: &PartitionFixture) -> crate::supplemental_module_occurrences::RepairPlan {
    let cancellation = deadline();
    let captured = crate::supplemental_module_occurrences::capture(
        &fixture.supplemental,
        crate::supplemental_module_occurrences::RecoveryScope::Ordinary,
        &cancellation,
    )
    .unwrap()
    .unwrap();
    crate::supplemental_module_occurrences::prepare(
        &fixture.primary.documents[0],
        &captured,
        &cancellation,
    )
    .unwrap()
}

fn dependent_edge(fixture: &PartitionFixture) -> RelationRecord {
    let primary = &fixture.primary.documents[0];
    let old = sites(primary, fixture.imported)[0];
    let mut edge = fixture
        .supplemental
        .relations
        .iter()
        .find(|edge| {
            edge.predicate == RelationPredicate::RefersTo
                && edge.evidence.source.as_ref() == Some(&old.source)
        })
        .unwrap()
        .clone();
    let target = *fixture.targets.first().unwrap();
    edge.subject = RelationEndpoint::Entity(target);
    edge.object = RelationEndpoint::Entity(target);
    edge.evidence.derivation = vec![FactRef::Fact(old.id)];
    edge.id = rootlight_ir::derive_relation_record_id(&edge).unwrap();
    edge
}

#[test]
fn supplemental_module_recovery_rechecks_new_ordinary_dependencies() {
    let mut fixture = self::fixture("", "dispatch", "invoke", true, true);
    let before = fixture.primary.documents[0].clone();
    let ordinary = dependent_edge(&fixture);
    fixture.supplemental.relations.push(ordinary.clone());
    assert!(
        fixture
            .primary
            .append_supplemental_relations(fixture.supplemental.clone(), true)
            .is_err()
    );
    let after = &fixture.primary.documents[0];
    assert!(
        after.relations.contains(&ordinary),
        "ordinary closure is recovered independently"
    );
    assert_bindings(after, fixture.imported, &BTreeSet::new());
    assert_gap(after, fixture.imported, 1);
    assert_owners_and_definitions(&before, after, &fixture);

    let mut fixture = self::fixture("", "dispatch", "invoke", true, true);
    let prepared = plan(&fixture);
    let ordinary = dependent_edge(&fixture);
    fixture.primary.documents[0].relations.push(ordinary);
    let before = fixture.primary.documents[0].clone();
    assert!(
        prepared
            .admit(
                &mut fixture.primary.documents[0],
                &IrLimits::default(),
                &deadline()
            )
            .is_err()
    );
    assert_eq!(fixture.primary.documents[0], before);
}

#[test]
fn supplemental_module_recovery_preserves_a_gap_with_retained_dependents() {
    let mut fixture = self::fixture("", "dispatch", "invoke", true, true);
    let prepared = plan(&fixture);
    let gap = fixture.primary.documents[0]
        .skipped_regions
        .iter()
        .find(|gap| gap.source.span() == fixture.imported)
        .unwrap()
        .id;
    let mut edge = dependent_edge(&fixture);
    edge.evidence.derivation = vec![FactRef::Fact(gap)];
    edge.id = rootlight_ir::derive_relation_record_id(&edge).unwrap();
    fixture.primary.documents[0].relations.push(edge);
    let before = fixture.primary.documents[0].clone();
    assert!(
        prepared
            .admit(
                &mut fixture.primary.documents[0],
                &IrLimits::default(),
                &deadline()
            )
            .is_err()
    );
    assert_eq!(fixture.primary.documents[0], before);
}

#[test]
fn supplemental_module_recovery_admits_replacement_growth_before_mutation() {
    for quota in ["relations", "nested", "encoded"] {
        let mut fixture = self::fixture("", "dispatch", "invoke", true, true);
        let prepared = plan(&fixture);
        let before = fixture.primary.documents[0].clone();
        let mut limits = IrLimits::default();
        match quota {
            "relations" => limits.max_relations = before.relations.len(),
            "nested" => limits.max_nested_items_per_record = 2,
            "encoded" => {
                limits.max_document_bytes =
                    usize::try_from(normalized_document_serialized_bytes(&before).unwrap()).unwrap()
            }
            _ => unreachable!(),
        }
        assert!(
            prepared
                .admit(&mut fixture.primary.documents[0], &limits, &deadline())
                .is_err(),
            "{quota}"
        );
        assert_eq!(fixture.primary.documents[0], before, "{quota}");
    }
}

#[test]
fn supplemental_module_recovery_cancels_after_admission_before_commit() {
    let mut fixture = self::fixture("", "dispatch", "invoke", true, true);
    let before = fixture.primary.documents[0].clone();
    let prepared = plan(&fixture);
    let cancellation = Cancellation::new();
    let admitted = prepared
        .admit(
            &mut fixture.primary.documents[0],
            &IrLimits::default(),
            &cancellation,
        )
        .unwrap();
    assert!(cancellation.cancel(CancellationReason::ClientRequest));
    assert!(matches!(
        admitted.commit(&cancellation),
        Err(FirstSliceError::Cancelled(
            CancellationReason::ClientRequest
        ))
    ));
    assert_eq!(fixture.primary.documents[0], before);
}

fn narrow_group(
    document: &mut NormalizedIrDocument,
    span: SourceSpan,
    roles: &[OccurrenceRole],
    target: SymbolId,
) {
    let mut remapped = BTreeMap::new();
    for site in &mut document.occurrences {
        if site.source.span() == span && roles.contains(&site.role) {
            let old = site.id;
            site.target = OccurrenceTarget::Resolved { symbol: target };
            site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
            remapped.insert(old, site.id);
        }
    }
    document.relations.retain(|edge| {
        !matches!(edge.subject, RelationEndpoint::Occurrence(old) if remapped.contains_key(&old))
            || edge.object == RelationEndpoint::Entity(target)
    });
    for edge in &mut document.relations {
        if let RelationEndpoint::Occurrence(old) = edge.subject
            && let Some(new) = remapped.get(&old)
        {
            edge.subject = RelationEndpoint::Occurrence(*new);
            edge.id = rootlight_ir::derive_relation_record_id(edge).unwrap();
        }
    }
}

#[test]
fn supplemental_module_recovery_refuses_conflicting_or_incomplete_field_groups() {
    let mut fixture = self::fixture("", "dispatch", "invoke", true, true);
    let before = fixture.primary.documents[0].clone();
    narrow_group(
        &mut fixture.supplemental,
        fixture.imported,
        &[OccurrenceRole::Reference],
        *fixture.targets.first().unwrap(),
    );
    assert!(
        fixture
            .primary
            .append_supplemental_relations(fixture.supplemental.clone(), true)
            .is_err()
    );
    assert_bindings(
        &fixture.primary.documents[0],
        fixture.imported,
        &BTreeSet::new(),
    );
    assert_gap(&fixture.primary.documents[0], fixture.imported, 1);
    assert_owners_and_definitions(&before, &fixture.primary.documents[0], &fixture);

    let mut fixture = self::fixture("", "dispatch", "invoke", true, true);
    fixture
        .primary
        .append_supplemental_relations(fixture.supplemental.clone(), true)
        .unwrap();
    let before = fixture.primary.documents[0].clone();
    narrow_group(
        &mut fixture.supplemental,
        fixture.imported,
        &[OccurrenceRole::Reference, OccurrenceRole::ImportUse],
        *fixture.targets.first().unwrap(),
    );
    assert!(
        fixture
            .primary
            .append_supplemental_relations(fixture.supplemental.clone(), true)
            .is_err()
    );
    assert_eq!(
        fixture.primary.documents[0], before,
        "a later conflicting document cannot replace the retained group"
    );

    let mut fixture = self::fixture("", "dispatch", "invoke", true, true);
    let before = fixture.primary.documents[0].clone();
    fixture.supplemental.occurrences.retain(|site| {
        site.source.span() != fixture.imported || site.role != OccurrenceRole::ImportUse
    });
    fixture
        .primary
        .append_supplemental_relations(fixture.supplemental.clone(), true)
        .unwrap();
    assert_bindings(
        &fixture.primary.documents[0],
        fixture.imported,
        &BTreeSet::new(),
    );
    assert_gap(&fixture.primary.documents[0], fixture.imported, 1);
    assert_owners_and_definitions(&before, &fixture.primary.documents[0], &fixture);
}

#[test]
fn supplemental_module_recovery_refuses_reidentified_foreign_relations() {
    for foreign_repository in [true, false] {
        let mut fixture = self::fixture("", "dispatch", "invoke", true, true);
        for edge in &mut fixture.supplemental.relations {
            if edge.predicate != RelationPredicate::RefersTo
                || edge
                    .evidence
                    .source
                    .as_ref()
                    .is_none_or(|source| source.span() != fixture.imported)
            {
                continue;
            }
            if foreign_repository {
                let mut bytes = *edge.repository.as_bytes();
                bytes[0] ^= 1;
                edge.repository = RepositoryId::from_bytes(bytes);
            } else {
                let mut bytes = *edge.generation.as_bytes();
                bytes[0] ^= 1;
                edge.generation = GenerationId::from_bytes(bytes);
            }
            edge.id = rootlight_ir::derive_relation_record_id(edge).unwrap();
        }
        fixture
            .primary
            .append_supplemental_relations(fixture.supplemental.clone(), true)
            .unwrap();
        assert_bindings(
            &fixture.primary.documents[0],
            fixture.imported,
            &BTreeSet::new(),
        );
        assert_gap(&fixture.primary.documents[0], fixture.imported, 1);
    }
}

#[test]
fn supplemental_module_recovery_checks_exact_encoded_growth() {
    let fixture = self::fixture("", "dispatch", "invoke", true, true);
    let before = fixture.primary.documents[0].clone();
    let mut expected = before.clone();
    plan(&fixture)
        .admit(&mut expected, &IrLimits::default(), &deadline())
        .unwrap()
        .commit(&deadline())
        .unwrap();
    let exact = usize::try_from(normalized_document_serialized_bytes(&expected).unwrap()).unwrap();
    assert!(
        exact > usize::try_from(normalized_document_serialized_bytes(&before).unwrap()).unwrap()
    );
    for (limit, accepted) in [(exact - 1, false), (exact, true)] {
        let mut document = before.clone();
        let mut limits = IrLimits::default();
        limits.max_document_bytes = limit;
        let admitted = plan(&fixture).admit(&mut document, &limits, &deadline());
        if accepted {
            admitted.unwrap().commit(&deadline()).unwrap();
            assert_eq!(document, expected);
        } else {
            assert!(admitted.is_err());
            drop(admitted);
            assert_eq!(document, before);
        }
    }
}

#[test]
fn admitted_generation_replacement_uses_decoded_quotas() {
    let fixture = self::fixture("", "dispatch", "invoke", true, true);
    let before = fixture.primary.documents[0].clone();
    let mut document = before.clone();
    let mut limits = IrLimits::default();
    limits.max_document_bytes =
        usize::try_from(normalized_document_serialized_bytes(&before).unwrap()).unwrap() - 1;

    assert!(
        plan(&fixture)
            .admit(&mut document, &limits, &deadline())
            .is_err()
    );
    assert_eq!(document, before);
    plan(&fixture)
        .admit_generation(&mut document, &limits, &deadline())
        .unwrap()
        .commit(&deadline())
        .unwrap();
    assert!(document.relations.len() > before.relations.len());

    let mut refused = before.clone();
    limits.max_relations = before.relations.len();
    assert!(
        plan(&fixture)
            .admit_generation(&mut refused, &limits, &deadline())
            .is_err()
    );
    assert_eq!(refused, before);
}

#[test]
fn supplemental_module_recovery_refuses_bounded_or_novel_provider_authority() {
    for bounded in [true, false] {
        let mut fixture = self::fixture("", "dispatch", "invoke", true, true);
        if bounded {
            for site in &mut fixture.supplemental.occurrences {
                if site.source.span() != fixture.imported {
                    continue;
                }
                let OccurrenceTarget::Candidates {
                    total_count,
                    completeness,
                    ..
                } = &mut site.target
                else {
                    panic!("the original group has three overloads")
                };
                *total_count += 1;
                *completeness = CoverageStatus::Bounded;
                site.id = rootlight_ir::derive_occurrence_record_id(site).unwrap();
            }
        } else {
            let provider = fixture
                .supplemental
                .files
                .iter_mut()
                .find(|file| file.id == fixture.origin)
                .unwrap();
            let old = provider.provenance;
            let record = fixture
                .supplemental
                .provenance
                .iter_mut()
                .find(|record| record.id == old)
                .unwrap();
            record.binary_digest = content_hash(b"different actual provider binary");
            record.id = rootlight_ir::derive_provenance_record_id(record).unwrap();
            let new = record.id;
            provider.provenance = new;
            for entity in &mut fixture.supplemental.entities {
                if entity.provenance == old {
                    entity.provenance = new;
                }
            }
        }
        fixture
            .primary
            .append_supplemental_relations(fixture.supplemental.clone(), true)
            .unwrap();
        assert_bindings(
            &fixture.primary.documents[0],
            fixture.imported,
            &BTreeSet::new(),
        );
        assert_gap(&fixture.primary.documents[0], fixture.imported, 1);
    }
}
