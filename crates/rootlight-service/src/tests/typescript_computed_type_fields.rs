//! Computed source declarations survive reconciliation without evaluated key identity.

use super::*;
use rootlight_ir::{
    ContainerRef, EntityFlag, EntityKind, OccurrenceRole, OccurrenceTarget, RelationEndpoint,
    RelationPredicate,
};
use std::collections::{BTreeMap, BTreeSet};

const REACTIVE_PATH: &str = "src/v3/reactivity/reactive.ts";
const REF_PATH: &str = "src/v3/reactivity/ref.ts";
const REACTIVE: &[u8] = include_bytes!(
    "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_computed_type_fields/src/v3/reactivity/reactive.ts"
);
const REF: &[u8] = include_bytes!(
    "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_function_type_return_properties/src/v3/reactivity/ref.ts"
);
const FIELD: &str = "typescript.computed_source_field.definition";
const KEY_GAP: &str = "typescript-computed-key-identity-unavailable";
const LOCAL_KEY: &str = "typescript.computed_unique_symbol_key.reference";
const PREFIX: &[u8] = b"// written computed fields preserve source identity across a prefix\n";
type ByteRange = (usize, usize);
type SiteIdentities = BTreeMap<(String, usize), (SymbolId, SymbolId)>;

struct Written<'a> {
    property: &'a str,
    body: &'a str,
    owner_kind: EntityKind,
    owner_name: &'a str,
    owner_text: &'a str,
}

fn range(text: &str, fragment: &str) -> ByteRange {
    let start = text.find(fragment).unwrap();
    assert!(text[start + fragment.len()..].find(fragment).is_none());
    (start, start + fragment.len())
}

fn assert_generation(
    service: &FirstSliceService,
    receipt: &FirstSliceIndexReceipt,
    prefix: &[u8],
) -> SiteIdentities {
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    assert!(
        !document
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "project-adapter-declaration-loss-fallback"),
        "the five native computed members must survive actual project reconciliation"
    );
    let mut identities = BTreeMap::new();
    let mut field_ids = BTreeSet::new();
    let mut reads = Vec::new();
    for (path, original) in [(REACTIVE_PATH, REACTIVE), (REF_PATH, REF)] {
        let bytes = if path == REACTIVE_PATH {
            [prefix, original].concat()
        } else {
            original.to_vec()
        };
        let text = std::str::from_utf8(&bytes).unwrap();
        let file = document
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap();
        assert_eq!(file.content_hash, content_hash(&bytes));
        let reference = |selected: ByteRange| {
            SourceRef::new(
                receipt.repository,
                receipt.generation,
                SourceSpan::new(
                    file.id,
                    u64::try_from(selected.0).unwrap(),
                    u64::try_from(selected.1).unwrap(),
                )
                .unwrap(),
                file.content_hash,
                None,
            )
        };
        let cases = if path == REACTIVE_PATH {
            let start = text.find("function markRaw").unwrap();
            let end = start + text[start..].find("\r\n}\r\n").unwrap() + 3;
            vec![
                Written {
                    property: "[ShallowReactiveMarker]?: true",
                    body: "{ [ShallowReactiveMarker]?: true }",
                    owner_kind: EntityKind::TypeAlias,
                    owner_name: "ShallowReactive",
                    owner_text: "type ShallowReactive<T> = T & { [ShallowReactiveMarker]?: true }",
                },
                Written {
                    property: "[RawSymbol]?: true",
                    body: "{ [RawSymbol]?: true }",
                    owner_kind: EntityKind::Function,
                    owner_name: "markRaw",
                    owner_text: &text[start..end],
                },
            ]
        } else {
            vec![
                Written {
                    property: "[ShallowRefMarker]?: true",
                    body: "{ [ShallowRefMarker]?: true }",
                    owner_kind: EntityKind::TypeAlias,
                    owner_name: "ShallowRef",
                    owner_text: "type ShallowRef<T = any> = Ref<T> & { [ShallowRefMarker]?: true }",
                },
                Written {
                    property: "[RawSymbol]?: true",
                    body: "{ [RawSymbol]?: true }",
                    owner_kind: EntityKind::Struct,
                    owner_name: "<type-pattern>",
                    owner_text: "{ [RawSymbol]?: true }",
                },
                Written {
                    property: "[ShallowReactiveMarker]?: never",
                    body: "{ [ShallowReactiveMarker]?: never }",
                    owner_kind: EntityKind::Struct,
                    owner_name: "<type-pattern>",
                    owner_text: "{ [ShallowReactiveMarker]?: never }",
                },
            ]
        };
        for expected in cases {
            let full_range = range(text, expected.property);
            let name_start = full_range.0 + expected.property.find('[').unwrap();
            let name_end = name_start + text[name_start..].find(']').unwrap() + 1;
            let name = reference((name_start, name_end));
            let full = reference(full_range);
            let body = reference(range(text, expected.body));
            let owner_range = range(text, expected.owner_text);
            let owner_full = reference(owner_range);
            let owner_name = if expected.owner_kind == EntityKind::Struct {
                owner_full.clone()
            } else {
                let offset = expected.owner_text.find(expected.owner_name).unwrap();
                reference((
                    owner_range.0 + offset,
                    owner_range.0 + offset + expected.owner_name.len(),
                ))
            };
            let definitions = document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == name)
                .collect::<Vec<_>>();
            assert_eq!(
                definitions.len(),
                1,
                "one computed own Definition at {path}:{name_start}"
            );
            let definition = definitions[0];
            assert_eq!(definition.syntax_kind, FIELD);
            assert_eq!(definition.evidence.source.as_ref(), Some(&full));
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                panic!("computed source Definition resolves to its own Field")
            };
            let field = document
                .entities
                .iter()
                .find(|field| field.id == symbol)
                .unwrap();
            assert_eq!(field.kind, EntityKind::Field);
            assert_eq!(field.flags, [EntityFlag::Synthetic]);
            assert_eq!(field.canonical_name, "<computed-property>");
            assert_eq!(field.display_name, &text[name_start..name_end]);
            assert_eq!(field.evidence.source.as_ref(), Some(&full));
            let Some(ContainerRef::Entity(owner_id)) = field.container else {
                panic!("computed member needs its exact actual source owner")
            };
            let owner = document
                .entities
                .iter()
                .find(|entity| entity.id == owner_id)
                .unwrap();
            assert_eq!(owner.kind, expected.owner_kind);
            assert_eq!(owner.canonical_name, expected.owner_name);
            assert_eq!(definition.enclosing, Some(owner_id));
            let owner_definitions = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.source == owner_name
                        && site.target == (OccurrenceTarget::Resolved { symbol: owner_id })
                })
                .collect::<Vec<_>>();
            assert_eq!(
                owner_definitions.len(),
                1,
                "actual own owner Definition at {path}:{owner_range:?}"
            );
            if expected.owner_kind == EntityKind::Struct {
                assert_eq!(owner.flags, [EntityFlag::Synthetic]);
                assert_eq!(owner.container, Some(ContainerRef::File(file.id)));
                assert_eq!(owner.evidence.source.as_ref(), Some(&owner_full));
                assert_eq!(
                    owner_definitions[0].syntax_kind,
                    "typescript.pattern_type_shape.definition"
                );
                assert_eq!(owner_definitions[0].enclosing, None);
                assert_eq!(
                    document
                        .relations
                        .iter()
                        .filter(|edge| edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::File(file.id)
                            && edge.object == RelationEndpoint::Entity(owner_id)
                            && edge.evidence.source.as_ref() == Some(&owner_full))
                        .count(),
                    1
                );
            } else {
                // Native owners carry FULL evidence; a reconciled project owner carries NAME evidence.
                assert!(
                    owner.evidence.source.as_ref() == Some(&owner_full)
                        || owner.evidence.source.as_ref() == Some(&owner_name)
                );
                assert!(
                    owner_definitions[0].evidence.source.as_ref() == Some(&owner_full)
                        || owner_definitions[0].evidence.source.as_ref() == Some(&owner_name)
                );
            }
            assert_eq!(
                document
                    .relations
                    .iter()
                    .filter(|edge| edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(owner_id)
                        && edge.object == RelationEndpoint::Entity(symbol)
                        && edge.evidence.source.as_ref() == Some(&full))
                    .count(),
                1
            );
            let local_key = if path == REACTIVE_PATH {
                expected.property == "[ShallowReactiveMarker]?: true"
            } else {
                expected.property != "[ShallowReactiveMarker]?: never"
            };
            assert_eq!(
                document
                    .skipped_regions
                    .iter()
                    .filter(|gap| {
                        gap.detail == KEY_GAP
                            && gap.domain == rootlight_ir::FactDomain::Relations
                            && gap.source == full
                    })
                    .count(),
                usize::from(!local_key)
            );
            let key = reference((name_start + 1, name_end - 1));
            let key_references = document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Reference && site.source == key)
                .collect::<Vec<_>>();
            assert_eq!(key_references.len(), 1);
            let proofs = document
                .extensions
                .iter()
                .filter_map(|envelope| {
                    rootlight_ir::decode_typescript_computed_key_binding_envelope(envelope).ok()
                })
                .filter(|proof| proof.field == symbol)
                .collect::<Vec<_>>();
            assert_eq!(proofs.len(), usize::from(local_key));
            if local_key {
                let proof = &proofs[0];
                assert_eq!(proof.bracketed_name, name.span());
                assert_eq!(proof.key_use, key.span());
                let key_reference = key_references[0];
                assert_eq!(key_reference.syntax_kind, LOCAL_KEY);
                assert_eq!(
                    key_reference.target,
                    OccurrenceTarget::Resolved {
                        symbol: proof.target
                    }
                );
                let variable = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == proof.target)
                    .unwrap();
                assert_eq!(variable.kind, EntityKind::Variable);
                let own_definitions = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.source.span() == proof.declaration_name
                            && site.target
                                == (OccurrenceTarget::Resolved {
                                    symbol: proof.target,
                                })
                    })
                    .collect::<Vec<_>>();
                assert_eq!(own_definitions.len(), 1);
                assert_eq!(variable.canonical_name, &text[name_start + 1..name_end - 1]);
                assert!(variable.evidence.source.as_ref().is_some_and(|source| {
                    source.span() == proof.declaration || source.span() == proof.declaration_name
                }));
                assert_eq!(
                    document
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == RelationPredicate::RefersTo
                                && edge.subject == RelationEndpoint::Occurrence(key_reference.id)
                                && edge.object == RelationEndpoint::Entity(proof.target)
                        })
                        .count(),
                    1
                );
            } else {
                assert_eq!(
                    key_references[0].syntax_kind,
                    "typescript.computed_source_key.reference"
                );
                assert!(matches!(
                    key_references[0].target,
                    OccurrenceTarget::Unresolved { .. }
                ));
                assert!(!document.relations.iter().any(|edge| {
                    edge.predicate == RelationPredicate::RefersTo
                        && edge.subject == RelationEndpoint::Occurrence(key_references[0].id)
                }));
                assert!(
                    document.skipped_regions.iter().any(|gap| {
                        gap.reason == rootlight_ir::SkippedRegionReason::MissingBuildContext
                            && gap.source.span().file() == file.id
                    }),
                    "imported computed keys do not manufacture an effective TypeScript program"
                );
            }
            let claims = document
                .extensions
                .iter()
                .filter_map(|envelope| {
                    rootlight_ir::decode_symbol_identity_claim_envelope(envelope).ok()
                })
                .filter(|claim| claim.symbol == symbol)
                .collect::<Vec<_>>();
            assert_eq!(claims.len(), 1);
            assert_eq!(claims[0].derived_symbol(), symbol);
            assert_eq!(claims[0].container, field.container);
            assert!(claims[0].signature_discriminator.is_empty());
            let explain = service
                .symbol_explain(receipt.generation, symbol, &deadline())
                .unwrap();
            assert!(explain.data.execution.is_complete());
            assert_eq!(&explain.data.entity, field);
            assert!(
                explain.data.signature.is_none(),
                "a computed source identity is not a callable Signature"
            );
            let offset = if path == REACTIVE_PATH {
                prefix.len()
            } else {
                0
            };
            assert!(
                identities
                    .insert((path.to_owned(), name_start - offset), (symbol, owner_id))
                    .is_none()
            );
            assert!(
                field_ids.insert(symbol),
                "all five source declarations have their own identity"
            );
            for value in [name, full, body, owner_name, owner_full] {
                let start = usize::try_from(value.span().start_byte()).unwrap();
                let end = usize::try_from(value.span().end_byte()).unwrap();
                reads.push((value, bytes[start..end].to_vec()));
            }
        }
        reads.push((reference((0, bytes.len())), bytes));
    }
    assert_eq!(identities.len(), 5);
    assert!(
        !document
            .occurrences
            .iter()
            .any(|site| site.role != OccurrenceRole::Definition
                && match &site.target {
                    OccurrenceTarget::Resolved { symbol } => field_ids.contains(symbol),
                    OccurrenceTarget::Candidates { symbols, .. } =>
                        symbols.iter().any(|id| field_ids.contains(id)),
                    OccurrenceTarget::Unresolved { .. } => false,
                }),
        "computed source placeholders never become value/type/call candidates"
    );
    for batch in reads.chunks(8) {
        let read = service
            .source_read_with_options_and_budget(
                receipt.generation,
                batch.iter().map(|row| row.0.clone()).collect(),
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
        for (chunk, (reference, expected)) in read.data.chunks.iter().zip(batch) {
            assert_eq!(&chunk.reference, reference);
            assert_eq!(&chunk.bytes, expected);
        }
    }
    identities
}

#[test]
fn computed_type_fields_survive_project_merge_edits_and_durable_reopen() {
    let source = durable_test_tempdir();
    for (path, bytes) in [(REACTIVE_PATH, REACTIVE), (REF_PATH, REF)] {
        let file = source.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, bytes).unwrap();
    }
    let storage = durable_test_tempdir();
    let paths = rootlight_runtime::RuntimePaths::new(
        storage.path().join("state"),
        storage.path().join("runtime"),
    )
    .unwrap();
    paths.prepare_owner().unwrap();
    let policy = FirstSliceStoragePolicy::resolve_user_config(
        Some("version = \"1.3\"\n[storage]\nretained_generations = 4\n"),
        4,
    )
    .unwrap();
    let mut service =
        FirstSliceService::new_durable_with_policy(policy.clone(), paths.state_dir(), &deadline())
            .unwrap();
    let first = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    let expected = assert_generation(&service, &first, &[]);
    let noop = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_eq!(noop.generation, first.generation);
    fs::write(
        source.path().join(REACTIVE_PATH),
        [PREFIX, REACTIVE].concat(),
    )
    .unwrap();
    let edited = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_ne!(edited.generation, first.generation);
    assert_eq!(assert_generation(&service, &edited, PREFIX), expected);
    fs::write(source.path().join(REACTIVE_PATH), REACTIVE).unwrap();
    let restored = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_eq!(assert_generation(&service, &restored, &[]), expected);
    drop(service);
    let mut reopened =
        FirstSliceService::new_durable_with_policy(policy, paths.state_dir(), &deadline()).unwrap();
    for (receipt, prefix) in [(&first, &[][..]), (&edited, PREFIX), (&restored, &[][..])] {
        assert_eq!(assert_generation(&reopened, receipt, prefix), expected);
    }
    let noop = reopened
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    assert_eq!(noop.generation, restored.generation);
}

#[test]
fn local_computed_keys_bind_inside_native_source_type_literals() {
    let text = "export declare const key: unique symbol;\ntype Box<T> = T;\ntype Use = Box<{ [key]?: true }>;\n";
    let source = durable_test_tempdir();
    fs::write(source.path().join("shape.ts"), text).unwrap();
    let mut service = FirstSliceService::new(2).unwrap();
    let receipt = service
        .index_repository_with_mode(source.path(), FirstSliceIndexMode::Structural, &deadline())
        .unwrap();
    let snapshot = service
        .loaded_generation_snapshot(receipt.generation)
        .unwrap();
    let document = snapshot.document();
    assert!(
        !document
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "project-adapter-declaration-loss-fallback")
    );
    let fields = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Field && entity.canonical_name == "<computed-property>"
        })
        .collect::<Vec<_>>();
    assert_eq!(fields.len(), 1);
    let field = fields[0];
    assert_eq!(field.flags, [EntityFlag::Synthetic]);
    let Some(ContainerRef::Entity(owner)) = field.container else {
        panic!("source type literal owns the computed declaration")
    };
    let owner = document
        .entities
        .iter()
        .find(|entity| entity.id == owner)
        .unwrap();
    assert_eq!(owner.kind, EntityKind::Struct);
    assert_eq!(owner.canonical_name, "<type-literal>");
    assert!(matches!(owner.container, Some(ContainerRef::File(_))));
    let proofs = document
        .extensions
        .iter()
        .filter_map(|envelope| {
            rootlight_ir::decode_typescript_computed_key_binding_envelope(envelope).ok()
        })
        .collect::<Vec<_>>();
    assert_eq!(proofs.len(), 1);
    let proof = &proofs[0];
    assert_eq!(proof.field, field.id);
    assert!(
        !document
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == KEY_GAP)
    );
    let key = document
        .occurrences
        .iter()
        .find(|site| site.syntax_kind == LOCAL_KEY && site.source.span() == proof.key_use)
        .unwrap();
    assert_eq!(key.role, OccurrenceRole::Reference);
    assert_eq!(
        key.target,
        OccurrenceTarget::Resolved {
            symbol: proof.target
        }
    );
    assert!(
        document
            .entities
            .iter()
            .any(|entity| entity.id == proof.target
                && entity.kind == EntityKind::Variable
                && entity.canonical_name == "key")
    );
    assert_eq!(
        document
            .relations
            .iter()
            .filter(|edge| edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(owner.id)
                && edge.object == RelationEndpoint::Entity(field.id)
                && edge.evidence.source == field.evidence.source)
            .count(),
        1
    );
}

#[test]
fn written_type_alias_extents_exclude_trailing_comments_and_keep_semicolons() {
    let source = concat!(
        "export type Alias<T = string> = T | { value: T } // documentation\n",
        "export type Marked = number; // explanation\n",
        "export type Inline = /* written inside the declaration */ string\n",
    );
    let fixture = durable_test_tempdir();
    fs::write(fixture.path().join("aliases.ts"), source).unwrap();
    let storage = durable_test_tempdir();
    let paths =
        RuntimePaths::new(storage.path().join("state"), storage.path().join("runtime")).unwrap();
    paths.prepare_owner().unwrap();
    let mut service = FirstSliceService::new_durable_with_project_analyzer(
        4,
        paths.state_dir(),
        super::typescript_computed_methods::source_project(),
        &deadline(),
    )
    .unwrap();
    for mode in [FirstSliceIndexMode::Structural, FirstSliceIndexMode::Deep] {
        let indexed = service
            .index_repository_with_mode(fixture.path(), mode, &deadline())
            .unwrap();
        let snapshot = service
            .loaded_generation_snapshot(indexed.generation)
            .unwrap();
        for (name, written) in [
            ("Alias", "type Alias<T = string> = T | { value: T }"),
            ("Marked", "type Marked = number;"),
            (
                "Inline",
                "type Inline = /* written inside the declaration */ string",
            ),
        ] {
            let at = range(source, written);
            let aliases = snapshot
                .document()
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::TypeAlias && entity.canonical_name == name
                })
                .collect::<Vec<_>>();
            assert_eq!(aliases.len(), 1);
            let extent = aliases[0].evidence.source.as_ref().unwrap().span();
            assert_eq!(
                (
                    usize::try_from(extent.start_byte()).unwrap(),
                    usize::try_from(extent.end_byte()).unwrap()
                ),
                at,
            );
        }
    }
}
