//! Anonymous callable and callable-type formals keep their own source ownership.
//! Named TypeScript signatures and identities must agree with native lowering
//! and remain stable when those anonymous formals change only the function body.

use super::*;
use rootlight_ids::SymbolId;

const BEFORE: &str = "function stable(value: number) { return value }\n";

fn named_identity(path: &str, source: &str) -> (SymbolId, SymbolId) {
    let fixture = ProjectFixture::new([path], [source], SemanticProjectLanguage::TypeScript);
    assert_real_parser_symbol_identity(
        &fixture,
        "typescript",
        &[
            (EntityKind::Function, "stable"),
            (EntityKind::Parameter, "value"),
        ],
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let named = |kind, name| {
        let entities = document
            .entities
            .iter()
            .filter(|entity| entity.kind == kind && entity.canonical_name == name)
            .collect::<Vec<_>>();
        assert_eq!(entities.len(), 1, "one exact {kind:?} {name}");
        entities[0]
    };
    let function = named(EntityKind::Function, "stable");
    let value = named(EntityKind::Parameter, "value");
    let claims = document
        .extensions
        .iter()
        .filter_map(|envelope| decode_symbol_identity_claim_envelope(envelope).ok())
        .filter(|claim| claim.symbol == function.id)
        .collect::<Vec<_>>();
    assert_eq!(claims.len(), 1);
    assert_eq!(
        claims[0].signature_discriminator.as_slice(),
        b"(value:number)"
    );
    if let Some(start) = source.find("inner:") {
        let inner = named(EntityKind::Parameter, "inner");
        assert_ne!(inner.id, value.id);
        let definitions = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol: inner.id })
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert_eq!(
            definitions[0].source.span(),
            span(fixture.snapshots[0].file(), start, start + 5)
        );
        assert_eq!(
            definitions[0].source.content_hash(),
            content_hash(source.as_bytes())
        );
    }
    (function.id, value.id)
}

#[test]
fn typescript_named_signatures_exclude_nested_runtime_formals() {
    let after =
        "function stable(value: number) { consume((inner: number) => inner); return value }\n";
    assert_eq!(
        named_identity("runtime.ts", BEFORE),
        named_identity("runtime.ts", after)
    );
}

#[test]
fn typescript_named_signatures_exclude_nested_callable_type_formals() {
    let after = "function stable(value: number) { consume({} as (inner: string) => string); return value }\n";
    assert_eq!(
        named_identity("types.tsx", BEFORE),
        named_identity("types.tsx", after)
    );
}

#[test]
fn typescript_project_function_type_formals_have_their_own_physical_owners() {
    let source = "type Data = { ready: boolean };\n\
                  function walk(root: Data,\n\
                    visit: (node: Data, index: number) => void,\n\
                    finish: (accepted: boolean) => void) { return root; }\n\
                  function runtime() { return (live: number) => live; }\n\
                  class Guard { check(input: Data) { return input; } }\n";
    for path in ["function-types.ts", "function-types.tsx"] {
        let mut original = None;
        for prefix in ["", "// λ😀 unrelated offset shift\n"] {
            let text = format!("{prefix}{source}");
            let fixture =
                ProjectFixture::new([path], [text.as_str()], SemanticProjectLanguage::TypeScript);
            let output = analyze_with_real_parser(&fixture);
            let document = output.document();
            let file = fixture.snapshots[0].file();
            let written = |needle: &str| {
                let start = text.find(needle).unwrap();
                span(file, start, start + needle.len())
            };
            let named = |kind, name| {
                let matches = document
                    .entities
                    .iter()
                    .filter(|entity| entity.kind == kind && entity.canonical_name == name)
                    .collect::<Vec<_>>();
                let [entity] = matches.as_slice() else {
                    panic!("{path}: one Project {kind:?} named {name}");
                };
                *entity
            };
            let walk = named(EntityKind::Function, "walk");
            let direct = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Parameter
                        && entity.container == Some(rootlight_ir::ContainerRef::Entity(walk.id))
                })
                .map(|entity| entity.canonical_name.as_str())
                .collect::<BTreeSet<_>>();
            assert_eq!(
                direct,
                BTreeSet::from(["root", "visit", "finish"]),
                "{path}: callback-type parameters must not become direct walk parameters"
            );

            let mut identities = vec![walk.id];
            let mut owners = BTreeSet::new();
            for (name, spelling, function_type) in [
                ("node", "node: Data", "(node: Data, index: number) => void"),
                (
                    "index",
                    "index: number",
                    "(node: Data, index: number) => void",
                ),
                (
                    "accepted",
                    "accepted: boolean",
                    "(accepted: boolean) => void",
                ),
            ] {
                let parameter = named(EntityKind::Parameter, name);
                let Some(rootlight_ir::ContainerRef::Entity(owner_id)) = parameter.container else {
                    panic!("{path}: {name} needs its own function-type owner");
                };
                let owner = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == owner_id)
                    .unwrap();
                assert_eq!(owner.tier, AnalysisTier::TierB);
                let source = owner.evidence.source.as_ref().unwrap();
                assert_eq!(
                    source.span(),
                    written(function_type),
                    "{path}: wrong nearest type owner for {name}"
                );
                assert_eq!(source.content_hash(), fixture.sources[0].content_hash());
                owners.insert(owner_id);
                identities.extend([owner_id, parameter.id]);

                let start = text.find(spelling).unwrap();
                let name_span = span(file, start, start + name.len());
                assert_eq!(
                    parameter.evidence.source.as_ref().unwrap().span(),
                    name_span
                );
                assert_eq!(
                    document
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition
                                && site.source.span() == name_span
                                && site.target
                                    == (OccurrenceTarget::Resolved {
                                        symbol: parameter.id,
                                    })
                        })
                        .count(),
                    1
                );
                for predicate in [RelationPredicate::Contains, RelationPredicate::Declares] {
                    let edges = document
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == predicate
                                && edge.object
                                    == rootlight_ir::RelationEndpoint::Entity(parameter.id)
                        })
                        .collect::<Vec<_>>();
                    let [edge] = edges.as_slice() else {
                        panic!("{path}: {name} needs one {predicate:?} edge");
                    };
                    assert_eq!(
                        edge.subject,
                        rootlight_ir::RelationEndpoint::Entity(owner_id)
                    );
                    assert_eq!(
                        edge.evidence.source.as_ref(),
                        parameter.evidence.source.as_ref()
                    );
                }
            }
            assert_eq!(owners.len(), 2);

            let runtime = named(EntityKind::Parameter, "live");
            assert!(
                !owners
                    .iter()
                    .any(|owner| runtime.container
                        == Some(rootlight_ir::ContainerRef::Entity(*owner)))
            );
            let runtime_start = text.find("live: number").unwrap();
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.source.span()
                                == span(file, runtime_start, runtime_start + "live".len())
                            && site.target == (OccurrenceTarget::Resolved { symbol: runtime.id })
                    })
                    .count(),
                1
            );
            let method = named(EntityKind::Method, "check");
            let class = named(EntityKind::Class, "Guard");
            let input = named(EntityKind::Parameter, "input");
            let alias = named(EntityKind::TypeAlias, "Data");
            let field = named(EntityKind::Field, "ready");
            for (child, parent) in [(method, class), (input, method), (field, alias)] {
                assert_eq!(
                    child.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent.id))
                );
            }
            identities.extend([
                runtime.id, class.id, method.id, input.id, alias.id, field.id,
            ]);
            if let Some(before) = original.as_ref() {
                assert_eq!(
                    &identities, before,
                    "{path}: unrelated prefix shifted stable Project IDs"
                );
            } else {
                original = Some(identities);
            }
        }
    }
}
