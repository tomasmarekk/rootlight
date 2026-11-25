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

// Project ownership must preserve each source-written index-signature scope.
// This fragment belongs in project_semantic_adapters/typescript_signatures.rs.

#[test]
fn typescript_project_index_parameters_do_not_become_outer_type_members() {
    let source = r#"// Index signatures declare separate binders; computed keys remain value uses.
// Identical names in separate signatures must retain separate ownership.
type Index = string
interface Value { text: string }
const slot = 'outside'
const computed = 'fixed'
type Alias = { [slot: Index]: Value }
interface Surface {
  readonly [slot: Index]: Value
  [computed]: Value
  ordinary: Value
}
declare class Store {
  [slot: Index]: Value
  [computed]: Value
  ordinary: Value
}
type Mapped<T> = { [Key in keyof T]: T[Key] }
const outside = slot
"#;
    for path in ["index-parameter-owners.ts", "index-parameter-owners.tsx"] {
        let mut original_ids = None;
        for prefix in ["", "// λ😀 unrelated geometry shift\n"] {
            let text = format!("{prefix}{source}");
            let fixture =
                ProjectFixture::new([path], [text.as_str()], SemanticProjectLanguage::TypeScript);
            let output = analyze_with_real_parser(&fixture);
            let document = output.document();
            let file = fixture.snapshots[0].file();
            let at = |context: &str, token: &str| {
                let start = text.find(context).unwrap() + context.find(token).unwrap();
                span(file, start, start + token.len())
            };
            let definition_at = |selected: SourceSpan, kind: EntityKind, name: &str| {
                let matches = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source.span() == selected
                    })
                    .collect::<Vec<_>>();
                let [definition] = matches.as_slice() else {
                    panic!("{path}: one exact Definition {name}: {matches:?}");
                };
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!("a written Definition targets its own entity");
                };
                let entity = document
                    .entities
                    .iter()
                    .find(|row| row.id == symbol)
                    .unwrap();
                assert_eq!(entity.kind, kind);
                assert_eq!(entity.canonical_name, name);
                let evidence = entity.evidence.source.as_ref().unwrap();
                assert_eq!(evidence.content_hash(), definition.source.content_hash());
                let extent = evidence.span();
                assert_eq!(extent.file(), selected.file());
                assert!(extent.start_byte() <= selected.start_byte());
                assert!(extent.end_byte() >= selected.end_byte());
                assert_eq!(
                    definition.source.content_hash(),
                    content_hash(text.as_bytes())
                );
                (entity, *definition)
            };
            let mut ids = Vec::new();
            let mut owners = BTreeSet::new();
            let mut binders = BTreeSet::new();
            for (context, signature) in [
                (
                    "type Alias = { [slot: Index]: Value }",
                    "[slot: Index]: Value",
                ),
                (
                    "interface Surface {\n  readonly [slot: Index]: Value",
                    "readonly [slot: Index]: Value",
                ),
                (
                    "declare class Store {\n  [slot: Index]: Value",
                    "[slot: Index]: Value",
                ),
            ] {
                let (parameter, definition) =
                    definition_at(at(context, "slot"), EntityKind::Parameter, "slot");
                assert_eq!(parameter.tier, AnalysisTier::TierB);
                assert_eq!(parameter.evidence.source.as_ref(), Some(&definition.source));
                assert!(binders.insert(parameter.id));
                let Some(rootlight_ir::ContainerRef::Entity(owner_id)) = parameter.container else {
                    panic!("{path}: index parameter must have a source-owned container");
                };
                let owner = document
                    .entities
                    .iter()
                    .find(|row| row.id == owner_id)
                    .unwrap();
                assert_eq!(owner.kind, EntityKind::Namespace);
                assert_eq!(owner.tier, AnalysisTier::TierB);
                assert!(owner.flags.contains(&EntityFlag::Synthetic));
                assert_eq!(
                    owner.evidence.source.as_ref().unwrap().span(),
                    at(context, signature)
                );
                assert_eq!(
                    owner.evidence.source.as_ref().unwrap().content_hash(),
                    content_hash(text.as_bytes())
                );
                assert!(owners.insert(owner_id));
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
                        panic!(
                            "{path}: exactly one own {predicate:?} edge for the index parameter"
                        );
                    };
                    assert_eq!(
                        edge.subject,
                        rootlight_ir::RelationEndpoint::Entity(owner_id)
                    );
                    assert_eq!(edge.evidence.source.as_ref(), Some(&definition.source));
                }
                assert!(!document.occurrences.iter().any(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.source.span() == at(context, "slot")
                }));
                ids.extend([owner_id, parameter.id]);
            }
            assert_eq!(owners.len(), 3);
            assert_eq!(binders.len(), 3);
            let (outer, _) =
                definition_at(at("const slot =", "slot"), EntityKind::Variable, "slot");
            assert_eq!(
                outer.evidence.source.as_ref().unwrap().span(),
                at("const slot = 'outside'", "slot = 'outside'")
            );
            let (mapped, _) = definition_at(
                at("Key in keyof T", "Key"),
                EntityKind::TypeParameter,
                "Key",
            );
            assert!(!binders.contains(&outer.id) && !binders.contains(&mapped.id));
            assert!(!document.entities.iter().any(|entity| {
                entity.kind == EntityKind::Parameter
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span() == at("Key in keyof T", "Key"))
            }));
            for context in [
                "interface Surface {\n  readonly [slot: Index]: Value\n  [computed]: Value\n  ordinary",
                "declare class Store {\n  [slot: Index]: Value\n  [computed]: Value\n  ordinary",
            ] {
                let selected = at(context, "computed");
                assert_eq!(
                    document
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Reference && site.source.span() == selected
                        })
                        .count(),
                    1
                );
                assert!(!document.occurrences.iter().any(|site| {
                    site.role == OccurrenceRole::Definition && site.source.span() == selected
                }));
                let (ordinary, _) =
                    definition_at(at(context, "ordinary"), EntityKind::Field, "ordinary");
                ids.push(ordinary.id);
            }
            for (marker, name, kind) in [
                ("type Alias", "Alias", EntityKind::TypeAlias),
                ("interface Surface", "Surface", EntityKind::Interface),
                ("class Store", "Store", EntityKind::Class),
            ] {
                let (container, _) = definition_at(at(marker, name), kind, name);
                assert!(!document.entities.iter().any(|entity| entity.kind
                    == EntityKind::Parameter
                    && entity.container == Some(rootlight_ir::ContainerRef::Entity(container.id))));
                ids.push(container.id);
            }
            ids.extend([outer.id, mapped.id]);
            if let Some(original) = &original_ids {
                assert_eq!(
                    &ids, original,
                    "{path}: unrelated prefix cannot shift Project index binder identities"
                );
            } else {
                original_ids = Some(ids);
            }
        }
    }
}

// Exact unnamed call/construct signatures own only their direct written parameters.
// Named methods nested in formal types must keep their existing ownership.

#[test]
fn typescript_project_call_and_construct_parameters_keep_their_exact_signature_scopes() {
    let source = r#"interface Value { label: string }
interface Callable {
  <T>(item: T, ...rest: T[]): Value;
  (item: { nested(inner: number): void }, outer: number): Value
  new (...item: string[]): Value
  named(input: Value): Value
}
type Shape = {
  (item: Value): Value
  new <T>(item: T): Value
}
type Generic = <T>(callback: { inspect(innerCallback: T): void }, value: T) => T
function runtime(live: Value) {
  consume(live)
  return (arrow: Value) => arrow
}
"#;
    for path in ["unnamed-signatures.ts", "unnamed-signatures.tsx"] {
        let mut original_ids = None;
        for prefix in ["", "// λ😀 unrelated geometry shift\n"] {
            let text = format!("{prefix}{source}");
            let fixture =
                ProjectFixture::new([path], [text.as_str()], SemanticProjectLanguage::TypeScript);
            let output = analyze_with_real_parser(&fixture);
            let document = output.document();
            let range = |source: &rootlight_ir::SourceRef| {
                source.span().start_byte()..source.span().end_byte()
            };
            let at = |context: &str, token: &str| {
                let start = text.find(context).unwrap() + context.find(token).unwrap();
                u64::try_from(start).unwrap()..u64::try_from(start + token.len()).unwrap()
            };
            let definition_at = |context: &str, name: &str, kind| {
                let selected = at(context, name);
                let definitions = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && range(&site.source) == selected
                    })
                    .collect::<Vec<_>>();
                let [definition] = definitions.as_slice() else {
                    panic!("one written {kind:?} Definition {context}/{name}: {definitions:?}");
                };
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!("a Definition must target its own entity");
                };
                let entity = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(entity.kind, kind);
                assert_eq!(entity.canonical_name, name);
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(name.as_bytes())
                );
                assert_eq!(
                    definition.source.content_hash(),
                    content_hash(text.as_bytes())
                );
                (entity, *definition)
            };
            let mut ids = Vec::new();
            let mut owners = BTreeSet::new();
            let mut parameters = BTreeSet::new();
            for (signature, names) in [
                ("<T>(item: T, ...rest: T[]): Value", &["item", "rest"][..]),
                (
                    "(item: { nested(inner: number): void }, outer: number): Value",
                    &["item", "outer"][..],
                ),
                ("new (...item: string[]): Value", &["item"][..]),
                ("(item: Value): Value", &["item"][..]),
                ("new <T>(item: T): Value", &["item"][..]),
                (
                    "<T>(callback: { inspect(innerCallback: T): void }, value: T) => T",
                    &["callback", "value"][..],
                ),
            ] {
                let full = at(signature, signature);
                let matching = document
                    .entities
                    .iter()
                    .filter(|entity| {
                        entity.kind == EntityKind::Namespace
                            && entity
                                .evidence
                                .source
                                .as_ref()
                                .is_some_and(|source| range(source) == full)
                    })
                    .collect::<Vec<_>>();
                let [owner] = matching.as_slice() else {
                    panic!("one exact anonymous signature scope: {signature}");
                };
                assert!(owner.flags.contains(&EntityFlag::Synthetic));
                assert_eq!(owner.tier, rootlight_ir::AnalysisTier::TierB);
                assert_eq!(
                    owner.evidence.source.as_ref().unwrap().content_hash(),
                    content_hash(text.as_bytes())
                );
                assert!(owners.insert(owner.id));
                ids.push(owner.id);
                for name in names {
                    let (parameter, definition) =
                        definition_at(signature, name, EntityKind::Parameter);
                    assert_eq!(parameter.tier, rootlight_ir::AnalysisTier::TierB);
                    assert_eq!(parameter.evidence.source.as_ref(), Some(&definition.source));
                    assert_eq!(
                        parameter.container,
                        Some(rootlight_ir::ContainerRef::Entity(owner.id))
                    );
                    assert_eq!(definition.enclosing, Some(parameter.id));
                    assert!(parameters.insert(parameter.id));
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
                            panic!("one own {predicate:?} edge for {signature}/{name}: {edges:?}");
                        };
                        assert_eq!(
                            edge.subject,
                            rootlight_ir::RelationEndpoint::Entity(owner.id)
                        );
                        assert_eq!(edge.evidence.source.as_ref(), Some(&definition.source));
                    }
                    ids.push(parameter.id);
                }
            }
            assert_eq!(owners.len(), 6);
            assert_eq!(parameters.len(), 9);
            // The certified call-signature literal owns the nested Method and formal.
            for (context, name, kind) in [
                ("nested(inner: number): void", "nested", EntityKind::Method),
                (
                    "nested(inner: number): void",
                    "inner",
                    EntityKind::Parameter,
                ),
            ] {
                let unexpected = document
                    .entities
                    .iter()
                    .filter(|entity| entity.kind == kind && entity.canonical_name == name)
                    .collect::<Vec<_>>();
                assert!(
                    unexpected.is_empty(),
                    "unexpected project {kind:?} {name}: {unexpected:?}"
                );
                let selected = at(context, name);
                assert!(!document.occurrences.iter().any(|site| {
                    site.role == OccurrenceRole::Definition && range(&site.source) == selected
                }));
            }

            // Function-type parameter annotations keep the existing named declaration path.
            for (context, method_name, parameter_name) in [
                (
                    "inspect(innerCallback: T): void",
                    "inspect",
                    "innerCallback",
                ),
                ("named(input: Value): Value", "named", "input"),
            ] {
                let (method, _) = definition_at(context, method_name, EntityKind::Method);
                let (parameter, definition) =
                    definition_at(context, parameter_name, EntityKind::Parameter);
                assert_eq!(
                    parameter.container,
                    Some(rootlight_ir::ContainerRef::Entity(method.id))
                );
                assert_eq!(definition.enclosing, Some(parameter.id));
                assert!(!parameters.contains(&parameter.id));
                assert!(!owners.contains(&method.id));
                ids.extend([method.id, parameter.id]);
            }
            let (runtime, _) =
                definition_at("function runtime(live:", "runtime", EntityKind::Function);
            for (context, name) in [("runtime(live:", "live"), ("(arrow: Value)", "arrow")] {
                let (parameter, definition) = definition_at(context, name, EntityKind::Parameter);
                assert_eq!(
                    parameter.container,
                    Some(rootlight_ir::ContainerRef::Entity(runtime.id))
                );
                assert_eq!(definition.enclosing, Some(parameter.id));
                assert!(!parameters.contains(&parameter.id));
                ids.push(parameter.id);
            }
            for (context, name) in [("consume(live)", "live"), ("=> arrow", "arrow")] {
                let selected = at(context, name);
                assert_eq!(
                    document
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Reference
                                && range(&site.source) == selected
                        })
                        .count(),
                    1
                );
                assert!(!document.occurrences.iter().any(|site| {
                    site.role == OccurrenceRole::Definition && range(&site.source) == selected
                }));
            }
            ids.push(runtime.id);

            if let Some(previous) = &original_ids {
                assert_eq!(
                    &ids, previous,
                    "unrelated UTF-8 prefix must preserve owner and Parameter IDs"
                );
            } else {
                original_ids = Some(ids);
            }
        }
    }
}
