//! Whole declaration files retain their generic binder geometry and identity.
//! Independent CST and existing source-owned Definitions precede availability checks.

use super::*;
use rootlight_adapter_sdk::{SyntaxFactKind, execute_parse};
use rootlight_ir::ContainerRef;
use serde_json::Value;
use std::{
    ops::ControlFlow,
    time::{Duration, Instant},
};
use tree_sitter::{Node, ParseOptions, Parser, Tree};

const SOURCES: [(&str, &[u8]); 2] = [
    (
        "types/v3-component-options.d.ts",
        include_bytes!(
            "../fixtures/typescript_generic_type_parameter_uses/v3-component-options.d.ts"
        ),
    ),
    (
        "types/v3-define-component.d.ts",
        include_bytes!(
            "../fixtures/typescript_generic_type_parameter_uses/v3-define-component.d.ts"
        ),
    ),
];
const METADATA: &[u8] =
    include_bytes!("../fixtures/typescript_generic_type_parameter_uses/SOURCE.json");

fn range(value: &Value) -> (usize, usize) {
    let values = value.as_array().unwrap();
    assert_eq!(values.len(), 2);
    (
        usize::try_from(values[0].as_u64().unwrap()).unwrap(),
        usize::try_from(values[1].as_u64().unwrap()).unwrap(),
    )
}

fn kind(value: &str) -> EntityKind {
    match value {
        "type_alias" => EntityKind::TypeAlias,
        "interface" => EntityKind::Interface,
        "function" => EntityKind::Function,
        _ => panic!("fixed original owner kind: {value}"),
    }
}

fn scope_label(value: &str) -> &str {
    match value {
        "type_alias_declaration" => "typescript.type_alias.scope",
        "interface_declaration" => "typescript.interface.scope",
        "function_signature" => "typescript.function_signature.scope",
        _ => panic!("fixed original generic scope: {value}"),
    }
}

fn original_tree(raw: &[u8]) -> Tree {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
        .unwrap();
    let cancellation = Cancellation::with_deadline(Instant::now() + Duration::from_secs(10));
    let mut callbacks = 0_usize;
    let mut progress = |_: &tree_sitter::ParseState| {
        callbacks += 1;
        if callbacks > 100_000 || cancellation.check().is_err() {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let tree = parser
        .parse_with_options(
            &mut |offset, _| &raw[offset..],
            None,
            Some(ParseOptions::new().progress_callback(&mut progress)),
        )
        .unwrap();
    cancellation.check().unwrap();
    let root = tree.root_node();
    assert_eq!(root.kind(), "program");
    assert_eq!((root.start_byte(), root.end_byte()), (0, raw.len()));
    assert!(!root.has_error() && !root.is_missing() && !root.is_error());
    tree
}

fn node<'a>(tree: &'a Tree, selected: (usize, usize), kind: &str) -> Node<'a> {
    let found = tree
        .root_node()
        .named_descendant_for_byte_range(selected.0, selected.1)
        .unwrap();
    assert_eq!((found.start_byte(), found.end_byte()), selected);
    assert_eq!(found.kind(), kind);
    assert!(!found.has_error() && !found.is_missing() && !found.is_error());
    found
}

#[test]
fn original_declaration_files_offer_only_their_own_generic_parameters() {
    let metadata: Value = serde_json::from_slice(METADATA).unwrap();
    let mut expected = Vec::new();
    let mut identities = BTreeSet::new();
    let mut declarations = 0;
    for (path, raw) in SOURCES {
        let info = metadata["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["path"].as_str() == Some(path))
            .unwrap();
        assert_eq!(
            u64::try_from(raw.len()).unwrap(),
            info["bytes"].as_u64().unwrap()
        );
        let tree = original_tree(raw);
        let case = LanguageCase {
            path,
            generated: false,
            ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
        };
        let fixture = Fixture::new(case, raw);
        let native = Arc::new(
            TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap())
                .unwrap(),
        );
        let limits = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
        let input = request(&fixture.snapshot, &fixture.source, case, &limits);
        let parsed = execute_parse(
            native.as_ref(),
            &input.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let output = analyze(
            &analyzer(&native, case),
            &input,
            &ExtensionSupport::default(),
        );
        let doc = output.document();
        validate_ir_document(doc, limits.ir(), &ExtensionSupport::default()).unwrap();
        let at = |selected: (usize, usize)| {
            SourceRef::new(
                fixture.source.repository(),
                fixture.source.generation(),
                SourceSpan::new(
                    fixture.source.span().file(),
                    u64::try_from(selected.0).unwrap(),
                    u64::try_from(selected.1).unwrap(),
                )
                .unwrap(),
                content_hash(raw),
                None,
            )
        };
        assert_eq!(fixture.source, at((0, raw.len())));
        assert_eq!(doc.files.len(), 1);
        assert_eq!(doc.files[0].path, path);
        assert_eq!(doc.files[0].content_hash, content_hash(raw));
        assert_eq!(doc.files[0].evidence.source.as_ref(), Some(&fixture.source));
        let modules = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Module
                    && entity.evidence.source.as_ref() == Some(&fixture.source)
            })
            .collect::<Vec<_>>();
        assert_eq!(modules.len(), 1);
        assert_eq!(
            modules[0].container,
            Some(ContainerRef::File(fixture.source.span().file()))
        );
        let facts = parsed
            .facts()
            .iter()
            .map(|fact| (fact.local_id(), fact))
            .collect::<BTreeMap<_, _>>();
        let generic_scopes = info["binders"]
            .as_array()
            .unwrap()
            .iter()
            .map(|binder| {
                let full = at(range(&binder["owner_span"])).span();
                let label = scope_label(binder["native_owner_kind"].as_str().unwrap());
                let scopes = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Scope
                            && fact.span() == full
                            && fact.syntax_kind().as_str() == label
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    scopes.len(),
                    1,
                    "retained exact binder-bearing generic Scope"
                );
                (scopes[0].local_id(), full)
            })
            .collect::<BTreeMap<_, _>>();
        assert_eq!(
            generic_scopes.len(),
            info["binders"].as_array().unwrap().len()
        );
        let binding = |name: &str, kind, full, name_range, label: &str| {
            let written = at(name_range);
            assert_eq!(&raw[name_range.0..name_range.1], name.as_bytes());
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1, "{path}: exact {name}/{kind:?} Definition");
            assert_eq!(sites[0].syntax_kind, label);
            assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
            assert_eq!(sites[0].evidence.source.as_ref(), Some(&at(full)));
            let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
                panic!("source-owned Definition resolves")
            };
            let entities = doc
                .entities
                .iter()
                .filter(|entity| entity.id == symbol)
                .collect::<Vec<_>>();
            assert_eq!(entities.len(), 1);
            assert_eq!(entities[0].kind, kind);
            assert_eq!(entities[0].canonical_name, name);
            assert_eq!(entities[0].evidence.source.as_ref(), Some(&at(full)));
            let Some(ContainerRef::Entity(parent)) = entities[0].container else {
                panic!("source-owned Entity parent")
            };
            assert_eq!(sites[0].enclosing, Some(parent));
            let edges = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(parent)
                        && edge.object == RelationEndpoint::Entity(symbol)
                })
                .collect::<Vec<_>>();
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].evidence.source.as_ref(), Some(&at(full)));
            (symbol, parent)
        };
        for binder in info["binders"].as_array().unwrap() {
            let full = range(&binder["declaration_span"]);
            let name = range(&binder["name_span"]);
            let owner_full = range(&binder["owner_span"]);
            let owner_node = node(
                &tree,
                owner_full,
                binder["native_owner_kind"].as_str().unwrap(),
            );
            let parameter = node(&tree, full, "type_parameter");
            let parameter_name = parameter.child_by_field_name("name").unwrap();
            assert_eq!(
                (parameter_name.start_byte(), parameter_name.end_byte()),
                name
            );
            assert_eq!(parameter_name.kind(), "type_identifier");
            let parameters = parameter.parent().unwrap();
            assert_eq!(parameters.kind(), "type_parameters");
            assert_eq!(parameters.parent(), Some(owner_node));
            assert_eq!(
                owner_node.child_by_field_name("type_parameters"),
                Some(parameters)
            );
            let owner_name = node(
                &tree,
                range(&binder["owner_name_span"]),
                if binder["owner_kind"] == "function" {
                    "identifier"
                } else {
                    "type_identifier"
                },
            );
            assert_eq!(owner_node.child_by_field_name("name"), Some(owner_name));
            let native_parameters = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Declaration
                        && fact.syntax_kind().as_str() == "typescript.type_parameter.declaration"
                        && fact.span() == at(full).span()
                })
                .collect::<Vec<_>>();
            assert_eq!(
                native_parameters.len(),
                1,
                "{path}: retained full native TypeParameter"
            );
            let parameter_definitions = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str() == "typescript.type_identifier.definition"
                        && fact.span() == at(name).span()
                        && fact.parent() == Some(native_parameters[0].local_id())
                })
                .collect::<Vec<_>>();
            assert_eq!(parameter_definitions.len(), 1);
            let (owner, module) = binding(
                binder["owner_name"].as_str().unwrap(),
                kind(binder["owner_kind"].as_str().unwrap()),
                owner_full,
                range(&binder["owner_name_span"]),
                binder["owner_definition_label"].as_str().unwrap(),
            );
            assert_eq!(module, modules[0].id);
            let (symbol, parent) = binding(
                "Emits",
                EntityKind::TypeParameter,
                full,
                name,
                "typescript.type_identifier.definition",
            );
            assert_eq!(parent, owner);
            assert!(
                identities.insert(symbol),
                "each physical generic binder has its own Entity"
            );
            declarations += 1;
            for selected in binder["uses"].as_array().unwrap().iter().map(range) {
                let use_node = node(&tree, selected, "type_identifier");
                assert_eq!(&raw[selected.0..selected.1], b"Emits");
                let mut ancestor = use_node.parent();
                let mut selected_parameter = None;
                for _ in 0..128 {
                    let Some(current) = ancestor else { break };
                    if let Some(parameters) = current.child_by_field_name("type_parameters") {
                        let matches = (0..parameters.named_child_count())
                            .filter_map(|index| {
                                parameters.named_child(u32::try_from(index).unwrap())
                            })
                            .filter(|child| {
                                child.kind() == "type_parameter"
                                    && child.child_by_field_name("name").is_some_and(|name| {
                                        &raw[name.start_byte()..name.end_byte()] == b"Emits"
                                    })
                            })
                            .collect::<Vec<_>>();
                        if !matches.is_empty() {
                            assert_eq!(matches.len(), 1);
                            selected_parameter = Some(matches[0]);
                            assert_eq!(current, owner_node);
                            break;
                        }
                    }
                    ancestor = current.parent();
                }
                assert_eq!(
                    selected_parameter,
                    Some(parameter),
                    "nearest authored generic Emits binder"
                );
                let native_uses = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Occurrence
                            && fact.syntax_kind().as_str() == "typescript.type_identifier.reference"
                            && fact.span() == at(selected).span()
                    })
                    .collect::<Vec<_>>();
                assert_eq!(native_uses.len(), 1);
                let mut parent = native_uses[0].parent();
                let mut nearest = None;
                let mut visited = BTreeSet::new();
                for _ in 0..128 {
                    let Some(id) = parent else { break };
                    assert!(visited.insert(id), "acyclic native TypeUse ancestry");
                    let fact = facts[&id];
                    if generic_scopes.contains_key(&id) {
                        assert_eq!(
                            fact.syntax_kind().as_str(),
                            scope_label(binder["native_owner_kind"].as_str().unwrap())
                        );
                        nearest = Some(fact.span());
                        break;
                    }
                    parent = fact.parent();
                }
                assert_eq!(
                    nearest,
                    Some(at(owner_full).span()),
                    "nearest native binder-bearing owner Scope"
                );
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::TypeUse && site.source == at(selected)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1, "exact original TypeUse remains observable");
                assert_eq!(sites[0].syntactic_text_hash, content_hash(b"Emits"));
                assert_eq!(sites[0].evidence.source.as_ref(), Some(&at(selected)));
                expected.push((path, sites[0].clone(), symbol));
            }
        }
    }
    assert_eq!(declarations, 8);
    assert_eq!(identities.len(), 8);
    assert_eq!(expected.len(), 16);
    for (path, site, own) in &expected {
        eprintln!(
            "GENERIC_PARAMETER_AVAILABILITY {path} {:?}: actual={:?}, own={own:?}",
            site.source.span(),
            site.target
        );
    }
    for (path, site, own) in expected {
        assert_eq!(
            site.target,
            OccurrenceTarget::Candidates {
                symbols: vec![own],
                total_count: 1,
                completeness: CoverageStatus::Complete
            },
            "missing own generic TypeParameter availability in {path} after all16 CST uses/eight owned Definitions passed"
        );
        assert_eq!(site.confidence.get(), 399);
    }
}
