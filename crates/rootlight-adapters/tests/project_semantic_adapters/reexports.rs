//! Native module-chain binding regressions using only synthetic source fixtures.
//! Resolution must reach the authored definition, preserve source evidence and
//! terminate through cycles without guessing missing or ambiguous exports.

use super::*;

#[test]
fn typescript_declaration_export_context_reaches_only_direct_type_aliases() {
    use rootlight_ir::RelationEndpoint;

    let positive = "// λ🧭\nimport { Payload } from './dependency';\n\
        type Hidden<T = Payload> = T;\nexport type Visible = Payload;\n";
    let consumer = "import { Hidden } from './provider';\nexport type Result = Hidden;\n";
    for (provider_path, provider, expected) in [
        ("provider.d.ts", positive, true),
        ("provider.ts", positive, false),
        (
            "provider.d.ts",
            "type Hidden = number; export {}; export type Visible = number;",
            false,
        ),
        (
            "provider.d.ts",
            "type Hidden = number; declare const value: number; export default value;",
            false,
        ),
        (
            "provider.d.ts",
            "type Hidden = number; declare const value: number; export = value;",
            false,
        ),
        ("provider.d.ts", "type Hidden = number;", false),
        (
            "provider.d.ts",
            "export type Visible = number; declare global { type Hidden = number; }",
            false,
        ),
    ] {
        let fixture = ProjectFixture::new(
            [provider_path, "dependency.ts", "consumer.ts"],
            [provider, "export type Payload = string;", consumer],
            SemanticProjectLanguage::TypeScript,
        );
        let project = analyze_with_real_parser(&fixture);
        let document = project.document();
        let import = consumer.find("Hidden").unwrap();
        let selector = span(fixture.snapshots[2].file(), import, import + "Hidden".len());
        let symbol = if expected {
            let start = provider.find("Hidden").unwrap();
            let name = span(fixture.snapshots[0].file(), start, start + "Hidden".len());
            let mut definitions = document.occurrences.iter().filter(|site| {
                site.role == OccurrenceRole::Definition && site.source.span() == name
            });
            let definition = definitions.next().expect("written alias Definition");
            assert!(definitions.next().is_none());
            assert_eq!(
                definition.source.content_hash(),
                content_hash(provider.as_bytes())
            );
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                panic!("the authored type alias retains its own identity");
            };
            assert!(document.entities.iter().any(|row| {
                row.id == symbol
                    && row.kind == EntityKind::TypeAlias
                    && row.canonical_name == "Hidden"
            }));
            Some(symbol)
        } else {
            None
        };
        for role in [OccurrenceRole::ImportUse, OccurrenceRole::Reference] {
            let mut sites = document
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source.span() == selector);
            let site = sites
                .next()
                .expect("the authored import name retains both roles");
            assert!(sites.next().is_none());
            assert_eq!(
                site.source.content_hash(),
                content_hash(consumer.as_bytes())
            );
            let mut edges = document.relations.iter().filter(|edge| {
                edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.predicate == RelationPredicate::RefersTo
            });
            if let Some(symbol) = symbol {
                assert_eq!(site.target, OccurrenceTarget::Resolved { symbol });
                let edge = edges.next().expect("the binding targets the written alias");
                assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
                assert_eq!(edge.evidence.source.as_ref(), Some(&site.source));
            } else {
                assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            }
            assert!(edges.next().is_none());
        }
    }
}

#[test]
fn typescript_project_umd_global_exports_keep_separate_declaration_and_value_authority() {
    use rootlight_ir::RelationEndpoint;

    let distinct = "declare namespace LocalKit { const ready: boolean }\n\
        export = LocalKit\nexport as namespace PublicKit\n";
    let merged = "// λ🧭\ndeclare namespace SharedKit { export type Label = string }\n\
        declare class SharedKit {}\nexport = SharedKit\nexport as namespace SharedKit\n";
    let plugin = "declare const Plugin: number;\nexport = Plugin;";
    let plain = "const fallback = 1;\nexport default fallback;\n";
    let facade = "export * as Facade from './plain';\n";
    let consumer = "export {};\ntype Chosen = PublicKit;\nconst observed = PublicKit;\n";
    let fixture = ProjectFixture::new(
        [
            "src/distinct.d.ts",
            "src/merged.d.ts",
            "src/plain.ts",
            "src/facade.ts",
            "src/consumer.ts",
            "src/plugin.d.ts",
        ],
        [distinct, merged, plain, facade, consumer, plugin],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let at = |file: usize, source: &str, marker: &str, name: &str| {
        let start = source.find(marker).unwrap() + marker.find(name).unwrap();
        span(fixture.snapshots[file].file(), start, start + name.len())
    };
    let module = |file: usize| {
        document
            .entities
            .iter()
            .find(|row| {
                row.kind == EntityKind::Module
                    && row.evidence.source.as_ref().is_some_and(|source| {
                        source.span().file() == fixture.snapshots[file].file()
                    })
            })
            .unwrap()
    };
    let reference = |anchor, role| {
        let mut rows = document
            .occurrences
            .iter()
            .filter(|row| row.source.span() == anchor && row.role == role);
        let found = rows.next().expect("expected a genuine written reference");
        assert!(rows.next().is_none());
        found
    };
    let mut aliases = BTreeSet::new();
    for (file, text, local, alias) in [
        (0, distinct, "LocalKit", "PublicKit"),
        (1, merged, "SharedKit", "SharedKit"),
    ] {
        let written = format!("export as namespace {alias}");
        let anchor = at(file, text, &written, alias);
        let at_alias = document
            .occurrences
            .iter()
            .filter(|row| row.source.span() == anchor)
            .collect::<Vec<_>>();
        let [definition] = at_alias.as_slice() else {
            panic!("expected only the exact global-export Definition: {at_alias:?}");
        };
        assert_eq!(definition.role, OccurrenceRole::Definition);
        assert_eq!(
            definition.syntax_kind,
            "typescript.umd_namespace_export_name.definition"
        );
        assert_eq!(
            definition.source.content_hash(),
            content_hash(text.as_bytes())
        );
        assert_eq!(
            definition.syntactic_text_hash,
            content_hash(alias.as_bytes())
        );
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("global alias Definition must name its own Export");
        };
        assert!(aliases.insert(symbol));
        let entity = document
            .entities
            .iter()
            .find(|row| row.id == symbol)
            .unwrap();
        assert_eq!(
            (entity.kind, entity.canonical_name.as_str()),
            (EntityKind::Export, alias)
        );
        assert_eq!(
            entity.container,
            Some(rootlight_ir::ContainerRef::Entity(module(file).id))
        );
        assert_eq!(
            entity.evidence.source.as_ref().unwrap().span(),
            at(file, text, &written, &written)
        );
        assert!(!document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::RefersTo
                && edge
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span() == anchor)
        }));

        let assignment = format!("export = {local}");
        let operand = reference(
            at(file, text, &assignment, local),
            OccurrenceRole::Reference,
        );
        let targets: &[rootlight_ids::SymbolId] = match &operand.target {
            OccurrenceTarget::Resolved { symbol } => std::slice::from_ref(symbol),
            OccurrenceTarget::Candidates { symbols, .. } => symbols,
            OccurrenceTarget::Unresolved { .. } => {
                panic!("export assignment lost its local value binding")
            }
        };
        assert!(!targets.is_empty() && !targets.contains(&symbol));
        for target in targets {
            let row = document
                .entities
                .iter()
                .find(|row| row.id == *target)
                .unwrap();
            assert_eq!(row.canonical_name, local);
            assert!(matches!(
                row.kind,
                EntityKind::Namespace | EntityKind::Class
            ));
            assert_eq!(
                row.container,
                Some(rootlight_ir::ContainerRef::Entity(module(file).id))
            );
        }
        if file == 0 {
            assert_eq!(targets.len(), 1);
            assert!(document.relations.iter().any(|edge| {
                edge.subject == RelationEndpoint::Occurrence(operand.id)
                    && edge.predicate == RelationPredicate::RefersTo
                    && edge.object == RelationEndpoint::Entity(targets[0])
            }));
        }
    }

    for (marker, role) in [
        ("Chosen = PublicKit", OccurrenceRole::TypeUse),
        ("observed = PublicKit", OccurrenceRole::Reference),
    ] {
        let site = reference(at(4, consumer, marker, "PublicKit"), role);
        match &site.target {
            OccurrenceTarget::Resolved { symbol } => assert!(!aliases.contains(symbol)),
            OccurrenceTarget::Candidates { symbols, .. } => {
                assert!(symbols.iter().all(|symbol| !aliases.contains(symbol)))
            }
            OccurrenceTarget::Unresolved { .. } => {}
        }
        assert!(!document.relations.iter().any(|edge| {
            edge.subject == RelationEndpoint::Occurrence(site.id)
                && matches!(edge.object, RelationEndpoint::Entity(symbol) if aliases.contains(&symbol))
        }));
    }

    let plugin_operand = reference(
        at(5, plugin, "export = Plugin", "Plugin"),
        OccurrenceRole::Reference,
    );
    assert_eq!(
        plugin_operand.syntax_kind,
        "typescript.export_assignment_operand.reference"
    );
    assert_eq!(
        plugin_operand.evidence.source.as_ref(),
        Some(&plugin_operand.source)
    );
    let OccurrenceTarget::Resolved { symbol } = plugin_operand.target else {
        panic!("plain export assignment lost its ordinary value binding");
    };
    assert!(document.entities.iter().any(|row| row.id == symbol
        && row.kind == EntityKind::Variable
        && row.canonical_name == "Plugin"
        && row.container == Some(rootlight_ir::ContainerRef::Entity(module(5).id))));
    let edges = document
        .relations
        .iter()
        .filter(|edge| {
            edge.subject == RelationEndpoint::Occurrence(plugin_operand.id)
                && edge.predicate == RelationPredicate::RefersTo
        })
        .collect::<Vec<_>>();
    let [edge] = edges.as_slice() else {
        panic!("expected one source-derived Plugin RefersTo");
    };
    assert_eq!(edge.object, RelationEndpoint::Entity(symbol));
    assert_eq!(edge.evidence.source.as_ref(), Some(&plugin_operand.source));

    let default = reference(
        at(2, plain, "export default fallback", "fallback"),
        OccurrenceRole::Reference,
    );
    assert_eq!(default.syntax_kind, "typescript.identifier.reference");
    let OccurrenceTarget::Resolved { symbol } = default.target else {
        panic!("normal default export lost its local Reference");
    };
    assert!(document.entities.iter().any(|row| row.id == symbol
        && row.kind == EntityKind::Variable
        && row.canonical_name == "fallback"));
    let reexport = reference(
        at(3, facade, "export * as Facade", "Facade"),
        OccurrenceRole::Reference,
    );
    assert_eq!(
        reexport.target,
        OccurrenceTarget::Resolved {
            symbol: module(2).id
        }
    );
}

#[test]
fn typescript_static_object_keys_never_borrow_lexical_targets_in_projects() {
    let source = "const label = 1;\nconst value = 2;\nconst key = 'computed';\nconst spread = { retained: value };\nconst object = {\n  label /* static */: value,\n  nested: {\n    label: value,\n    'quoted': value,\n    7: value,\n    [key]: value,\n    label,\n    ...spread,\n    method(arg) { return arg + value; }\n  }\n};\nconst selected = object.label;\n";
    for path in ["src/object.ts", "src/object.tsx"] {
        let fixture = ProjectFixture::new([path], [source], SemanticProjectLanguage::TypeScript);
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let span = |needle: &str, offset: usize, name: &str| {
            let start = u64::try_from(source.find(needle).unwrap() + offset).unwrap();
            SourceSpan::new(
                fixture.snapshots[0].file(),
                start,
                start + u64::try_from(name.len()).unwrap(),
            )
            .unwrap()
        };
        for (needle, name) in [
            ("retained: value", "retained"),
            ("label /* static */:", "label"),
            ("nested: {", "nested"),
            ("label: value", "label"),
            ("'quoted': value", "'quoted'"),
            ("7: value", "7"),
        ] {
            let key = span(needle, 0, name);
            assert!(
                !document.occurrences.iter().any(|site| {
                    site.role == OccurrenceRole::Reference && site.source.span() == key
                }),
                "{path}: {needle}"
            );
            assert!(!document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::RefersTo
                    && edge
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span() == key)
            }));
        }
        for (needle, offset, name) in [
            ("[key]", 1, "key"),
            ("    label,", 4, "label"),
            ("...spread", 3, "spread"),
            ("return arg", 7, "arg"),
            ("object.label", 0, "object"),
            ("object.label", 7, "label"),
        ] {
            let name_span = span(needle, offset, name);
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Reference
                        && site.source.span() == name_span)
                    .count(),
                1,
                "{path}: {needle}"
            );
        }
        for (start, _) in source.match_indices("value") {
            if source[..start].ends_with("const ") {
                continue;
            }
            let name_span = SourceSpan::new(
                fixture.snapshots[0].file(),
                u64::try_from(start).unwrap(),
                u64::try_from(start + "value".len()).unwrap(),
            )
            .unwrap();
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Reference
                        && site.source.span() == name_span)
                    .count(),
                1,
                "{path}: value at {start}"
            );
        }
        for (needle, offset, name) in [
            ("const label", 6, "label"),
            ("const value", 6, "value"),
            ("const key", 6, "key"),
            ("const spread", 6, "spread"),
            ("const object", 6, "object"),
            ("const selected", 6, "selected"),
            ("method(arg)", 0, "method"),
            ("method(arg)", 7, "arg"),
        ] {
            let name_span = span(needle, offset, name);
            let definitions = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition && site.source.span() == name_span
                })
                .collect::<Vec<_>>();
            assert_eq!(definitions.len(), 1, "{path}: {name}");
            let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
                panic!("written Definition must retain its own entity")
            };
            assert!(
                document
                    .entities
                    .iter()
                    .any(|entity| { entity.id == symbol && entity.canonical_name == name })
            );
        }
        let member = span("object.label", 7, "label");
        let lexical = document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span() == span("const label", 6, "label")
            })
            .unwrap();
        assert!(
            document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference && site.source.span() == member
                })
                .all(|site| {
                    site.syntax_kind.ends_with(".member_name.reference")
                        && site.target != lexical.target
                })
        );
    }
}

fn callback_branch_source(nested: bool) -> String {
    let callback = "queue((key, cb) => { return cb(key); });";
    let branch = if nested {
        format!("if (flag) {{ {callback} }} else {{ {callback} }}")
    } else {
        callback.to_owned()
    };
    format!(
        "export function branchCallbacks(flag) {{\nif (flag) {{ {branch} }} else {{ {branch} }}\n}}\n"
    )
}

fn project_callback_parameter_ids(
    fixture: &ProjectFixture,
    document: &rootlight_ir::NormalizedIrDocument,
    source: &str,
) -> Vec<[rootlight_ids::SymbolId; 2]> {
    use rootlight_ir::{ContainerRef, RelationEndpoint};

    let file = fixture.snapshots[0].file();
    let exact_span = |start: usize, end: usize| {
        SourceSpan::new(
            file,
            u64::try_from(start).unwrap(),
            u64::try_from(end).unwrap(),
        )
        .unwrap()
    };
    let owners = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Function
                && entity.canonical_name == "branchCallbacks"
                && entity.evidence.source.as_ref().unwrap().span().file() == file
        })
        .collect::<Vec<_>>();
    assert_eq!(owners.len(), 1);
    let owner = owners[0];
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Function)
            .count(),
        1,
        "anonymous callbacks do not acquire invented Function owners"
    );
    let mut identities = Vec::new();
    for (start, _) in source.match_indices("(key, cb)") {
        let mut pair = Vec::new();
        for (name, offset) in [("key", start + 1), ("cb", start + 6)] {
            let name_span = exact_span(offset, offset + name.len());
            let definitions = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition && site.source.span() == name_span
                })
                .collect::<Vec<_>>();
            assert_eq!(
                definitions.len(),
                1,
                "one own NAME Definition at {name_span:?}"
            );
            let definition = definitions[0];
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                panic!("the exact Parameter NAME resolves to its own retained entity")
            };
            let entity = document
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            assert_eq!(entity.kind, EntityKind::Parameter);
            assert_eq!(entity.canonical_name, name);
            assert_eq!(entity.container, Some(ContainerRef::Entity(owner.id)));
            assert_eq!(entity.evidence.source.as_ref().unwrap().span(), name_span);
            assert_eq!(
                entity.evidence.source.as_ref().unwrap().content_hash(),
                fixture.sources[0].content_hash()
            );
            assert_eq!(
                definition.source.content_hash(),
                fixture.sources[0].content_hash()
            );
            assert_eq!(definition.enclosing, Some(entity.id));
            assert!(document.relations.iter().any(|relation| {
                relation.predicate == RelationPredicate::Contains
                    && relation.subject == RelationEndpoint::Entity(owner.id)
                    && relation.object == RelationEndpoint::Entity(entity.id)
            }));
            pair.push(entity.id);
        }
        identities.push(pair.try_into().unwrap());
    }
    assert_eq!(
        identities
            .iter()
            .flatten()
            .copied()
            .collect::<BTreeSet<_>>()
            .len(),
        identities.len() * 2,
        "lexically disjoint callbacks retain all of their same-name Parameters"
    );
    assert!(
        document
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code != "syntax-error-recovery")
    );
    identities
}

#[test]
fn typescript_callback_parameters_keep_branch_scope_identities() {
    for path in ["src/callbacks.ts", "src/callbacks.tsx"] {
        for nested in [false, true] {
            let source = callback_branch_source(nested);
            let source = if path.ends_with(".tsx") {
                format!("const view = <Panel />;\n{source}")
            } else {
                source
            };
            let inserted = source.replace("if (flag)", "queue(() => {}); {} if (flag)");
            let edited = inserted.replace(
                "return cb(key);",
                "/* unchanged declarations */ return cb(key) + 1;",
            );
            let mut initial = None;
            for source in [&source, &inserted, &edited] {
                let fixture = ProjectFixture::new(
                    [path],
                    [source.as_str()],
                    SemanticProjectLanguage::TypeScript,
                );
                let output = analyze_with_real_parser(&fixture);
                let ids = project_callback_parameter_ids(&fixture, output.document(), source);
                assert_eq!(ids.len(), if nested { 4 } else { 2 });
                if let Some(expected) = &initial {
                    assert_eq!(
                        &ids, expected,
                        "declaration-free lambda insertion and body edits preserve this producer's own IDs"
                    );
                } else {
                    initial = Some(ids);
                }
            }
        }
    }
}

#[test]
fn typescript_callback_scope_repair_preserves_ambiguous_import_refusal() {
    let source = format!(
        "import {{Space as Local}} from './facade'; const value = Local;\n{}",
        callback_branch_source(false)
    );
    let fixture = ProjectFixture::new(
        [
            "src/main.ts",
            "src/facade.ts",
            "src/provider.ts",
            "src/alternative.ts",
        ],
        [
            source.as_str(),
            "export * as Space from './provider'; export * as Space from './alternative';",
            "export const Item = 1;",
            "export const Item = 2;",
        ],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    assert_eq!(
        project_callback_parameter_ids(&fixture, output.document(), &source).len(),
        2
    );
    let offset = u64::try_from(source.find("Local;").unwrap()).unwrap();
    let references = output
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.file == fixture.snapshots[0].file()
                && site.source.span().start_byte() == offset
                && site.role == OccurrenceRole::Reference
        })
        .collect::<Vec<_>>();
    assert_eq!(references.len(), 1);
    assert!(matches!(
        references[0].target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(
        output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| { gap.detail == "ecmascript-reexport-ambiguous" })
    );
}

#[test]
fn source_bound_tsconfig_aliases_resolve_imports_and_reexports() {
    let config = r#"{
        "compilerOptions": {
            "baseUrl": ".",
            "paths": {
                "@surface/*": ["src/surface/*",],
                "@implementation/*": ["src/implementation/*"],
            },
        },
    }"#;
    let caller = "import {ping} from '@surface/api'; export function run() { ping(); }";
    let fixture = ProjectFixture::new(
        [
            "src/caller.ts",
            "src/implementation/core.ts",
            "src/surface/api.ts",
        ],
        [
            caller,
            "export function ping() { return 1; }",
            "export {ping} from '@implementation/core';",
        ],
        SemanticProjectLanguage::TypeScript,
    );
    let source = serde_json::json!({"configs": [{
        "path": "tsconfig.json",
        "content_hash": content_hash(config.as_bytes()),
        "content": config,
    }]});
    let mut manifest = b"fixture".to_vec();
    manifest.extend_from_slice(PROJECT_MODULE_RESOLUTION_MARKER);
    manifest.extend_from_slice(&serde_json::to_vec(&source).expect("manifest encodes"));
    let output = analyze_with_real_parser_manifest(&fixture, &real_parser_limits(), &manifest);
    let target = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.canonical_name == "ping"
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() == fixture.snapshots[1].file())
        })
        .expect("implementation declaration is materialized");
    let call_offset = u64::try_from(caller.rfind("ping()").expect("call site exists"))
        .expect("fixture offset fits");
    let call = output
        .document()
        .occurrences
        .iter()
        .find(|occurrence| {
            occurrence.file == fixture.snapshots[0].file()
                && occurrence.source.span().start_byte() == call_offset
                && occurrence.role == OccurrenceRole::CallSite
        })
        .expect("call site is materialized");
    assert_eq!(
        call.target,
        OccurrenceTarget::Resolved { symbol: target.id }
    );
    assert_eq!(call.source.content_hash(), content_hash(caller.as_bytes()));

    let mut altered = source;
    altered["configs"][0]["content_hash"] =
        serde_json::to_value(content_hash(b"different config")).expect("hash encodes");
    let mut invalid_manifest = b"fixture".to_vec();
    invalid_manifest.extend_from_slice(PROJECT_MODULE_RESOLUTION_MARKER);
    invalid_manifest.extend_from_slice(&serde_json::to_vec(&altered).expect("manifest encodes"));
    let without_source_evidence =
        analyze_with_real_parser_manifest(&fixture, &real_parser_limits(), &invalid_manifest);
    assert!(
        without_source_evidence
            .document()
            .occurrences
            .iter()
            .any(|occurrence| {
                occurrence.file == fixture.snapshots[0].file()
                    && occurrence.source.span().start_byte() == call_offset
                    && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
            })
    );
}

#[test]
fn multiline_imports_use_root_paths_without_nested_resolution() {
    let root_config =
        r#"{"compilerOptions":{"baseUrl":".","paths":{"library/*":["src/library/*"]}}}"#;
    let nested_config = r#"{"extends":"../tsconfig.json","compilerOptions":{"types":["node"]}}"#;
    let caller = "import {\n  relay\n} from 'library/index';\nexport function run() { relay(); }\n";
    let fixture = ProjectFixture::new(
        [
            "src/library/index.ts",
            "src/library/relay.ts",
            "test/unit/caller.ts",
        ],
        [
            "export {relay} from './relay';",
            "export function relay() { return 1; }",
            caller,
        ],
        SemanticProjectLanguage::TypeScript,
    );
    let source = serde_json::json!({"configs": [
        {"path":"tsconfig.json","content_hash":content_hash(root_config.as_bytes()),"content":root_config},
        {"path":"test/tsconfig.json","content_hash":content_hash(nested_config.as_bytes()),"content":nested_config}
    ]});
    let mut manifest = b"fixture".to_vec();
    manifest.extend_from_slice(PROJECT_MODULE_RESOLUTION_MARKER);
    manifest.extend_from_slice(&serde_json::to_vec(&source).expect("manifest encodes"));
    let output = analyze_with_real_parser_manifest(&fixture, &real_parser_limits(), &manifest);
    let target = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.canonical_name == "relay"
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() == fixture.snapshots[1].file())
        })
        .expect("implementation declaration is materialized");
    let call_offset = u64::try_from(caller.rfind("relay()").expect("call site exists"))
        .expect("fixture offset fits");
    let call = output
        .document()
        .occurrences
        .iter()
        .find(|occurrence| {
            occurrence.file == fixture.snapshots[2].file()
                && occurrence.source.span().start_byte() == call_offset
                && occurrence.role == OccurrenceRole::CallSite
        })
        .expect("call site is materialized");
    assert_eq!(
        call.target,
        OccurrenceTarget::Resolved { symbol: target.id }
    );
}

#[test]
fn qualified_namespace_reads_and_types_reach_exact_source_definitions() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for (source, role, target_name) in [
            (
                "import * as Space from './provider'; const observed = Space.Public;",
                OccurrenceRole::Reference,
                "Actual",
            ),
            (
                "import * as Space from './provider'; const observed = Space /* café */ . Public;",
                OccurrenceRole::Reference,
                "Actual",
            ),
            (
                "import * as Space from './provider'; const observed = Space?.Public;",
                OccurrenceRole::Reference,
                "Actual",
            ),
            (
                "import * as Facade from './facade'; const observed = Facade.Space.Public;",
                OccurrenceRole::Reference,
                "Actual",
            ),
            (
                "import * as Space from './provider'; let observed: Space.Public;",
                OccurrenceRole::TypeUse,
                "Actual",
            ),
            (
                "import * as Facade from './facade'; let observed: Facade.Space.Public;",
                OccurrenceRole::TypeUse,
                "Actual",
            ),
            (
                "import type * as Space from './provider'; type Observed = typeof Space.Public;",
                OccurrenceRole::Reference,
                "Actual",
            ),
            (
                "import type * as Space from './provider'; let observed: Space.Contract;",
                OccurrenceRole::TypeUse,
                "Contract",
            ),
            (
                "import * as Space from './provider'; function run(Space: unknown) { let observed: Space.Public; }",
                OccurrenceRole::TypeUse,
                "Actual",
            ),
            (
                "import type * as Facade from './facade'; let observed: Facade.Space.Contract;",
                OccurrenceRole::TypeUse,
                "Contract",
            ),
        ] {
            if language == SemanticProjectLanguage::JavaScript
                && (role == OccurrenceRole::TypeUse || source.contains("type "))
            {
                continue;
            }
            let fixture = ProjectFixture::new(
                ["src/main.ts", "src/facade.ts", "src/provider.ts"],
                [
                    source,
                    "export * as Space from './provider';",
                    if language == SemanticProjectLanguage::TypeScript {
                        "class Actual {} export {Actual as Public}; export interface Contract {}"
                    } else {
                        "class Actual {} export {Actual as Public};"
                    },
                ],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let name = if source.contains("Space.Contract") {
                "Contract"
            } else {
                "Public"
            };
            let start = u64::try_from(source.rfind(name).unwrap()).unwrap();
            let occurrence = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.source.span().start_byte() == start
                        && occurrence.role == role
                })
                .unwrap_or_else(|| panic!("missing leaf: {language:?}: {source}"));
            let target = output
                .document()
                .entities
                .iter()
                .find(|entity| {
                    entity.canonical_name == target_name
                        && entity.evidence.source.as_ref().unwrap().span().file()
                            == fixture.snapshots[2].file()
                })
                .unwrap();
            assert_eq!(
                occurrence.target,
                OccurrenceTarget::Resolved { symbol: target.id },
                "{language:?}: {source}"
            );
            assert_eq!(
                occurrence.source.span().end_byte(),
                start + u64::try_from(name.len()).unwrap()
            );
            assert_eq!(
                occurrence.source.content_hash(),
                content_hash(source.as_bytes())
            );
        }
    }
}

#[test]
fn qualified_member_names_never_bind_to_unrelated_lexical_names() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for body in [
            "const observed = Space.Missing;",
            "function run(Space) { return Space.Public; }",
            "function run(object) { return object.Public; }",
            "function run(object) { return object.Space; }",
            "const observed = Space.Private;",
            "function run(get) { return get().Space; }",
            "const observed = Space.Unknown.Public;",
        ] {
            let source = format!(
                "import * as Space from './provider'; class Public {{}} class Missing {{}} class Private {{}} {body}"
            );
            let fixture = ProjectFixture::new(
                ["src/main.ts", "src/provider.ts"],
                [source.as_str(), "export class Public {} class Private {}"],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let start = u64::try_from(source.rfind('.').unwrap() + 1).unwrap();
            let occurrence = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.source.span().start_byte() == start
                        && occurrence.role == OccurrenceRole::Reference
                })
                .unwrap();
            assert!(
                matches!(occurrence.target, OccurrenceTarget::Unresolved { .. }),
                "{language:?}: {source}: {:?}",
                occurrence.target
            );
            assert!(
                output
                    .document()
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.source.span() == occurrence.source.span()),
                "missing scoped gap: {source}"
            );
        }
    }
}

#[test]
fn qualified_type_only_and_local_value_paths_cannot_be_widened() {
    for (source, role) in [
        (
            "import type * as Space from './provider'; const observed = Space.Public;",
            OccurrenceRole::Reference,
        ),
        (
            "import * as Space from './provider'; const observed = Space.Contract;",
            OccurrenceRole::Reference,
        ),
        (
            "import * as Space from './provider'; class Missing {} let observed: Space.Missing;",
            OccurrenceRole::TypeUse,
        ),
        (
            "import * as Space from './provider'; function run(Space: unknown) { type Observed = typeof Space.Public; }",
            OccurrenceRole::Reference,
        ),
    ] {
        let fixture = ProjectFixture::new(
            ["src/main.ts", "src/provider.ts"],
            [
                source,
                "export class Public {} export interface Contract {}",
            ],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let start = u64::try_from(source.rfind('.').unwrap() + 1).unwrap();
        let occurrence = output
            .document()
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.file == fixture.snapshots[0].file()
                    && occurrence.role == role
                    && occurrence.source.span().start_byte() == start
            })
            .unwrap();
        assert!(
            matches!(occurrence.target, OccurrenceTarget::Unresolved { .. }),
            "{source}: {:?}",
            occurrence.target
        );
        assert!(
            output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.source.span() == occurrence.source.span()),
            "missing scoped gap: {source}"
        );
    }
}

#[test]
fn namespace_imports_respect_local_binding_scopes() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for (body, imported) in [
            ("function run(Local) { Local.Actual(); }", false),
            ("const run = Local => Local.Actual();", false),
            ("function run({space: Local}) { Local.Actual(); }", false),
            (
                "function run() { const Local = {}; Local.Actual(); }",
                false,
            ),
            ("function run() { Local.Actual(); let Local; }", false),
            ("function run() { { let Local; } Local.Actual(); }", true),
            (
                "function other(Local) {} function run() { Local.Actual(); }",
                true,
            ),
            ("function run() { Local.Actual(); { var Local; } }", false),
            ("function run() { { var Local; } } Local.Actual();", true),
            ("try {} catch (Local) { Local.Actual(); }", false),
            ("try {} catch (Local) {} Local.Actual();", true),
            ("for (let Local of []) { Local.Actual(); }", false),
            ("for (let Local of []) {} Local.Actual();", true),
            (
                "function run() { for (var Local of []) {} Local.Actual(); }",
                false,
            ),
            (
                "function run() { for (var Local in {}) {} } Local.Actual();",
                true,
            ),
            ("const value = function Local() { Local.Actual(); };", false),
            ("const value = function Local() {}; Local.Actual();", true),
            ("var value = function(Local) { Local.Actual(); };", false),
            (
                "var value = function() { { let Local; } Local.Actual(); };",
                true,
            ),
            (
                "function run(value = Local.Actual()) { function Local() {} }",
                true,
            ),
            ("function run(Local = Local.Actual()) {}", false),
            (
                "function run(Local) { function nested() { Local.Actual(); } }",
                false,
            ),
            ("const value = () => { let Local; }; Local.Actual();", true),
            ("switch (0) { case 0: let Local; } Local.Actual();", true),
            ("switch (0) { case 0: let Local; Local.Actual(); }", false),
            (
                "class Holder { static { var Local; } } Local.Actual();",
                true,
            ),
            (
                "class Holder { static { { var Local; } Local.Actual(); } }",
                false,
            ),
            (
                "function run() { { function Local() {} } Local.Actual(); }",
                true,
            ),
            (
                "function run() { Local.Actual(); function Local() {} }",
                false,
            ),
            ("function run(value = Local.Actual()) { var Local; }", true),
        ] {
            let source = format!("import * as Local from './provider'; {body}");
            let fixture = ProjectFixture::new(
                ["src/main.ts", "src/provider.ts"],
                [source.as_str(), "export function Actual() {}"],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let call = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.role == OccurrenceRole::CallSite
                })
                .unwrap();
            if imported {
                let target = output
                    .document()
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.canonical_name == "Actual"
                            && entity.evidence.source.as_ref().unwrap().span().file()
                                == fixture.snapshots[1].file()
                    })
                    .unwrap();
                assert_eq!(
                    call.target,
                    OccurrenceTarget::Resolved { symbol: target.id },
                    "{language:?}: {body}"
                );
            } else {
                assert!(
                    matches!(call.target, OccurrenceTarget::Unresolved { .. }),
                    "{language:?}: {body}: {:?}",
                    call.target
                );
                assert!(
                    output
                        .document()
                        .skipped_regions
                        .iter()
                        .any(|gap| gap.source.span() == call.source.span()),
                    "{language:?}: {body}: missing scoped gap"
                );
            }
        }
    }
}

#[test]
fn shadowed_import_references_retain_the_exact_local_definition() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for (import, body, expected_definition) in [
            (
                "import * as Local from './provider';",
                "function run(Local) { return Local; }",
                "Local)",
            ),
            (
                "import {Actual as Local} from './provider';",
                "function run(Local) { return Local; }",
                "Local)",
            ),
            (
                "import * as Local from './provider';",
                "function run() { let Local; { const Local = 1; return Local; } }",
                "Local =",
            ),
            (
                "import {Actual as Local} from './provider';",
                "function run() { function Local() {} return Local; }",
                "Local()",
            ),
        ] {
            let source = format!("{import} {body}");
            let fixture = ProjectFixture::new(
                ["src/main.ts", "src/provider.ts"],
                [source.as_str(), "export function Actual() {}"],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let position = u64::try_from(source.rfind("Local;").unwrap()).unwrap();
            let definition_position =
                u64::try_from(source.find(expected_definition).unwrap()).unwrap();
            let reference = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.role == OccurrenceRole::Reference
                        && occurrence.source.span().start_byte() == position
                })
                .unwrap();
            let definition = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.role == OccurrenceRole::Definition
                        && occurrence.source.span().start_byte() == definition_position
                })
                .unwrap();
            assert!(matches!(
                definition.target,
                OccurrenceTarget::Resolved { .. }
            ));
            assert_eq!(
                reference.target, definition.target,
                "{language:?}: {source}"
            );
            assert_eq!(
                reference.source.content_hash(),
                content_hash(source.as_bytes())
            );
        }
    }
}

#[test]
fn namespace_export_members_resolve_through_authored_module_chains() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for (facade, source, target_name) in [
            (
                "export * as Space from './bridge';",
                "import {Space as Local} from './facade'; function run() { Local /* receiver */ . Public(); }",
                "Actual",
            ),
            (
                "export * as Space from './bridge';",
                "import {Space as Local} from './facade'; function run() { Local?.Public(); }",
                "Actual",
            ),
            (
                "export * as Space from './bridge';",
                "import {Space as Local} from './facade'; function run() { Local.Public(); }",
                "Actual",
            ),
            (
                "export * as Space from './bridge';",
                "import * as Facade from './facade'; function run() { Facade.Space.Public(); }",
                "Actual",
            ),
            (
                "export * as 'public-space' from './bridge';",
                "import {'public-space' as Local} from './facade'; function run() { Local.Public(); }",
                "Actual",
            ),
            (
                "export * as default from './bridge';",
                "import Local from './facade'; function run() { Local.Public(); }",
                "Actual",
            ),
            (
                "export * as Space from './provider';",
                "import {Space as Local} from './facade'; function run() { Local.default(); }",
                "Hidden",
            ),
            (
                "import * as Inner from './bridge'; export {Inner as Space};",
                "import {Space as Local} from './facade'; function run() { Local.Public(); }",
                "Actual",
            ),
            (
                "import * as Inner from './bridge'; export {Inner as default};",
                "import Local from './facade'; function run() { Local.Public(); }",
                "Actual",
            ),
        ] {
            let fixture = ProjectFixture::new(
                [
                    "src/main.ts",
                    "src/facade.ts",
                    "src/bridge.ts",
                    "src/provider.ts",
                ],
                [
                    source,
                    facade,
                    "export {Actual as Public} from './provider';",
                    "export function Actual() {} export default function Hidden() {} function Public() {}",
                ],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let target = output
                .document()
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == target_name
                        && entity.evidence.source.as_ref().unwrap().span().file()
                            == fixture.snapshots[3].file()
                })
                .unwrap();
            let call = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.role == OccurrenceRole::CallSite
                })
                .unwrap();
            assert_eq!(
                call.target,
                OccurrenceTarget::Resolved { symbol: target.id },
                "{language:?}: {facade}; {source}"
            );
            assert_eq!(call.source.content_hash(), content_hash(source.as_bytes()));
            assert!(
                output
                    .document()
                    .relations
                    .iter()
                    .any(|relation| relation.predicate == RelationPredicate::Calls
                        && relation.object == rootlight_ir::RelationEndpoint::Entity(target.id))
            );
        }
    }
}

#[test]
fn namespace_export_failures_cannot_bind_private_missing_or_type_only_members() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for (facade, source) in [
            (
                "export * as Space from './provider';",
                "import {Space as Local} from './facade'; function run() { Local.Private(); }",
            ),
            (
                "export * as Space from './absent';",
                "import {Space as Local} from './facade'; function run() { Local.Actual(); }",
            ),
            (
                "export * as Space from './provider';",
                "import {Space as Local} from './facade'; function run() { Local(); }",
            ),
            (
                "export * as Space from './provider';",
                "import * as Local from './facade'; function run() { Local.Space(); }",
            ),
            (
                "export * as Space from './provider';",
                "import {Space as Local} from './facade'; function run() { Local.Actual.Missing(); }",
            ),
            (
                "export type * as Space from './provider';",
                "import {Space as Local} from './facade'; function run() { Local.Actual(); }",
            ),
            (
                "export * as Space from './provider';",
                "import type {Space as Local} from './facade'; function run() { Local.Actual(); }",
            ),
            (
                "export type * as Space from './provider';",
                "import * as Local from './facade'; function run() { Local.Space.Actual(); }",
            ),
        ] {
            if language == SemanticProjectLanguage::JavaScript
                && (facade.contains("type ") || source.contains("type "))
            {
                continue;
            }
            let fixture = ProjectFixture::new(
                ["src/main.ts", "src/facade.ts", "src/provider.ts"],
                [
                    source,
                    facade,
                    "export function Actual() {} function Private() {} class Decoy { Missing() {} }",
                ],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let call = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.role == OccurrenceRole::CallSite
                })
                .unwrap();
            assert!(
                matches!(call.target, OccurrenceTarget::Unresolved { .. }),
                "{language:?}: {facade}; {source}"
            );
            assert!(
                output
                    .document()
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.source.span() == call.source.span()
                        && gap.source.content_hash() == content_hash(source.as_bytes())),
                "missing source-scoped gap: {facade}; {source}"
            );
        }
    }
}

#[test]
fn quoted_namespace_aliases_retain_public_binding_source_occurrences() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for facade in [
            "import * as Inner from './provider'; export {Inner as 'public-space'};",
            "export {'inner-space' as 'public-space'} from './bridge';",
            "export * as 'public-space' from './provider';",
        ] {
            let source = "import {'public-space' as Local} from './facade'; const value = Local;";
            let fixture = ProjectFixture::new(
                [
                    "src/main.ts",
                    "src/facade.ts",
                    "src/bridge.ts",
                    "src/provider.ts",
                ],
                [
                    source,
                    facade,
                    "export * as 'inner-space' from './provider';",
                    "export const Item = 1;",
                ],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let module = output
                .document()
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref().unwrap().span().file()
                            == fixture.snapshots[3].file()
                })
                .unwrap();
            let start = u64::try_from(facade.find("'public-space'").unwrap()).unwrap();
            let reference = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[1].file()
                        && occurrence.source.span().start_byte() == start
                        && occurrence.role == OccurrenceRole::Reference
                })
                .expect("public namespace name reference");
            assert_eq!(
                reference.target,
                OccurrenceTarget::Resolved { symbol: module.id },
                "{facade}"
            );
            assert_eq!(reference.source.span().end_byte(), start + 14);
            assert_eq!(
                reference.source.content_hash(),
                content_hash(facade.as_bytes())
            );
        }
    }
}

#[test]
fn namespace_member_paths_cross_cycles_without_changing_identity() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for expression in ["Local.Public()", "Local.Back.Space.Back.Space.Public()"] {
            let source = format!(
                "import {{Space as Local}} from './facade'; function run() {{ {expression}; }}"
            );
            let fixture = ProjectFixture::new(
                [
                    "src/main.ts",
                    "src/facade.ts",
                    "src/bridge.ts",
                    "src/provider.ts",
                ],
                [
                    source.as_str(),
                    "export * as Space from './bridge';",
                    "export * as Back from './facade'; export {Actual as Public} from './provider';",
                    "export function Actual() {}",
                ],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let target = output
                .document()
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == "Actual"
                        && entity.evidence.source.as_ref().unwrap().span().file()
                            == fixture.snapshots[3].file()
                })
                .unwrap();
            let call = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.role == OccurrenceRole::CallSite
                })
                .unwrap();
            assert_eq!(
                call.target,
                OccurrenceTarget::Resolved { symbol: target.id },
                "{source}"
            );
            assert_eq!(call.source.content_hash(), content_hash(source.as_bytes()));
        }
    }
}

#[test]
fn conflicting_namespace_origins_remain_unresolved() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        let source = "import {Space as Local} from './facade'; const value = Local;";
        let fixture = ProjectFixture::new(
            [
                "src/main.ts",
                "src/facade.ts",
                "src/provider.ts",
                "src/alternative.ts",
            ],
            [
                source,
                "export * as Space from './provider'; export * as Space from './alternative';",
                "export const Item = 1;",
                "export const Item = 2;",
            ],
            language,
        );
        let output = analyze_with_real_parser(&fixture);
        let start = u64::try_from(source.rfind("Local;").unwrap()).unwrap();
        let reference = output
            .document()
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.file == fixture.snapshots[0].file()
                    && occurrence.source.span().start_byte() == start
                    && occurrence.role == OccurrenceRole::Reference
            })
            .unwrap();
        assert!(matches!(
            reference.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        assert!(
            output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "ecmascript-reexport-ambiguous")
        );
    }
}

#[test]
fn namespace_exports_do_not_bind_to_same_named_star_functions() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for facade in [
            "export * as Actual from './provider'; export * from './alternative';",
            "export * as 'Actual' from './provider'; export * from './alternative';",
        ] {
            let source = "import {Actual as Local} from './facade'; const value = Local;";
            let fixture = ProjectFixture::new(
                [
                    "src/main.ts",
                    "src/facade.ts",
                    "src/provider.ts",
                    "src/alternative.ts",
                ],
                [
                    source,
                    facade,
                    "export const Item = 1;",
                    "export function Actual() {}",
                ],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let start = u64::try_from(source.rfind("Local;").unwrap()).unwrap();
            let reference = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.source.span().start_byte() == start
                        && occurrence.role == OccurrenceRole::Reference
                })
                .unwrap();
            let module = output
                .document()
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref().unwrap().span().file()
                            == fixture.snapshots[2].file()
                })
                .unwrap();
            assert_eq!(
                reference.target,
                OccurrenceTarget::Resolved { symbol: module.id }
            );
            assert!(module.flags.contains(&rootlight_ir::EntityFlag::Synthetic));
            assert!(
                output
                    .document()
                    .occurrences
                    .iter()
                    .any(|occurrence| occurrence.file == fixture.snapshots[1].file()
                        && occurrence.role == OccurrenceRole::Reference
                        && occurrence.target == OccurrenceTarget::Resolved { symbol: module.id }),
                "{facade}: {:?}",
                output
                    .document()
                    .occurrences
                    .iter()
                    .filter(|occurrence| occurrence.file == fixture.snapshots[1].file())
                    .collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn namespace_reexports_decode_foreign_names_and_module_literals() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        let source = "import * as Space from './facade'; function run() { Space.Public(); }";
        let fixture = ProjectFixture::new(
            ["src/main.ts", "src/facade.ts", "src/provider.ts"],
            [
                source,
                "export {'public-name' as Public} from './pro\\u0076ider';",
                "function Actual() {} export {Actual as 'public-name'};",
            ],
            language,
        );
        let output = analyze_with_real_parser(&fixture);
        let target = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "Actual")
            .unwrap();
        let call = output
            .document()
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.file == fixture.snapshots[0].file()
                    && occurrence.role == OccurrenceRole::CallSite
            })
            .unwrap();
        assert_eq!(
            call.target,
            OccurrenceTarget::Resolved { symbol: target.id }
        );
        assert_eq!(call.source.content_hash(), content_hash(source.as_bytes()));
    }
}

#[test]
fn native_reexport_cycles_diamonds_and_overrides_preserve_binding_identity() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for (bridge, facade, name, resolved) in [
            (
                "export * from './facade'; export * from './provider';",
                "export * from './bridge';",
                "Actual",
                true,
            ),
            (
                "export * from './facade';",
                "export * from './bridge';",
                "Actual",
                false,
            ),
            (
                "export * from './provider';",
                "export * from './bridge'; export * from './provider';",
                "Actual",
                true,
            ),
            (
                "export * from './provider';",
                "export * from './bridge'; export * from './alternative';",
                "Actual",
                false,
            ),
            (
                "export * from './alternative';",
                "export * from './bridge'; export {Actual} from './provider';",
                "Actual",
                true,
            ),
            (
                "export * from './provider';",
                "export * from './bridge';",
                "default",
                false,
            ),
            (
                "export * from './provider';",
                "export * from './bridge'; export * from './absent';",
                "Actual",
                false,
            ),
            (
                "export * from './provider';",
                "export {Missing as Actual} from './provider'; export * from './alternative';",
                "Actual",
                false,
            ),
        ] {
            let source = format!(
                "import {{{name} as Local}} from './facade'; function run() {{ Local(); }}"
            );
            let fixture = ProjectFixture::new(
                [
                    "src/main.ts",
                    "src/facade.ts",
                    "src/bridge.ts",
                    "src/provider.ts",
                    "src/alternative.ts",
                ],
                [
                    source.as_str(),
                    facade,
                    bridge,
                    "export function Actual() {} export default function Hidden() {}",
                    "export function Actual() {}",
                ],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let call = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.role == OccurrenceRole::CallSite
                })
                .unwrap();
            if resolved {
                let target = output
                    .document()
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == EntityKind::Function
                            && entity.canonical_name == "Actual"
                            && entity.evidence.source.as_ref().unwrap().span().file()
                                == fixture.snapshots[3].file()
                    })
                    .unwrap();
                assert_eq!(
                    call.target,
                    OccurrenceTarget::Resolved { symbol: target.id },
                    "{language:?}: {facade}"
                );
            } else {
                assert!(
                    matches!(call.target, OccurrenceTarget::Unresolved { .. }),
                    "{language:?}: {facade}"
                );
                assert!(
                    output
                        .document()
                        .skipped_regions
                        .iter()
                        .any(|gap| gap.detail.starts_with("ecmascript-reexport-")
                            && gap.source.content_hash() == content_hash(source.as_bytes()))
                );
            }
        }
    }
}

#[test]
fn typescript_reexport_type_only_edges_cannot_be_widened_downstream() {
    for (bridge, imported) in [
        (
            "export type {Actual as Middle} from './provider';",
            "Middle",
        ),
        (
            "export {type Actual as Middle} from './provider';",
            "Middle",
        ),
        (
            "import type {Actual as Local} from './provider'; export {Local as Middle};",
            "Middle",
        ),
        ("export type * from './provider';", "Actual"),
        ("export\r\ntype\r\n* from './provider';", "Actual"),
    ] {
        let facade = format!("export {{{imported} as Public}} from './bridge';");
        let source =
            "import {Public as Local} from './facade'; let item: Local; const invalid = Local;";
        let fixture = ProjectFixture::new(
            [
                "src/main.ts",
                "src/facade.ts",
                "src/bridge.ts",
                "src/provider.ts",
            ],
            [source, facade.as_str(), bridge, "export class Actual {}"],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let target = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Actual")
            .unwrap();
        for (needle, resolved) in [(": Local;", true), ("= Local;", false)] {
            let start = u64::try_from(source.find(needle).unwrap() + 2).unwrap();
            let reference = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.source.span().start_byte() == start
                        && occurrence.role
                            == if resolved {
                                OccurrenceRole::TypeUse
                            } else {
                                OccurrenceRole::Reference
                            }
                })
                .unwrap();
            if resolved {
                assert_eq!(
                    reference.target,
                    OccurrenceTarget::Resolved { symbol: target.id },
                    "{bridge}"
                );
            } else {
                assert!(
                    matches!(reference.target, OccurrenceTarget::Unresolved { .. }),
                    "{bridge}"
                );
            }
        }
    }
}

#[test]
fn native_reexport_chains_reach_the_original_declaration() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for (bridge, facade, name) in [
            (
                "export {Actual as Middle} from './provider';",
                "export {Middle as Public} from './bridge';",
                "Public",
            ),
            (
                "import {Actual as Local} from './provider'; export {Local as Middle};",
                "export {Middle as Public} from './bridge';",
                "Public",
            ),
            (
                "export * from './provider';",
                "export * from './bridge';",
                "Actual",
            ),
            (
                "export {Actual as default} from './provider';",
                "export {default as Public} from './bridge';",
                "Public",
            ),
            (
                "export {Actual as default} from './provider';",
                "import Local from './bridge'; export {Local as Public};",
                "Public",
            ),
            (
                "export {Actual as default} from './provider';",
                "import Local from './bridge'; export {Local as default};",
                "default",
            ),
        ] {
            let source = format!(
                "import {{{name} as Local}} from './facade'; function run() {{ Local(); }}"
            );
            let fixture = ProjectFixture::new(
                [
                    "src/main.ts",
                    "src/facade.ts",
                    "src/bridge.ts",
                    "src/provider.ts",
                ],
                [
                    source.as_str(),
                    facade,
                    bridge,
                    "export function Actual() {}",
                ],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let target = output
                .document()
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function && entity.canonical_name == "Actual"
                })
                .unwrap();
            let call = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.file == fixture.snapshots[0].file()
                        && occurrence.role == OccurrenceRole::CallSite
                })
                .unwrap();
            assert_eq!(
                call.target,
                OccurrenceTarget::Resolved { symbol: target.id },
                "{language:?}: {bridge}; {facade}"
            );
            assert_eq!(call.source.content_hash(), content_hash(source.as_bytes()));
            assert!(
                output
                    .document()
                    .relations
                    .iter()
                    .any(|relation| relation.predicate == RelationPredicate::Calls
                        && relation.object == rootlight_ir::RelationEndpoint::Entity(target.id))
            );
        }
    }
}

#[test]
fn named_class_expression_scopes_preserve_outer_bindings_and_exported_calls() {
    let expression = "class Set { value: Set = seed; self() { return Set; } }";
    let provider = "export function External() { return 1; }";
    let consumer = "import {Set} from './main'; export function verify() { return Set(); }";
    for imported in [false, true] {
        for initialized in [false, true] {
            let outer = if imported {
                "import {External as Set} from './provider';"
            } else {
                "function Set() { return 1; }"
            };
            let factory = if initialized {
                format!("const Factory = {expression};")
            } else {
                format!("let Factory; Factory = {expression};")
            };
            let main = format!(
                "{outer}\nexport function before() {{ return Set(); }}\nconst readBefore = Set;\n{factory}\nconst readAfter = Set;\nexport function after() {{ return Set(); }}\nexport {{Set}};\n"
            );
            let fixture = ProjectFixture::new(
                ["src/main.ts", "src/provider.ts", "src/consumer.ts"],
                [main.as_str(), provider, consumer],
                SemanticProjectLanguage::TypeScript,
            );
            let output = analyze_with_real_parser(&fixture);
            let doc = output.document();
            let definition = |file: usize, position: usize, kind: EntityKind| {
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.file == fixture.snapshots[file].file()
                            && site.source.span().start_byte() == u64::try_from(position).unwrap()
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
                    panic!("written Definition resolves")
                };
                let entity = doc
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(entity.kind, kind);
                assert_eq!(
                    sites[0].source.content_hash(),
                    fixture.sources[file].content_hash()
                );
                entity
            };
            let class_start = main.find(expression).unwrap();
            let inner = definition(0, class_start + "class ".len(), EntityKind::Class);
            assert_eq!(inner.canonical_name, "Set");
            assert_eq!(
                inner.evidence.source.as_ref().unwrap().span(),
                span(
                    fixture.snapshots[0].file(),
                    class_start,
                    class_start + expression.len()
                )
            );
            let factory_start = main.find("Factory").unwrap();
            let variable = definition(0, factory_start, EntityKind::Variable);
            assert_ne!(
                variable.id, inner.id,
                "the initializer does not create an alias identity"
            );
            let field = definition(0, main.find("value: Set").unwrap(), EntityKind::Field);
            let method = definition(0, main.find("self()").unwrap(), EntityKind::Method);
            for owned in [field, method] {
                assert_eq!(
                    owned.container,
                    Some(rootlight_ir::ContainerRef::Entity(inner.id))
                );
                assert!(
                    doc.relations
                        .iter()
                        .any(|edge| edge.predicate == RelationPredicate::Contains
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(inner.id)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(owned.id))
                );
            }
            let outer = if imported {
                definition(1, provider.find("External").unwrap(), EntityKind::Function)
            } else {
                definition(0, main.find("Set()").unwrap(), EntityKind::Function)
            };
            assert_ne!(inner.id, outer.id);
            for marker in ["readBefore = Set", "readAfter = Set"] {
                let start = main.find(marker).unwrap() + marker.rfind("Set").unwrap();
                let found = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.file == fixture.snapshots[0].file()
                            && site.role == OccurrenceRole::Reference
                            && site.source.span()
                                == span(fixture.snapshots[0].file(), start, start + 3)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(found.len(), 1);
                assert_eq!(
                    found[0].target,
                    OccurrenceTarget::Resolved { symbol: outer.id }
                );
            }
            for (marker, role) in [
                ("value: Set", OccurrenceRole::TypeUse),
                ("return Set;", OccurrenceRole::Reference),
            ] {
                let start = main.find(marker).unwrap() + marker.rfind("Set").unwrap();
                let found = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.file == fixture.snapshots[0].file()
                            && site.role == role
                            && site.source.span()
                                == span(fixture.snapshots[0].file(), start, start + 3)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(found.len(), 1);
                assert_eq!(
                    found[0].target,
                    OccurrenceTarget::Resolved { symbol: inner.id }
                );
            }
            for (file, text) in [(0, main.as_str()), (2, consumer)] {
                for (start, _) in text.match_indices("Set();") {
                    let found = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.file == fixture.snapshots[file].file()
                                && site.role == OccurrenceRole::CallSite
                                && site.source.span()
                                    == span(fixture.snapshots[file].file(), start, start + 3)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(found.len(), 1);
                    assert_eq!(
                        found[0].target,
                        OccurrenceTarget::Resolved { symbol: outer.id },
                        "outside and reexported calls retain the authored outer function"
                    );
                    assert_eq!(
                        found[0].source.content_hash(),
                        fixture.sources[file].content_hash()
                    );
                }
            }
        }
    }
}

#[test]
fn named_class_expression_identity_survives_optional_sibling_scope_clipping() {
    let text = "{};\n() => 1;\nlet Factory; Factory = class Set { value = 1; };\n";
    let fixture = ProjectFixture::new(["src/main.ts"], [text], SemanticProjectLanguage::TypeScript);
    let provider = Arc::new(real_parser());
    let wide = real_parser_limits();
    let input = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
        LanguageId::new("typescript").unwrap(),
        EncodingId::utf8(),
        Vec::new(),
        AnalysisTier::TierD,
        fixture.build_context,
        &wide,
    )
    .unwrap()
    .with_generated_status(false);
    let required = provider
        .required_syntax_fact_count(&input.to_parse_request(), &deadline())
        .unwrap();
    assert!(required > 1);
    let syntax = StreamLimits::new(
        256,
        required,
        4 * 1024 * 1024,
        1024,
        1024 * 1024,
        4 * 1024 * 1024,
        BatchThresholds::new(256.min(required), 4 * 1024 * 1024, 128, 128 * 1024).unwrap(),
    )
    .unwrap();
    let exact = AnalysisLimits::new(
        64 * 1024,
        64 * 1024,
        4096,
        256,
        16 * 1024 * 1024,
        syntax,
        wide.ir_stream().clone(),
        wide.ir().clone(),
    )
    .unwrap()
    .with_project_limits(wide.project().unwrap());
    let parser: Arc<dyn ParseProvider> = provider.clone();
    let producer = producer_identity();
    let binary = content_hash(b"real-parser-binary");
    let structural = TreeSitterAnalyzer::new(
        parser,
        producer,
        LanguageId::new("typescript").unwrap(),
        "typescript",
        binary,
    )
    .unwrap();
    let select = |doc: &rootlight_ir::NormalizedIrDocument| {
        let ids = [
            (
                EntityKind::Class,
                text.find("class Set").unwrap() + "class ".len(),
            ),
            (EntityKind::Field, text.find("value =").unwrap()),
        ]
        .map(|(kind, start)| {
            let found = doc
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.file == fixture.snapshots[0].file()
                        && site.source.span().start_byte() == u64::try_from(start).unwrap()
                })
                .collect::<Vec<_>>();
            assert_eq!(found.len(), 1);
            assert_eq!(
                found[0].source.content_hash(),
                fixture.sources[0].content_hash()
            );
            let OccurrenceTarget::Resolved { symbol } = found[0].target else {
                panic!("required name retains its exact definition")
            };
            let entity = doc
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            assert_eq!(entity.kind, kind);
            entity.id
        });
        let field = doc
            .entities
            .iter()
            .find(|entity| entity.id == ids[1])
            .unwrap();
        assert_eq!(
            field.container,
            Some(rootlight_ir::ContainerRef::Entity(ids[0]))
        );
        ids
    };
    let mut identities = Vec::new();
    for (limits, expected_block_scopes) in [(&wide, 1), (&exact, 0)] {
        let input = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
            LanguageId::new("typescript").unwrap(),
            EncodingId::utf8(),
            Vec::new(),
            AnalysisTier::TierD,
            fixture.build_context,
            limits,
        )
        .unwrap()
        .with_generated_status(false);
        assert_eq!(
            provider
                .required_syntax_fact_count(&input.to_parse_request(), &deadline())
                .unwrap(),
            required
        );
        let parsed = rootlight_adapter_sdk::execute_parse(
            provider.as_ref(),
            &input.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        assert_eq!(
            parsed
                .facts()
                .iter()
                .filter(|fact| fact.kind() == SyntaxFactKind::Scope
                    && fact.syntax_kind().as_str() == "typescript.block.scope"
                    && fact.span() == span(fixture.snapshots[0].file(), 0, 2))
                .count(),
            expected_block_scopes
        );
        assert_eq!(
            parsed
                .facts()
                .iter()
                .filter(|fact| fact.kind() == SyntaxFactKind::Scope
                    && fact.syntax_kind().as_str() == "typescript.lambda.scope")
                .count(),
            1,
            "the lambda remains mandatory as the direct owner of its formal signature"
        );
        if expected_block_scopes == 0 {
            assert_eq!(parsed.facts().len(), required);
        }
        let single = execute_analysis(
            &structural,
            &input,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let project = analyze_with_real_parser_limits(&fixture, limits);
        let single_ids = select(single.document());
        assert_eq!(
            select(project.document()),
            single_ids,
            "single-file/project identity parity uses the class-specific ordinal bucket"
        );
        identities.push(single_ids);
    }
    assert_eq!(
        identities[0], identities[1],
        "clipping the optional preceding block cannot renumber the mandatory named class"
    );
}

#[test]
fn typescript_union_fields_leave_source_owned_branches_to_native_lowering() {
    let text =
        "export type Edge = { kind: 'line'; length: number } | { kind: 'arc'; length: number };";
    let fixture = ProjectFixture::new(["edge.ts"], [text], SemanticProjectLanguage::TypeScript);
    let limits = real_parser_limits();
    let language = LanguageId::new("typescript").unwrap();
    let native = TreeSitterAnalyzer::new(
        Arc::new(real_parser()),
        producer_identity(),
        language.clone(),
        "typescript",
        content_hash(b"real-parser-binary"),
    )
    .unwrap();
    let request = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
        language,
        EncodingId::utf8(),
        Vec::new(),
        AnalysisTier::TierD,
        fixture.build_context,
        &limits,
    )
    .unwrap()
    .with_generated_status(false);
    let native = execute_analysis(
        &native,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let project = analyze_with_real_parser(&fixture);
    let file = fixture.snapshots[0].file();
    let fields = |doc: &rootlight_ir::NormalizedIrDocument| {
        let mut ids = Vec::new();
        for (written, name, occurrence, body) in [
            (
                "kind: 'line'",
                "kind",
                0,
                "{ kind: 'line'; length: number }",
            ),
            (
                "length: number",
                "length",
                0,
                "{ kind: 'line'; length: number }",
            ),
            ("kind: 'arc'", "kind", 0, "{ kind: 'arc'; length: number }"),
            (
                "length: number",
                "length",
                1,
                "{ kind: 'arc'; length: number }",
            ),
        ] {
            let (start, _) = text.match_indices(written).nth(occurrence).unwrap();
            let token = span(file, start, start + name.len());
            let full = span(file, start, start + written.len());
            let records = doc
                .occurrences
                .iter()
                .filter(|o| o.role == OccurrenceRole::Definition && o.source.span() == token)
                .collect::<Vec<_>>();
            let [record] = records.as_slice() else {
                panic!("expected one definition at {token:?}")
            };
            let OccurrenceTarget::Resolved { symbol } = record.target else {
                panic!("expected a field")
            };
            let entity = doc.entities.iter().find(|e| e.id == symbol).unwrap();
            assert_eq!(entity.kind, EntityKind::Field);
            assert_eq!(entity.canonical_name, name);
            assert_eq!(entity.evidence.source.as_ref().unwrap().span(), full);
            let Some(rootlight_ir::ContainerRef::Entity(owner)) = entity.container else {
                panic!("expected the written union branch owner");
            };
            let branch = doc.entities.iter().find(|row| row.id == owner).unwrap();
            let branch_start = text.find(body).unwrap();
            assert_eq!(branch.kind, EntityKind::Struct);
            assert_eq!(
                branch.evidence.source.as_ref().unwrap().span(),
                span(file, branch_start, branch_start + body.len())
            );
            assert_eq!(record.enclosing, Some(owner));
            assert!(
                project
                    .document()
                    .occurrences
                    .iter()
                    .all(|row| row.source.span() != token)
            );
            assert!(!ids.contains(&symbol));
            ids.push(symbol);
        }
        ids
    };
    assert_eq!(fields(native.document()).len(), 4);
    assert!(
        project
            .document()
            .entities
            .iter()
            .any(|row| { row.kind == EntityKind::TypeAlias && row.canonical_name == "Edge" })
    );
    assert!(
        project
            .document()
            .entities
            .iter()
            .all(|row| row.kind != EntityKind::Field)
    );
}

#[test]
fn typescript_object_alias_fields_keep_native_identity_and_outer_bindings() {
    let provider_text = "export function supplied() { return 1; }";
    let consumer = "import {render} from './main'; export function consume() { return render(); }";
    for generic in [false, true] {
        for imported in [false, true] {
            let outer = if imported {
                "import {supplied as render} from './provider';"
            } else {
                "function render() { return 1; }"
            };
            let alias_text = if generic {
                "type Result<T> = { render?: T; };"
            } else {
                "type Result = { render: string; };"
            };
            let property_text = if generic {
                "render?: T"
            } else {
                "render: string"
            };
            let main = format!(
                "{outer}\nexport {alias_text}\nconst before = render;\nexport function after() {{ return render(); }}\nexport {{render}};\n"
            );
            let fixture = ProjectFixture::new(
                ["src/main.ts", "src/provider.ts", "src/consumer.ts"],
                [main.as_str(), provider_text, consumer],
                SemanticProjectLanguage::TypeScript,
            );
            let limits = real_parser_limits();
            let provider = Arc::new(real_parser());
            let request = AnalysisRequest::new_with_parse_context(
                GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
                LanguageId::new("typescript").unwrap(),
                EncodingId::utf8(),
                Vec::new(),
                AnalysisTier::TierD,
                fixture.build_context,
                &limits,
            )
            .unwrap()
            .with_generated_status(false);
            let parsed = rootlight_adapter_sdk::execute_parse(
                provider.as_ref(),
                &request.to_parse_request(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let structural = TreeSitterAnalyzer::new(
                provider,
                producer_identity(),
                LanguageId::new("typescript").unwrap(),
                "typescript",
                content_hash(b"real-parser-binary"),
            )
            .unwrap();
            let single = execute_analysis(
                &structural,
                &request,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let project = analyze_with_real_parser(&fixture);
            let file = fixture.snapshots[0].file();
            let alias_start = main.find(alias_text).unwrap();
            let alias_name = main.find("Result").unwrap();
            let property_start = main.find(property_text).unwrap();
            let alias_span = span(file, alias_start, alias_start + alias_text.len());
            let field_span = span(file, property_start, property_start + property_text.len());
            let native_aliases = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == rootlight_adapter_sdk::SyntaxFactKind::Declaration
                        && fact.syntax_kind().as_str() == "typescript.type_alias.declaration"
                        && fact.span() == alias_span
                })
                .collect::<Vec<_>>();
            let native_fields = parsed
                .facts()
                .iter()
                .filter(|fact| {
                    fact.kind() == rootlight_adapter_sdk::SyntaxFactKind::Declaration
                        && fact.syntax_kind().as_str() == "typescript.field.declaration"
                        && fact.span() == field_span
                })
                .collect::<Vec<_>>();
            assert_eq!(native_aliases.len(), 1);
            assert_eq!(native_fields.len(), 1);
            assert_eq!(
                native_fields[0].parent(),
                Some(native_aliases[0].local_id())
            );
            let source = |range| {
                SourceRef::new(
                    fixture.sources[0].repository(),
                    fixture.sources[0].generation(),
                    range,
                    fixture.sources[0].content_hash(),
                    None,
                )
            };
            let select = |doc: &rootlight_ir::NormalizedIrDocument, project_definitions: bool| {
                let binding = |kind, name: &str, name_start, full| {
                    let written = source(span(file, name_start, name_start + name.len()));
                    let definitions = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition && site.source == written
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(definitions.len(), 1, "exact written {name} Definition");
                    assert_eq!(
                        definitions[0].syntactic_text_hash,
                        content_hash(name.as_bytes())
                    );
                    // Project occurrences retain name evidence; native Definitions retain declaration context.
                    let definition_evidence = if project_definitions {
                        written.clone()
                    } else {
                        source(full)
                    };
                    assert_eq!(
                        definitions[0].evidence.source.as_ref(),
                        Some(&definition_evidence),
                        "{kind:?} Definition evidence, project_definitions={project_definitions}"
                    );
                    let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
                        panic!("written Definition resolves")
                    };
                    let entities = doc
                        .entities
                        .iter()
                        .filter(|entity| entity.id == symbol)
                        .collect::<Vec<_>>();
                    assert_eq!(entities.len(), 1);
                    assert_eq!(entities[0].kind, kind);
                    assert_eq!(entities[0].canonical_name, name);
                    assert_eq!(entities[0].evidence.source.as_ref(), Some(&source(full)));
                    let Some(rootlight_ir::ContainerRef::Entity(parent)) = entities[0].container
                    else {
                        panic!("written declaration has an Entity owner")
                    };
                    // Project Definitions use their source declaration; native Definitions use its parent.
                    let expected_enclosing = if project_definitions { symbol } else { parent };
                    assert_eq!(
                        definitions[0].enclosing,
                        Some(expected_enclosing),
                        "{name}/{kind:?} enclosing: project_definitions={project_definitions}, target={symbol:?}, semantic_parent={parent:?}"
                    );
                    (symbol, parent)
                };
                let (alias, module) =
                    binding(EntityKind::TypeAlias, "Result", alias_name, alias_span);
                assert!(
                    doc.entities
                        .iter()
                        .any(|entity| entity.id == module && entity.kind == EntityKind::Module)
                );
                let (field, owner) =
                    binding(EntityKind::Field, "render", property_start, field_span);
                assert_eq!(owner, alias);
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(alias)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(field)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
                assert_eq!(edges[0].evidence.source.as_ref(), Some(&source(field_span)));
                (alias, field)
            };
            let native_ids = select(single.document(), false);
            assert_eq!(
                select(project.document(), true),
                native_ids,
                "project/native owner, Field and source identity agree"
            );
            let doc = project.document();
            let outer_file = if imported { 1 } else { 0 };
            let outer_name = if imported { "supplied" } else { "render" };
            let outer_symbol = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == outer_name
                        && entity.evidence.source.as_ref().is_some_and(|source| {
                            source.span().file() == fixture.snapshots[outer_file].file()
                        })
                })
                .unwrap()
                .id;
            assert_ne!(outer_symbol, native_ids.1);
            let reference_start = main.find("before = render").unwrap() + "before = ".len();
            for (index, text, role, start) in [
                (0, main.as_str(), OccurrenceRole::Reference, reference_start),
                (
                    0,
                    main.as_str(),
                    OccurrenceRole::CallSite,
                    main.find("return render();").unwrap() + "return ".len(),
                ),
                (
                    2,
                    consumer,
                    OccurrenceRole::CallSite,
                    consumer.find("return render();").unwrap() + "return ".len(),
                ),
            ] {
                assert_eq!(&text.as_bytes()[start..start + 6], b"render");
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.file == fixture.snapshots[index].file()
                            && site.role == role
                            && site.source.span()
                                == span(fixture.snapshots[index].file(), start, start + 6)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                assert_eq!(
                    sites[0].source.content_hash(),
                    fixture.sources[index].content_hash()
                );
                assert_eq!(
                    sites[0].target,
                    OccurrenceTarget::Resolved {
                        symbol: outer_symbol
                    }
                );
            }
        }
    }

    // A property name does not create an unqualified runtime binding.
    let text = "type A = { privateName: string }; privateName; privateName();\n";
    let fixture = ProjectFixture::new(
        ["src/unbound.ts"],
        [text],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let doc = output.document();
    let file = fixture.snapshots[0].file();
    let at = |start, end| {
        SourceRef::new(
            fixture.sources[0].repository(),
            fixture.sources[0].generation(),
            span(file, start, end),
            fixture.sources[0].content_hash(),
            None,
        )
    };
    let alias_end = text.find(';').unwrap() + 1;
    let field_start = text.find("privateName: string").unwrap();
    let property = at(field_start, field_start + "privateName: string".len());
    let binding = |name: &str, kind, name_start, declaration: &SourceRef| {
        let written = at(name_start, name_start + name.len());
        let sites = doc
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1, "exact source-owned {name} Definition");
        assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
        assert_eq!(sites[0].evidence.source.as_ref(), Some(&written));
        let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
            panic!("written Definition resolves")
        };
        let entities = doc
            .entities
            .iter()
            .filter(|entity| entity.id == symbol)
            .collect::<Vec<_>>();
        assert_eq!(entities.len(), 1);
        assert_eq!(entities[0].kind, kind);
        assert_eq!(entities[0].canonical_name, name);
        assert_eq!(entities[0].evidence.source.as_ref(), Some(declaration));
        let Some(rootlight_ir::ContainerRef::Entity(owner)) = entities[0].container else {
            panic!("written owner retained")
        };
        assert_eq!(
            sites[0].enclosing,
            Some(symbol),
            "{name}/{kind:?} project Definition enclosing: target={symbol:?}, semantic_parent={owner:?}"
        );
        (symbol, owner)
    };
    let (alias, module) = binding(
        "A",
        EntityKind::TypeAlias,
        text.find('A').unwrap(),
        &at(0, alias_end),
    );
    assert!(
        doc.entities
            .iter()
            .any(|entity| entity.id == module && entity.kind == EntityKind::Module)
    );
    let (field, owner) = binding("privateName", EntityKind::Field, field_start, &property);
    assert_eq!(owner, alias);
    let edges = doc
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == rootlight_ir::RelationEndpoint::Entity(alias)
                && edge.object == rootlight_ir::RelationEndpoint::Entity(field)
        })
        .collect::<Vec<_>>();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].evidence.source.as_ref(), Some(&property));
    let outside = [
        (
            OccurrenceRole::Reference,
            text.find("; privateName;").unwrap() + 2,
        ),
        (
            OccurrenceRole::CallSite,
            text.find("; privateName();").unwrap() + 2,
        ),
    ]
    .map(|(role, start)| {
        let written = at(start, start + "privateName".len());
        let sites = doc
            .occurrences
            .iter()
            .filter(|site| site.role == role && site.source == written)
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1, "outside {role:?} remains observable");
        assert_eq!(sites[0].syntactic_text_hash, content_hash(b"privateName"));
        assert_eq!(sites[0].evidence.source.as_ref(), Some(&written));
        sites[0]
    });
    for site in outside {
        match &site.target {
            OccurrenceTarget::Resolved { symbol } => assert_ne!(
                *symbol, field,
                "type-only property cannot bind outside runtime use"
            ),
            OccurrenceTarget::Candidates {
                symbols,
                completeness,
                ..
            } => {
                assert_eq!(*completeness, CoverageStatus::Complete);
                assert!(
                    !symbols.contains(&field),
                    "type-only property cannot enter outside runtime candidates"
                );
            }
            OccurrenceTarget::Unresolved { .. } => {}
        }
    }
}

#[test]
fn typescript_local_type_aliases_bind_inside_their_lexical_scope_only() {
    let outer = "type Outer = { value: string };";
    let local = "type Local = { privateName: string };";
    let test_shape = "type TestShape = {\r\n    id: string\r\n    template: string\r\n    data?: any\r\n    components?: any\r\n  }";
    let component_shape = "type ComponentShape = {\r\n    test: TestShape\r\n    test2: TestShape\r\n    test3: TestShape\r\n  }";
    let cases = [
        (
            "src/named.ts",
            format!(
                "const value = 1;\n{outer}\nfunction owner() {{ {local} return null as unknown as Local; }}\nvalue; privateName; let outside: Local;\n"
            ),
            vec![(
                "Local",
                local,
                vec![("privateName", "privateName: string")],
                vec!["as Local"],
                "outside: Local",
            )],
        ),
        (
            "test/describe.ts",
            format!(
                "describe('ref', () => {{\r\n  {test_shape}\r\n  {component_shape}\r\n  const components: ComponentShape = {{}};\r\n}});\r\nlet outsideTest: TestShape;\r\nlet outsideComponent: ComponentShape;\r\n"
            ),
            vec![
                (
                    "TestShape",
                    test_shape,
                    vec![
                        ("id", "id: string"),
                        ("template", "template: string"),
                        ("data", "data?: any"),
                        ("components", "components?: any"),
                    ],
                    vec!["test: TestShape", "test2: TestShape", "test3: TestShape"],
                    "outsideTest: TestShape",
                ),
                (
                    "ComponentShape",
                    component_shape,
                    vec![
                        ("test", "test: TestShape"),
                        ("test2", "test2: TestShape"),
                        ("test3", "test3: TestShape"),
                    ],
                    vec!["components: ComponentShape"],
                    "outsideComponent: ComponentShape",
                ),
            ],
        ),
    ];
    for (path, text, aliases) in cases {
        let fixture =
            ProjectFixture::new([path], [text.as_str()], SemanticProjectLanguage::TypeScript);
        let output = analyze_with_real_parser(&fixture);
        let doc = output.document();
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        assert_eq!(
            fixture.sources[0].content_hash(),
            content_hash(text.as_bytes())
        );
        let whole = at(0, text.len());
        let modules = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Module && entity.evidence.source.as_ref() == Some(&whole)
            })
            .collect::<Vec<_>>();
        assert_eq!(modules.len(), 1, "source-owned Module in {path}");
        assert_eq!(
            modules[0].container,
            Some(rootlight_ir::ContainerRef::File(file))
        );
        let owner = if path == "src/named.ts" {
            let start = text.find("function owner()").unwrap();
            let end = text.find("\nvalue;").unwrap();
            let owners = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == "owner"
                        && entity.evidence.source.as_ref() == Some(&at(start, end))
                })
                .collect::<Vec<_>>();
            assert_eq!(owners.len(), 1);
            assert_eq!(
                owners[0].container,
                Some(rootlight_ir::ContainerRef::Entity(modules[0].id))
            );
            owners[0].id
        } else {
            modules[0].id
        };
        let binding = |name: &str, kind, start, declaration: &SourceRef| {
            let written = at(start, start + name.len());
            assert_eq!(&text.as_bytes()[start..start + name.len()], name.as_bytes());
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1, "{path}: exact {name}/{kind:?} Definition");
            assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
            // Project Definitions use the name as evidence and the declaration as lexical context.
            assert_eq!(sites[0].evidence.source.as_ref(), Some(&written));
            let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
                panic!("written Definition resolves: {path}/{name}")
            };
            let entities = doc
                .entities
                .iter()
                .filter(|entity| entity.id == symbol)
                .collect::<Vec<_>>();
            assert_eq!(entities.len(), 1);
            assert_eq!(entities[0].kind, kind);
            assert_eq!(entities[0].language, "typescript");
            assert_eq!(entities[0].canonical_name, name);
            assert_eq!(entities[0].evidence.source.as_ref(), Some(declaration));
            assert_eq!(
                sites[0].enclosing,
                Some(symbol),
                "{path}/{name}/{kind:?} project Definition context"
            );
            let Some(rootlight_ir::ContainerRef::Entity(parent)) = entities[0].container else {
                panic!("source-owned declaration retains semantic parent")
            };
            let predicate = if kind == EntityKind::TypeAlias {
                RelationPredicate::Declares
            } else {
                RelationPredicate::Contains
            };
            let edges = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == predicate
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                })
                .collect::<Vec<_>>();
            assert_eq!(
                edges.len(),
                1,
                "{path}/{name}/{kind:?}: exact {predicate:?}"
            );
            assert_eq!(edges[0].evidence.source.as_ref(), Some(declaration));
            (symbol, parent)
        };
        let mut uses = Vec::new();
        for (name, declaration, fields, inside, outside) in aliases {
            let start = text.find(declaration).unwrap();
            let (alias, parent) = binding(
                name,
                EntityKind::TypeAlias,
                start + declaration.find(name).unwrap(),
                &at(start, start + declaration.len()),
            );
            assert_eq!(parent, owner, "{path}/{name} semantic owner");
            for (field_name, property) in fields {
                let field_start = start + declaration.find(property).unwrap();
                let (_, parent) = binding(
                    field_name,
                    EntityKind::Field,
                    field_start,
                    &at(field_start, field_start + property.len()),
                );
                assert_eq!(parent, alias, "{path}/{name}.{field_name} is Alias-owned");
            }
            for fragment in inside {
                let start = text.find(fragment).unwrap() + fragment.rfind(name).unwrap();
                uses.push((name, alias, at(start, start + name.len()), true));
            }
            let start = text.find(outside).unwrap() + outside.rfind(name).unwrap();
            uses.push((name, alias, at(start, start + name.len()), false));
        }
        // All declarations and valid inside uses must exist before an outside exclusion can pass.
        let sites = uses
            .iter()
            .map(|(name, alias, written, inside)| {
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::TypeUse && site.source == *written)
                    .collect::<Vec<_>>();
                assert_eq!(
                    sites.len(),
                    1,
                    "{path}/{name}: observable TypeUse, inside={inside}"
                );
                assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(sites[0].evidence.source.as_ref(), Some(written));
                if *inside {
                    assert_eq!(
                        sites[0].target,
                        OccurrenceTarget::Resolved { symbol: *alias },
                        "{path}/{name}: inside TypeUse binds its local Alias"
                    );
                }
                (sites[0], *alias, *inside)
            })
            .collect::<Vec<_>>();
        for (site, alias, inside) in sites {
            if inside {
                continue;
            }
            match &site.target {
                OccurrenceTarget::Resolved { symbol } => assert_ne!(
                    *symbol, alias,
                    "local Alias cannot bind an outside TypeUse in {path}"
                ),
                OccurrenceTarget::Candidates {
                    symbols,
                    completeness,
                    ..
                } => {
                    assert_eq!(*completeness, CoverageStatus::Complete);
                    assert!(
                        !symbols.contains(&alias),
                        "local Alias cannot enter outside TypeUse candidates in {path}"
                    );
                }
                OccurrenceTarget::Unresolved { .. } => {}
            }
        }
    }
}

#[test]
fn typescript_root_aliases_and_imports_survive_local_same_name_shadowing() {
    let provider = "export type Shared<T> = { value: T }; export type Plain = { plain: string };";
    for generic in [false, true] {
        let root_alias = if generic {
            "type Local<T> = { root: T };"
        } else {
            "type Local = { root: string };"
        };
        let local_alias = "type Local = { inner: string };";
        let argument = if generic { "<string>" } else { "" };
        let main = format!(
            "import type {{Shared as Imported, Plain}} from './provider';\n{root_alias}\nlet before: /*before*/ Local{argument};\nfunction owner() {{ {local_alias} let inside: /*inside*/ Local; return inside; }}\nlet after: /*after*/ Local{argument};\nlet imported: /*imported*/ Imported<number>;\nlet plain: /*plain*/ Plain;\n"
        );
        let fixture = ProjectFixture::new(
            ["src/main.ts", "src/provider.ts"],
            [main.as_str(), provider],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let doc = output.document();
        let at = |index: usize, start, end| {
            SourceRef::new(
                fixture.sources[index].repository(),
                fixture.sources[index].generation(),
                span(fixture.snapshots[index].file(), start, end),
                fixture.sources[index].content_hash(),
                None,
            )
        };
        let binding = |index: usize, text: &str, name: &str, declaration: &str| {
            let start = text.find(declaration).unwrap();
            let name_start = start + declaration.find(name).unwrap();
            let written = at(index, name_start, name_start + name.len());
            let full = at(index, start, start + declaration.len());
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1, "exact source-owned {name} Definition");
            assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
            assert_eq!(sites[0].evidence.source.as_ref(), Some(&written));
            let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
                panic!("source-owned alias Definition resolves")
            };
            let entities = doc
                .entities
                .iter()
                .filter(|entity| entity.id == symbol)
                .collect::<Vec<_>>();
            assert_eq!(entities.len(), 1);
            assert_eq!(entities[0].kind, EntityKind::TypeAlias);
            assert_eq!(entities[0].canonical_name, name);
            assert_eq!(entities[0].evidence.source.as_ref(), Some(&full));
            assert_eq!(sites[0].enclosing, Some(symbol));
            let Some(rootlight_ir::ContainerRef::Entity(parent)) = entities[0].container else {
                panic!("source-owned Alias has a semantic parent")
            };
            let declarations = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Declares
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                })
                .collect::<Vec<_>>();
            assert_eq!(declarations.len(), 1);
            assert_eq!(declarations[0].evidence.source.as_ref(), Some(&full));
            (symbol, parent)
        };
        let (root, module) = binding(0, &main, "Local", root_alias);
        let (local, owner) = binding(0, &main, "Local", local_alias);
        assert_ne!(
            root, local,
            "same spelling retains distinct written aliases"
        );
        assert_ne!(module, owner);
        assert!(doc.entities.iter().any(|entity| entity.id == module
            && entity.kind == EntityKind::Module
            && entity.evidence.source.as_ref() == Some(&at(0, 0, main.len()))));
        let owner_start = main.find("function owner()").unwrap();
        let owner_end = main.find("\nlet after:").unwrap();
        assert!(doc.entities.iter().any(|entity| entity.id == owner
            && entity.kind == EntityKind::Function
            && entity.evidence.source.as_ref() == Some(&at(0, owner_start, owner_end))));
        let (shared, provider_module) =
            binding(1, provider, "Shared", "type Shared<T> = { value: T };");
        let (plain, plain_module) =
            binding(1, provider, "Plain", "type Plain = { plain: string };");
        assert_eq!(provider_module, plain_module);
        assert!(
            doc.entities
                .iter()
                .any(|entity| entity.id == provider_module
                    && entity.kind == EntityKind::Module
                    && entity.evidence.source.as_ref() == Some(&at(1, 0, provider.len())))
        );
        for (marker, name, expected) in [
            ("/*before*/ ", "Local", root),
            ("/*inside*/ ", "Local", local),
            ("/*after*/ ", "Local", root),
            ("/*imported*/ ", "Imported", shared),
            ("/*plain*/ ", "Plain", plain),
        ] {
            let start = main.find(marker).unwrap() + marker.len();
            assert_eq!(&main.as_bytes()[start..start + name.len()], name.as_bytes());
            let written = at(0, start, start + name.len());
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::TypeUse && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(
                sites.len(),
                1,
                "observable {marker}{name}, generic={generic}"
            );
            assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
            assert_eq!(sites[0].evidence.source.as_ref(), Some(&written));
            assert_eq!(
                sites[0].target,
                OccurrenceTarget::Resolved { symbol: expected },
                "lexical shadowing must preserve root and imported aliases: {marker}, generic={generic}"
            );
        }
    }
}

#[test]
fn typescript_nested_interface_fields_keep_direct_owners_without_bare_bindings() {
    for path in ["src/nested.ts", "test/nested.tsx"] {
        for imported in [false, true] {
            let prefix = if imported {
                "import { supplied as render } from './provided';"
            } else {
                "function render() { return 1; }"
            };
            let text = format!(
                "{prefix}\ninterface Options<T> {{ left?: {{ render: T }}; right: {{ render: string }}; legacy: number }}\nconst before = render; function use() {{ return render(); }}\n"
            );
            let fixture = ProjectFixture::new(
                [
                    path,
                    if path.starts_with("test/") {
                        "test/provided.ts"
                    } else {
                        "src/provided.ts"
                    },
                ],
                [text.as_str(), "export function supplied() { return 1; }"],
                SemanticProjectLanguage::TypeScript,
            );
            let output = analyze_with_real_parser(&fixture);
            let doc = output.document();
            let file = fixture.snapshots[0].file();
            let at = |start, end| {
                SourceRef::new(
                    fixture.sources[0].repository(),
                    fixture.sources[0].generation(),
                    span(file, start, end),
                    fixture.sources[0].content_hash(),
                    None,
                )
            };
            let binding = |name: &str, kind, start: usize, full: &str| {
                assert_eq!(&text[start..start + full.len()], full);
                let written = at(start, start + name.len());
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                assert_eq!(sites[0].evidence.source.as_ref(), Some(&written));
                assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
                let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
                    panic!("written Definition resolves")
                };
                let entity = doc
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(entity.kind, kind);
                assert_eq!(entity.canonical_name, name);
                assert_eq!(
                    entity.evidence.source.as_ref(),
                    Some(&at(start, start + full.len()))
                );
                (sites[0], entity)
            };
            let interface_text = "interface Options<T> { left?: { render: T }; right: { render: string }; legacy: number }";
            let interface_start = text.find(interface_text).unwrap();
            let interface_name = interface_start + "interface ".len();
            let interface_definitions = doc
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.source == at(interface_name, interface_name + "Options".len())
                })
                .collect::<Vec<_>>();
            assert_eq!(interface_definitions.len(), 1);
            let OccurrenceTarget::Resolved {
                symbol: interface_id,
            } = interface_definitions[0].target
            else {
                panic!("written Interface Definition resolves")
            };
            let interface = doc
                .entities
                .iter()
                .find(|entity| entity.id == interface_id)
                .unwrap();
            assert_eq!(interface.kind, EntityKind::Interface);
            assert_eq!(
                interface.evidence.source.as_ref(),
                Some(&at(interface_start, interface_start + interface_text.len()))
            );
            let mut inner_ids = BTreeSet::new();
            for (outer, outer_full, inner_full) in [
                ("left", "left?: { render: T }", "render: T"),
                ("right", "right: { render: string }", "render: string"),
            ] {
                let outer_start = text.find(outer_full).unwrap();
                let (_, parent) = binding(outer, EntityKind::Field, outer_start, outer_full);
                assert_eq!(
                    parent.container,
                    Some(rootlight_ir::ContainerRef::Entity(interface.id))
                );
                assert!(
                    doc.relations
                        .iter()
                        .any(|edge| edge.predicate == RelationPredicate::Declares
                            && edge.subject
                                == rootlight_ir::RelationEndpoint::Entity(interface.id)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(parent.id))
                );
                let start = outer_start + outer_full.find(inner_full).unwrap();
                let (site, entity) = binding("render", EntityKind::Field, start, inner_full);
                assert_eq!(
                    site.syntax_kind,
                    "typescript.interface_field.property_identifier.definition"
                );
                assert_eq!(
                    entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent.id))
                );
                assert!(inner_ids.insert(entity.id));
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent.id)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(entity.id)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
                assert_eq!(
                    edges[0].evidence.source.as_ref(),
                    Some(&at(start, start + inner_full.len()))
                );
            }
            let function_name = if imported { "supplied" } else { "render" };
            let target_file = fixture.snapshots[usize::from(imported)].file();
            let function = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == function_name
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| source.span().file() == target_file)
                })
                .unwrap();
            for (role, start) in [
                (
                    OccurrenceRole::Reference,
                    text.find("before = render").unwrap() + "before = ".len(),
                ),
                (
                    OccurrenceRole::CallSite,
                    text.find("return render();").unwrap() + "return ".len(),
                ),
            ] {
                let written = at(start, start + "render".len());
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| site.role == role && site.source == written)
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                assert_eq!(
                    sites[0].target,
                    OccurrenceTarget::Resolved {
                        symbol: function.id
                    }
                );
                assert!(!inner_ids.contains(&function.id));
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NestedOwnerMode {
    Healthy,
    Missing,
    Ambiguous,
    WrongKind,
    WrongLabel,
}

struct NestedOwnerParser {
    capabilities: ParseCapabilities,
    mode: NestedOwnerMode,
}

impl ParseProvider for NestedOwnerParser {
    fn capabilities(&self) -> &ParseCapabilities {
        &self.capabilities
    }

    fn parse(
        &self,
        request: &ParseRequest<'_>,
        sink: &mut dyn SyntaxFactSink,
        cancellation: &Cancellation,
    ) -> Result<ParseReport, AdapterError> {
        cancellation.check()?;
        let text = std::str::from_utf8(request.source().bytes()).unwrap();
        let file = request.source().source_ref().span().file();
        let class_owner = text.starts_with("class ");
        let alias_owner = text.starts_with("type ");
        let array_owner = text.contains("box: { child: string }[]");
        let locate = |needle: &str| {
            let start = text.find(needle).unwrap();
            (start, start + needle.len())
        };
        let outer = locate(if array_owner {
            "box: { child: string }[]"
        } else {
            "box: { child: string }"
        });
        let child = locate("child: string");
        let healthy = locate("healthy: number");
        let owner = locate("Owner");
        let fact = |id, parent, kind, range: (usize, usize), depth, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                span(file, range.0, range.1),
                depth,
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let mut facts = vec![
            fact(
                1,
                None,
                SyntaxFactKind::Root,
                (0, text.len()),
                0,
                "typescript.program.root",
            ),
            fact(
                2,
                Some(1),
                SyntaxFactKind::Declaration,
                (0, text.len()),
                1,
                if alias_owner {
                    "typescript.type_alias.declaration"
                } else if class_owner {
                    "typescript.class.declaration"
                } else {
                    "typescript.interface.declaration"
                },
            ),
            fact(
                3,
                Some(2),
                SyntaxFactKind::Occurrence,
                owner,
                2,
                "typescript.type_identifier.definition",
            ),
            fact(
                4,
                Some(2),
                SyntaxFactKind::Declaration,
                outer,
                2,
                if (alias_owner || array_owner) && self.mode == NestedOwnerMode::WrongKind {
                    "typescript.variable.declaration"
                } else {
                    "typescript.field.declaration"
                },
            ),
            fact(
                6,
                Some(4),
                SyntaxFactKind::Declaration,
                child,
                3,
                if !alias_owner && !array_owner && self.mode == NestedOwnerMode::WrongKind {
                    "typescript.variable.declaration"
                } else {
                    "typescript.field.declaration"
                },
            ),
            fact(
                7,
                Some(6),
                SyntaxFactKind::Occurrence,
                (child.0, child.0 + 5),
                4,
                if alias_owner {
                    "typescript.alias_field.property_identifier.definition"
                } else if class_owner {
                    "typescript.class_field.property_identifier.definition"
                } else {
                    "typescript.interface_field.property_identifier.definition"
                },
            ),
            fact(
                8,
                Some(2),
                SyntaxFactKind::Declaration,
                healthy,
                2,
                "typescript.field.declaration",
            ),
            fact(
                9,
                Some(8),
                SyntaxFactKind::Occurrence,
                (healthy.0, healthy.0 + 7),
                3,
                if alias_owner {
                    "typescript.type_alias.property_identifier.definition"
                } else {
                    "typescript.property_identifier.definition"
                },
            ),
        ];
        if self.mode != NestedOwnerMode::Missing {
            facts.push(fact(
                5,
                Some(4),
                SyntaxFactKind::Occurrence,
                (outer.0, outer.0 + 3),
                3,
                if (alias_owner && self.mode != NestedOwnerMode::WrongLabel)
                    || (array_owner && self.mode == NestedOwnerMode::WrongLabel)
                {
                    "typescript.type_alias.property_identifier.definition"
                } else {
                    "typescript.property_identifier.definition"
                },
            ));
        }
        if self.mode == NestedOwnerMode::Ambiguous {
            facts.push(fact(
                10,
                Some(4),
                SyntaxFactKind::Occurrence,
                (outer.0, outer.0 + 3),
                3,
                "typescript.identifier.definition",
            ));
        }
        facts.sort_by_key(|fact| (fact.span(), fact.local_id()));
        sink.push(rootlight_adapter_sdk::SyntaxFactBatch::new(
            sink.next_sequence(),
            facts.clone(),
            Vec::new(),
        ))?;
        let usage = sink.staged_usage();
        WorkReport::new(
            CoverageReport::new(
                AnalysisTier::TierD,
                CoverageStatus::Complete,
                text.len(),
                text.len(),
                0,
                Vec::new(),
            )?,
            ResourceUsage::new(
                text.len(),
                facts.len(),
                facts.len(),
                facts.iter().map(SyntaxFact::depth).max().unwrap_or(0),
                None,
                usage,
            ),
            StreamEnd::new(sink.next_sequence(), usage),
        )
        .map_err(AdapterError::from)
    }
}

#[test]
fn typescript_nested_interface_fields_do_not_adopt_an_ancestor_after_owner_refusal() {
    let text = "interface Owner { box: { child: string }; healthy: number }";
    for mode in [
        NestedOwnerMode::Healthy,
        NestedOwnerMode::Missing,
        NestedOwnerMode::Ambiguous,
        NestedOwnerMode::WrongKind,
    ] {
        let fixture = ProjectFixture::new(
            ["src/owner.ts"],
            [text],
            SemanticProjectLanguage::TypeScript,
        );
        let parser: Arc<dyn ParseProvider> = Arc::new(NestedOwnerParser {
            capabilities: FixtureParser::new().capabilities,
            mode,
        });
        let analyzer = SemanticProjectAnalyzer::new(
            fixture.language,
            parser,
            producer_identity(),
            content_hash(b"nested-owner-provider"),
            fixture.build_context,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &fixture.request(&real_parser_limits(), AnalysisTier::TierB),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let doc = output.document();
        let interface = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Interface && entity.canonical_name == "Owner")
            .unwrap();
        let healthy = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "healthy")
            .unwrap();
        assert_eq!(
            healthy.container,
            Some(rootlight_ir::ContainerRef::Entity(interface.id))
        );
        let child = doc
            .entities
            .iter()
            .filter(|entity| entity.canonical_name == "child")
            .collect::<Vec<_>>();
        if mode == NestedOwnerMode::Healthy {
            assert_eq!(
                child.len(),
                1,
                "the same controlled direct-parent shape must materialize when its owner is proved"
            );
            let outer = doc
                .entities
                .iter()
                .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "box")
                .unwrap();
            assert_eq!(
                child[0].container,
                Some(rootlight_ir::ContainerRef::Entity(outer.id))
            );
            assert!(
                doc.relations
                    .iter()
                    .any(|edge| edge.predicate == RelationPredicate::Contains
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(outer.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(child[0].id))
            );
        } else {
            assert!(
                child.is_empty(),
                "a refused exact owner cannot donate the Interface or Module"
            );
            for domain in [
                FactDomain::Entities,
                FactDomain::Occurrences,
                FactDomain::Relations,
            ] {
                assert!(doc.skipped_regions.iter().any(|gap| gap.domain == domain
                    && gap.detail == "typescript-interface-field-owner-unavailable"));
            }
        }
    }
}

#[test]
fn typescript_nested_class_fields_keep_direct_owners_without_bare_bindings() {
    for path in ["src/class-nested.ts", "test/class-nested.tsx"] {
        for imported in [false, true] {
            let prefix = if imported {
                "import { supplied as render } from './provided';"
            } else {
                "function render() { return 1; }"
            };
            let class_text = "class Options<T> {\n  left!: { render: T }\n  right!: { render: string }\n  legacy = 0\n}";
            let text = format!(
                "{prefix}\n{class_text}\nconst before = render; function use() {{ return render(); }}\n"
            );
            let fixture = ProjectFixture::new(
                [
                    path,
                    if path.starts_with("test/") {
                        "test/provided.ts"
                    } else {
                        "src/provided.ts"
                    },
                ],
                [text.as_str(), "export function supplied() { return 1; }"],
                SemanticProjectLanguage::TypeScript,
            );
            let output = analyze_with_real_parser(&fixture);
            let doc = output.document();
            let file = fixture.snapshots[0].file();
            let at = |start, end| {
                SourceRef::new(
                    fixture.sources[0].repository(),
                    fixture.sources[0].generation(),
                    span(file, start, end),
                    fixture.sources[0].content_hash(),
                    None,
                )
            };
            let binding = |name: &str, kind, start: usize, full: &str| {
                assert_eq!(&text[start..start + full.len()], full);
                let written = at(start, start + name.len());
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                assert_eq!(sites[0].evidence.source.as_ref(), Some(&written));
                assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
                let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
                    panic!("written Definition resolves")
                };
                let entity = doc
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(entity.kind, kind);
                assert_eq!(entity.canonical_name, name);
                assert_eq!(
                    entity.evidence.source.as_ref(),
                    Some(&at(start, start + full.len()))
                );
                (sites[0], entity)
            };
            let class_start = text.find(class_text).unwrap();
            let class_name = class_start + "class ".len();
            let class_definitions = doc
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.source == at(class_name, class_name + "Options".len())
                })
                .collect::<Vec<_>>();
            assert_eq!(class_definitions.len(), 1);
            let OccurrenceTarget::Resolved { symbol: class_id } = class_definitions[0].target
            else {
                panic!("written Class Definition resolves")
            };
            let class = doc
                .entities
                .iter()
                .find(|entity| entity.id == class_id)
                .unwrap();
            assert_eq!(class.kind, EntityKind::Class);
            assert_eq!(
                class.evidence.source.as_ref(),
                Some(&at(class_start, class_start + class_text.len()))
            );
            let mut inner_ids = BTreeSet::new();
            for (outer, outer_full, inner_full) in [
                ("left", "left!: { render: T }", "render: T"),
                ("right", "right!: { render: string }", "render: string"),
            ] {
                let outer_start = text.find(outer_full).unwrap();
                let (_, parent) = binding(outer, EntityKind::Field, outer_start, outer_full);
                assert_eq!(
                    parent.container,
                    Some(rootlight_ir::ContainerRef::Entity(class.id))
                );
                assert!(
                    doc.relations
                        .iter()
                        .any(|edge| edge.predicate == RelationPredicate::Declares
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(class.id)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(parent.id))
                );
                let start = outer_start + outer_full.find(inner_full).unwrap();
                let (site, entity) = binding("render", EntityKind::Field, start, inner_full);
                assert_eq!(
                    site.syntax_kind,
                    "typescript.class_field.property_identifier.definition"
                );
                assert_eq!(
                    entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent.id))
                );
                assert!(inner_ids.insert(entity.id));
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent.id)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(entity.id)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
                assert_eq!(
                    edges[0].evidence.source.as_ref(),
                    Some(&at(start, start + inner_full.len()))
                );
            }
            let function_name = if imported { "supplied" } else { "render" };
            let target_file = fixture.snapshots[usize::from(imported)].file();
            let function = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == function_name
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| source.span().file() == target_file)
                })
                .unwrap();
            for (role, start) in [
                (
                    OccurrenceRole::Reference,
                    text.find("before = render").unwrap() + "before = ".len(),
                ),
                (
                    OccurrenceRole::CallSite,
                    text.find("return render();").unwrap() + "return ".len(),
                ),
            ] {
                let written = at(start, start + "render".len());
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| site.role == role && site.source == written)
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                assert_eq!(
                    sites[0].target,
                    OccurrenceTarget::Resolved {
                        symbol: function.id
                    }
                );
                assert!(!inner_ids.contains(&function.id));
            }
        }
    }
}

#[test]
fn typescript_constructor_parameter_properties_keep_both_project_definitions() {
    use rootlight_ir::{ContainerRef, OccurrenceRecord, RelationEndpoint};

    let text = "// \u{03bb}\n\
        class Holder {\n\
            explicit!: number;\n\
            constructor(public stored: number, plain: number) { void stored; void plain; }\n\
            sibling() { return stored; }\n\
        }\n";
    for path in ["src/holder.ts", "src/holder.tsx"] {
        let fixture = ProjectFixture::new([path], [text], SemanticProjectLanguage::TypeScript);
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let at = |marker: &str, name: &str| {
            let start = text.find(marker).unwrap() + marker.find(name).unwrap();
            span(fixture.snapshots[0].file(), start, start + name.len())
        };
        let sites = |role, marker, name| {
            let anchor = at(marker, name);
            document
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source.span() == anchor)
                .collect::<Vec<_>>()
        };
        let definitions = |marker, name| sites(OccurrenceRole::Definition, marker, name);
        let shared = definitions("public stored", "stored");
        assert_eq!(
            shared.len(),
            2,
            "{path}: one written parameter property has two Definitions"
        );
        assert_ne!(shared[0].id, shared[1].id);

        let owner = |kind, name| {
            document
                .entities
                .iter()
                .find(|entity| entity.kind == kind && entity.canonical_name == name)
                .expect("written owner")
        };
        let class = owner(EntityKind::Class, "Holder");
        let constructor = owner(EntityKind::Method, "constructor");
        assert_eq!(constructor.container, Some(ContainerRef::Entity(class.id)));

        let binding = |definitions: &[&OccurrenceRecord], kind, owner| {
            let mut bindings = definitions.iter().filter_map(|site| {
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("written Definition must resolve");
                };
                let entity = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                (entity.kind == kind).then_some((site, entity))
            });
            let (site, entity) = bindings
                .next()
                .expect("one Definition of the expected kind");
            assert!(bindings.next().is_none());
            assert_eq!(site.enclosing, Some(entity.id));
            assert_eq!(site.evidence.source.as_ref(), Some(&site.source));
            assert_eq!(
                site.source.content_hash(),
                fixture.sources[0].content_hash()
            );
            assert_eq!(
                site.syntactic_text_hash,
                content_hash(entity.canonical_name.as_bytes())
            );
            assert_eq!(entity.container, Some(ContainerRef::Entity(owner)));
            let owner = RelationEndpoint::Entity(owner);
            let entity_endpoint = RelationEndpoint::Entity(entity.id);
            let contains = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains && edge.object == entity_endpoint
                })
                .collect::<Vec<_>>();
            let [contains] = contains.as_slice() else {
                panic!("one Contains owner")
            };
            assert_eq!(contains.subject, owner);
            assert_eq!(contains.evidence.source, entity.evidence.source);
            let defines = document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::DefinesAt
                        && edge.subject == entity_endpoint
                })
                .collect::<Vec<_>>();
            let [defines] = defines.as_slice() else {
                panic!("one DefinesAt location")
            };
            assert_eq!(defines.object, RelationEndpoint::Occurrence(site.id));
            assert_eq!(defines.evidence.source, entity.evidence.source);
            entity
        };
        let parameter = binding(&shared, EntityKind::Parameter, constructor.id);
        let field = binding(&shared, EntityKind::Field, class.id);
        assert_eq!(parameter.canonical_name, "stored");
        assert_eq!(field.canonical_name, "stored");
        assert_ne!(parameter.id, field.id);
        assert!(shared.iter().any(|site| {
            site.enclosing == Some(parameter.id)
                && site.syntax_kind == "typescript.identifier.definition"
        }));
        assert!(!field.flags.contains(&EntityFlag::Synthetic));
        let written_parameter = "public stored: number";
        assert_eq!(
            field.evidence.source.as_ref().unwrap().span(),
            at(written_parameter, written_parameter)
        );

        let plain_definitions = definitions("plain: number", "plain");
        assert_eq!(plain_definitions.len(), 1);
        let plain = binding(&plain_definitions, EntityKind::Parameter, constructor.id);
        let explicit_definitions = definitions("explicit!: number", "explicit");
        assert_eq!(explicit_definitions.len(), 1);
        let explicit = binding(&explicit_definitions, EntityKind::Field, class.id);
        assert_eq!(explicit.canonical_name, "explicit");

        for (marker, name, expected) in [
            ("void stored", "stored", parameter.id),
            ("void plain", "plain", plain.id),
        ] {
            let references = sites(OccurrenceRole::Reference, marker, name);
            let [site] = references.as_slice() else {
                panic!("one written constructor Reference")
            };
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: expected });
        }

        let references = sites(OccurrenceRole::Reference, "return stored", "stored");
        let [sibling] = references.as_slice() else {
            panic!("one written sibling Reference")
        };
        assert!(!match &sibling.target {
            OccurrenceTarget::Resolved { symbol } => *symbol == field.id,
            OccurrenceTarget::Candidates { symbols, .. } => symbols.contains(&field.id),
            OccurrenceTarget::Unresolved { .. } => false,
        });
        assert!(!document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::RefersTo
                && edge.subject == RelationEndpoint::Occurrence(sibling.id)
                && edge.object == RelationEndpoint::Entity(field.id)
        }));
        assert!(
            !document
                .occurrences
                .iter()
                .any(|site| site.role == OccurrenceRole::Write)
        );
    }
}

#[test]
fn typescript_ordinary_class_fields_keep_distinct_static_and_instance_identities() {
    const STATIC: &str = "public static /* role */ sample: number = 1";
    const INSTANCE: &str = "sample: number = 2";
    const NAMED_STATIC: &str = "static = false";
    for path in ["src/holder.ts", "src/holder.tsx"] {
        let mut stable = BTreeMap::new();
        for declarations in [
            &[STATIC][..],
            &[INSTANCE][..],
            &[STATIC, INSTANCE][..],
            &[INSTANCE, STATIC][..],
        ] {
            let text = format!(
                "// λ😀\nclass Holder {{ {}; {NAMED_STATIC}; }}",
                declarations.join("; ")
            );
            let fixture =
                ProjectFixture::new([path], [text.as_str()], SemanticProjectLanguage::TypeScript);
            let output = analyze_with_real_parser(&fixture);
            let document = output.document();
            let class = document
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Class && entity.canonical_name == "Holder"
                })
                .unwrap();
            let sample_fields = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Field && entity.canonical_name == "sample"
                })
                .count();
            assert_eq!(sample_fields, declarations.len(), "{path} {declarations:?}");
            let file = fixture.snapshots[0].file();
            for declaration in declarations.iter().copied().chain([NAMED_STATIC]) {
                let name = if declaration == NAMED_STATIC {
                    "static"
                } else {
                    "sample"
                };
                let start = text.find(declaration).unwrap();
                let name_start = start + declaration.find(name).unwrap();
                let name_span = span(file, name_start, name_start + name.len());
                let mut definitions = document.occurrences.iter().filter(|site| {
                    site.role == OccurrenceRole::Definition && site.source.span() == name_span
                });
                let definition = definitions.next().unwrap();
                assert!(definitions.next().is_none());
                assert_eq!(
                    definition.syntax_kind,
                    "typescript.property_identifier.definition"
                );
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!("the authored Field Definition must resolve");
                };
                let field = document
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(field.kind, EntityKind::Field);
                assert_eq!(field.canonical_name, name);
                assert_eq!(
                    field.container,
                    Some(rootlight_ir::ContainerRef::Entity(class.id))
                );
                assert_eq!(
                    field.evidence.source.as_ref().unwrap().span(),
                    span(file, start, start + declaration.len())
                );
                if let Some(previous) = stable.insert(declaration, field.id) {
                    assert_eq!(field.id, previous, "{path} {declaration}");
                }
                if declaration == NAMED_STATIC {
                    let claim = document
                        .extensions
                        .iter()
                        .filter_map(|envelope| decode_symbol_identity_claim_envelope(envelope).ok())
                        .find(|claim| claim.symbol == field.id)
                        .unwrap();
                    assert!(claim.signature_discriminator.is_empty());
                }
            }
        }
        assert_ne!(stable[STATIC], stable[INSTANCE]);
    }
}

#[test]
fn typescript_parameter_property_collision_respects_instance_domain() {
    for (explicit_field, has_parameter_property) in
        [("static value = 1;", true), ("value = 1;", false)]
    {
        let text =
            format!("class Holder {{ {explicit_field} constructor(public value: number) {{}} }}");
        let fixture = ProjectFixture::new(
            ["src/holder.ts"],
            [&text],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let definition_entities = |marker: &str| {
            let start = text.find(marker).unwrap() + marker.find("value").unwrap();
            let name = span(fixture.snapshots[0].file(), start, start + "value".len());
            document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition && site.source.span() == name
                })
                .map(|site| {
                    let OccurrenceTarget::Resolved { symbol } = site.target else {
                        panic!("written Definition must resolve");
                    };
                    document
                        .entities
                        .iter()
                        .find(|entity| entity.id == symbol)
                        .unwrap()
                })
                .collect::<Vec<_>>()
        };
        let explicit = definition_entities(explicit_field);
        let [explicit] = explicit.as_slice() else {
            panic!("ordinary written Field is preserved");
        };
        assert_eq!(explicit.kind, EntityKind::Field);

        let properties = definition_entities("public value");
        assert_eq!(properties.len(), 1 + usize::from(has_parameter_property));
        assert_eq!(
            properties
                .iter()
                .filter(|entity| entity.kind == EntityKind::Parameter)
                .count(),
            1
        );
        if has_parameter_property {
            let field = properties
                .iter()
                .find(|entity| entity.kind == EntityKind::Field)
                .expect("static Field does not conflict with a written instance property");
            assert_ne!(field.id, explicit.id);
            assert_eq!(field.container, explicit.container);
        }
    }
}

#[test]
fn typescript_nested_class_fields_do_not_adopt_an_ancestor_after_owner_refusal() {
    let text = "class Owner { box: { child: string }; healthy: number }";
    for mode in [
        NestedOwnerMode::Healthy,
        NestedOwnerMode::Missing,
        NestedOwnerMode::Ambiguous,
        NestedOwnerMode::WrongKind,
    ] {
        let fixture = ProjectFixture::new(
            ["src/owner.ts"],
            [text],
            SemanticProjectLanguage::TypeScript,
        );
        let parser: Arc<dyn ParseProvider> = Arc::new(NestedOwnerParser {
            capabilities: FixtureParser::new().capabilities,
            mode,
        });
        let analyzer = SemanticProjectAnalyzer::new(
            fixture.language,
            parser,
            producer_identity(),
            content_hash(b"nested-owner-provider"),
            fixture.build_context,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &fixture.request(&real_parser_limits(), AnalysisTier::TierB),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let doc = output.document();
        let class = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Owner")
            .unwrap();
        let healthy = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "healthy")
            .unwrap();
        assert_eq!(
            healthy.container,
            Some(rootlight_ir::ContainerRef::Entity(class.id))
        );
        let child = doc
            .entities
            .iter()
            .filter(|entity| entity.canonical_name == "child")
            .collect::<Vec<_>>();
        if mode == NestedOwnerMode::Healthy {
            assert_eq!(
                child.len(),
                1,
                "the same controlled direct-parent shape must materialize when its owner is proved"
            );
            let outer = doc
                .entities
                .iter()
                .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "box")
                .unwrap();
            assert_eq!(
                child[0].container,
                Some(rootlight_ir::ContainerRef::Entity(outer.id))
            );
            assert!(
                doc.relations
                    .iter()
                    .any(|edge| edge.predicate == RelationPredicate::Contains
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(outer.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(child[0].id))
            );
        } else {
            assert!(
                child.is_empty(),
                "a refused exact owner cannot donate the Class or Module"
            );
            for domain in [
                FactDomain::Entities,
                FactDomain::Occurrences,
                FactDomain::Relations,
            ] {
                assert!(doc.skipped_regions.iter().any(|gap| gap.domain == domain
                    && gap.detail == "typescript-class-field-owner-unavailable"));
            }
        }
    }
}

#[test]
fn typescript_nested_alias_fields_keep_direct_owners_without_bare_bindings() {
    for path in ["src/alias-nested.ts", "test/alias-nested.tsx"] {
        for imported in [false, true] {
            let prefix = if imported {
                "import { supplied as render } from './provided';"
            } else {
                "function render() { return 1; }"
            };
            let alias_text = "type Options<T> = {\n  left?: { render: T }\n  right?: { render: string }\n  legacy?: number\n}";
            let text = format!(
                "{prefix}\n{alias_text}\nconst before = render; function use() {{ return render(); }}\n"
            );
            let fixture = ProjectFixture::new(
                [
                    path,
                    if path.starts_with("test/") {
                        "test/provided.ts"
                    } else {
                        "src/provided.ts"
                    },
                ],
                [text.as_str(), "export function supplied() { return 1; }"],
                SemanticProjectLanguage::TypeScript,
            );
            let output = analyze_with_real_parser(&fixture);
            let doc = output.document();
            let file = fixture.snapshots[0].file();
            let at = |start, end| {
                SourceRef::new(
                    fixture.sources[0].repository(),
                    fixture.sources[0].generation(),
                    span(file, start, end),
                    fixture.sources[0].content_hash(),
                    None,
                )
            };
            let binding = |name: &str, kind, start: usize, full: &str| {
                assert_eq!(&text[start..start + full.len()], full);
                let written = at(start, start + name.len());
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                assert_eq!(sites[0].evidence.source.as_ref(), Some(&written));
                assert_eq!(sites[0].syntactic_text_hash, content_hash(name.as_bytes()));
                let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
                    panic!("written Definition resolves")
                };
                let entity = doc
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(entity.kind, kind);
                assert_eq!(entity.canonical_name, name);
                assert_eq!(
                    entity.evidence.source.as_ref(),
                    Some(&at(start, start + full.len()))
                );
                (sites[0], entity)
            };
            let alias_start = text.find(alias_text).unwrap();
            let alias_name = alias_start + "type ".len();
            let alias_definitions = doc
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.source == at(alias_name, alias_name + "Options".len())
                })
                .collect::<Vec<_>>();
            assert_eq!(alias_definitions.len(), 1);
            let OccurrenceTarget::Resolved { symbol: alias_id } = alias_definitions[0].target
            else {
                panic!("written TypeAlias Definition resolves")
            };
            let alias = doc
                .entities
                .iter()
                .find(|entity| entity.id == alias_id)
                .unwrap();
            assert_eq!(alias.kind, EntityKind::TypeAlias);
            assert_eq!(
                alias.evidence.source.as_ref(),
                Some(&at(alias_start, alias_start + alias_text.len()))
            );
            let mut inner_ids = BTreeSet::new();
            for (outer, outer_full, inner_full) in [
                ("left", "left?: { render: T }", "render: T"),
                ("right", "right?: { render: string }", "render: string"),
            ] {
                let outer_start = text.find(outer_full).unwrap();
                let (outer_site, parent) =
                    binding(outer, EntityKind::Field, outer_start, outer_full);
                assert_eq!(
                    outer_site.syntax_kind,
                    "typescript.type_alias.property_identifier.definition"
                );
                assert_eq!(
                    parent.container,
                    Some(rootlight_ir::ContainerRef::Entity(alias.id))
                );
                assert!(
                    doc.relations
                        .iter()
                        .any(|edge| edge.predicate == RelationPredicate::Declares
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(alias.id)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(parent.id))
                );
                let start = outer_start + outer_full.find(inner_full).unwrap();
                let (site, entity) = binding("render", EntityKind::Field, start, inner_full);
                assert_eq!(
                    site.syntax_kind,
                    "typescript.alias_field.property_identifier.definition"
                );
                assert_eq!(
                    entity.container,
                    Some(rootlight_ir::ContainerRef::Entity(parent.id))
                );
                assert!(inner_ids.insert(entity.id));
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent.id)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(entity.id)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
                assert_eq!(
                    edges[0].evidence.source.as_ref(),
                    Some(&at(start, start + inner_full.len()))
                );
            }
            let function_name = if imported { "supplied" } else { "render" };
            let target_file = fixture.snapshots[usize::from(imported)].file();
            let function = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == function_name
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| source.span().file() == target_file)
                })
                .unwrap();
            for (role, start) in [
                (
                    OccurrenceRole::Reference,
                    text.find("before = render").unwrap() + "before = ".len(),
                ),
                (
                    OccurrenceRole::CallSite,
                    text.find("return render();").unwrap() + "return ".len(),
                ),
            ] {
                let written = at(start, start + "render".len());
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| site.role == role && site.source == written)
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                assert_eq!(
                    sites[0].target,
                    OccurrenceTarget::Resolved {
                        symbol: function.id
                    }
                );
                assert!(!inner_ids.contains(&function.id));
            }
        }
    }
}

#[test]
fn typescript_nested_alias_fields_do_not_adopt_an_ancestor_after_owner_refusal() {
    let text = "type Owner = { box: { child: string }; healthy: number }";
    for mode in [
        NestedOwnerMode::Healthy,
        NestedOwnerMode::Missing,
        NestedOwnerMode::Ambiguous,
        NestedOwnerMode::WrongKind,
        NestedOwnerMode::WrongLabel,
    ] {
        let fixture = ProjectFixture::new(
            ["src/owner.ts"],
            [text],
            SemanticProjectLanguage::TypeScript,
        );
        let parser: Arc<dyn ParseProvider> = Arc::new(NestedOwnerParser {
            capabilities: FixtureParser::new().capabilities,
            mode,
        });
        let analyzer = SemanticProjectAnalyzer::new(
            fixture.language,
            parser,
            producer_identity(),
            content_hash(b"nested-owner-provider"),
            fixture.build_context,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &fixture.request(&real_parser_limits(), AnalysisTier::TierB),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let doc = output.document();
        let alias = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::TypeAlias && entity.canonical_name == "Owner")
            .unwrap();
        let healthy = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "healthy")
            .unwrap();
        assert_eq!(
            healthy.container,
            Some(rootlight_ir::ContainerRef::Entity(alias.id))
        );
        let child = doc
            .entities
            .iter()
            .filter(|entity| entity.canonical_name == "child")
            .collect::<Vec<_>>();
        if mode == NestedOwnerMode::Healthy {
            assert_eq!(
                child.len(),
                1,
                "the same controlled direct-parent shape must materialize when its owner is proved"
            );
            let outer = doc
                .entities
                .iter()
                .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "box")
                .unwrap();
            assert_eq!(
                child[0].container,
                Some(rootlight_ir::ContainerRef::Entity(outer.id))
            );
            assert!(
                doc.relations
                    .iter()
                    .any(|edge| edge.predicate == RelationPredicate::Contains
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(outer.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(child[0].id))
            );
        } else {
            assert!(
                child.is_empty(),
                "a refused exact owner cannot donate the TypeAlias or Module"
            );
            for domain in [
                FactDomain::Entities,
                FactDomain::Occurrences,
                FactDomain::Relations,
            ] {
                assert!(doc.skipped_regions.iter().any(|gap| gap.domain == domain
                    && gap.detail == "typescript-alias-field-owner-unavailable"));
            }
        }
    }
}

#[test]
fn typescript_interface_array_fields_keep_native_owners_and_project_bindings() {
    for path in ["src/interface-array.ts", "test/interface-array.tsx"] {
        for imported in [false, true] {
            let prefix = if imported {
                "import { supplied as render } from './provided';"
            } else {
                "function render() { return 1; }"
            };
            let interface_text = "interface Options<T> {\n  left: { render: T; value: string }[]\n  right?: { render: string; value: number }[]\n  last: { render: boolean; value: T }[]\n  legacy?: number\n}";
            let text = format!(
                "{prefix}\n{interface_text}\nconst before = render; function use() {{ return render(); }}\n"
            );
            let fixture = ProjectFixture::new(
                [
                    path,
                    if path.starts_with("test/") {
                        "test/provided.ts"
                    } else {
                        "src/provided.ts"
                    },
                ],
                [text.as_str(), "export function supplied() { return 1; }"],
                SemanticProjectLanguage::TypeScript,
            );
            let limits = real_parser_limits();
            let provider = Arc::new(real_parser());
            let request = AnalysisRequest::new_with_parse_context(
                GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
                LanguageId::new("typescript").unwrap(),
                EncodingId::utf8(),
                Vec::new(),
                AnalysisTier::TierD,
                fixture.build_context,
                &limits,
            )
            .unwrap()
            .with_generated_status(false);
            let parsed = rootlight_adapter_sdk::execute_parse(
                provider.as_ref(),
                &request.to_parse_request(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let structural = TreeSitterAnalyzer::new(
                provider,
                producer_identity(),
                LanguageId::new("typescript").unwrap(),
                "typescript",
                content_hash(b"real-parser-binary"),
            )
            .unwrap();
            let native = execute_analysis(
                &structural,
                &request,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let project = analyze_with_real_parser(&fixture);
            let file = fixture.snapshots[0].file();
            let at = |start, end| {
                SourceRef::new(
                    fixture.sources[0].repository(),
                    fixture.sources[0].generation(),
                    span(file, start, end),
                    fixture.sources[0].content_hash(),
                    None,
                )
            };
            let declaration = |start, end, label: &str| {
                let selected = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Declaration
                            && fact.syntax_kind().as_str() == label
                            && fact.span() == span(file, start, end)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1, "exact native declaration {label}");
                selected[0].local_id()
            };
            let capture = |start, end, parent, label: &str| {
                let selected = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Occurrence
                            && fact.syntax_kind().as_str() == label
                            && fact.span() == span(file, start, end)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1, "exact native name capture {label}");
                assert_eq!(selected[0].parent(), Some(parent));
            };
            let interface_start = text.find(interface_text).unwrap();
            let interface_name = interface_start + "interface ".len();
            let interface_decl = declaration(
                interface_start,
                interface_start + interface_text.len(),
                "typescript.interface.declaration",
            );
            capture(
                interface_name,
                interface_name + "Options".len(),
                interface_decl,
                "typescript.type_identifier.definition",
            );
            let fields = [
                (
                    "left",
                    "left: { render: T; value: string }[]",
                    "render: T",
                    "value: string",
                ),
                (
                    "right",
                    "right?: { render: string; value: number }[]",
                    "render: string",
                    "value: number",
                ),
                (
                    "last",
                    "last: { render: boolean; value: T }[]",
                    "render: boolean",
                    "value: T",
                ),
            ];
            for (outer, full, first, second) in fields {
                let start = text.find(full).unwrap();
                assert_eq!(&text[start..start + full.len()], full);
                assert!(full.ends_with("}[]"));
                let outer_decl =
                    declaration(start, start + full.len(), "typescript.field.declaration");
                assert_eq!(
                    parsed
                        .facts()
                        .iter()
                        .find(|fact| fact.local_id() == outer_decl)
                        .unwrap()
                        .parent(),
                    Some(interface_decl)
                );
                capture(
                    start,
                    start + outer.len(),
                    outer_decl,
                    "typescript.property_identifier.definition",
                );
                for written in [first, second] {
                    let inner = start + full.find(written).unwrap();
                    assert_eq!(&text[inner..inner + written.len()], written);
                    let child =
                        declaration(inner, inner + written.len(), "typescript.field.declaration");
                    assert_eq!(
                        parsed
                            .facts()
                            .iter()
                            .find(|fact| fact.local_id() == child)
                            .unwrap()
                            .parent(),
                        Some(outer_decl)
                    );
                    let name = written.split(':').next().unwrap();
                    capture(
                        inner,
                        inner + name.len(),
                        child,
                        "typescript.interface_field.property_identifier.definition",
                    );
                }
            }
            let select = |doc: &rootlight_ir::NormalizedIrDocument, project_definitions: bool| {
                let binding = |kind, name: &str, start, context_start, full: &str, label: &str| {
                    let written = at(start, start + name.len());
                    let context = at(context_start, context_start + full.len());
                    let definitions = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition && site.source == written
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(definitions.len(), 1);
                    let site = definitions[0];
                    assert_eq!(site.syntax_kind, label);
                    assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                    assert_eq!(
                        site.evidence.source.as_ref(),
                        Some(if project_definitions {
                            &written
                        } else {
                            &context
                        })
                    );
                    let OccurrenceTarget::Resolved { symbol } = site.target else {
                        panic!("written Definition resolves")
                    };
                    let entities = doc
                        .entities
                        .iter()
                        .filter(|entity| entity.id == symbol)
                        .collect::<Vec<_>>();
                    assert_eq!(entities.len(), 1);
                    let entity = entities[0];
                    assert_eq!(entity.kind, kind);
                    assert_eq!(entity.canonical_name, name);
                    assert_eq!(entity.evidence.source.as_ref(), Some(&context));
                    let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                        panic!("actual Entity owner")
                    };
                    assert_eq!(
                        site.enclosing,
                        Some(if project_definitions { symbol } else { parent })
                    );
                    (symbol, parent)
                };
                let owned = |parent, child, predicate, start, full: &str| {
                    let edges = doc
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == predicate
                                && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent)
                                && edge.object == rootlight_ir::RelationEndpoint::Entity(child)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(edges.len(), 1);
                    assert_eq!(
                        edges[0].evidence.source.as_ref(),
                        Some(&at(start, start + full.len()))
                    );
                };
                let (interface, module) = binding(
                    EntityKind::Interface,
                    "Options",
                    interface_name,
                    interface_start,
                    interface_text,
                    "typescript.type_identifier.definition",
                );
                assert!(
                    doc.entities
                        .iter()
                        .any(|entity| entity.id == module && entity.kind == EntityKind::Module)
                );
                let legacy_owner_edge = if project_definitions {
                    RelationPredicate::Declares
                } else {
                    RelationPredicate::Contains
                };
                owned(
                    module,
                    interface,
                    legacy_owner_edge,
                    interface_start,
                    interface_text,
                );
                let mut inner_ids = BTreeSet::new();
                let mut outer_ids = BTreeSet::new();
                for (outer, full, first, second) in fields {
                    let start = text.find(full).unwrap();
                    let (parent, owner) = binding(
                        EntityKind::Field,
                        outer,
                        start,
                        start,
                        full,
                        "typescript.property_identifier.definition",
                    );
                    assert_eq!(owner, interface);
                    assert!(outer_ids.insert(parent));
                    owned(interface, parent, legacy_owner_edge, start, full);
                    for written in [first, second] {
                        let inner = start + full.find(written).unwrap();
                        let name = written.split(':').next().unwrap();
                        let (member, owner) = binding(
                            EntityKind::Field,
                            name,
                            inner,
                            inner,
                            written,
                            "typescript.interface_field.property_identifier.definition",
                        );
                        assert_eq!(owner, parent);
                        assert!(inner_ids.insert(member));
                        owned(parent, member, RelationPredicate::Contains, inner, written);
                    }
                }
                assert_eq!(outer_ids.len(), 3);
                assert_eq!(inner_ids.len(), 6);
                (interface, outer_ids, inner_ids)
            };
            let native_ids = select(native.document(), false);
            assert_eq!(
                select(project.document(), true),
                native_ids,
                "native/project actual owner identities agree"
            );
            let doc = project.document();
            let function_name = if imported { "supplied" } else { "render" };
            let target_file = fixture.snapshots[usize::from(imported)].file();
            let function = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == function_name
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| source.span().file() == target_file)
                })
                .unwrap();
            assert!(!native_ids.2.contains(&function.id));
            for (role, start) in [
                (
                    OccurrenceRole::Reference,
                    text.find("before = render").unwrap() + "before = ".len(),
                ),
                (
                    OccurrenceRole::CallSite,
                    text.find("return render();").unwrap() + "return ".len(),
                ),
            ] {
                let written = at(start, start + "render".len());
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| site.role == role && site.source == written)
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                assert_eq!(
                    sites[0].target,
                    OccurrenceTarget::Resolved {
                        symbol: function.id
                    }
                );
            }
        }
    }
}

#[test]
fn typescript_interface_array_fields_require_their_direct_materialized_carriers() {
    let text = "interface Owner { box: { child: string }[]; healthy: number }";
    for mode in [
        NestedOwnerMode::Healthy,
        NestedOwnerMode::Missing,
        NestedOwnerMode::Ambiguous,
        NestedOwnerMode::WrongKind,
        NestedOwnerMode::WrongLabel,
    ] {
        let fixture = ProjectFixture::new(
            ["src/owner.ts"],
            [text],
            SemanticProjectLanguage::TypeScript,
        );
        let parser: Arc<dyn ParseProvider> = Arc::new(NestedOwnerParser {
            capabilities: FixtureParser::new().capabilities,
            mode,
        });
        let analyzer = SemanticProjectAnalyzer::new(
            fixture.language,
            parser,
            producer_identity(),
            content_hash(b"nested-owner-provider"),
            fixture.build_context,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &fixture.request(&real_parser_limits(), AnalysisTier::TierB),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let doc = output.document();
        let interface = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Interface && entity.canonical_name == "Owner")
            .unwrap();
        let healthy = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "healthy")
            .unwrap();
        assert_eq!(
            healthy.container,
            Some(rootlight_ir::ContainerRef::Entity(interface.id))
        );
        let child = doc
            .entities
            .iter()
            .filter(|entity| entity.canonical_name == "child")
            .collect::<Vec<_>>();
        if mode == NestedOwnerMode::Healthy {
            assert_eq!(
                child.len(),
                1,
                "the same controlled direct-parent shape must materialize when its owner is proved"
            );
            let outer = doc
                .entities
                .iter()
                .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "box")
                .unwrap();
            assert_eq!(
                child[0].container,
                Some(rootlight_ir::ContainerRef::Entity(outer.id))
            );
            assert!(
                doc.relations
                    .iter()
                    .any(|edge| edge.predicate == RelationPredicate::Contains
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(outer.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(child[0].id))
            );
        } else {
            assert!(
                child.is_empty(),
                "a refused exact owner cannot donate the Interface or Module"
            );
            for domain in [
                FactDomain::Entities,
                FactDomain::Occurrences,
                FactDomain::Relations,
            ] {
                assert!(doc.skipped_regions.iter().any(|gap| gap.domain == domain
                    && gap.detail == "typescript-interface-field-owner-unavailable"));
            }
        }
    }
}

#[test]
fn typescript_variable_fields_keep_native_owners_without_bare_bindings() {
    for path in ["src/variables.ts", "test/variables.tsx"] {
        let text = "const shared = 1;\n{ const obj: { shared: number; only: string } = { shared: 1, only: 'a' }; obj; }\n{ const obj: { shared: string } = { shared: 'b' }; obj; }\nlet rows: { shared: boolean }[];\nshared; only; only();\n";
        let fixture = ProjectFixture::new([path], [text], SemanticProjectLanguage::TypeScript);
        let limits = real_parser_limits();
        let provider = Arc::new(real_parser());
        let request = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
            LanguageId::new("typescript").unwrap(),
            EncodingId::utf8(),
            Vec::new(),
            AnalysisTier::TierD,
            fixture.build_context,
            &limits,
        )
        .unwrap()
        .with_generated_status(false);
        let parsed = rootlight_adapter_sdk::execute_parse(
            provider.as_ref(),
            &request.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let analyzer = TreeSitterAnalyzer::new(
            provider,
            producer_identity(),
            LanguageId::new("typescript").unwrap(),
            "typescript",
            content_hash(b"real-parser-binary"),
        )
        .unwrap();
        let native = execute_analysis(
            &analyzer,
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let project = analyze_with_real_parser(&fixture);
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        type WrittenVariable = (&'static str, &'static str, &'static [&'static str]);
        let variables: &[WrittenVariable] = &[
            (
                "obj",
                "obj: { shared: number; only: string } = { shared: 1, only: 'a' }",
                &["shared: number", "only: string"],
            ),
            (
                "obj",
                "obj: { shared: string } = { shared: 'b' }",
                &["shared: string"],
            ),
            ("rows", "rows: { shared: boolean }[]", &["shared: boolean"]),
        ];
        let select = |doc: &rootlight_ir::NormalizedIrDocument, project_definitions: bool| {
            let binding = |name: &str, full: &str, start, kind, label: &str| {
                let written = at(start, start + name.len());
                let context = at(start, start + full.len());
                let definitions = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(definitions.len(), 1, "{name} project={project_definitions}");
                let definition = definitions[0];
                assert_eq!(definition.syntax_kind, label);
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(name.as_bytes())
                );
                assert_eq!(
                    definition.evidence.source.as_ref(),
                    Some(if project_definitions {
                        &written
                    } else {
                        &context
                    })
                );
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!("written Definition resolves")
                };
                let entity = doc
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(entity.kind, kind);
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.evidence.source.as_ref(), Some(&context));
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                    panic!("actual materialized Entity owner")
                };
                assert_eq!(
                    definition.enclosing,
                    Some(if project_definitions { symbol } else { parent })
                );
                (symbol, parent)
            };
            let owned = |parent, child, predicate, start, full: &str| {
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == predicate
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(child)
                            && edge.evidence.source.as_ref() == Some(&at(start, start + full.len()))
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
            };
            let mut owners = BTreeSet::new();
            let mut members = BTreeSet::new();
            for &(name, full, fields) in variables {
                let start = text.find(full).unwrap();
                let (owner, module) = binding(
                    name,
                    full,
                    start,
                    EntityKind::Variable,
                    "typescript.identifier.definition",
                );
                assert!(
                    owners.insert(owner),
                    "same-spelling Variables retain distinct scopes"
                );
                assert!(
                    doc.entities
                        .iter()
                        .any(|entity| entity.id == module && entity.kind == EntityKind::Module)
                );
                owned(
                    module,
                    owner,
                    if project_definitions {
                        RelationPredicate::Declares
                    } else {
                        RelationPredicate::Contains
                    },
                    start,
                    full,
                );
                let declarations = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Declaration
                            && fact.syntax_kind().as_str() == "typescript.variable.declaration"
                            && fact.span() == span(file, start, start + full.len())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(declarations.len(), 1);
                for &field in fields {
                    let inner = start + full.find(field).unwrap();
                    let name = field.split(':').next().unwrap();
                    let child = parsed
                        .facts()
                        .iter()
                        .filter(|fact| {
                            fact.kind() == SyntaxFactKind::Declaration
                                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                                && fact.span() == span(file, inner, inner + field.len())
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(child.len(), 1);
                    assert_eq!(child[0].parent(), Some(declarations[0].local_id()));
                    let (member, parent) = binding(
                        name,
                        field,
                        inner,
                        EntityKind::Field,
                        "typescript.variable_field.property_identifier.definition",
                    );
                    assert_eq!(parent, owner);
                    assert!(members.insert(member));
                    owned(owner, member, RelationPredicate::Contains, inner, field);
                }
            }
            assert_eq!(owners.len(), 3);
            assert_eq!(members.len(), 4);
            (owners, members)
        };
        let native_ids = select(native.document(), false);
        assert_eq!(
            select(project.document(), true),
            native_ids,
            "native/project scope recipes agree"
        );
        let doc = project.document();
        let shared = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "shared")
            .unwrap();
        let shared_start = text.rfind("shared; only;").unwrap();
        let sites = doc
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source == at(shared_start, shared_start + "shared".len())
            })
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1);
        assert_eq!(
            sites[0].target,
            OccurrenceTarget::Resolved { symbol: shared.id }
        );
        for (role, start) in [
            (
                OccurrenceRole::Reference,
                text.rfind("only; only();").unwrap(),
            ),
            (OccurrenceRole::CallSite, text.rfind("only();").unwrap()),
        ] {
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source == at(start, start + "only".len()))
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            match &sites[0].target {
                OccurrenceTarget::Resolved { symbol } => assert!(!native_ids.1.contains(symbol)),
                OccurrenceTarget::Candidates {
                    symbols,
                    completeness,
                    ..
                } => {
                    assert_eq!(*completeness, CoverageStatus::Complete);
                    assert!(symbols.iter().all(|symbol| !native_ids.1.contains(symbol)));
                }
                OccurrenceTarget::Unresolved { .. } => {}
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VariableOwnerMode {
    Healthy,
    Missing,
    Ambiguous,
    WrongKind,
    WrongLabel,
    DroppedOwner,
}

struct VariableOwnerParser {
    capabilities: ParseCapabilities,
    mode: VariableOwnerMode,
}

impl ParseProvider for VariableOwnerParser {
    fn capabilities(&self) -> &ParseCapabilities {
        &self.capabilities
    }

    fn parse(
        &self,
        request: &ParseRequest<'_>,
        sink: &mut dyn SyntaxFactSink,
        cancellation: &Cancellation,
    ) -> Result<ParseReport, AdapterError> {
        cancellation.check()?;
        let text = std::str::from_utf8(request.source().bytes()).unwrap();
        let file = request.source().source_ref().span().file();
        let locate = |needle: &str| {
            let start = text.find(needle).unwrap();
            (start, start + needle.len())
        };
        let owner = locate("obj: { child: string }");
        let child = locate("child: string");
        let healthy_owner = locate("good: { healthy: number }");
        let healthy = locate("healthy: number");
        let fact = |id, parent, kind, range: (usize, usize), depth, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                span(file, range.0, range.1),
                depth,
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let mut facts = vec![
            fact(
                1,
                None,
                SyntaxFactKind::Root,
                (0, text.len()),
                0,
                "typescript.program.root",
            ),
            fact(
                2,
                Some(1),
                if self.mode == VariableOwnerMode::DroppedOwner {
                    SyntaxFactKind::Scope
                } else {
                    SyntaxFactKind::Declaration
                },
                owner,
                1,
                if self.mode == VariableOwnerMode::DroppedOwner {
                    "typescript.block.scope"
                } else if self.mode == VariableOwnerMode::WrongKind {
                    "typescript.field.declaration"
                } else {
                    "typescript.variable.declaration"
                },
            ),
            fact(
                4,
                Some(2),
                SyntaxFactKind::Declaration,
                child,
                2,
                "typescript.field.declaration",
            ),
            fact(
                5,
                Some(4),
                SyntaxFactKind::Occurrence,
                (child.0, child.0 + 5),
                3,
                "typescript.variable_field.property_identifier.definition",
            ),
            fact(
                6,
                Some(1),
                SyntaxFactKind::Declaration,
                healthy_owner,
                1,
                "typescript.variable.declaration",
            ),
            fact(
                7,
                Some(6),
                SyntaxFactKind::Occurrence,
                (healthy_owner.0, healthy_owner.0 + 4),
                2,
                "typescript.identifier.definition",
            ),
            fact(
                8,
                Some(6),
                SyntaxFactKind::Declaration,
                healthy,
                2,
                "typescript.field.declaration",
            ),
            fact(
                9,
                Some(8),
                SyntaxFactKind::Occurrence,
                (healthy.0, healthy.0 + 7),
                3,
                "typescript.variable_field.property_identifier.definition",
            ),
        ];
        if !matches!(
            self.mode,
            VariableOwnerMode::Missing | VariableOwnerMode::DroppedOwner
        ) {
            facts.push(fact(
                3,
                Some(2),
                SyntaxFactKind::Occurrence,
                (owner.0, owner.0 + 3),
                2,
                if self.mode == VariableOwnerMode::WrongLabel {
                    "typescript.property_identifier.definition"
                } else {
                    "typescript.identifier.definition"
                },
            ));
        }
        if self.mode == VariableOwnerMode::Ambiguous {
            facts.push(fact(
                10,
                Some(2),
                SyntaxFactKind::Occurrence,
                (owner.0, owner.0 + 3),
                2,
                "typescript.property_identifier.definition",
            ));
        }
        facts.sort_by_key(|fact| (fact.span(), fact.local_id()));
        sink.push(rootlight_adapter_sdk::SyntaxFactBatch::new(
            sink.next_sequence(),
            facts.clone(),
            Vec::new(),
        ))?;
        let usage = sink.staged_usage();
        WorkReport::new(
            CoverageReport::new(
                AnalysisTier::TierD,
                CoverageStatus::Complete,
                text.len(),
                text.len(),
                0,
                Vec::new(),
            )?,
            ResourceUsage::new(
                text.len(),
                facts.len(),
                facts.len(),
                facts.iter().map(SyntaxFact::depth).max().unwrap_or(0),
                None,
                usage,
            ),
            StreamEnd::new(sink.next_sequence(), usage),
        )
        .map_err(AdapterError::from)
    }
}

#[test]
fn typescript_variable_fields_require_their_direct_retained_declarators() {
    let text = "let obj: { child: string }; let good: { healthy: number };";
    for mode in [
        VariableOwnerMode::Healthy,
        VariableOwnerMode::Missing,
        VariableOwnerMode::Ambiguous,
        VariableOwnerMode::WrongKind,
        VariableOwnerMode::WrongLabel,
        VariableOwnerMode::DroppedOwner,
    ] {
        let fixture = ProjectFixture::new(
            ["src/variables.ts"],
            [text],
            SemanticProjectLanguage::TypeScript,
        );
        let parser: Arc<dyn ParseProvider> = Arc::new(VariableOwnerParser {
            capabilities: FixtureParser::new().capabilities,
            mode,
        });
        let analyzer = SemanticProjectAnalyzer::new(
            fixture.language,
            parser,
            producer_identity(),
            content_hash(b"variable-owner-provider"),
            fixture.build_context,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &fixture.request(&real_parser_limits(), AnalysisTier::TierB),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let doc = output.document();
        let healthy_owner = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "good")
            .unwrap();
        let healthy = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "healthy")
            .unwrap();
        assert_eq!(
            healthy.container,
            Some(rootlight_ir::ContainerRef::Entity(healthy_owner.id))
        );
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let healthy_start = text.find("healthy: number").unwrap();
        let healthy_name = at(healthy_start, healthy_start + "healthy".len());
        let healthy_full = at(healthy_start, healthy_start + "healthy: number".len());
        let definitions = doc
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition && site.source == healthy_name)
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        assert_eq!(
            definitions[0].target,
            OccurrenceTarget::Resolved { symbol: healthy.id }
        );
        assert_eq!(definitions[0].enclosing, Some(healthy.id));
        assert_eq!(definitions[0].evidence.source.as_ref(), Some(&healthy_name));
        assert_eq!(healthy.evidence.source.as_ref(), Some(&healthy_full));
        assert!(
            doc.relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Contains
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(healthy_owner.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(healthy.id)
                    && edge.evidence.source.as_ref() == Some(&healthy_full))
        );
        let child = doc
            .entities
            .iter()
            .filter(|entity| entity.canonical_name == "child")
            .collect::<Vec<_>>();
        if mode == VariableOwnerMode::Healthy {
            assert_eq!(child.len(), 1);
            let owner = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Variable && entity.canonical_name == "obj"
                })
                .unwrap();
            assert_eq!(
                child[0].container,
                Some(rootlight_ir::ContainerRef::Entity(owner.id))
            );
            assert!(
                doc.relations
                    .iter()
                    .any(|edge| edge.predicate == RelationPredicate::Contains
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(child[0].id))
            );
        } else {
            assert!(
                child.is_empty(),
                "refused or missing native declarators cannot donate the Module"
            );
            for domain in [
                FactDomain::Entities,
                FactDomain::Occurrences,
                FactDomain::Relations,
            ] {
                assert!(doc.skipped_regions.iter().any(|gap| gap.domain == domain
                    && gap.detail == "typescript-variable-field-owner-unavailable"));
            }
        }
    }
}

#[test]
fn typescript_function_return_fields_keep_native_owners_without_bare_bindings() {
    for path in ["src/variables.ts", "test/variables.tsx"] {
        let text = "const shared = 1;\nfunction first(): { shared: number; only: string } { return { shared: 1, only: 'a' }; }\nfunction second(): { shared: string } { return { shared: 'b' }; }\nfunction third(): { shared: boolean } { return { shared: true }; }\nconst kept: { legacy: boolean } = { legacy: true };\nshared; only; only();\n";
        let fixture = ProjectFixture::new([path], [text], SemanticProjectLanguage::TypeScript);
        let limits = real_parser_limits();
        let provider = Arc::new(real_parser());
        let request = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
            LanguageId::new("typescript").unwrap(),
            EncodingId::utf8(),
            Vec::new(),
            AnalysisTier::TierD,
            fixture.build_context,
            &limits,
        )
        .unwrap()
        .with_generated_status(false);
        let parsed = rootlight_adapter_sdk::execute_parse(
            provider.as_ref(),
            &request.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let analyzer = TreeSitterAnalyzer::new(
            provider,
            producer_identity(),
            LanguageId::new("typescript").unwrap(),
            "typescript",
            content_hash(b"real-parser-binary"),
        )
        .unwrap();
        let native = execute_analysis(
            &analyzer,
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let project = analyze_with_real_parser(&fixture);
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        type WrittenFunction = (&'static str, &'static str, &'static [&'static str]);
        let functions: &[WrittenFunction] = &[
            (
                "first",
                "function first(): { shared: number; only: string } { return { shared: 1, only: 'a' }; }",
                &["shared: number", "only: string"],
            ),
            (
                "second",
                "function second(): { shared: string } { return { shared: 'b' }; }",
                &["shared: string"],
            ),
            (
                "third",
                "function third(): { shared: boolean } { return { shared: true }; }",
                &["shared: boolean"],
            ),
        ];
        let select = |doc: &rootlight_ir::NormalizedIrDocument, project_definitions: bool| {
            let binding = |name: &str, full: &str, start, name_start, kind, label: &str| {
                let written = at(name_start, name_start + name.len());
                let context = at(start, start + full.len());
                let definitions = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(definitions.len(), 1, "{name} project={project_definitions}");
                let definition = definitions[0];
                assert_eq!(definition.syntax_kind, label);
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(name.as_bytes())
                );
                assert_eq!(
                    definition.evidence.source.as_ref(),
                    Some(if project_definitions {
                        &written
                    } else {
                        &context
                    })
                );
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!("written Definition resolves")
                };
                let entity = doc
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(entity.kind, kind);
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.evidence.source.as_ref(), Some(&context));
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                    panic!("actual materialized Entity owner")
                };
                assert_eq!(
                    definition.enclosing,
                    Some(if project_definitions { symbol } else { parent })
                );
                (symbol, parent)
            };
            let owned = |parent, child, predicate, start, full: &str| {
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == predicate
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(child)
                            && edge.evidence.source.as_ref() == Some(&at(start, start + full.len()))
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
            };
            let mut owners = BTreeSet::new();
            let mut members = BTreeSet::new();
            for &(name, full, fields) in functions {
                let start = text.find(full).unwrap();
                let (owner, module) = binding(
                    name,
                    full,
                    start,
                    start + "function ".len(),
                    EntityKind::Function,
                    "typescript.identifier.definition",
                );
                assert!(
                    owners.insert(owner),
                    "each named Function retains its actual identity"
                );
                assert!(
                    doc.entities
                        .iter()
                        .any(|entity| entity.id == module && entity.kind == EntityKind::Module)
                );
                owned(
                    module,
                    owner,
                    if project_definitions {
                        RelationPredicate::Declares
                    } else {
                        RelationPredicate::Contains
                    },
                    start,
                    full,
                );
                let declarations = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Declaration
                            && fact.syntax_kind().as_str() == "typescript.function.declaration"
                            && fact.span() == span(file, start, start + full.len())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(declarations.len(), 1);
                for &field in fields {
                    let inner = start + full.find(field).unwrap();
                    let name = field.split(':').next().unwrap();
                    let child = parsed
                        .facts()
                        .iter()
                        .filter(|fact| {
                            fact.kind() == SyntaxFactKind::Declaration
                                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                                && fact.span() == span(file, inner, inner + field.len())
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(child.len(), 1);
                    assert_eq!(child[0].parent(), Some(declarations[0].local_id()));
                    let (member, parent) = binding(
                        name,
                        field,
                        inner,
                        inner,
                        EntityKind::Field,
                        "typescript.function_return_field.property_identifier.definition",
                    );
                    assert_eq!(parent, owner);
                    assert!(members.insert(member));
                    owned(owner, member, RelationPredicate::Contains, inner, field);
                }
            }
            assert_eq!(owners.len(), 3);
            assert_eq!(members.len(), 4);
            let legacy_full = "kept: { legacy: boolean } = { legacy: true }";
            let legacy_start = text.find(legacy_full).unwrap();
            let (legacy_owner, module) = binding(
                "kept",
                legacy_full,
                legacy_start,
                legacy_start,
                EntityKind::Variable,
                "typescript.identifier.definition",
            );
            let legacy_field = "legacy: boolean";
            let field_start = legacy_start + legacy_full.find(legacy_field).unwrap();
            let (legacy, parent) = binding(
                "legacy",
                legacy_field,
                field_start,
                field_start,
                EntityKind::Field,
                "typescript.variable_field.property_identifier.definition",
            );
            assert_eq!(parent, legacy_owner);
            owned(
                module,
                legacy_owner,
                if project_definitions {
                    RelationPredicate::Declares
                } else {
                    RelationPredicate::Contains
                },
                legacy_start,
                legacy_full,
            );
            owned(
                legacy_owner,
                legacy,
                RelationPredicate::Contains,
                field_start,
                legacy_field,
            );
            assert!(!members.contains(&legacy));
            (owners, members, legacy_owner, legacy)
        };
        let native_ids = select(native.document(), false);
        assert_eq!(
            select(project.document(), true),
            native_ids,
            "native/project scope recipes agree"
        );
        let doc = project.document();
        let shared = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "shared")
            .unwrap();
        let shared_start = text.rfind("shared; only;").unwrap();
        let sites = doc
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source == at(shared_start, shared_start + "shared".len())
            })
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1);
        assert_eq!(
            sites[0].target,
            OccurrenceTarget::Resolved { symbol: shared.id }
        );
        for (role, start) in [
            (
                OccurrenceRole::Reference,
                text.rfind("only; only();").unwrap(),
            ),
            (OccurrenceRole::CallSite, text.rfind("only();").unwrap()),
        ] {
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source == at(start, start + "only".len()))
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            match &sites[0].target {
                OccurrenceTarget::Resolved { symbol } => assert!(!native_ids.1.contains(symbol)),
                OccurrenceTarget::Candidates {
                    symbols,
                    completeness,
                    ..
                } => {
                    assert_eq!(*completeness, CoverageStatus::Complete);
                    assert!(symbols.iter().all(|symbol| !native_ids.1.contains(symbol)));
                }
                OccurrenceTarget::Unresolved { .. } => {}
            }
        }
    }
    for refused in [
        "function wrong(): ({ hidden: string }) | null { return null; }",
        "function wrong(): { hidden: string }[] { return []; }",
        "function wrong(): ({ hidden: string }) { return { hidden: 'x' }; }",
        "function wrong(): { box: { hidden: string } } { return { box: { hidden: 'x' } }; }",
        "function wrong() { return { hidden: 'x' }; }",
        "const wrong = (): { hidden: string } => ({ hidden: 'x' });",
        "const wrong = function(): { hidden: string } { return { hidden: 'x' }; };",
        "class Wrong { method(): { hidden: string } { return { hidden: 'x' }; } }",
    ] {
        let healthy = "function healthy(): { retained: boolean } { return { retained: true }; }";
        let text = format!("{healthy}\n{refused}\n");
        let fixture = ProjectFixture::new(
            ["src/refused-returns.ts"],
            [text.as_str()],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let doc = output.document();
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let owner = doc
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Function
                    && entity.canonical_name == "healthy"
                    && entity.evidence.source.as_ref() == Some(&at(0, healthy.len()))
            })
            .unwrap();
        let written = "retained: boolean";
        let start = healthy.find(written).unwrap();
        let definitions = doc
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source == at(start, start + "retained".len())
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
            panic!("healthy Field resolves before exclusions")
        };
        assert_eq!(definitions[0].enclosing, Some(symbol));
        assert_eq!(
            definitions[0].evidence.source.as_ref(),
            Some(&at(start, start + "retained".len()))
        );
        let field = doc
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(field.kind, EntityKind::Field);
        assert_eq!(
            field.container,
            Some(rootlight_ir::ContainerRef::Entity(owner.id))
        );
        assert_eq!(
            field.evidence.source.as_ref(),
            Some(&at(start, start + written.len()))
        );
        assert!(
            doc.relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Contains
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&at(start, start + written.len())))
        );
        assert!(!doc.entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "hidden"), "{refused}: unsupported return geometry cannot borrow a nearby Function");
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FunctionReturnOwnerMode {
    Healthy,
    Missing,
    Ambiguous,
    WrongKind,
    WrongLabel,
    DroppedOwner,
    WrongParent,
}

struct FunctionReturnOwnerParser {
    capabilities: ParseCapabilities,
    mode: FunctionReturnOwnerMode,
}

impl ParseProvider for FunctionReturnOwnerParser {
    fn capabilities(&self) -> &ParseCapabilities {
        &self.capabilities
    }

    fn parse(
        &self,
        request: &ParseRequest<'_>,
        sink: &mut dyn SyntaxFactSink,
        cancellation: &Cancellation,
    ) -> Result<ParseReport, AdapterError> {
        cancellation.check()?;
        let text = std::str::from_utf8(request.source().bytes()).unwrap();
        let file = request.source().source_ref().span().file();
        let locate = |needle: &str| {
            let start = text.find(needle).unwrap();
            (start, start + needle.len())
        };
        let owner = locate("function broken(): { child: string } { return { child: 'x' }; }");
        let owner_name = locate("broken");
        let child = locate("child: string");
        let healthy_owner =
            locate("function good(): { healthy: number } { return { healthy: 1 }; }");
        let healthy_name = locate("good");
        let healthy = locate("healthy: number");
        let fact = |id, parent, kind, range: (usize, usize), depth, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                span(file, range.0, range.1),
                depth,
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let child_parent = if self.mode == FunctionReturnOwnerMode::DroppedOwner {
            2
        } else if self.mode == FunctionReturnOwnerMode::WrongParent {
            14
        } else {
            3
        };
        let child_depth = if self.mode == FunctionReturnOwnerMode::DroppedOwner {
            2
        } else if self.mode == FunctionReturnOwnerMode::WrongParent {
            4
        } else {
            3
        };
        let mut facts = vec![
            fact(
                1,
                None,
                SyntaxFactKind::Root,
                (0, text.len()),
                0,
                "typescript.program.root",
            ),
            fact(
                2,
                Some(1),
                SyntaxFactKind::Scope,
                owner,
                1,
                "typescript.function.scope",
            ),
            fact(
                5,
                Some(child_parent),
                SyntaxFactKind::Declaration,
                child,
                child_depth,
                "typescript.field.declaration",
            ),
            fact(
                6,
                Some(5),
                SyntaxFactKind::Occurrence,
                (child.0, child.0 + 5),
                child_depth + 1,
                "typescript.function_return_field.property_identifier.definition",
            ),
            fact(
                7,
                Some(1),
                SyntaxFactKind::Scope,
                healthy_owner,
                1,
                "typescript.function.scope",
            ),
            fact(
                8,
                Some(7),
                SyntaxFactKind::Declaration,
                healthy_owner,
                2,
                "typescript.function.declaration",
            ),
            fact(
                9,
                Some(8),
                SyntaxFactKind::Occurrence,
                healthy_name,
                3,
                "typescript.identifier.definition",
            ),
            fact(
                10,
                Some(8),
                SyntaxFactKind::Declaration,
                healthy,
                3,
                "typescript.field.declaration",
            ),
            fact(
                11,
                Some(10),
                SyntaxFactKind::Occurrence,
                (healthy.0, healthy.0 + 7),
                4,
                "typescript.function_return_field.property_identifier.definition",
            ),
        ];
        if self.mode != FunctionReturnOwnerMode::DroppedOwner {
            facts.push(fact(
                3,
                Some(2),
                SyntaxFactKind::Declaration,
                owner,
                2,
                if self.mode == FunctionReturnOwnerMode::WrongKind {
                    "typescript.variable.declaration"
                } else {
                    "typescript.function.declaration"
                },
            ));
        }
        if !matches!(
            self.mode,
            FunctionReturnOwnerMode::Missing | FunctionReturnOwnerMode::DroppedOwner
        ) {
            facts.push(fact(
                4,
                Some(3),
                SyntaxFactKind::Occurrence,
                owner_name,
                3,
                if self.mode == FunctionReturnOwnerMode::WrongLabel {
                    "typescript.type_identifier.definition"
                } else {
                    "typescript.identifier.definition"
                },
            ));
        }
        if self.mode == FunctionReturnOwnerMode::Ambiguous {
            facts.push(fact(
                12,
                Some(3),
                SyntaxFactKind::Occurrence,
                owner_name,
                3,
                "typescript.type_identifier.definition",
            ));
        }
        if self.mode == FunctionReturnOwnerMode::WrongParent {
            facts.push(fact(
                14,
                Some(3),
                SyntaxFactKind::Scope,
                locate("{ child: string }"),
                3,
                "typescript.block.scope",
            ));
        }
        facts.sort_by_key(|fact| (fact.span(), fact.local_id()));
        sink.push(rootlight_adapter_sdk::SyntaxFactBatch::new(
            sink.next_sequence(),
            facts.clone(),
            Vec::new(),
        ))?;
        let usage = sink.staged_usage();
        WorkReport::new(
            CoverageReport::new(
                AnalysisTier::TierD,
                CoverageStatus::Complete,
                text.len(),
                text.len(),
                0,
                Vec::new(),
            )?,
            ResourceUsage::new(
                text.len(),
                facts.len(),
                facts.len(),
                facts.iter().map(SyntaxFact::depth).max().unwrap_or(0),
                None,
                usage,
            ),
            StreamEnd::new(sink.next_sequence(), usage),
        )
        .map_err(AdapterError::from)
    }
}

#[test]
fn typescript_function_return_fields_require_their_direct_retained_functions() {
    let text = "function broken(): { child: string } { return { child: 'x' }; }\nfunction good(): { healthy: number } { return { healthy: 1 }; }\n";
    for mode in [
        FunctionReturnOwnerMode::Healthy,
        FunctionReturnOwnerMode::Missing,
        FunctionReturnOwnerMode::Ambiguous,
        FunctionReturnOwnerMode::WrongKind,
        FunctionReturnOwnerMode::WrongLabel,
        FunctionReturnOwnerMode::DroppedOwner,
        FunctionReturnOwnerMode::WrongParent,
    ] {
        let fixture = ProjectFixture::new(
            ["src/functions.ts"],
            [text],
            SemanticProjectLanguage::TypeScript,
        );
        let parser: Arc<dyn ParseProvider> = Arc::new(FunctionReturnOwnerParser {
            capabilities: FixtureParser::new().capabilities,
            mode,
        });
        let analyzer = SemanticProjectAnalyzer::new(
            fixture.language,
            parser,
            producer_identity(),
            content_hash(b"function-return-owner-provider"),
            fixture.build_context,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &fixture.request(&real_parser_limits(), AnalysisTier::TierB),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let doc = output.document();
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let good_text = "function good(): { healthy: number } { return { healthy: 1 }; }";
        let good_start = text.find(good_text).unwrap();
        let owner = doc
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Function
                    && entity.canonical_name == "good"
                    && entity.evidence.source.as_ref()
                        == Some(&at(good_start, good_start + good_text.len()))
            })
            .unwrap();
        let healthy_start = text.find("healthy: number").unwrap();
        let written = at(healthy_start, healthy_start + "healthy".len());
        let full = at(healthy_start, healthy_start + "healthy: number".len());
        let definitions = doc
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
            panic!("healthy Field resolves")
        };
        assert_eq!(definitions[0].enclosing, Some(symbol));
        assert_eq!(definitions[0].evidence.source.as_ref(), Some(&written));
        let healthy = doc
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(healthy.kind, EntityKind::Field);
        assert_eq!(
            healthy.container,
            Some(rootlight_ir::ContainerRef::Entity(owner.id))
        );
        assert_eq!(healthy.evidence.source.as_ref(), Some(&full));
        assert!(
            doc.relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Contains
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&full))
        );
        let child = doc
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "child")
            .collect::<Vec<_>>();
        if mode == FunctionReturnOwnerMode::Healthy {
            assert_eq!(child.len(), 1);
            let owner = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function && entity.canonical_name == "broken"
                })
                .unwrap();
            assert_eq!(
                child[0].container,
                Some(rootlight_ir::ContainerRef::Entity(owner.id))
            );
            let start = text.find("child: string").unwrap();
            assert!(
                doc.relations
                    .iter()
                    .any(|edge| edge.predicate == RelationPredicate::Contains
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(child[0].id)
                        && edge.evidence.source.as_ref()
                            == Some(&at(start, start + "child: string".len())))
            );
        } else {
            assert!(
                child.is_empty(),
                "a refused Function certificate cannot adopt a Module or nearest Function"
            );
            for domain in [
                FactDomain::Entities,
                FactDomain::Occurrences,
                FactDomain::Relations,
            ] {
                assert!(doc.skipped_regions.iter().any(|gap| gap.domain == domain
                    && gap.detail == "typescript-function-return-field-owner-unavailable"));
            }
        }
    }
}

#[test]
fn typescript_function_signature_return_fields_keep_native_owners_without_bare_bindings() {
    for path in ["src/variables.ts", "test/variables.tsx"] {
        let text = "const shared = 1;\ndeclare function first(): { shared: number; only: string }\ndeclare function second(): { shared: string }\nfunction third(): { shared: boolean } { return { shared: true }; }\nconst kept: { legacy: boolean } = { legacy: true };\nshared; only; only(); first();\n";
        let fixture = ProjectFixture::new([path], [text], SemanticProjectLanguage::TypeScript);
        let limits = real_parser_limits();
        let provider = Arc::new(real_parser());
        let request = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
            LanguageId::new("typescript").unwrap(),
            EncodingId::utf8(),
            Vec::new(),
            AnalysisTier::TierD,
            fixture.build_context,
            &limits,
        )
        .unwrap()
        .with_generated_status(false);
        let parsed = rootlight_adapter_sdk::execute_parse(
            provider.as_ref(),
            &request.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let analyzer = TreeSitterAnalyzer::new(
            provider,
            producer_identity(),
            LanguageId::new("typescript").unwrap(),
            "typescript",
            content_hash(b"real-parser-binary"),
        )
        .unwrap();
        let native = execute_analysis(
            &analyzer,
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let project = analyze_with_real_parser(&fixture);
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        type WrittenFunction = (
            &'static str,
            &'static str,
            &'static [&'static str],
            &'static str,
        );
        let functions: &[WrittenFunction] = &[
            (
                "first",
                "function first(): { shared: number; only: string }",
                &["shared: number", "only: string"],
                "typescript.function_signature.declaration",
            ),
            (
                "second",
                "function second(): { shared: string }",
                &["shared: string"],
                "typescript.function_signature.declaration",
            ),
            (
                "third",
                "function third(): { shared: boolean } { return { shared: true }; }",
                &["shared: boolean"],
                "typescript.function.declaration",
            ),
        ];
        let select = |doc: &rootlight_ir::NormalizedIrDocument, project_definitions: bool| {
            let binding = |name: &str, full: &str, start, name_start, kind, label: &str| {
                let written = at(name_start, name_start + name.len());
                let context = at(start, start + full.len());
                let definitions = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(definitions.len(), 1, "{name} project={project_definitions}");
                let definition = definitions[0];
                assert_eq!(definition.syntax_kind, label);
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(name.as_bytes())
                );
                assert_eq!(
                    definition.evidence.source.as_ref(),
                    Some(if project_definitions {
                        &written
                    } else {
                        &context
                    })
                );
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!("written Definition resolves")
                };
                let entity = doc
                    .entities
                    .iter()
                    .find(|entity| entity.id == symbol)
                    .unwrap();
                assert_eq!(entity.kind, kind);
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.evidence.source.as_ref(), Some(&context));
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                    panic!("actual materialized Entity owner")
                };
                assert_eq!(
                    definition.enclosing,
                    Some(if project_definitions { symbol } else { parent })
                );
                (symbol, parent)
            };
            let owned = |parent, child, predicate, start, full: &str| {
                let edges = doc
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == predicate
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(child)
                            && edge.evidence.source.as_ref() == Some(&at(start, start + full.len()))
                    })
                    .collect::<Vec<_>>();
                assert_eq!(edges.len(), 1);
            };
            let mut owners = BTreeSet::new();
            let mut members = BTreeSet::new();
            for &(name, full, fields, declaration_label) in functions {
                let start = text.find(full).unwrap();
                let (owner, module) = binding(
                    name,
                    full,
                    start,
                    start + "function ".len(),
                    EntityKind::Function,
                    "typescript.identifier.definition",
                );
                assert!(
                    owners.insert(owner),
                    "each named Function retains its actual identity"
                );
                assert!(
                    doc.entities
                        .iter()
                        .any(|entity| entity.id == module && entity.kind == EntityKind::Module)
                );
                owned(
                    module,
                    owner,
                    if project_definitions {
                        RelationPredicate::Declares
                    } else {
                        RelationPredicate::Contains
                    },
                    start,
                    full,
                );
                let declarations = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Declaration
                            && fact.syntax_kind().as_str() == declaration_label
                            && fact.span() == span(file, start, start + full.len())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(declarations.len(), 1);
                for &field in fields {
                    let inner = start + full.find(field).unwrap();
                    let name = field.split(':').next().unwrap();
                    let child = parsed
                        .facts()
                        .iter()
                        .filter(|fact| {
                            fact.kind() == SyntaxFactKind::Declaration
                                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                                && fact.span() == span(file, inner, inner + field.len())
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(child.len(), 1);
                    assert_eq!(child[0].parent(), Some(declarations[0].local_id()));
                    let (member, parent) = binding(
                        name,
                        field,
                        inner,
                        inner,
                        EntityKind::Field,
                        "typescript.function_return_field.property_identifier.definition",
                    );
                    assert_eq!(parent, owner);
                    assert!(members.insert(member));
                    owned(owner, member, RelationPredicate::Contains, inner, field);
                }
            }
            assert_eq!(owners.len(), 3);
            assert_eq!(members.len(), 4);
            let legacy_full = "kept: { legacy: boolean } = { legacy: true }";
            let legacy_start = text.find(legacy_full).unwrap();
            let (legacy_owner, module) = binding(
                "kept",
                legacy_full,
                legacy_start,
                legacy_start,
                EntityKind::Variable,
                "typescript.identifier.definition",
            );
            let legacy_field = "legacy: boolean";
            let field_start = legacy_start + legacy_full.find(legacy_field).unwrap();
            let (legacy, parent) = binding(
                "legacy",
                legacy_field,
                field_start,
                field_start,
                EntityKind::Field,
                "typescript.variable_field.property_identifier.definition",
            );
            assert_eq!(parent, legacy_owner);
            owned(
                module,
                legacy_owner,
                if project_definitions {
                    RelationPredicate::Declares
                } else {
                    RelationPredicate::Contains
                },
                legacy_start,
                legacy_full,
            );
            owned(
                legacy_owner,
                legacy,
                RelationPredicate::Contains,
                field_start,
                legacy_field,
            );
            assert!(!members.contains(&legacy));
            (owners, members, legacy_owner, legacy)
        };
        let native_ids = select(native.document(), false);
        assert_eq!(
            select(project.document(), true),
            native_ids,
            "native/project scope recipes agree"
        );
        let doc = project.document();
        let shared = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "shared")
            .unwrap();
        let shared_start = text.rfind("shared; only;").unwrap();
        let sites = doc
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source == at(shared_start, shared_start + "shared".len())
            })
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1);
        assert_eq!(
            sites[0].target,
            OccurrenceTarget::Resolved { symbol: shared.id }
        );
        for (role, start) in [
            (
                OccurrenceRole::Reference,
                text.rfind("only; only();").unwrap(),
            ),
            (OccurrenceRole::CallSite, text.rfind("only();").unwrap()),
        ] {
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source == at(start, start + "only".len()))
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            match &sites[0].target {
                OccurrenceTarget::Resolved { symbol } => assert!(!native_ids.1.contains(symbol)),
                OccurrenceTarget::Candidates {
                    symbols,
                    completeness,
                    ..
                } => {
                    assert_eq!(*completeness, CoverageStatus::Complete);
                    assert!(symbols.iter().all(|symbol| !native_ids.1.contains(symbol)));
                }
                OccurrenceTarget::Unresolved { .. } => {}
            }
        }
        let first = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "first")
            .unwrap();
        assert!(native_ids.0.contains(&first.id));
        let call_start = text.rfind("first();").unwrap();
        let calls = doc
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source == at(call_start, call_start + "first".len())
            })
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].target,
            OccurrenceTarget::Resolved { symbol: first.id }
        );
    }
    for refused in [
        "declare function wrong(): ({ hidden: string }) | null",
        "declare function wrong(): { hidden: string }[]",
        "declare function wrong(): ({ hidden: string })",
        "declare function wrong(): { box: { hidden: string } }",
        "declare const wrong: () => { hidden: string };",
        "type Wrong = () => ({ hidden: string });",
        "interface Wrong { method(): { hidden: string } }",
        "class Wrong { method(): { hidden: string } { return { hidden: 'x' }; } }",
    ] {
        let healthy = "declare function healthy(): { retained: boolean }";
        let healthy_full = "function healthy(): { retained: boolean }";
        let healthy_start = healthy.find(healthy_full).unwrap();
        let text = format!("{healthy}\n{refused}\n");
        let fixture = ProjectFixture::new(
            ["src/refused-returns.ts"],
            [text.as_str()],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let doc = output.document();
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let owner = doc
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Function
                    && entity.canonical_name == "healthy"
                    && entity.evidence.source.as_ref()
                        == Some(&at(healthy_start, healthy_start + healthy_full.len()))
            })
            .unwrap();
        let written = "retained: boolean";
        let start = healthy.find(written).unwrap();
        let definitions = doc
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source == at(start, start + "retained".len())
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
            panic!("healthy Field resolves before exclusions")
        };
        assert_eq!(definitions[0].enclosing, Some(symbol));
        assert_eq!(
            definitions[0].evidence.source.as_ref(),
            Some(&at(start, start + "retained".len()))
        );
        let field = doc
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(field.kind, EntityKind::Field);
        assert_eq!(
            field.container,
            Some(rootlight_ir::ContainerRef::Entity(owner.id))
        );
        assert_eq!(
            field.evidence.source.as_ref(),
            Some(&at(start, start + written.len()))
        );
        assert!(
            doc.relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Contains
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&at(start, start + written.len())))
        );
        assert!(!doc.entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "hidden"), "{refused}: unsupported return geometry cannot borrow a nearby Function");
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FunctionSignatureReturnOwnerMode {
    Healthy,
    Missing,
    Ambiguous,
    WrongKind,
    WrongLabel,
    DroppedOwner,
    WrongParent,
    WrongDeclaration,
}

struct FunctionSignatureReturnOwnerParser {
    capabilities: ParseCapabilities,
    mode: FunctionSignatureReturnOwnerMode,
}

impl ParseProvider for FunctionSignatureReturnOwnerParser {
    fn capabilities(&self) -> &ParseCapabilities {
        &self.capabilities
    }

    fn parse(
        &self,
        request: &ParseRequest<'_>,
        sink: &mut dyn SyntaxFactSink,
        cancellation: &Cancellation,
    ) -> Result<ParseReport, AdapterError> {
        cancellation.check()?;
        let text = std::str::from_utf8(request.source().bytes()).unwrap();
        let file = request.source().source_ref().span().file();
        let locate = |needle: &str| {
            let start = text.find(needle).unwrap();
            (start, start + needle.len())
        };
        let owner = locate("function broken(): { child: string }");
        let owner_name = locate("broken");
        let child = locate("child: string");
        let healthy_owner =
            locate("function good(): { healthy: number } { return { healthy: 1 }; }");
        let healthy_name = locate("good");
        let healthy = locate("healthy: number");
        let fact = |id, parent, kind, range: (usize, usize), depth, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                span(file, range.0, range.1),
                depth,
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let child_parent = if self.mode == FunctionSignatureReturnOwnerMode::DroppedOwner {
            2
        } else if self.mode == FunctionSignatureReturnOwnerMode::WrongParent {
            14
        } else {
            3
        };
        let child_depth = if self.mode == FunctionSignatureReturnOwnerMode::DroppedOwner {
            2
        } else if self.mode == FunctionSignatureReturnOwnerMode::WrongParent {
            4
        } else {
            3
        };
        let mut facts = vec![
            fact(
                1,
                None,
                SyntaxFactKind::Root,
                (0, text.len()),
                0,
                "typescript.program.root",
            ),
            fact(
                2,
                Some(1),
                SyntaxFactKind::Scope,
                owner,
                1,
                "typescript.function_signature.scope",
            ),
            fact(
                5,
                Some(child_parent),
                SyntaxFactKind::Declaration,
                child,
                child_depth,
                "typescript.field.declaration",
            ),
            fact(
                6,
                Some(5),
                SyntaxFactKind::Occurrence,
                (child.0, child.0 + 5),
                child_depth + 1,
                "typescript.function_return_field.property_identifier.definition",
            ),
            fact(
                7,
                Some(1),
                SyntaxFactKind::Scope,
                healthy_owner,
                1,
                "typescript.function.scope",
            ),
            fact(
                8,
                Some(7),
                SyntaxFactKind::Declaration,
                healthy_owner,
                2,
                "typescript.function.declaration",
            ),
            fact(
                9,
                Some(8),
                SyntaxFactKind::Occurrence,
                healthy_name,
                3,
                "typescript.identifier.definition",
            ),
            fact(
                10,
                Some(8),
                SyntaxFactKind::Declaration,
                healthy,
                3,
                "typescript.field.declaration",
            ),
            fact(
                11,
                Some(10),
                SyntaxFactKind::Occurrence,
                (healthy.0, healthy.0 + 7),
                4,
                "typescript.function_return_field.property_identifier.definition",
            ),
        ];
        if self.mode != FunctionSignatureReturnOwnerMode::DroppedOwner {
            facts.push(fact(
                3,
                Some(2),
                SyntaxFactKind::Declaration,
                owner,
                2,
                if self.mode == FunctionSignatureReturnOwnerMode::WrongKind {
                    "typescript.variable.declaration"
                } else if self.mode == FunctionSignatureReturnOwnerMode::WrongDeclaration {
                    "typescript.function_expression.declaration"
                } else {
                    "typescript.function_signature.declaration"
                },
            ));
        }
        if !matches!(
            self.mode,
            FunctionSignatureReturnOwnerMode::Missing
                | FunctionSignatureReturnOwnerMode::DroppedOwner
        ) {
            facts.push(fact(
                4,
                Some(3),
                SyntaxFactKind::Occurrence,
                owner_name,
                3,
                if self.mode == FunctionSignatureReturnOwnerMode::WrongLabel {
                    "typescript.type_identifier.definition"
                } else {
                    "typescript.identifier.definition"
                },
            ));
        }
        if self.mode == FunctionSignatureReturnOwnerMode::Ambiguous {
            facts.push(fact(
                12,
                Some(3),
                SyntaxFactKind::Occurrence,
                owner_name,
                3,
                "typescript.type_identifier.definition",
            ));
        }
        if self.mode == FunctionSignatureReturnOwnerMode::WrongParent {
            facts.push(fact(
                14,
                Some(3),
                SyntaxFactKind::Scope,
                locate("{ child: string }"),
                3,
                "typescript.block.scope",
            ));
        }
        facts.sort_by_key(|fact| (fact.span(), fact.local_id()));
        sink.push(rootlight_adapter_sdk::SyntaxFactBatch::new(
            sink.next_sequence(),
            facts.clone(),
            Vec::new(),
        ))?;
        let usage = sink.staged_usage();
        WorkReport::new(
            CoverageReport::new(
                AnalysisTier::TierD,
                CoverageStatus::Complete,
                text.len(),
                text.len(),
                0,
                Vec::new(),
            )?,
            ResourceUsage::new(
                text.len(),
                facts.len(),
                facts.len(),
                facts.iter().map(SyntaxFact::depth).max().unwrap_or(0),
                None,
                usage,
            ),
            StreamEnd::new(sink.next_sequence(), usage),
        )
        .map_err(AdapterError::from)
    }
}

#[test]
fn typescript_function_signature_return_fields_require_their_direct_retained_functions() {
    let text = "declare function broken(): { child: string }\nfunction good(): { healthy: number } { return { healthy: 1 }; }\n";
    for mode in [
        FunctionSignatureReturnOwnerMode::Healthy,
        FunctionSignatureReturnOwnerMode::Missing,
        FunctionSignatureReturnOwnerMode::Ambiguous,
        FunctionSignatureReturnOwnerMode::WrongKind,
        FunctionSignatureReturnOwnerMode::WrongLabel,
        FunctionSignatureReturnOwnerMode::DroppedOwner,
        FunctionSignatureReturnOwnerMode::WrongParent,
        FunctionSignatureReturnOwnerMode::WrongDeclaration,
    ] {
        let fixture = ProjectFixture::new(
            ["src/functions.ts"],
            [text],
            SemanticProjectLanguage::TypeScript,
        );
        let parser: Arc<dyn ParseProvider> = Arc::new(FunctionSignatureReturnOwnerParser {
            capabilities: FixtureParser::new().capabilities,
            mode,
        });
        let analyzer = SemanticProjectAnalyzer::new(
            fixture.language,
            parser,
            producer_identity(),
            content_hash(b"function-signature-return-owner-provider"),
            fixture.build_context,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &fixture.request(&real_parser_limits(), AnalysisTier::TierB),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let doc = output.document();
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let good_text = "function good(): { healthy: number } { return { healthy: 1 }; }";
        let good_start = text.find(good_text).unwrap();
        let owner = doc
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Function
                    && entity.canonical_name == "good"
                    && entity.evidence.source.as_ref()
                        == Some(&at(good_start, good_start + good_text.len()))
            })
            .unwrap();
        let healthy_start = text.find("healthy: number").unwrap();
        let written = at(healthy_start, healthy_start + "healthy".len());
        let full = at(healthy_start, healthy_start + "healthy: number".len());
        let definitions = doc
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
            panic!("healthy Field resolves")
        };
        assert_eq!(definitions[0].enclosing, Some(symbol));
        assert_eq!(definitions[0].evidence.source.as_ref(), Some(&written));
        let healthy = doc
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(healthy.kind, EntityKind::Field);
        assert_eq!(
            healthy.container,
            Some(rootlight_ir::ContainerRef::Entity(owner.id))
        );
        assert_eq!(healthy.evidence.source.as_ref(), Some(&full));
        assert!(
            doc.relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Contains
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&full))
        );
        let child = doc
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "child")
            .collect::<Vec<_>>();
        if mode == FunctionSignatureReturnOwnerMode::WrongDeclaration {
            let full = "function broken(): { child: string }";
            let start = text.find(full).unwrap();
            let retained = doc
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == "broken"
                        && entity.evidence.source.as_ref() == Some(&at(start, start + full.len()))
                })
                .collect::<Vec<_>>();
            assert_eq!(
                retained.len(),
                1,
                "an SDK Function kind alone cannot certify a return Field owner"
            );
        }
        if mode == FunctionSignatureReturnOwnerMode::Healthy {
            assert_eq!(child.len(), 1);
            let owner = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function && entity.canonical_name == "broken"
                })
                .unwrap();
            assert_eq!(
                child[0].container,
                Some(rootlight_ir::ContainerRef::Entity(owner.id))
            );
            let start = text.find("child: string").unwrap();
            assert!(
                doc.relations
                    .iter()
                    .any(|edge| edge.predicate == RelationPredicate::Contains
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(child[0].id)
                        && edge.evidence.source.as_ref()
                            == Some(&at(start, start + "child: string".len())))
            );
        } else {
            assert!(
                child.is_empty(),
                "a refused Function certificate cannot adopt a Module or nearest Function"
            );
            for domain in [
                FactDomain::Entities,
                FactDomain::Occurrences,
                FactDomain::Relations,
            ] {
                assert!(doc.skipped_regions.iter().any(|gap| gap.domain == domain
                    && gap.detail == "typescript-function-return-field-owner-unavailable"));
            }
        }
    }
}

#[test]
fn typescript_parameter_fields_keep_actual_named_bindings_across_frontends() {
    type WrittenParameter = (&'static str, &'static [&'static str]);
    let parameters: &[WrittenParameter] = &[
        (
            "options: { shared: number; only: string }",
            &["shared: number", "only: string"],
        ),
        ("range: { shared: number }", &["shared: number"]),
        ("range: { shared: string }", &["shared: string"]),
        ("range ? : { shared?: boolean }", &["shared?: boolean"]),
        ("options: { shared: bigint }", &["shared: bigint"]),
    ];
    for path in ["src/parameters.ts", "test/parameters.tsx"] {
        let text = "import { imported } from './library';\nconst shared = 1;\nfunction callable() { return 1; }\ntype Style = (options: { shared: number; only: string }) => void;\nconst first = (range: { shared: number }) => range;\nconst second = (range: { shared: string }) => range;\nfunction ordinary(range ? : { shared?: boolean }) { return range; }\ndeclare function ambient(options: { shared: bigint }): void;\nconst kept: { legacy: boolean } = { legacy: true };\nshared; callable(); imported(); only; only();\n";
        let library_path = if path.starts_with("test/") {
            "test/library.ts"
        } else {
            "src/library.ts"
        };
        let fixture = ProjectFixture::new(
            [path, library_path],
            [text, "export function imported() { return 2; }"],
            SemanticProjectLanguage::TypeScript,
        );
        let limits = real_parser_limits();
        let provider = Arc::new(real_parser());
        let request = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
            LanguageId::new("typescript").unwrap(),
            EncodingId::utf8(),
            Vec::new(),
            AnalysisTier::TierD,
            fixture.build_context,
            &limits,
        )
        .unwrap()
        .with_generated_status(false);
        let parsed = rootlight_adapter_sdk::execute_parse(
            provider.as_ref(),
            &request.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let analyzer = TreeSitterAnalyzer::new(
            provider,
            producer_identity(),
            LanguageId::new("typescript").unwrap(),
            "typescript",
            content_hash(b"real-parser-binary"),
        )
        .unwrap();
        let native = execute_analysis(
            &analyzer,
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let project = analyze_with_real_parser(&fixture);
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let select = |doc: &rootlight_ir::NormalizedIrDocument, project_definitions: bool| {
            let mut owners = BTreeSet::new();
            let mut fields = BTreeSet::new();
            let mut bindings = Vec::new();
            for &(full, members) in parameters {
                let start = text.find(full).unwrap();
                let name = if full.starts_with("options") {
                    "options"
                } else {
                    "range"
                };
                let written = at(start, start + name.len());
                let parameter_declarations = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Declaration
                            && fact.syntax_kind().as_str() == "typescript.parameter.declaration"
                            && fact.span() == written.span()
                    })
                    .collect::<Vec<_>>();
                assert_eq!(parameter_declarations.len(), 1);
                let declaration = parameter_declarations[0];
                let metadata = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Signature
                            && fact.syntax_kind().as_str()
                                == "typescript.parameter_field_owner.signature"
                            && fact.span() == span(file, start, start + full.len())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(metadata.len(), 1);
                assert_eq!(metadata[0].parent(), declaration.parent());
                let definitions = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source == written
                    })
                    .collect::<Vec<_>>();
                assert_eq!(definitions.len(), 1);
                let definition = definitions[0];
                assert_eq!(definition.syntax_kind, "typescript.identifier.definition");
                assert_eq!(definition.evidence.source.as_ref(), Some(&written));
                let OccurrenceTarget::Resolved { symbol: owner } = definition.target else {
                    panic!("the NAME Parameter resolves to its actual retained Entity")
                };
                let entity = doc
                    .entities
                    .iter()
                    .find(|entity| entity.id == owner)
                    .unwrap();
                assert_eq!(entity.kind, EntityKind::Parameter);
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.evidence.source.as_ref(), Some(&written));
                let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                    panic!("actual Parameter semantic container")
                };
                assert_eq!(
                    definition.enclosing,
                    Some(if project_definitions { owner } else { parent })
                );
                assert!(doc.relations.iter().any(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(owner)
                        && edge.evidence.source.as_ref() == Some(&written)
                }));
                assert!(owners.insert(owner));
                bindings.push((start, owner));
                for &full_member in members {
                    let inner = start + full.find(full_member).unwrap();
                    let member_name = full_member.split(['?', ':']).next().unwrap();
                    let name_source = at(inner, inner + member_name.len());
                    let full_source = at(inner, inner + full_member.len());
                    let declarations = parsed
                        .facts()
                        .iter()
                        .filter(|fact| {
                            fact.kind() == SyntaxFactKind::Declaration
                                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                                && fact.span() == full_source.span()
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(declarations.len(), 1);
                    assert_eq!(declarations[0].parent(), metadata[0].parent());
                    assert_ne!(declarations[0].parent(), Some(declaration.local_id()));
                    let definitions = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition && site.source == name_source
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(definitions.len(), 1);
                    let definition = definitions[0];
                    assert_eq!(
                        definition.syntax_kind,
                        "typescript.parameter_field.property_identifier.definition"
                    );
                    assert_eq!(
                        definition.syntactic_text_hash,
                        content_hash(member_name.as_bytes())
                    );
                    assert_eq!(
                        definition.evidence.source.as_ref(),
                        Some(if project_definitions {
                            &name_source
                        } else {
                            &full_source
                        })
                    );
                    let OccurrenceTarget::Resolved { symbol } = definition.target else {
                        panic!("the written Field resolves only under its actual named Parameter")
                    };
                    let field = doc
                        .entities
                        .iter()
                        .find(|entity| entity.id == symbol)
                        .unwrap();
                    assert_eq!(field.kind, EntityKind::Field);
                    assert_eq!(field.canonical_name, member_name);
                    assert_eq!(
                        field.container,
                        Some(rootlight_ir::ContainerRef::Entity(owner))
                    );
                    assert_eq!(field.evidence.source.as_ref(), Some(&full_source));
                    assert_eq!(
                        definition.enclosing,
                        Some(if project_definitions { symbol } else { owner })
                    );
                    assert!(doc.relations.iter().any(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&full_source)
                    }));
                    assert!(fields.insert(symbol));
                }
            }
            assert_eq!(owners.len(), 5);
            assert_eq!(fields.len(), 6);
            let legacy_start = text.find("legacy: boolean").unwrap();
            let legacy = doc
                .occurrences
                .iter()
                .find(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.source == at(legacy_start, legacy_start + "legacy".len())
                })
                .unwrap();
            assert_eq!(
                legacy.syntax_kind,
                "typescript.variable_field.property_identifier.definition"
            );
            let OccurrenceTarget::Resolved { symbol: legacy } = legacy.target else {
                panic!("the pre-existing Variable-owned Field remains materialized")
            };
            assert!(!fields.contains(&legacy));
            (owners, fields, bindings, legacy)
        };
        let native_ids = select(native.document(), false);
        let project_ids = select(project.document(), true);
        assert_eq!(
            project_ids, native_ids,
            "native/project identity recipes agree"
        );
        let doc = project.document();
        for (full, use_text) in [
            ("range: { shared: number }", "=> range;"),
            ("range: { shared: string }", "=> range;"),
            ("range ? : { shared?: boolean }", "return range;"),
        ] {
            let start = text.find(full).unwrap();
            let owner = project_ids
                .2
                .iter()
                .find(|(span, _)| *span == start)
                .unwrap()
                .1;
            let use_start =
                text[start..].find(use_text).unwrap() + start + use_text.find("range").unwrap();
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.source == at(use_start, use_start + "range".len())
                })
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            assert_eq!(
                sites[0].target,
                OccurrenceTarget::Resolved { symbol: owner }
            );
        }
        let shared = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "shared")
            .unwrap();
        let start = text.rfind("shared; callable();").unwrap();
        let site = doc
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source == at(start, start + "shared".len())
            })
            .unwrap();
        assert_eq!(
            site.target,
            OccurrenceTarget::Resolved { symbol: shared.id }
        );
        for (name, target_file) in [
            ("callable", file),
            ("imported", fixture.snapshots[1].file()),
        ] {
            let target = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == name
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| source.span().file() == target_file)
                })
                .unwrap();
            let start = text.rfind(&format!("{name}();")).unwrap();
            let call = doc
                .occurrences
                .iter()
                .find(|site| {
                    site.role == OccurrenceRole::CallSite
                        && site.source == at(start, start + name.len())
                })
                .unwrap();
            assert_eq!(
                call.target,
                OccurrenceTarget::Resolved { symbol: target.id }
            );
        }
        for (role, start) in [
            (
                OccurrenceRole::Reference,
                text.rfind("only; only();").unwrap(),
            ),
            (OccurrenceRole::CallSite, text.rfind("only();").unwrap()),
        ] {
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source == at(start, start + "only".len()))
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            match &sites[0].target {
                OccurrenceTarget::Resolved { symbol } => assert!(!project_ids.1.contains(symbol)),
                OccurrenceTarget::Candidates {
                    symbols,
                    completeness,
                    ..
                } => {
                    assert_eq!(*completeness, CoverageStatus::Complete);
                    assert!(symbols.iter().all(|symbol| !project_ids.1.contains(symbol)));
                }
                OccurrenceTarget::Unresolved { .. } => {}
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParameterFieldOwnerMode {
    Healthy,
    MissingMetadata,
    AmbiguousMetadata,
    WrongMetadataLabel,
    ClippedMetadata,
    MissingOwner,
    AmbiguousOwner,
    MissingDefinition,
    AmbiguousDefinition,
    WrongOwnerKind,
    WrongDefinitionLabel,
    OwnerAsScope,
    WrongFieldParent,
    WrongScope,
    UnrootedScope,
}

struct ParameterFieldOwnerParser {
    capabilities: ParseCapabilities,
    mode: ParameterFieldOwnerMode,
}

impl ParseProvider for ParameterFieldOwnerParser {
    fn capabilities(&self) -> &ParseCapabilities {
        &self.capabilities
    }

    fn parse(
        &self,
        request: &ParseRequest<'_>,
        sink: &mut dyn SyntaxFactSink,
        cancellation: &Cancellation,
    ) -> Result<ParseReport, AdapterError> {
        cancellation.check()?;
        let text = std::str::from_utf8(request.source().bytes()).unwrap();
        let file = request.source().source_ref().span().file();
        let locate = |needle: &str| {
            let start = text.find(needle).unwrap();
            (start, start + needle.len())
        };
        let fact = |id, parent, kind, range: (usize, usize), depth, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                span(file, range.0, range.1),
                depth,
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let mut facts = vec![
            fact(
                1,
                None,
                SyntaxFactKind::Root,
                (0, text.len()),
                0,
                "typescript.program.root",
            ),
            fact(
                2,
                Some(1),
                SyntaxFactKind::Module,
                (0, text.len()),
                1,
                "typescript.file.module",
            ),
        ];
        for (base, owner, name, parameter, parameter_name, member, member_name, broken) in [
            (
                10,
                "function broken(arg: { child: string }) { return arg; }",
                "broken",
                "arg: { child: string }",
                "arg",
                "child: string",
                "child",
                true,
            ),
            (
                30,
                "function good(other: { healthy: number }) { return other; }",
                "good",
                "other: { healthy: number }",
                "other",
                "healthy: number",
                "healthy",
                false,
            ),
        ] {
            let owner_span = locate(owner);
            let owner_name = locate(name);
            let parameter_span = locate(parameter);
            let written_parameter = (parameter_span.0, parameter_span.0 + parameter_name.len());
            let member_span = locate(member);
            let mode = if broken {
                self.mode
            } else {
                ParameterFieldOwnerMode::Healthy
            };
            facts.extend([fact(
                base,
                Some(if mode == ParameterFieldOwnerMode::UnrootedScope {
                    1
                } else {
                    2
                }),
                SyntaxFactKind::Scope,
                owner_span,
                if mode == ParameterFieldOwnerMode::UnrootedScope {
                    1
                } else {
                    2
                },
                if mode == ParameterFieldOwnerMode::WrongScope {
                    "typescript.block.scope"
                } else {
                    "typescript.function.scope"
                },
            )]);
            let scope_depth = if mode == ParameterFieldOwnerMode::UnrootedScope {
                1
            } else {
                2
            };
            facts.extend([
                fact(
                    base + 1,
                    Some(base),
                    SyntaxFactKind::Declaration,
                    owner_span,
                    scope_depth + 1,
                    "typescript.function.declaration",
                ),
                fact(
                    base + 2,
                    Some(base + 1),
                    SyntaxFactKind::Occurrence,
                    owner_name,
                    scope_depth + 2,
                    "typescript.identifier.definition",
                ),
                fact(
                    base + 6,
                    Some(if mode == ParameterFieldOwnerMode::WrongFieldParent {
                        base
                    } else {
                        base + 1
                    }),
                    SyntaxFactKind::Declaration,
                    member_span,
                    if mode == ParameterFieldOwnerMode::WrongFieldParent {
                        scope_depth + 1
                    } else {
                        scope_depth + 2
                    },
                    "typescript.field.declaration",
                ),
                fact(
                    base + 7,
                    Some(base + 6),
                    SyntaxFactKind::Occurrence,
                    (member_span.0, member_span.0 + member_name.len()),
                    if mode == ParameterFieldOwnerMode::WrongFieldParent {
                        scope_depth + 2
                    } else {
                        scope_depth + 3
                    },
                    "typescript.parameter_field.property_identifier.definition",
                ),
            ]);
            if mode != ParameterFieldOwnerMode::MissingOwner {
                facts.push(fact(
                    base + 3,
                    Some(base + 1),
                    if mode == ParameterFieldOwnerMode::OwnerAsScope {
                        SyntaxFactKind::Scope
                    } else {
                        SyntaxFactKind::Declaration
                    },
                    written_parameter,
                    scope_depth + 2,
                    if mode == ParameterFieldOwnerMode::OwnerAsScope {
                        "typescript.block.scope"
                    } else if mode == ParameterFieldOwnerMode::WrongOwnerKind {
                        "typescript.variable.declaration"
                    } else {
                        "typescript.parameter.declaration"
                    },
                ));
                if mode != ParameterFieldOwnerMode::MissingDefinition {
                    facts.push(fact(
                        base + 4,
                        Some(base + 3),
                        SyntaxFactKind::Occurrence,
                        written_parameter,
                        scope_depth + 3,
                        if mode == ParameterFieldOwnerMode::WrongDefinitionLabel {
                            "typescript.type_identifier.definition"
                        } else {
                            "typescript.identifier.definition"
                        },
                    ));
                }
            }
            if mode == ParameterFieldOwnerMode::AmbiguousOwner {
                facts.extend([
                    fact(
                        base + 8,
                        Some(base + 1),
                        SyntaxFactKind::Declaration,
                        written_parameter,
                        scope_depth + 2,
                        "typescript.parameter.declaration",
                    ),
                    fact(
                        base + 9,
                        Some(base + 8),
                        SyntaxFactKind::Occurrence,
                        written_parameter,
                        scope_depth + 3,
                        "typescript.identifier.definition",
                    ),
                ]);
            }
            if mode == ParameterFieldOwnerMode::AmbiguousDefinition {
                facts.push(fact(
                    base + 9,
                    Some(base + 3),
                    SyntaxFactKind::Occurrence,
                    written_parameter,
                    scope_depth + 3,
                    "typescript.type_identifier.definition",
                ));
            }
            if mode != ParameterFieldOwnerMode::MissingMetadata {
                let range = if mode == ParameterFieldOwnerMode::ClippedMetadata {
                    written_parameter
                } else {
                    parameter_span
                };
                let label = if mode == ParameterFieldOwnerMode::WrongMetadataLabel {
                    "typescript.parameter_field_owner_extra.signature"
                } else {
                    "typescript.parameter_field_owner.signature"
                };
                facts.push(fact(
                    base + 5,
                    Some(base + 1),
                    SyntaxFactKind::Signature,
                    range,
                    scope_depth + 2,
                    label,
                ));
                if mode == ParameterFieldOwnerMode::AmbiguousMetadata {
                    facts.push(fact(
                        base + 9,
                        Some(base + 1),
                        SyntaxFactKind::Signature,
                        parameter_span,
                        scope_depth + 2,
                        label,
                    ));
                }
            }
        }
        facts.sort_by_key(|fact| (fact.span(), fact.local_id()));
        sink.push(rootlight_adapter_sdk::SyntaxFactBatch::new(
            sink.next_sequence(),
            facts.clone(),
            Vec::new(),
        ))?;
        let usage = sink.staged_usage();
        WorkReport::new(
            CoverageReport::new(
                AnalysisTier::TierD,
                CoverageStatus::Complete,
                text.len(),
                text.len(),
                0,
                Vec::new(),
            )?,
            ResourceUsage::new(
                text.len(),
                facts.len(),
                facts.len(),
                facts.iter().map(SyntaxFact::depth).max().unwrap_or(0),
                None,
                usage,
            ),
            StreamEnd::new(sink.next_sequence(), usage),
        )
        .map_err(AdapterError::from)
    }
}

#[test]
fn typescript_parameter_fields_require_unique_retained_owner_certificates() {
    let text = "function broken(arg: { child: string }) { return arg; }\nfunction good(other: { healthy: number }) { return other; }\n";
    for mode in [
        ParameterFieldOwnerMode::Healthy,
        ParameterFieldOwnerMode::MissingMetadata,
        ParameterFieldOwnerMode::AmbiguousMetadata,
        ParameterFieldOwnerMode::WrongMetadataLabel,
        ParameterFieldOwnerMode::ClippedMetadata,
        ParameterFieldOwnerMode::MissingOwner,
        ParameterFieldOwnerMode::AmbiguousOwner,
        ParameterFieldOwnerMode::MissingDefinition,
        ParameterFieldOwnerMode::AmbiguousDefinition,
        ParameterFieldOwnerMode::WrongOwnerKind,
        ParameterFieldOwnerMode::WrongDefinitionLabel,
        ParameterFieldOwnerMode::OwnerAsScope,
        ParameterFieldOwnerMode::WrongFieldParent,
        ParameterFieldOwnerMode::WrongScope,
        ParameterFieldOwnerMode::UnrootedScope,
    ] {
        let fixture = ProjectFixture::new(
            ["src/parameters.ts"],
            [text],
            SemanticProjectLanguage::TypeScript,
        );
        let parser: Arc<dyn ParseProvider> = Arc::new(ParameterFieldOwnerParser {
            capabilities: FixtureParser::new().capabilities,
            mode,
        });
        let analyzer = SemanticProjectAnalyzer::new(
            fixture.language,
            parser,
            producer_identity(),
            content_hash(b"parameter-field-owner-provider"),
            fixture.build_context,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &fixture.request(&real_parser_limits(), AnalysisTier::TierB),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let doc = output.document();
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let select = |name: &str, parameter_name: &str, member: &str| {
            let parameter = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Parameter && entity.canonical_name == parameter_name
                })
                .unwrap();
            let start = text.find(member).unwrap();
            let written = at(start, start + name.len());
            let full = at(start, start + member.len());
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1, "{mode:?} {name}");
            let site = sites[0];
            assert_eq!(
                site.syntax_kind,
                "typescript.parameter_field.property_identifier.definition"
            );
            assert_eq!(site.evidence.source.as_ref(), Some(&written));
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("certified Parameter-owned Field resolves")
            };
            assert_eq!(site.enclosing, Some(symbol));
            let entity = doc
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            assert_eq!(entity.kind, EntityKind::Field);
            assert_eq!(
                entity.container,
                Some(rootlight_ir::ContainerRef::Entity(parameter.id))
            );
            assert_eq!(entity.evidence.source.as_ref(), Some(&full));
            assert!(doc.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(parameter.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&full)
            }));
            (parameter.id, symbol)
        };
        let healthy = select("healthy", "other", "healthy: number");
        let children = doc
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "child")
            .collect::<Vec<_>>();
        if mode == ParameterFieldOwnerMode::Healthy {
            let child = select("child", "arg", "child: string");
            assert_eq!(children.len(), 1);
            assert_ne!(healthy.0, child.0);
            assert_ne!(healthy.1, child.1);
        } else {
            assert!(
                children.is_empty(),
                "{mode:?} must not donate a callable or Module owner"
            );
            let start = text.find("child: string").unwrap();
            for domain in [
                FactDomain::Entities,
                FactDomain::Occurrences,
                FactDomain::Relations,
            ] {
                assert!(
                    doc.skipped_regions.iter().any(|gap| {
                        gap.domain == domain
                            && gap.source == at(start, start + "child: string".len())
                            && gap.detail == "typescript-parameter-field-owner-unavailable"
                    }),
                    "{mode:?} {domain:?}"
                );
            }
        }
    }
}

#[test]
fn typescript_function_type_return_fields_keep_alias_owners_and_bindings() {
    for path in ["src/type-returns.ts", "test/type-returns.tsx"] {
        for imported in [false, true] {
            let prefix = if imported {
                "import { supplied as shared } from './provided';"
            } else {
                "function shared() { return 1; }"
            };
            let declarations = "type First<T> = (track: () => void) => { shared: T; only: string };\ntype Second = () => { shared: number };\ntype Third<U = string> = () => { shared?: U; value: U };\ntype Legacy = { retained: boolean };\nconst kept: { legacy: boolean } = { legacy: true };\nconst before = shared; shared(); only; only(); value;\n";
            let text = format!("{prefix}\n{declarations}");
            let fixture = ProjectFixture::new(
                [
                    path,
                    if path.starts_with("test/") {
                        "test/provided.ts"
                    } else {
                        "src/provided.ts"
                    },
                ],
                [text.as_str(), "export function supplied() { return 1; }"],
                SemanticProjectLanguage::TypeScript,
            );
            let limits = real_parser_limits();
            let provider = Arc::new(real_parser());
            let request = AnalysisRequest::new_with_parse_context(
                GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
                LanguageId::new("typescript").unwrap(),
                EncodingId::utf8(),
                Vec::new(),
                AnalysisTier::TierD,
                fixture.build_context,
                &limits,
            )
            .unwrap()
            .with_generated_status(false);
            let parsed = rootlight_adapter_sdk::execute_parse(
                provider.as_ref(),
                &request.to_parse_request(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let analyzer = TreeSitterAnalyzer::new(
                provider,
                producer_identity(),
                LanguageId::new("typescript").unwrap(),
                "typescript",
                content_hash(b"real-parser-binary"),
            )
            .unwrap();
            let native = execute_analysis(
                &analyzer,
                &request,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let project = analyze_with_real_parser(&fixture);
            let file = fixture.snapshots[0].file();
            let at = |start, end| {
                SourceRef::new(
                    fixture.sources[0].repository(),
                    fixture.sources[0].generation(),
                    span(file, start, end),
                    fixture.sources[0].content_hash(),
                    None,
                )
            };
            type WrittenAlias = (&'static str, &'static str, &'static [&'static str]);
            let expected_aliases: &[WrittenAlias] = &[
                (
                    "First",
                    "type First<T> = (track: () => void) => { shared: T; only: string };",
                    &["shared: T", "only: string"],
                ),
                (
                    "Second",
                    "type Second = () => { shared: number };",
                    &["shared: number"],
                ),
                (
                    "Third",
                    "type Third<U = string> = () => { shared?: U; value: U };",
                    &["shared?: U", "value: U"],
                ),
            ];
            let select = |doc: &rootlight_ir::NormalizedIrDocument, project_definitions: bool| {
                let binding = |name: &str, full: &str, start, name_start, kind, label: &str| {
                    let written = at(name_start, name_start + name.len());
                    let context = at(start, start + full.len());
                    let definitions = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition && site.source == written
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(definitions.len(), 1, "{name} project={project_definitions}");
                    let definition = definitions[0];
                    assert_eq!(definition.syntax_kind, label);
                    assert_eq!(
                        definition.syntactic_text_hash,
                        content_hash(name.as_bytes())
                    );
                    assert_eq!(
                        definition.evidence.source.as_ref(),
                        Some(if project_definitions {
                            &written
                        } else {
                            &context
                        })
                    );
                    let OccurrenceTarget::Resolved { symbol } = definition.target else {
                        panic!("written Definition resolves")
                    };
                    let entity = doc
                        .entities
                        .iter()
                        .find(|entity| entity.id == symbol)
                        .unwrap();
                    assert_eq!(entity.kind, kind);
                    assert_eq!(entity.canonical_name, name);
                    assert_eq!(entity.evidence.source.as_ref(), Some(&context));
                    let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                        panic!("actual materialized Entity owner")
                    };
                    assert_eq!(
                        definition.enclosing,
                        Some(if project_definitions { symbol } else { parent })
                    );
                    (symbol, parent)
                };
                let owned = |parent, child, predicate, start, full: &str| {
                    let edges = doc
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == predicate
                                && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent)
                                && edge.object == rootlight_ir::RelationEndpoint::Entity(child)
                                && edge.evidence.source.as_ref()
                                    == Some(&at(start, start + full.len()))
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(edges.len(), 1);
                };
                let mut owners = BTreeSet::new();
                let mut members = BTreeSet::new();
                let mut binders = BTreeSet::new();
                for &(name, full, fields) in expected_aliases {
                    let start = text.find(full).unwrap();
                    let (owner, module) = binding(
                        name,
                        full,
                        start,
                        start + "type ".len(),
                        EntityKind::TypeAlias,
                        "typescript.type_identifier.definition",
                    );
                    assert!(
                        owners.insert(owner),
                        "each named TypeAlias retains its actual identity"
                    );
                    assert!(
                        doc.entities
                            .iter()
                            .any(|entity| entity.id == module && entity.kind == EntityKind::Module)
                    );
                    owned(
                        module,
                        owner,
                        if project_definitions {
                            RelationPredicate::Declares
                        } else {
                            RelationPredicate::Contains
                        },
                        start,
                        full,
                    );
                    let declarations = parsed
                        .facts()
                        .iter()
                        .filter(|fact| {
                            fact.kind() == SyntaxFactKind::Declaration
                                && fact.syntax_kind().as_str()
                                    == "typescript.type_alias.declaration"
                                && fact.span() == span(file, start, start + full.len())
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(declarations.len(), 1);
                    if name != "Second" {
                        let (binder_name, binder_full, expected_uses) = if name == "First" {
                            ("T", "T", 1)
                        } else {
                            ("U", "U = string", 2)
                        };
                        let binder_start = start + full.find('<').unwrap() + 1;
                        let (binder, parent) = binding(
                            binder_name,
                            binder_full,
                            binder_start,
                            binder_start,
                            EntityKind::TypeParameter,
                            "typescript.type_identifier.definition",
                        );
                        assert_eq!(parent, owner);
                        assert!(binders.insert(binder));
                        owned(
                            owner,
                            binder,
                            if project_definitions {
                                RelationPredicate::Declares
                            } else {
                                RelationPredicate::Contains
                            },
                            binder_start,
                            binder_full,
                        );
                        if !project_definitions {
                            let uses = doc
                                .occurrences
                                .iter()
                                .filter(|site| {
                                    let range = site.source.span();
                                    site.role == OccurrenceRole::TypeUse
                                        && range.file() == file
                                        && range.start_byte() >= u64::try_from(start).unwrap()
                                        && range.end_byte()
                                            <= u64::try_from(start + full.len()).unwrap()
                                        && site.syntactic_text_hash
                                            == content_hash(binder_name.as_bytes())
                                })
                                .collect::<Vec<_>>();
                            assert_eq!(uses.len(), expected_uses);
                            for site in uses {
                                assert_eq!(
                                    site.target,
                                    OccurrenceTarget::Candidates {
                                        symbols: vec![binder],
                                        total_count: 1,
                                        completeness: CoverageStatus::Complete,
                                    }
                                );
                                assert_eq!(site.confidence.get(), 399);
                            }
                        }
                    }
                    for &field in fields {
                        let inner = start + full.find(field).unwrap();
                        let name = field.split(':').next().unwrap().trim_end_matches('?');
                        let child = parsed
                            .facts()
                            .iter()
                            .filter(|fact| {
                                fact.kind() == SyntaxFactKind::Declaration
                                    && fact.syntax_kind().as_str() == "typescript.field.declaration"
                                    && fact.span() == span(file, inner, inner + field.len())
                            })
                            .collect::<Vec<_>>();
                        assert_eq!(child.len(), 1);
                        let scope = parsed
                            .facts()
                            .iter()
                            .find(|fact| Some(fact.local_id()) == child[0].parent())
                            .unwrap();
                        assert_eq!(scope.kind(), SyntaxFactKind::Scope);
                        assert_eq!(scope.syntax_kind().as_str(), "typescript.lambda.scope");
                        assert_eq!(scope.parent(), Some(declarations[0].local_id()));
                        assert!(scope.span().start_byte() < u64::try_from(inner).unwrap());
                        assert!(
                            u64::try_from(inner + field.len()).unwrap() < scope.span().end_byte()
                        );
                        if name == "shared" && full.starts_with("type First") {
                            let generic = parsed
                                .facts()
                                .iter()
                                .find(|fact| Some(fact.local_id()) == declarations[0].parent())
                                .unwrap();
                            assert_eq!(generic.kind(), SyntaxFactKind::Scope);
                            assert_eq!(
                                generic.syntax_kind().as_str(),
                                "typescript.type_alias.scope"
                            );
                            assert_eq!(generic.span(), declarations[0].span());
                        }
                        let (member, parent) = binding(
                            name,
                            field,
                            inner,
                            inner,
                            EntityKind::Field,
                            "typescript.type_alias.property_identifier.definition",
                        );
                        assert_eq!(parent, owner);
                        assert!(members.insert(member));
                        owned(owner, member, RelationPredicate::Contains, inner, field);
                    }
                }
                assert_eq!(owners.len(), 3);
                assert_eq!(members.len(), 5);
                assert_eq!(binders.len(), 2);
                let legacy_full = "kept: { legacy: boolean } = { legacy: true }";
                let legacy_start = text.find(legacy_full).unwrap();
                let (legacy_owner, module) = binding(
                    "kept",
                    legacy_full,
                    legacy_start,
                    legacy_start,
                    EntityKind::Variable,
                    "typescript.identifier.definition",
                );
                let legacy_field = "legacy: boolean";
                let field_start = legacy_start + legacy_full.find(legacy_field).unwrap();
                let (legacy, parent) = binding(
                    "legacy",
                    legacy_field,
                    field_start,
                    field_start,
                    EntityKind::Field,
                    "typescript.variable_field.property_identifier.definition",
                );
                assert_eq!(parent, legacy_owner);
                owned(
                    module,
                    legacy_owner,
                    if project_definitions {
                        RelationPredicate::Declares
                    } else {
                        RelationPredicate::Contains
                    },
                    legacy_start,
                    legacy_full,
                );
                owned(
                    legacy_owner,
                    legacy,
                    RelationPredicate::Contains,
                    field_start,
                    legacy_field,
                );
                assert!(!members.contains(&legacy));
                let alias_full = "type Legacy = { retained: boolean };";
                let alias_start = text.find(alias_full).unwrap();
                let (alias, module) = binding(
                    "Legacy",
                    alias_full,
                    alias_start,
                    alias_start + "type ".len(),
                    EntityKind::TypeAlias,
                    "typescript.type_identifier.definition",
                );
                owned(
                    module,
                    alias,
                    if project_definitions {
                        RelationPredicate::Declares
                    } else {
                        RelationPredicate::Contains
                    },
                    alias_start,
                    alias_full,
                );
                let field = "retained: boolean";
                let field_start = alias_start + alias_full.find(field).unwrap();
                let (retained, parent) = binding(
                    "retained",
                    field,
                    field_start,
                    field_start,
                    EntityKind::Field,
                    "typescript.type_alias.property_identifier.definition",
                );
                assert_eq!(parent, alias);
                owned(
                    alias,
                    retained,
                    RelationPredicate::Contains,
                    field_start,
                    field,
                );
                (
                    owners,
                    members,
                    legacy_owner,
                    legacy,
                    alias,
                    retained,
                    binders,
                )
            };
            let native_ids = select(native.document(), false);
            assert_eq!(
                select(project.document(), true),
                native_ids,
                "native/project scope recipes agree"
            );
            let doc = project.document();
            let target_file = fixture.snapshots[usize::from(imported)].file();
            let function = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == if imported { "supplied" } else { "shared" }
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| source.span().file() == target_file)
                })
                .unwrap();
            for (role, start) in [
                (
                    OccurrenceRole::Reference,
                    text.find("shared; shared();").unwrap(),
                ),
                (OccurrenceRole::CallSite, text.find("shared();").unwrap()),
            ] {
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == role && site.source == at(start, start + "shared".len())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                assert_eq!(
                    sites[0].target,
                    OccurrenceTarget::Resolved {
                        symbol: function.id
                    }
                );
            }
            for (role, start) in [
                (
                    OccurrenceRole::Reference,
                    text.rfind("only; only();").unwrap(),
                ),
                (OccurrenceRole::CallSite, text.rfind("only();").unwrap()),
            ] {
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == role && site.source == at(start, start + "only".len())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                match &sites[0].target {
                    OccurrenceTarget::Resolved { symbol } => {
                        assert!(!native_ids.1.contains(symbol))
                    }
                    OccurrenceTarget::Candidates {
                        symbols,
                        completeness,
                        ..
                    } => {
                        assert_eq!(*completeness, CoverageStatus::Complete);
                        assert!(symbols.iter().all(|symbol| !native_ids.1.contains(symbol)));
                    }
                    OccurrenceTarget::Unresolved { .. } => {}
                }
            }
        }
    }
    for refused in [
        "type Wrong = () => { hidden: string } | null;",
        "type Wrong = () => { hidden: string }[];",
        "type Wrong = () => ({ hidden: string });",
        "type Wrong = (() => { hidden: string });",
        "type Wrong = () => Promise<{ hidden: string }>;",
        "type Wrong = () => { box: { hidden: string } };",
        "type Wrong = <T>() => { hidden: T };",
        "type Wrong = { callback: () => { hidden: string } };",
    ] {
        let healthy = "type Healthy = { retained: boolean };";
        let text = format!("{healthy}\n{refused}\n");
        let fixture = ProjectFixture::new(
            ["src/refused-returns.ts"],
            [text.as_str()],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let doc = output.document();
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let owner = doc
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::TypeAlias
                    && entity.canonical_name == "Healthy"
                    && entity.evidence.source.as_ref() == Some(&at(0, healthy.len()))
            })
            .unwrap();
        let written = "retained: boolean";
        let start = healthy.find(written).unwrap();
        let definitions = doc
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source == at(start, start + "retained".len())
            })
            .collect::<Vec<_>>();
        assert_eq!(definitions.len(), 1);
        let OccurrenceTarget::Resolved { symbol } = definitions[0].target else {
            panic!("healthy Field resolves before exclusions")
        };
        assert_eq!(definitions[0].enclosing, Some(symbol));
        assert_eq!(
            definitions[0].evidence.source.as_ref(),
            Some(&at(start, start + "retained".len()))
        );
        let field = doc
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(field.kind, EntityKind::Field);
        assert_eq!(
            field.container,
            Some(rootlight_ir::ContainerRef::Entity(owner.id))
        );
        assert_eq!(
            field.evidence.source.as_ref(),
            Some(&at(start, start + written.len()))
        );
        assert!(
            doc.relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Contains
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&at(start, start + written.len())))
        );
        assert!(!doc.entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "hidden"), "{refused}: unsupported return geometry cannot borrow a nearby TypeAlias");
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FunctionTypeReturnOwnerMode {
    Healthy,
    MissingDefinition,
    DuplicateDefinition,
    WrongOwnerKind,
    WrongOwnerDefinition,
    OwnerAsScope,
    WrongLambda,
    WrongParent,
    WrongGenericScope,
    WrongGenericSpan,
    Unrooted,
    NarrowLambda,
    MovedDefinition,
    DuplicateFieldDefinition,
}

struct FunctionTypeReturnOwnerParser {
    capabilities: ParseCapabilities,
    mode: FunctionTypeReturnOwnerMode,
}

impl ParseProvider for FunctionTypeReturnOwnerParser {
    fn capabilities(&self) -> &ParseCapabilities {
        &self.capabilities
    }

    fn parse(
        &self,
        request: &ParseRequest<'_>,
        sink: &mut dyn SyntaxFactSink,
        cancellation: &Cancellation,
    ) -> Result<ParseReport, AdapterError> {
        cancellation.check()?;
        let text = std::str::from_utf8(request.source().bytes()).unwrap();
        let file = request.source().source_ref().span().file();
        let locate = |needle: &str| {
            let start = text.find(needle).unwrap();
            (start, start + needle.len())
        };
        let owner = locate("type Broken<T> = () => { child: string };");
        let name = locate("Broken");
        let lambda = locate("() => { child: string }");
        let child = locate("child: string");
        let healthy_owner = locate("type Good = { healthy: number };");
        let healthy_name = locate("Good");
        let healthy = locate("healthy: number");
        let fact = |id, parent, kind, range: (usize, usize), depth, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                span(file, range.0, range.1),
                depth,
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let generic_depth = if self.mode == FunctionTypeReturnOwnerMode::Unrooted {
            1
        } else {
            2
        };
        let owner_depth = generic_depth + 1;
        let field_parent = if self.mode == FunctionTypeReturnOwnerMode::WrongParent {
            3
        } else {
            6
        };
        let field_depth = if self.mode == FunctionTypeReturnOwnerMode::WrongParent {
            generic_depth + 1
        } else {
            owner_depth + 2
        };
        let mut facts = vec![
            fact(
                1,
                None,
                SyntaxFactKind::Root,
                (0, text.len()),
                0,
                "typescript.program.root",
            ),
            fact(
                2,
                Some(1),
                SyntaxFactKind::Module,
                (0, text.len()),
                1,
                "typescript.file.module",
            ),
            fact(
                3,
                Some(if self.mode == FunctionTypeReturnOwnerMode::Unrooted {
                    1
                } else {
                    2
                }),
                SyntaxFactKind::Scope,
                if self.mode == FunctionTypeReturnOwnerMode::WrongGenericSpan {
                    (owner.0, owner.1 + 1)
                } else {
                    owner
                },
                generic_depth,
                if self.mode == FunctionTypeReturnOwnerMode::WrongGenericScope {
                    "typescript.block.scope"
                } else {
                    "typescript.type_alias.scope"
                },
            ),
            fact(
                4,
                Some(3),
                if self.mode == FunctionTypeReturnOwnerMode::OwnerAsScope {
                    SyntaxFactKind::Scope
                } else {
                    SyntaxFactKind::Declaration
                },
                owner,
                owner_depth,
                if self.mode == FunctionTypeReturnOwnerMode::OwnerAsScope {
                    "typescript.block.scope"
                } else if self.mode == FunctionTypeReturnOwnerMode::WrongOwnerKind {
                    "typescript.variable.declaration"
                } else {
                    "typescript.type_alias.declaration"
                },
            ),
            fact(
                6,
                Some(4),
                SyntaxFactKind::Scope,
                if self.mode == FunctionTypeReturnOwnerMode::NarrowLambda {
                    child
                } else {
                    lambda
                },
                owner_depth + 1,
                if self.mode == FunctionTypeReturnOwnerMode::WrongLambda {
                    "typescript.block.scope"
                } else {
                    "typescript.lambda.scope"
                },
            ),
            fact(
                7,
                Some(field_parent),
                SyntaxFactKind::Declaration,
                child,
                field_depth,
                "typescript.field.declaration",
            ),
            fact(
                8,
                Some(7),
                SyntaxFactKind::Occurrence,
                (child.0, child.0 + "child".len()),
                field_depth + 1,
                "typescript.type_alias.property_identifier.definition",
            ),
            fact(
                20,
                Some(2),
                SyntaxFactKind::Declaration,
                healthy_owner,
                2,
                "typescript.type_alias.declaration",
            ),
            fact(
                21,
                Some(20),
                SyntaxFactKind::Occurrence,
                healthy_name,
                3,
                "typescript.type_identifier.definition",
            ),
            fact(
                22,
                Some(20),
                SyntaxFactKind::Declaration,
                healthy,
                3,
                "typescript.field.declaration",
            ),
            fact(
                23,
                Some(22),
                SyntaxFactKind::Occurrence,
                (healthy.0, healthy.0 + "healthy".len()),
                4,
                "typescript.type_alias.property_identifier.definition",
            ),
        ];
        if !matches!(
            self.mode,
            FunctionTypeReturnOwnerMode::MissingDefinition
                | FunctionTypeReturnOwnerMode::OwnerAsScope
        ) {
            facts.push(fact(
                5,
                Some(4),
                SyntaxFactKind::Occurrence,
                if self.mode == FunctionTypeReturnOwnerMode::MovedDefinition {
                    (child.0, child.0 + "child".len())
                } else {
                    name
                },
                owner_depth + 1,
                if self.mode == FunctionTypeReturnOwnerMode::WrongOwnerDefinition {
                    "typescript.identifier.definition"
                } else {
                    "typescript.type_identifier.definition"
                },
            ));
        }
        if self.mode == FunctionTypeReturnOwnerMode::DuplicateDefinition {
            facts.push(fact(
                9,
                Some(4),
                SyntaxFactKind::Occurrence,
                name,
                owner_depth + 1,
                "typescript.type_identifier.definition",
            ));
        }
        if self.mode == FunctionTypeReturnOwnerMode::DuplicateFieldDefinition {
            facts.push(fact(
                9,
                Some(7),
                SyntaxFactKind::Occurrence,
                (child.0, child.0 + "child".len()),
                field_depth + 1,
                "typescript.type_alias.property_identifier.definition",
            ));
        }
        facts.sort_by_key(|fact| (fact.span(), fact.local_id()));
        sink.push(rootlight_adapter_sdk::SyntaxFactBatch::new(
            sink.next_sequence(),
            facts.clone(),
            Vec::new(),
        ))?;
        let usage = sink.staged_usage();
        WorkReport::new(
            CoverageReport::new(
                AnalysisTier::TierD,
                CoverageStatus::Complete,
                text.len(),
                text.len(),
                0,
                Vec::new(),
            )?,
            ResourceUsage::new(
                text.len(),
                facts.len(),
                facts.len(),
                facts.iter().map(SyntaxFact::depth).max().unwrap_or(0),
                None,
                usage,
            ),
            StreamEnd::new(sink.next_sequence(), usage),
        )
        .map_err(AdapterError::from)
    }
}

#[test]
fn typescript_function_type_return_fields_require_their_exact_retained_alias_chain() {
    let text = "type Broken<T> = () => { child: string };\ntype Good = { healthy: number };\n";
    for mode in [
        FunctionTypeReturnOwnerMode::Healthy,
        FunctionTypeReturnOwnerMode::MissingDefinition,
        FunctionTypeReturnOwnerMode::DuplicateDefinition,
        FunctionTypeReturnOwnerMode::WrongOwnerKind,
        FunctionTypeReturnOwnerMode::WrongOwnerDefinition,
        FunctionTypeReturnOwnerMode::OwnerAsScope,
        FunctionTypeReturnOwnerMode::WrongLambda,
        FunctionTypeReturnOwnerMode::WrongParent,
        FunctionTypeReturnOwnerMode::WrongGenericScope,
        FunctionTypeReturnOwnerMode::WrongGenericSpan,
        FunctionTypeReturnOwnerMode::Unrooted,
        FunctionTypeReturnOwnerMode::NarrowLambda,
        FunctionTypeReturnOwnerMode::MovedDefinition,
        FunctionTypeReturnOwnerMode::DuplicateFieldDefinition,
    ] {
        let fixture = ProjectFixture::new(
            ["src/type-return-owner.ts"],
            [text],
            SemanticProjectLanguage::TypeScript,
        );
        let parser: Arc<dyn ParseProvider> = Arc::new(FunctionTypeReturnOwnerParser {
            capabilities: FixtureParser::new().capabilities,
            mode,
        });
        let analyzer = SemanticProjectAnalyzer::new(
            fixture.language,
            parser,
            producer_identity(),
            content_hash(b"function-type-return-owner-provider"),
            fixture.build_context,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &fixture.request(&real_parser_limits(), AnalysisTier::TierB),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let doc = output.document();
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let full = "type Good = { healthy: number };";
        let owner_start = text.find(full).unwrap();
        let good = doc
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::TypeAlias
                    && entity.canonical_name == "Good"
                    && entity.evidence.source.as_ref()
                        == Some(&at(owner_start, owner_start + full.len()))
            })
            .unwrap();
        let field = "healthy: number";
        let start = text.find(field).unwrap();
        let written = at(start, start + "healthy".len());
        let full = at(start, start + field.len());
        let sites = doc
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
            .collect::<Vec<_>>();
        assert_eq!(
            sites.len(),
            1,
            "healthy legacy Alias proves every mode is nonvacuous: {mode:?}"
        );
        let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
            panic!("the healthy legacy Alias Field resolves")
        };
        assert_eq!(
            sites[0].syntax_kind,
            "typescript.type_alias.property_identifier.definition"
        );
        assert_eq!(sites[0].evidence.source.as_ref(), Some(&written));
        assert_eq!(sites[0].enclosing, Some(symbol));
        let healthy = doc
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(healthy.kind, EntityKind::Field);
        assert_eq!(
            healthy.container,
            Some(rootlight_ir::ContainerRef::Entity(good.id))
        );
        assert_eq!(healthy.evidence.source.as_ref(), Some(&full));
        assert!(
            doc.relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Contains
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(good.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&full))
        );
        let children = doc
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "child")
            .collect::<Vec<_>>();
        if mode == FunctionTypeReturnOwnerMode::Healthy {
            assert_eq!(children.len(), 1);
            let owner = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::TypeAlias && entity.canonical_name == "Broken"
                })
                .unwrap();
            assert_eq!(
                children[0].container,
                Some(rootlight_ir::ContainerRef::Entity(owner.id))
            );
            let field = "child: string";
            let start = text.find(field).unwrap();
            let written = at(start, start + "child".len());
            let full = at(start, start + field.len());
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            assert_eq!(
                sites[0].target,
                OccurrenceTarget::Resolved {
                    symbol: children[0].id
                }
            );
            assert_eq!(sites[0].evidence.source.as_ref(), Some(&written));
            assert_eq!(sites[0].enclosing, Some(children[0].id));
            assert!(
                doc.relations
                    .iter()
                    .any(|edge| edge.predicate == RelationPredicate::Contains
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(children[0].id)
                        && edge.evidence.source.as_ref() == Some(&full))
            );
        } else {
            assert!(
                children.is_empty(),
                "{mode:?}: a refused Scope certificate cannot adopt a nearby declaration or Module"
            );
            for domain in [
                FactDomain::Entities,
                FactDomain::Occurrences,
                FactDomain::Relations,
            ] {
                assert!(doc.skipped_regions.iter().any(|gap| gap.domain == domain
                    && gap.detail == "typescript-function-type-return-field-owner-unavailable"));
            }
        }
    }
}

#[test]
fn typescript_interface_field_function_returns_keep_native_owners_and_project_bindings() {
    for path in [
        "src/interface-function-return.ts",
        "test/interface-function-return.tsx",
    ] {
        for imported in [false, true] {
            let prefix = if imported {
                "import { supplied as render } from './provided';"
            } else {
                "function render() { return 1; }"
            };
            let interface_text = "interface Options<T> {\n  left: () => { render: T; value: string }\n  right?: (input: T) => { render: string; value: number }\n  readonly last: () => { render: boolean; readonly value: T }\n  legacy?: number\n}";
            let text = format!(
                "{prefix}\ntype Existing<U> = {{ data: U }};\ndescribe(\"owners\", () => {{\n{interface_text}\n}});\nconst before = render; function use() {{ return render(); }}\nconst absent = value;\n"
            );
            let fixture = ProjectFixture::new(
                [
                    path,
                    if path.starts_with("test/") {
                        "test/provided.ts"
                    } else {
                        "src/provided.ts"
                    },
                ],
                [text.as_str(), "export function supplied() { return 1; }"],
                SemanticProjectLanguage::TypeScript,
            );
            let limits = real_parser_limits();
            let provider = Arc::new(real_parser());
            let request = AnalysisRequest::new_with_parse_context(
                GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
                LanguageId::new("typescript").unwrap(),
                EncodingId::utf8(),
                Vec::new(),
                AnalysisTier::TierD,
                fixture.build_context,
                &limits,
            )
            .unwrap()
            .with_generated_status(false);
            let parsed = rootlight_adapter_sdk::execute_parse(
                provider.as_ref(),
                &request.to_parse_request(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let structural = TreeSitterAnalyzer::new(
                provider,
                producer_identity(),
                LanguageId::new("typescript").unwrap(),
                "typescript",
                content_hash(b"real-parser-binary"),
            )
            .unwrap();
            let native = execute_analysis(
                &structural,
                &request,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let project = analyze_with_real_parser(&fixture);
            let file = fixture.snapshots[0].file();
            let at = |start, end| {
                SourceRef::new(
                    fixture.sources[0].repository(),
                    fixture.sources[0].generation(),
                    span(file, start, end),
                    fixture.sources[0].content_hash(),
                    None,
                )
            };
            let declaration = |start, end, label: &str| {
                let selected = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Declaration
                            && fact.syntax_kind().as_str() == label
                            && fact.span() == span(file, start, end)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1, "exact native declaration {label}");
                selected[0].local_id()
            };
            let capture = |start, end, parent, label: &str| {
                let selected = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Occurrence
                            && fact.syntax_kind().as_str() == label
                            && fact.span() == span(file, start, end)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1, "exact native name capture {label}");
                assert_eq!(selected[0].parent(), Some(parent));
            };
            let interface_start = text.find(interface_text).unwrap();
            let interface_name = interface_start + "interface ".len();
            let interface_decl = declaration(
                interface_start,
                interface_start + interface_text.len(),
                "typescript.interface.declaration",
            );
            capture(
                interface_name,
                interface_name + "Options".len(),
                interface_decl,
                "typescript.type_identifier.definition",
            );
            let fields = [
                (
                    "left",
                    "left: () => { render: T; value: string }",
                    "render: T",
                    "value: string",
                ),
                (
                    "right",
                    "right?: (input: T) => { render: string; value: number }",
                    "render: string",
                    "value: number",
                ),
                (
                    "last",
                    "readonly last: () => { render: boolean; readonly value: T }",
                    "render: boolean",
                    "readonly value: T",
                ),
            ];
            for (outer, full, first, second) in fields {
                let start = text.find(full).unwrap();
                assert_eq!(&text[start..start + full.len()], full);
                assert!(full.ends_with('}') && full.contains("=>"));
                let outer_decl =
                    declaration(start, start + full.len(), "typescript.field.declaration");
                assert_eq!(
                    parsed
                        .facts()
                        .iter()
                        .find(|fact| fact.local_id() == outer_decl)
                        .unwrap()
                        .parent(),
                    Some(interface_decl)
                );
                let outer_name = start + full.find(outer).unwrap();
                capture(
                    outer_name,
                    outer_name + outer.len(),
                    outer_decl,
                    "typescript.property_identifier.definition",
                );
                let lambda_start = start + full.find('(').unwrap();
                let scopes = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.kind() == SyntaxFactKind::Scope
                            && fact.syntax_kind().as_str() == "typescript.lambda.scope"
                            && fact.span() == span(file, lambda_start, start + full.len())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(scopes.len(), 1);
                assert_eq!(scopes[0].parent(), Some(outer_decl));
                let lambda = scopes[0].local_id();
                for written in [first, second] {
                    let inner = start + full.find(written).unwrap();
                    assert_eq!(&text[inner..inner + written.len()], written);
                    let child =
                        declaration(inner, inner + written.len(), "typescript.field.declaration");
                    assert_eq!(
                        parsed
                            .facts()
                            .iter()
                            .find(|fact| fact.local_id() == child)
                            .unwrap()
                            .parent(),
                        Some(lambda)
                    );
                    let name = written
                        .strip_prefix("readonly ")
                        .unwrap_or(written)
                        .split(':')
                        .next()
                        .unwrap();
                    let name_start = inner + written.find(name).unwrap();
                    capture(
                        name_start,
                        name_start + name.len(),
                        child,
                        "typescript.interface_field.property_identifier.definition",
                    );
                }
            }
            let select = |doc: &rootlight_ir::NormalizedIrDocument, project_definitions: bool| {
                let binding = |kind, name: &str, start, context_start, full: &str, label: &str| {
                    let written = at(start, start + name.len());
                    let context = at(context_start, context_start + full.len());
                    let definitions = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition && site.source == written
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(definitions.len(), 1);
                    let site = definitions[0];
                    assert_eq!(site.syntax_kind, label);
                    assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                    assert_eq!(
                        site.evidence.source.as_ref(),
                        Some(if project_definitions {
                            &written
                        } else {
                            &context
                        })
                    );
                    let OccurrenceTarget::Resolved { symbol } = site.target else {
                        panic!("written Definition resolves")
                    };
                    let entities = doc
                        .entities
                        .iter()
                        .filter(|entity| entity.id == symbol)
                        .collect::<Vec<_>>();
                    assert_eq!(entities.len(), 1);
                    let entity = entities[0];
                    assert_eq!(entity.kind, kind);
                    assert_eq!(entity.canonical_name, name);
                    assert_eq!(entity.evidence.source.as_ref(), Some(&context));
                    let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                        panic!("actual Entity owner")
                    };
                    assert_eq!(
                        site.enclosing,
                        Some(if project_definitions { symbol } else { parent })
                    );
                    let owner = doc
                        .entities
                        .iter()
                        .find(|entity| entity.id == parent)
                        .unwrap();
                    let structure = (
                        entity.kind,
                        entity.canonical_name.clone(),
                        site.source.clone(),
                        entity.evidence.source.clone(),
                        owner.kind,
                        owner.canonical_name.clone(),
                        owner.evidence.source.clone(),
                    );
                    (symbol, parent, structure)
                };
                let owned = |parent, child, predicate, start, full: &str| {
                    let edges = doc
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == predicate
                                && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent)
                                && edge.object == rootlight_ir::RelationEndpoint::Entity(child)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(edges.len(), 1);
                    assert_eq!(
                        edges[0].evidence.source.as_ref(),
                        Some(&at(start, start + full.len()))
                    );
                };
                let (interface, module, _) = binding(
                    EntityKind::Interface,
                    "Options",
                    interface_name,
                    interface_start,
                    interface_text,
                    "typescript.type_identifier.definition",
                );
                assert!(
                    doc.entities
                        .iter()
                        .any(|entity| entity.id == module && entity.kind == EntityKind::Module)
                );
                let legacy_owner_edge = if project_definitions {
                    RelationPredicate::Declares
                } else {
                    RelationPredicate::Contains
                };
                owned(
                    module,
                    interface,
                    legacy_owner_edge,
                    interface_start,
                    interface_text,
                );
                let mut inner_ids = BTreeSet::new();
                let mut outer_ids = BTreeSet::new();
                let mut field_structures = Vec::new();
                for (outer, full, first, second) in fields {
                    let start = text.find(full).unwrap();
                    let (parent, owner, structure) = binding(
                        EntityKind::Field,
                        outer,
                        start + full.find(outer).unwrap(),
                        start,
                        full,
                        "typescript.property_identifier.definition",
                    );
                    assert_eq!(owner, interface);
                    assert!(outer_ids.insert(parent));
                    field_structures.push(structure);
                    owned(interface, parent, legacy_owner_edge, start, full);
                    for written in [first, second] {
                        let inner = start + full.find(written).unwrap();
                        let name = written
                            .strip_prefix("readonly ")
                            .unwrap_or(written)
                            .split(':')
                            .next()
                            .unwrap();
                        let (member, owner, structure) = binding(
                            EntityKind::Field,
                            name,
                            inner + written.find(name).unwrap(),
                            inner,
                            written,
                            "typescript.interface_field.property_identifier.definition",
                        );
                        assert_eq!(owner, parent);
                        assert!(inner_ids.insert(member));
                        field_structures.push(structure);
                        owned(parent, member, RelationPredicate::Contains, inner, written);
                    }
                }
                assert_eq!(outer_ids.len(), 3);
                assert_eq!(inner_ids.len(), 6);
                let alias_full = "type Existing<U> = { data: U };";
                let alias_start = text.find(alias_full).unwrap();
                let (alias, _, _) = binding(
                    EntityKind::TypeAlias,
                    "Existing",
                    alias_start + "type ".len(),
                    alias_start,
                    alias_full,
                    "typescript.type_identifier.definition",
                );
                let binder_start = alias_start + alias_full.find("<U>").unwrap() + 1;
                let (binder, owner, _) = binding(
                    EntityKind::TypeParameter,
                    "U",
                    binder_start,
                    binder_start,
                    "U",
                    "typescript.type_identifier.definition",
                );
                assert_eq!(owner, alias);
                if !project_definitions {
                    let use_start =
                        alias_start + alias_full.find("data: U").unwrap() + "data: ".len();
                    let uses = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::TypeUse
                                && site.source == at(use_start, use_start + 1)
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(uses.len(), 1);
                    assert_eq!(
                        uses[0].target,
                        OccurrenceTarget::Candidates {
                            symbols: vec![binder],
                            total_count: 1,
                            completeness: CoverageStatus::Complete,
                        }
                    );
                    assert_eq!(uses[0].confidence.get(), 399);
                }
                (
                    interface,
                    outer_ids,
                    inner_ids,
                    alias,
                    binder,
                    field_structures,
                )
            };
            let native_ids = select(native.document(), false);
            let project_ids = select(project.document(), true);
            assert_eq!(
                (project_ids.0, project_ids.3, project_ids.4),
                (native_ids.0, native_ids.3, native_ids.4),
                "shared Interface, Alias and binder identity recipes agree"
            );
            // Local Field scope discriminators differ across these established emitters.
            // Compare actual source ownership while every edge uses its document's IDs.
            assert_eq!(
                project_ids.5, native_ids.5,
                "native/project Field kinds, names, NAME/FULL sources and owner sources agree"
            );
            let doc = project.document();
            let function_name = if imported { "supplied" } else { "render" };
            let target_file = fixture.snapshots[usize::from(imported)].file();
            let function = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == function_name
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| source.span().file() == target_file)
                })
                .unwrap();
            assert!(!project_ids.2.contains(&function.id));
            let bare_start = text.find("absent = value").unwrap() + "absent = ".len();
            let bare = doc
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.source == at(bare_start, bare_start + "value".len())
                })
                .collect::<Vec<_>>();
            assert_eq!(bare.len(), 1);
            match &bare[0].target {
                OccurrenceTarget::Resolved { symbol } => assert!(!project_ids.2.contains(symbol)),
                OccurrenceTarget::Candidates {
                    symbols,
                    completeness,
                    ..
                } => {
                    assert_eq!(*completeness, CoverageStatus::Complete);
                    assert!(symbols.iter().all(|symbol| !project_ids.2.contains(symbol)));
                }
                OccurrenceTarget::Unresolved { .. } => {}
            }
            for (role, start) in [
                (
                    OccurrenceRole::Reference,
                    text.find("before = render").unwrap() + "before = ".len(),
                ),
                (
                    OccurrenceRole::CallSite,
                    text.find("return render();").unwrap() + "return ".len(),
                ),
            ] {
                let written = at(start, start + "render".len());
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| site.role == role && site.source == written)
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                assert_eq!(
                    sites[0].target,
                    OccurrenceTarget::Resolved {
                        symbol: function.id
                    }
                );
            }
        }
    }

    for refused in [
        "interface Wrong { box: <T>() => { hidden: T } }",
        "interface Wrong { box: () => ({ hidden: string }) }",
        "interface Wrong { box: (() => { hidden: string }) }",
        "interface Wrong { box: () => { hidden: string }[] }",
        "interface Wrong { box: () => { hidden: string } | null }",
        "interface Wrong { bo\\u0078: () => { hidden: string } }",
        "interface Wrong { box: () => { hidd\\u0065n: string } }",
        "interface Wrong { box: () => { hidden: string; hidden: number } }",
        "interface Wrong { box: () => { hidden: string }; box: () => { other: number } }",
        "interface Wrong { box: () => { nested: { hidden: string } } }",
    ] {
        let healthy = "interface Safe { direct: { retained: boolean } }";
        let text = format!("{healthy}\n{refused}\n");
        let fixture = ProjectFixture::new(
            ["src/refused-interface-returns.ts"],
            [text.as_str()],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let doc = output.document();
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let interface = doc
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Interface
                    && entity.canonical_name == "Safe"
                    && entity.evidence.source.as_ref() == Some(&at(0, healthy.len()))
            })
            .unwrap();
        let outer_full = "direct: { retained: boolean }";
        let outer_start = healthy.find(outer_full).unwrap();
        let outer = doc
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Field
                    && entity.canonical_name == "direct"
                    && entity.evidence.source.as_ref()
                        == Some(&at(outer_start, outer_start + outer_full.len()))
            })
            .unwrap();
        assert_eq!(
            outer.container,
            Some(rootlight_ir::ContainerRef::Entity(interface.id))
        );
        let full = "retained: boolean";
        let start = healthy.find(full).unwrap();
        let written = at(start, start + "retained".len());
        let sites = doc
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
            .collect::<Vec<_>>();
        assert_eq!(
            sites.len(),
            1,
            "{refused}: healthy direct route precedes refusal"
        );
        let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
            panic!("the healthy direct Interface Field resolves")
        };
        assert_eq!(sites[0].evidence.source.as_ref(), Some(&written));
        assert_eq!(sites[0].enclosing, Some(symbol));
        let field = doc
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(field.kind, EntityKind::Field);
        assert_eq!(
            field.evidence.source.as_ref(),
            Some(&at(start, start + full.len()))
        );
        assert_eq!(
            field.container,
            Some(rootlight_ir::ContainerRef::Entity(outer.id))
        );
        assert!(doc.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == rootlight_ir::RelationEndpoint::Entity(outer.id)
                && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                && edge.evidence.source.as_ref() == Some(&at(start, start + full.len()))
        }));
        assert!(
            !doc.entities.iter().any(|entity| {
                entity.kind == EntityKind::Field && entity.canonical_name == "hidden"
            }),
            "{refused}: unsupported source geometry cannot borrow the outer Field or Interface"
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InterfaceFunctionReturnOwnerMode {
    Healthy,
    MissingDefinition,
    DuplicateDefinition,
    WrongOwnerKind,
    WrongOwnerDefinition,
    OwnerAsScope,
    MissingOuterDefinition,
    DuplicateOuterDefinition,
    WrongOuterKind,
    WrongOuterDefinition,
    MovedOuterDefinition,
    WrongLambda,
    WrongLambdaKind,
    WrongParent,
    WrongGenericScope,
    WrongGenericSpan,
    WrongGenericKind,
    Unrooted,
    NarrowLambda,
    MovedDefinition,
    DuplicateFieldDefinition,
}

struct InterfaceFunctionReturnOwnerParser {
    capabilities: ParseCapabilities,
    mode: InterfaceFunctionReturnOwnerMode,
}

impl ParseProvider for InterfaceFunctionReturnOwnerParser {
    fn capabilities(&self) -> &ParseCapabilities {
        &self.capabilities
    }

    fn parse(
        &self,
        request: &ParseRequest<'_>,
        sink: &mut dyn SyntaxFactSink,
        cancellation: &Cancellation,
    ) -> Result<ParseReport, AdapterError> {
        cancellation.check()?;
        let text = std::str::from_utf8(request.source().bytes()).unwrap();
        let file = request.source().source_ref().span().file();
        let locate = |needle: &str| {
            let start = text.find(needle).unwrap();
            (start, start + needle.len())
        };
        let interface = locate("interface Broken<T> { box: () => { child: string } }");
        let name = locate("Broken");
        let outer = locate("box: () => { child: string }");
        let outer_name = locate("box");
        let lambda = locate("() => { child: string }");
        let child = locate("child: string");
        let good = locate(
            "interface Good { direct: { healthyDirect: number }; array: { healthyArray: number }[] }",
        );
        let good_name = locate("Good");
        let direct = locate("direct: { healthyDirect: number }");
        let direct_name = locate("direct");
        let healthy_direct = locate("healthyDirect: number");
        let array = locate("array: { healthyArray: number }[]");
        let array_name = locate("array");
        let healthy_array = locate("healthyArray: number");
        let fact = |id, parent, kind, range: (usize, usize), depth, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                span(file, range.0, range.1),
                depth,
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let generic_depth = if self.mode == InterfaceFunctionReturnOwnerMode::Unrooted {
            1
        } else {
            2
        };
        let owner_depth = generic_depth + 1;
        let field_parent = if self.mode == InterfaceFunctionReturnOwnerMode::WrongParent {
            3
        } else {
            6
        };
        let field_depth = if self.mode == InterfaceFunctionReturnOwnerMode::WrongParent {
            generic_depth + 1
        } else {
            owner_depth + 3
        };
        let mut facts = vec![
            fact(
                1,
                None,
                SyntaxFactKind::Root,
                (0, text.len()),
                0,
                "typescript.program.root",
            ),
            fact(
                2,
                Some(1),
                SyntaxFactKind::Module,
                (0, text.len()),
                1,
                "typescript.file.module",
            ),
            fact(
                3,
                Some(if self.mode == InterfaceFunctionReturnOwnerMode::Unrooted {
                    1
                } else {
                    2
                }),
                if self.mode == InterfaceFunctionReturnOwnerMode::WrongGenericKind {
                    SyntaxFactKind::Declaration
                } else {
                    SyntaxFactKind::Scope
                },
                if self.mode == InterfaceFunctionReturnOwnerMode::WrongGenericSpan {
                    (interface.0, interface.1 + 1)
                } else {
                    interface
                },
                generic_depth,
                if self.mode == InterfaceFunctionReturnOwnerMode::WrongGenericScope {
                    "typescript.block.scope"
                } else {
                    "typescript.interface.scope"
                },
            ),
            fact(
                4,
                Some(3),
                if self.mode == InterfaceFunctionReturnOwnerMode::OwnerAsScope {
                    SyntaxFactKind::Scope
                } else {
                    SyntaxFactKind::Declaration
                },
                interface,
                owner_depth,
                if self.mode == InterfaceFunctionReturnOwnerMode::OwnerAsScope {
                    "typescript.block.scope"
                } else if self.mode == InterfaceFunctionReturnOwnerMode::WrongOwnerKind {
                    "typescript.type_alias.declaration"
                } else {
                    "typescript.interface.declaration"
                },
            ),
            fact(
                10,
                Some(4),
                SyntaxFactKind::Declaration,
                outer,
                owner_depth + 1,
                if self.mode == InterfaceFunctionReturnOwnerMode::WrongOuterKind {
                    "typescript.variable.declaration"
                } else {
                    "typescript.field.declaration"
                },
            ),
            fact(
                6,
                Some(10),
                if self.mode == InterfaceFunctionReturnOwnerMode::WrongLambdaKind {
                    SyntaxFactKind::Declaration
                } else {
                    SyntaxFactKind::Scope
                },
                if self.mode == InterfaceFunctionReturnOwnerMode::NarrowLambda {
                    child
                } else {
                    lambda
                },
                owner_depth + 2,
                if self.mode == InterfaceFunctionReturnOwnerMode::WrongLambda {
                    "typescript.block.scope"
                } else {
                    "typescript.lambda.scope"
                },
            ),
            fact(
                7,
                Some(field_parent),
                SyntaxFactKind::Declaration,
                child,
                field_depth,
                "typescript.field.declaration",
            ),
            fact(
                8,
                Some(7),
                SyntaxFactKind::Occurrence,
                (child.0, child.0 + "child".len()),
                field_depth + 1,
                "typescript.interface_field.property_identifier.definition",
            ),
            fact(
                20,
                Some(2),
                SyntaxFactKind::Declaration,
                good,
                2,
                "typescript.interface.declaration",
            ),
            fact(
                21,
                Some(20),
                SyntaxFactKind::Occurrence,
                good_name,
                3,
                "typescript.type_identifier.definition",
            ),
            fact(
                22,
                Some(20),
                SyntaxFactKind::Declaration,
                direct,
                3,
                "typescript.field.declaration",
            ),
            fact(
                23,
                Some(22),
                SyntaxFactKind::Occurrence,
                direct_name,
                4,
                "typescript.property_identifier.definition",
            ),
            fact(
                24,
                Some(22),
                SyntaxFactKind::Declaration,
                healthy_direct,
                4,
                "typescript.field.declaration",
            ),
            fact(
                25,
                Some(24),
                SyntaxFactKind::Occurrence,
                (healthy_direct.0, healthy_direct.0 + "healthyDirect".len()),
                5,
                "typescript.interface_field.property_identifier.definition",
            ),
            fact(
                26,
                Some(20),
                SyntaxFactKind::Declaration,
                array,
                3,
                "typescript.field.declaration",
            ),
            fact(
                27,
                Some(26),
                SyntaxFactKind::Occurrence,
                array_name,
                4,
                "typescript.property_identifier.definition",
            ),
            fact(
                28,
                Some(26),
                SyntaxFactKind::Declaration,
                healthy_array,
                4,
                "typescript.field.declaration",
            ),
            fact(
                29,
                Some(28),
                SyntaxFactKind::Occurrence,
                (healthy_array.0, healthy_array.0 + "healthyArray".len()),
                5,
                "typescript.interface_field.property_identifier.definition",
            ),
        ];
        if !matches!(
            self.mode,
            InterfaceFunctionReturnOwnerMode::MissingDefinition
                | InterfaceFunctionReturnOwnerMode::OwnerAsScope
        ) {
            facts.push(fact(
                5,
                Some(4),
                SyntaxFactKind::Occurrence,
                if self.mode == InterfaceFunctionReturnOwnerMode::MovedDefinition {
                    (child.0, child.0 + "child".len())
                } else {
                    name
                },
                owner_depth + 1,
                if self.mode == InterfaceFunctionReturnOwnerMode::WrongOwnerDefinition {
                    "typescript.identifier.definition"
                } else {
                    "typescript.type_identifier.definition"
                },
            ));
        }
        if self.mode != InterfaceFunctionReturnOwnerMode::MissingOuterDefinition {
            facts.push(fact(
                11,
                Some(10),
                SyntaxFactKind::Occurrence,
                if self.mode == InterfaceFunctionReturnOwnerMode::MovedOuterDefinition {
                    (child.0, child.0 + "child".len())
                } else {
                    outer_name
                },
                owner_depth + 2,
                if self.mode == InterfaceFunctionReturnOwnerMode::WrongOuterDefinition {
                    "typescript.type_identifier.definition"
                } else {
                    "typescript.property_identifier.definition"
                },
            ));
        }
        if self.mode == InterfaceFunctionReturnOwnerMode::DuplicateDefinition {
            facts.push(fact(
                9,
                Some(4),
                SyntaxFactKind::Occurrence,
                name,
                owner_depth + 1,
                "typescript.type_identifier.definition",
            ));
        }
        if self.mode == InterfaceFunctionReturnOwnerMode::DuplicateOuterDefinition {
            facts.push(fact(
                12,
                Some(10),
                SyntaxFactKind::Occurrence,
                outer_name,
                owner_depth + 2,
                "typescript.property_identifier.definition",
            ));
        }
        if self.mode == InterfaceFunctionReturnOwnerMode::DuplicateFieldDefinition {
            facts.push(fact(
                9,
                Some(7),
                SyntaxFactKind::Occurrence,
                (child.0, child.0 + "child".len()),
                field_depth + 1,
                "typescript.interface_field.property_identifier.definition",
            ));
        }
        facts.sort_by_key(|fact| (fact.span(), fact.local_id()));
        sink.push(rootlight_adapter_sdk::SyntaxFactBatch::new(
            sink.next_sequence(),
            facts.clone(),
            Vec::new(),
        ))?;
        let usage = sink.staged_usage();
        WorkReport::new(
            CoverageReport::new(
                AnalysisTier::TierD,
                CoverageStatus::Complete,
                text.len(),
                text.len(),
                0,
                Vec::new(),
            )?,
            ResourceUsage::new(
                text.len(),
                facts.len(),
                facts.len(),
                facts.iter().map(SyntaxFact::depth).max().unwrap_or(0),
                None,
                usage,
            ),
            StreamEnd::new(sink.next_sequence(), usage),
        )
        .map_err(AdapterError::from)
    }
}

#[test]
fn typescript_interface_field_function_returns_require_their_exact_retained_field_chain() {
    let text = "interface Broken<T> { box: () => { child: string } }\ninterface Good { direct: { healthyDirect: number }; array: { healthyArray: number }[] }\n";
    for mode in [
        InterfaceFunctionReturnOwnerMode::Healthy,
        InterfaceFunctionReturnOwnerMode::MissingDefinition,
        InterfaceFunctionReturnOwnerMode::DuplicateDefinition,
        InterfaceFunctionReturnOwnerMode::WrongOwnerKind,
        InterfaceFunctionReturnOwnerMode::WrongOwnerDefinition,
        InterfaceFunctionReturnOwnerMode::OwnerAsScope,
        InterfaceFunctionReturnOwnerMode::MissingOuterDefinition,
        InterfaceFunctionReturnOwnerMode::DuplicateOuterDefinition,
        InterfaceFunctionReturnOwnerMode::WrongOuterKind,
        InterfaceFunctionReturnOwnerMode::WrongOuterDefinition,
        InterfaceFunctionReturnOwnerMode::MovedOuterDefinition,
        InterfaceFunctionReturnOwnerMode::WrongLambda,
        InterfaceFunctionReturnOwnerMode::WrongLambdaKind,
        InterfaceFunctionReturnOwnerMode::WrongParent,
        InterfaceFunctionReturnOwnerMode::WrongGenericScope,
        InterfaceFunctionReturnOwnerMode::WrongGenericSpan,
        InterfaceFunctionReturnOwnerMode::WrongGenericKind,
        InterfaceFunctionReturnOwnerMode::Unrooted,
        InterfaceFunctionReturnOwnerMode::NarrowLambda,
        InterfaceFunctionReturnOwnerMode::MovedDefinition,
        InterfaceFunctionReturnOwnerMode::DuplicateFieldDefinition,
    ] {
        let fixture = ProjectFixture::new(
            ["src/interface-return-owner.ts"],
            [text],
            SemanticProjectLanguage::TypeScript,
        );
        let parser: Arc<dyn ParseProvider> = Arc::new(InterfaceFunctionReturnOwnerParser {
            capabilities: FixtureParser::new().capabilities,
            mode,
        });
        let analyzer = SemanticProjectAnalyzer::new(
            fixture.language,
            parser,
            producer_identity(),
            content_hash(b"interface-function-return-owner-provider"),
            fixture.build_context,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &fixture.request(&real_parser_limits(), AnalysisTier::TierB),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let doc = output.document();
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let binding = |kind, name: &str, full: &str, expected_parent, label: &str, predicate| {
            let start = text.find(full).unwrap();
            let name_start = start + full.find(name).unwrap();
            let written = at(name_start, name_start + name.len());
            let context = at(start, start + full.len());
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1, "{mode:?} healthy/name {name}");
            let site = sites[0];
            assert_eq!(site.syntax_kind, label);
            assert_eq!(site.evidence.source.as_ref(), Some(&written));
            assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("a retained current owner/name resolves")
            };
            assert_eq!(site.enclosing, Some(symbol));
            let selected = doc
                .entities
                .iter()
                .filter(|entity| entity.id == symbol)
                .collect::<Vec<_>>();
            assert_eq!(selected.len(), 1);
            let entity = selected[0];
            assert_eq!(entity.kind, kind);
            assert_eq!(entity.evidence.source.as_ref(), Some(&context));
            assert_eq!(
                entity.container,
                Some(rootlight_ir::ContainerRef::Entity(expected_parent))
            );
            let edges = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == predicate
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(expected_parent)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                        && edge.evidence.source.as_ref() == Some(&context)
                })
                .collect::<Vec<_>>();
            assert_eq!(edges.len(), 1, "{mode:?} exact owner relation for {name}");
            symbol
        };
        let module = doc
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Module
                    && entity.evidence.source.as_ref() == Some(&at(0, text.len()))
            })
            .unwrap();
        let good = binding(
            EntityKind::Interface,
            "Good",
            "interface Good { direct: { healthyDirect: number }; array: { healthyArray: number }[] }",
            module.id,
            "typescript.type_identifier.definition",
            RelationPredicate::Declares,
        );
        let mut healthy_ids = BTreeSet::new();
        for (outer_name, outer_full, name, full) in [
            (
                "direct",
                "direct: { healthyDirect: number }",
                "healthyDirect",
                "healthyDirect: number",
            ),
            (
                "array",
                "array: { healthyArray: number }[]",
                "healthyArray",
                "healthyArray: number",
            ),
        ] {
            let parent = binding(
                EntityKind::Field,
                outer_name,
                outer_full,
                good,
                "typescript.property_identifier.definition",
                RelationPredicate::Declares,
            );
            let child = binding(
                EntityKind::Field,
                name,
                full,
                parent,
                "typescript.interface_field.property_identifier.definition",
                RelationPredicate::Contains,
            );
            assert!(healthy_ids.insert(child));
        }
        assert_eq!(
            healthy_ids.len(),
            2,
            "{mode:?} both legacy routes stay nonvacuous"
        );
        let child_start = text.find("child: string").unwrap();
        let child_full = at(child_start, child_start + "child: string".len());
        let children = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Field
                    && entity.evidence.source.as_ref() == Some(&child_full)
            })
            .collect::<Vec<_>>();
        if mode == InterfaceFunctionReturnOwnerMode::Healthy {
            let interface = binding(
                EntityKind::Interface,
                "Broken",
                "interface Broken<T> { box: () => { child: string } }",
                module.id,
                "typescript.type_identifier.definition",
                RelationPredicate::Declares,
            );
            let outer = binding(
                EntityKind::Field,
                "box",
                "box: () => { child: string }",
                interface,
                "typescript.property_identifier.definition",
                RelationPredicate::Declares,
            );
            let child = binding(
                EntityKind::Field,
                "child",
                "child: string",
                outer,
                "typescript.interface_field.property_identifier.definition",
                RelationPredicate::Contains,
            );
            assert_eq!(children.len(), 1);
            assert_eq!(children[0].id, child);
            assert!(!healthy_ids.contains(&child));
        } else {
            assert!(
                children.is_empty(),
                "{mode:?} cannot donate an Interface or Module owner"
            );
            for site in doc.occurrences.iter().filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source == at(child_start, child_start + "child".len())
                    && site.syntax_kind
                        == "typescript.interface_field.property_identifier.definition"
            }) {
                assert!(
                    matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                    "{mode:?} cannot donate another declaration target"
                );
            }
            for domain in [
                FactDomain::Entities,
                FactDomain::Occurrences,
                FactDomain::Relations,
            ] {
                assert!(
                    doc.skipped_regions.iter().any(|gap| {
                        gap.domain == domain
                            && gap.source == child_full
                            && gap.detail == "typescript-interface-field-owner-unavailable"
                    }),
                    "{mode:?} {domain:?}"
                );
            }
        }
    }
}

#[test]
fn typescript_parameter_intersections_keep_actual_owners_and_project_bindings() {
    struct WrittenParameter {
        name: &'static str,
        full: &'static str,
        callable_name: &'static str,
        callable: &'static str,
        properties: &'static [(&'static str, &'static str)],
    }
    let parameters: &[WrittenParameter] = &[
        WrittenParameter {
            name: "node",
            full: "node: Base /* & opaque */ & { readonly shared: number; only?: string }",
            callable_name: "first",
            callable: "function first(node: Base /* & opaque */ & { readonly shared: number; only?: string }) { return node; }",
            properties: &[
                ("shared", "readonly shared: number"),
                ("only", "only?: string"),
            ],
        },
        WrittenParameter {
            name: "options",
            full: "options?: { callable?: boolean } & Wrap<\"opaque & , ; = | ?\">",
            callable_name: "second",
            callable: "async function second(options?: { callable?: boolean } & Wrap<\"opaque & , ; = | ?\">) { return options; }",
            properties: &[("callable", "callable?: boolean")],
        },
        WrittenParameter {
            name: "options",
            full: "options: { functional?: never } & Wrap<T>",
            callable_name: "ambient",
            callable: "function ambient<T>(options: { functional?: never } & Wrap<T>): void;",
            properties: &[("functional", "functional?: never")],
        },
        WrittenParameter {
            name: "c",
            full: "c: { before: string } & Base & { after: number }",
            callable_name: "several",
            callable: "function several(c: { before: string } & Base & { after: number }) { return c; }",
            properties: &[("before", "before: string"), ("after", "after: number")],
        },
        WrittenParameter {
            name: "λ",
            full: "λ: & (Base | ((value: Base) => unknown)) & { imported: boolean }",
            callable_name: "opaque",
            callable: "function opaque(λ: & (Base | ((value: Base) => unknown)) & { imported: boolean }) { return λ; }",
            properties: &[("imported", "imported: boolean")],
        },
    ];
    for path in ["src/intersections.ts", "test/intersections.tsx"] {
        for bom in [false, true] {
            let text = [
            if bom { "\u{feff}" } else { "" },
            "// \u{394}\u{1f642}\nimport { imported } from './library';\nconst shared = 1;\nfunction callable() { return 1; }\ntype Base = { base: string };\ntype Wrap<T> = T;\n",
            parameters[0].callable, "\n", parameters[1].callable, "\n",
            parameters[2].callable, "\n", parameters[3].callable, "\n",
            parameters[4].callable, "\n",
            "const oldArrow = (previous: { directOld: string }) => previous;\nconst kept: { legacy: boolean } = { legacy: true };\nshared; callable(); imported(); only; only(); functional; functional(); before; before(); after; after(); directOld; directOld();\n",
        ].concat();
            let library_path = if path.starts_with("test/") {
                "test/library.ts"
            } else {
                "src/library.ts"
            };
            let fixture = ProjectFixture::new(
                [path, library_path],
                [text.as_str(), "export function imported() { return 2; }"],
                SemanticProjectLanguage::TypeScript,
            );
            let limits = real_parser_limits();
            let provider = Arc::new(real_parser());
            let request = AnalysisRequest::new_with_parse_context(
                GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
                LanguageId::new("typescript").unwrap(),
                EncodingId::utf8(),
                Vec::new(),
                AnalysisTier::TierD,
                fixture.build_context,
                &limits,
            )
            .unwrap()
            .with_generated_status(false);
            let parsed = rootlight_adapter_sdk::execute_parse(
                provider.as_ref(),
                &request.to_parse_request(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let analyzer = TreeSitterAnalyzer::new(
                provider,
                producer_identity(),
                LanguageId::new("typescript").unwrap(),
                "typescript",
                content_hash(b"real-parser-binary"),
            )
            .unwrap();
            let native = execute_analysis(
                &analyzer,
                &request,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let project = analyze_with_real_parser(&fixture);
            let file = fixture.snapshots[0].file();
            let at = |start, end| {
                SourceRef::new(
                    fixture.sources[0].repository(),
                    fixture.sources[0].generation(),
                    span(file, start, end),
                    fixture.sources[0].content_hash(),
                    None,
                )
            };
            let select = |doc: &rootlight_ir::NormalizedIrDocument, project_definitions: bool| {
                let mut owners = BTreeSet::new();
                let mut fields = BTreeSet::new();
                let mut bindings = Vec::new();
                let mut structures = Vec::new();
                let mut functions = BTreeSet::new();
                for parameter in parameters {
                    let full = parameter.full;
                    let name = parameter.name;
                    let start = text.find(full).unwrap();
                    let written = at(start, start + name.len());
                    let parameter_declarations = parsed
                        .facts()
                        .iter()
                        .filter(|fact| {
                            fact.kind() == SyntaxFactKind::Declaration
                                && fact.syntax_kind().as_str() == "typescript.parameter.declaration"
                                && fact.span() == written.span()
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(parameter_declarations.len(), 1);
                    let declaration = parameter_declarations[0];
                    let metadata = parsed
                        .facts()
                        .iter()
                        .filter(|fact| {
                            fact.kind() == SyntaxFactKind::Signature
                                && fact.syntax_kind().as_str()
                                    == "typescript.parameter_field_owner.signature"
                                && fact.span() == span(file, start, start + full.len())
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(metadata.len(), 1);
                    assert_eq!(metadata[0].parent(), declaration.parent());
                    let definitions = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition && site.source == written
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(definitions.len(), 1);
                    let definition = definitions[0];
                    assert_eq!(definition.syntax_kind, "typescript.identifier.definition");
                    assert_eq!(definition.evidence.source.as_ref(), Some(&written));
                    let OccurrenceTarget::Resolved { symbol: owner } = definition.target else {
                        panic!("the NAME Parameter resolves to its actual retained Entity")
                    };
                    let entity = doc
                        .entities
                        .iter()
                        .find(|entity| entity.id == owner)
                        .unwrap();
                    assert_eq!(entity.kind, EntityKind::Parameter);
                    assert_eq!(entity.canonical_name, name);
                    assert_eq!(entity.evidence.source.as_ref(), Some(&written));
                    let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                        panic!("actual Parameter semantic container")
                    };
                    assert_eq!(
                        definition.enclosing,
                        Some(if project_definitions { owner } else { parent })
                    );
                    assert!(doc.relations.iter().any(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(owner)
                            && edge.evidence.source.as_ref() == Some(&written)
                    }));
                    let callable_start = text.find(parameter.callable).unwrap();
                    let callable_full =
                        at(callable_start, callable_start + parameter.callable.len());
                    let function = doc
                        .entities
                        .iter()
                        .find(|entity| entity.id == parent)
                        .unwrap();
                    assert_eq!(function.kind, EntityKind::Function);
                    assert_eq!(function.canonical_name, parameter.callable_name);
                    assert_eq!(function.evidence.source.as_ref(), Some(&callable_full));
                    let Some(rootlight_ir::ContainerRef::Entity(module)) = function.container
                    else {
                        panic!("the actual named Function retains its own Module container")
                    };
                    let module_entity = doc
                        .entities
                        .iter()
                        .find(|entity| entity.id == module)
                        .unwrap();
                    assert_eq!(module_entity.kind, EntityKind::Module);
                    assert_eq!(
                        module_entity.evidence.source.as_ref(),
                        Some(&at(0, text.len()))
                    );
                    let function_name =
                        callable_start + parameter.callable.find(parameter.callable_name).unwrap();
                    let function_written =
                        at(function_name, function_name + parameter.callable_name.len());
                    let function_sites = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition
                                && site.source == function_written
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(function_sites.len(), 1);
                    assert_eq!(
                        function_sites[0].target,
                        OccurrenceTarget::Resolved { symbol: parent }
                    );
                    assert_eq!(
                        function_sites[0].evidence.source.as_ref(),
                        Some(if project_definitions {
                            &function_written
                        } else {
                            &callable_full
                        })
                    );
                    assert_eq!(
                        function_sites[0].enclosing,
                        Some(if project_definitions { parent } else { module })
                    );
                    assert!(doc.relations.iter().any(|edge| {
                        edge.predicate
                            == if project_definitions {
                                RelationPredicate::Declares
                            } else {
                                RelationPredicate::Contains
                            }
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(module)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(parent)
                            && edge.evidence.source.as_ref() == Some(&callable_full)
                    }));
                    let raw_function = parsed
                        .facts()
                        .iter()
                        .find(|fact| {
                            fact.kind() == SyntaxFactKind::Declaration
                                && matches!(
                                    fact.syntax_kind().as_str(),
                                    "typescript.function.declaration"
                                        | "typescript.function_signature.declaration"
                                )
                                && fact.span() == callable_full.span()
                        })
                        .unwrap();
                    assert_eq!(metadata[0].parent(), Some(raw_function.local_id()));
                    assert!(functions.insert(parent));
                    assert!(owners.insert(owner));
                    bindings.push((start, owner));
                    for &(member_name, full_member) in parameter.properties {
                        let inner = start + full.find(full_member).unwrap();
                        let name_start = inner + full_member.find(member_name).unwrap();
                        let name_source = at(name_start, name_start + member_name.len());
                        let full_source = at(inner, inner + full_member.len());
                        let declarations = parsed
                            .facts()
                            .iter()
                            .filter(|fact| {
                                fact.kind() == SyntaxFactKind::Declaration
                                    && fact.syntax_kind().as_str() == "typescript.field.declaration"
                                    && fact.span() == full_source.span()
                            })
                            .collect::<Vec<_>>();
                        assert_eq!(declarations.len(), 1);
                        assert_eq!(declarations[0].parent(), metadata[0].parent());
                        assert_ne!(declarations[0].parent(), Some(declaration.local_id()));
                        let definitions = doc
                            .occurrences
                            .iter()
                            .filter(|site| {
                                site.role == OccurrenceRole::Definition
                                    && site.source == name_source
                            })
                            .collect::<Vec<_>>();
                        assert_eq!(definitions.len(), 1);
                        let definition = definitions[0];
                        assert_eq!(
                            definition.syntax_kind,
                            "typescript.parameter_field.property_identifier.definition"
                        );
                        assert_eq!(
                            definition.syntactic_text_hash,
                            content_hash(member_name.as_bytes())
                        );
                        assert_eq!(
                            definition.evidence.source.as_ref(),
                            Some(if project_definitions {
                                &name_source
                            } else {
                                &full_source
                            })
                        );
                        let OccurrenceTarget::Resolved { symbol } = definition.target else {
                            panic!(
                                "the written Field resolves only under its actual named Parameter"
                            )
                        };
                        let field = doc
                            .entities
                            .iter()
                            .find(|entity| entity.id == symbol)
                            .unwrap();
                        assert_eq!(field.kind, EntityKind::Field);
                        assert_eq!(field.canonical_name, member_name);
                        assert_eq!(
                            field.container,
                            Some(rootlight_ir::ContainerRef::Entity(owner))
                        );
                        assert_eq!(field.evidence.source.as_ref(), Some(&full_source));
                        assert_eq!(
                            definition.enclosing,
                            Some(if project_definitions { symbol } else { owner })
                        );
                        assert!(doc.relations.iter().any(|edge| {
                            edge.predicate == RelationPredicate::Contains
                                && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner)
                                && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                                && edge.evidence.source.as_ref() == Some(&full_source)
                        }));
                        assert!(fields.insert(symbol));
                        structures.push((
                            parameter.name.to_owned(),
                            written.clone(),
                            callable_full.clone(),
                            member_name.to_owned(),
                            definition.source.clone(),
                            full_source.clone(),
                        ));
                    }
                }
                assert_eq!(owners.len(), 5);
                assert_eq!(fields.len(), 7);
                assert_eq!(functions.len(), 5);
                let legacy_start = text.find("legacy: boolean").unwrap();
                let legacy = doc
                    .occurrences
                    .iter()
                    .find(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.source == at(legacy_start, legacy_start + "legacy".len())
                    })
                    .unwrap();
                assert_eq!(
                    legacy.syntax_kind,
                    "typescript.variable_field.property_identifier.definition"
                );
                let OccurrenceTarget::Resolved { symbol: legacy } = legacy.target else {
                    panic!("the pre-existing Variable-owned Field remains materialized")
                };
                assert!(!fields.contains(&legacy));
                let old_full = "directOld: string";
                let old_start = text.find(old_full).unwrap();
                let old_full_source = at(old_start, old_start + old_full.len());
                let old_site = doc
                    .occurrences
                    .iter()
                    .find(|site| {
                        site.role == OccurrenceRole::Definition
                            && site.source == at(old_start, old_start + "directOld".len())
                    })
                    .unwrap();
                assert_eq!(
                    old_site.syntax_kind,
                    "typescript.parameter_field.property_identifier.definition"
                );
                assert_eq!(
                    old_site.evidence.source.as_ref(),
                    Some(if project_definitions {
                        &old_site.source
                    } else {
                        &old_full_source
                    })
                );
                let OccurrenceTarget::Resolved { symbol: old_symbol } = old_site.target else {
                    panic!("the old direct-object arrow Field retains its actual Parameter")
                };
                let old_field = doc
                    .entities
                    .iter()
                    .find(|entity| entity.id == old_symbol)
                    .unwrap();
                let Some(rootlight_ir::ContainerRef::Entity(old_owner)) = old_field.container
                else {
                    panic!("old Field actual Parameter")
                };
                let old_parameter = doc
                    .entities
                    .iter()
                    .find(|entity| entity.id == old_owner)
                    .unwrap();
                assert_eq!(
                    old_field.evidence.source.as_ref(),
                    Some(&at(old_start, old_start + old_full.len()))
                );
                assert_eq!(
                    old_site.enclosing,
                    Some(if project_definitions {
                        old_symbol
                    } else {
                        old_owner
                    })
                );
                let Some(rootlight_ir::ContainerRef::Entity(old_parent)) = old_parameter.container
                else {
                    panic!("the old arrow Parameter retains its actual named Variable owner")
                };
                let old_variable = doc
                    .entities
                    .iter()
                    .find(|entity| entity.id == old_parent)
                    .unwrap();
                assert_eq!(old_variable.kind, EntityKind::Variable);
                assert_eq!(old_variable.canonical_name, "oldArrow");
                assert_eq!(old_parameter.kind, EntityKind::Parameter);
                assert_eq!(old_parameter.canonical_name, "previous");
                let old_parameter_start = text.find("previous: { directOld").unwrap();
                assert_eq!(
                    old_parameter.evidence.source.as_ref(),
                    Some(&at(
                        old_parameter_start,
                        old_parameter_start + "previous".len()
                    ))
                );
                assert!(doc.relations.iter().any(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(old_owner)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(old_symbol)
                        && edge.evidence.source.as_ref()
                            == Some(&at(old_start, old_start + old_full.len()))
                }));
                structures.push((
                    "previous".to_owned(),
                    old_parameter.evidence.source.clone().unwrap(),
                    old_field.evidence.source.clone().unwrap(),
                    "directOld".to_owned(),
                    old_site.source.clone(),
                    old_field.evidence.source.clone().unwrap(),
                ));
                assert!(fields.insert(old_symbol));
                (owners, fields, bindings, legacy, structures)
            };
            let native_ids = select(native.document(), false);
            let project_ids = select(project.document(), true);
            assert_eq!(
                project_ids.4, native_ids.4,
                "authored ownership/source structures agree using each document's own IDs"
            );
            let doc = project.document();
            for parameter in parameters
                .iter()
                .filter(|parameter| parameter.callable_name != "ambient")
            {
                let start = text.find(parameter.full).unwrap();
                let owner = project_ids
                    .2
                    .iter()
                    .find(|(written, _)| *written == start)
                    .unwrap()
                    .1;
                let function_start = text.find(parameter.callable).unwrap();
                let relative = parameter.callable.rfind(parameter.name).unwrap();
                let use_start = function_start + relative;
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Reference
                            && site.source == at(use_start, use_start + parameter.name.len())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                assert_eq!(
                    sites[0].target,
                    OccurrenceTarget::Resolved { symbol: owner }
                );
            }
            let shared = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Variable && entity.canonical_name == "shared"
                })
                .unwrap();
            let start = text.rfind("shared; callable();").unwrap();
            let site = doc
                .occurrences
                .iter()
                .find(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.source == at(start, start + "shared".len())
                })
                .unwrap();
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol: shared.id }
            );
            for (name, target_file) in [
                ("callable", file),
                ("imported", fixture.snapshots[1].file()),
            ] {
                let target = doc
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == EntityKind::Function
                            && entity.canonical_name == name
                            && entity
                                .evidence
                                .source
                                .as_ref()
                                .is_some_and(|source| source.span().file() == target_file)
                    })
                    .unwrap();
                let start = text.rfind(&format!("{name}();")).unwrap();
                let call = doc
                    .occurrences
                    .iter()
                    .find(|site| {
                        site.role == OccurrenceRole::CallSite
                            && site.source == at(start, start + name.len())
                    })
                    .unwrap();
                assert_eq!(
                    call.target,
                    OccurrenceTarget::Resolved { symbol: target.id }
                );
            }
            for (doc, selected) in [
                (native.document(), &native_ids),
                (project.document(), &project_ids),
            ] {
                for name in ["only", "functional", "before", "after", "directOld"] {
                    for (role, suffix) in [
                        (OccurrenceRole::Reference, ";"),
                        (OccurrenceRole::CallSite, "();"),
                    ] {
                        let needle = format!("{name}{suffix}");
                        let start = text.rfind(&needle).unwrap();
                        let sites = doc
                            .occurrences
                            .iter()
                            .filter(|site| {
                                site.role == role && site.source == at(start, start + name.len())
                            })
                            .collect::<Vec<_>>();
                        assert_eq!(sites.len(), 1);
                        match &sites[0].target {
                            OccurrenceTarget::Resolved { symbol } => {
                                assert!(!selected.1.contains(symbol))
                            }
                            OccurrenceTarget::Candidates {
                                symbols,
                                completeness,
                                ..
                            } => {
                                assert_eq!(*completeness, CoverageStatus::Complete);
                                assert!(symbols.iter().all(|symbol| !selected.1.contains(symbol)));
                            }
                            OccurrenceTarget::Unresolved { .. } => {}
                        }
                    }
                }
            }
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParameterIntersectionOwnerMode {
    Healthy,
    MissingMetadata,
    AmbiguousMetadata,
    WrongMetadataLabel,
    ClippedMetadata,
    MissingOwner,
    AmbiguousOwner,
    MissingDefinition,
    AmbiguousDefinition,
    WrongOwnerKind,
    WrongDefinitionLabel,
    OwnerAsScope,
    WrongFieldParent,
    WrongScope,
    UnrootedScope,
    WrongCallableLabel,
    WrongCallableKind,
    WrongScopeSpan,
    ArrowRoot,
    WrappedTarget,
    GenericTarget,
    UnionRoot,
    ConditionalRoot,
    MismatchedDelimiters,
}

fn parameter_intersection_mock_source(mode: ParameterIntersectionOwnerMode) -> &'static str {
    match mode {
        ParameterIntersectionOwnerMode::ArrowRoot => "arg: () => unknown & { child: string }",
        ParameterIntersectionOwnerMode::WrappedTarget => "arg: Base & ({ child: string })",
        ParameterIntersectionOwnerMode::GenericTarget => "arg: Base & Box<{ child: string }>",
        ParameterIntersectionOwnerMode::UnionRoot => "arg: Base | Other & { child: string }",
        ParameterIntersectionOwnerMode::ConditionalRoot => {
            "arg: Flag extends true ? Base & { child: string } : never"
        }
        ParameterIntersectionOwnerMode::MismatchedDelimiters => {
            "arg: Box<([)]> & { child: string }"
        }
        _ => "arg: Base & { child: string }",
    }
}

struct ParameterIntersectionOwnerParser {
    capabilities: ParseCapabilities,
    mode: ParameterIntersectionOwnerMode,
}

impl ParseProvider for ParameterIntersectionOwnerParser {
    fn capabilities(&self) -> &ParseCapabilities {
        &self.capabilities
    }

    fn parse(
        &self,
        request: &ParseRequest<'_>,
        sink: &mut dyn SyntaxFactSink,
        cancellation: &Cancellation,
    ) -> Result<ParseReport, AdapterError> {
        cancellation.check()?;
        let text = std::str::from_utf8(request.source().bytes()).unwrap();
        let file = request.source().source_ref().span().file();
        let locate = |needle: &str| {
            let start = text.find(needle).unwrap();
            (start, start + needle.len())
        };
        let fact = |id, parent, kind, range: (usize, usize), depth, label| {
            SyntaxFact::new(
                id,
                parent,
                kind,
                span(file, range.0, range.1),
                depth,
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        let mut facts = vec![
            fact(
                1,
                None,
                SyntaxFactKind::Root,
                (0, text.len()),
                0,
                "typescript.program.root",
            ),
            fact(
                2,
                Some(1),
                SyntaxFactKind::Module,
                (0, text.len()),
                1,
                "typescript.file.module",
            ),
        ];
        let broken_parameter = parameter_intersection_mock_source(self.mode);
        let broken_function = format!("function broken({broken_parameter}) {{ return arg; }}");
        for (base, owner, name, parameter, parameter_name, member, member_name, broken) in [
            (
                10,
                broken_function.as_str(),
                "broken",
                broken_parameter,
                "arg",
                "child: string",
                "child",
                true,
            ),
            (
                30,
                "function good(other: { healthy: number }) { return other; }",
                "good",
                "other: { healthy: number }",
                "other",
                "healthy: number",
                "healthy",
                false,
            ),
        ] {
            let owner_span = locate(owner);
            let owner_name = locate(name);
            let parameter_span = locate(parameter);
            let written_parameter = (parameter_span.0, parameter_span.0 + parameter_name.len());
            let member_span = locate(member);
            let mode = if broken {
                self.mode
            } else {
                ParameterIntersectionOwnerMode::Healthy
            };
            facts.extend([fact(
                base,
                Some(if mode == ParameterIntersectionOwnerMode::UnrootedScope {
                    1
                } else {
                    2
                }),
                SyntaxFactKind::Scope,
                if mode == ParameterIntersectionOwnerMode::WrongScopeSpan {
                    (0, text.len())
                } else {
                    owner_span
                },
                if mode == ParameterIntersectionOwnerMode::UnrootedScope {
                    1
                } else {
                    2
                },
                if mode == ParameterIntersectionOwnerMode::WrongScope {
                    "typescript.block.scope"
                } else {
                    "typescript.function.scope"
                },
            )]);
            let scope_depth = if mode == ParameterIntersectionOwnerMode::UnrootedScope {
                1
            } else {
                2
            };
            facts.extend([
                fact(
                    base + 1,
                    Some(base),
                    if mode == ParameterIntersectionOwnerMode::WrongCallableKind {
                        SyntaxFactKind::Scope
                    } else {
                        SyntaxFactKind::Declaration
                    },
                    owner_span,
                    scope_depth + 1,
                    if mode == ParameterIntersectionOwnerMode::WrongCallableLabel {
                        "typescript.method.declaration"
                    } else {
                        "typescript.function.declaration"
                    },
                ),
                fact(
                    base + 2,
                    Some(base + 1),
                    SyntaxFactKind::Occurrence,
                    owner_name,
                    scope_depth + 2,
                    "typescript.identifier.definition",
                ),
                fact(
                    base + 6,
                    Some(
                        if mode == ParameterIntersectionOwnerMode::WrongFieldParent {
                            base
                        } else {
                            base + 1
                        },
                    ),
                    SyntaxFactKind::Declaration,
                    member_span,
                    if mode == ParameterIntersectionOwnerMode::WrongFieldParent {
                        scope_depth + 1
                    } else {
                        scope_depth + 2
                    },
                    "typescript.field.declaration",
                ),
                fact(
                    base + 7,
                    Some(base + 6),
                    SyntaxFactKind::Occurrence,
                    (member_span.0, member_span.0 + member_name.len()),
                    if mode == ParameterIntersectionOwnerMode::WrongFieldParent {
                        scope_depth + 2
                    } else {
                        scope_depth + 3
                    },
                    "typescript.parameter_field.property_identifier.definition",
                ),
            ]);
            if mode != ParameterIntersectionOwnerMode::MissingOwner {
                facts.push(fact(
                    base + 3,
                    Some(base + 1),
                    if mode == ParameterIntersectionOwnerMode::OwnerAsScope {
                        SyntaxFactKind::Scope
                    } else {
                        SyntaxFactKind::Declaration
                    },
                    written_parameter,
                    scope_depth + 2,
                    if mode == ParameterIntersectionOwnerMode::OwnerAsScope {
                        "typescript.block.scope"
                    } else if mode == ParameterIntersectionOwnerMode::WrongOwnerKind {
                        "typescript.variable.declaration"
                    } else {
                        "typescript.parameter.declaration"
                    },
                ));
                if mode != ParameterIntersectionOwnerMode::MissingDefinition {
                    facts.push(fact(
                        base + 4,
                        Some(base + 3),
                        SyntaxFactKind::Occurrence,
                        written_parameter,
                        scope_depth + 3,
                        if mode == ParameterIntersectionOwnerMode::WrongDefinitionLabel {
                            "typescript.type_identifier.definition"
                        } else {
                            "typescript.identifier.definition"
                        },
                    ));
                }
            }
            if mode == ParameterIntersectionOwnerMode::AmbiguousOwner {
                facts.extend([
                    fact(
                        base + 8,
                        Some(base + 1),
                        SyntaxFactKind::Declaration,
                        written_parameter,
                        scope_depth + 2,
                        "typescript.parameter.declaration",
                    ),
                    fact(
                        base + 9,
                        Some(base + 8),
                        SyntaxFactKind::Occurrence,
                        written_parameter,
                        scope_depth + 3,
                        "typescript.identifier.definition",
                    ),
                ]);
            }
            if mode == ParameterIntersectionOwnerMode::AmbiguousDefinition {
                facts.push(fact(
                    base + 9,
                    Some(base + 3),
                    SyntaxFactKind::Occurrence,
                    written_parameter,
                    scope_depth + 3,
                    "typescript.type_identifier.definition",
                ));
            }
            if mode != ParameterIntersectionOwnerMode::MissingMetadata {
                let range = if mode == ParameterIntersectionOwnerMode::ClippedMetadata {
                    written_parameter
                } else {
                    parameter_span
                };
                let label = if mode == ParameterIntersectionOwnerMode::WrongMetadataLabel {
                    "typescript.parameter_field_owner_extra.signature"
                } else {
                    "typescript.parameter_field_owner.signature"
                };
                facts.push(fact(
                    base + 5,
                    Some(base + 1),
                    SyntaxFactKind::Signature,
                    range,
                    scope_depth + 2,
                    label,
                ));
                if mode == ParameterIntersectionOwnerMode::AmbiguousMetadata {
                    facts.push(fact(
                        base + 9,
                        Some(base + 1),
                        SyntaxFactKind::Signature,
                        parameter_span,
                        scope_depth + 2,
                        label,
                    ));
                }
            }
        }
        facts.sort_by_key(|fact| (fact.span(), fact.local_id()));
        sink.push(rootlight_adapter_sdk::SyntaxFactBatch::new(
            sink.next_sequence(),
            facts.clone(),
            Vec::new(),
        ))?;
        let usage = sink.staged_usage();
        WorkReport::new(
            CoverageReport::new(
                AnalysisTier::TierD,
                CoverageStatus::Complete,
                text.len(),
                text.len(),
                0,
                Vec::new(),
            )?,
            ResourceUsage::new(
                text.len(),
                facts.len(),
                facts.len(),
                facts.iter().map(SyntaxFact::depth).max().unwrap_or(0),
                None,
                usage,
            ),
            StreamEnd::new(sink.next_sequence(), usage),
        )
        .map_err(AdapterError::from)
    }
}

#[test]
fn typescript_parameter_intersections_require_exact_metadata_and_pure_operand_paths() {
    for mode in [
        ParameterIntersectionOwnerMode::Healthy,
        ParameterIntersectionOwnerMode::MissingMetadata,
        ParameterIntersectionOwnerMode::AmbiguousMetadata,
        ParameterIntersectionOwnerMode::WrongMetadataLabel,
        ParameterIntersectionOwnerMode::ClippedMetadata,
        ParameterIntersectionOwnerMode::MissingOwner,
        ParameterIntersectionOwnerMode::AmbiguousOwner,
        ParameterIntersectionOwnerMode::MissingDefinition,
        ParameterIntersectionOwnerMode::AmbiguousDefinition,
        ParameterIntersectionOwnerMode::WrongOwnerKind,
        ParameterIntersectionOwnerMode::WrongDefinitionLabel,
        ParameterIntersectionOwnerMode::OwnerAsScope,
        ParameterIntersectionOwnerMode::WrongFieldParent,
        ParameterIntersectionOwnerMode::WrongScope,
        ParameterIntersectionOwnerMode::UnrootedScope,
        ParameterIntersectionOwnerMode::WrongCallableLabel,
        ParameterIntersectionOwnerMode::WrongCallableKind,
        ParameterIntersectionOwnerMode::WrongScopeSpan,
        ParameterIntersectionOwnerMode::ArrowRoot,
        ParameterIntersectionOwnerMode::WrappedTarget,
        ParameterIntersectionOwnerMode::GenericTarget,
        ParameterIntersectionOwnerMode::UnionRoot,
        ParameterIntersectionOwnerMode::ConditionalRoot,
        ParameterIntersectionOwnerMode::MismatchedDelimiters,
    ] {
        let parameter = parameter_intersection_mock_source(mode);
        let text = format!(
            "function broken({parameter}) {{ return arg; }}\nfunction good(other: {{ healthy: number }}) {{ return other; }}\n"
        );
        let fixture = ProjectFixture::new(
            ["src/intersection-owner.ts"],
            [text.as_str()],
            SemanticProjectLanguage::TypeScript,
        );
        let parser: Arc<dyn ParseProvider> = Arc::new(ParameterIntersectionOwnerParser {
            capabilities: FixtureParser::new().capabilities,
            mode,
        });
        let analyzer = SemanticProjectAnalyzer::new(
            fixture.language,
            parser,
            producer_identity(),
            content_hash(b"parameter-intersection-owner-provider"),
            fixture.build_context,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &fixture.request(&real_parser_limits(), AnalysisTier::TierB),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let doc = output.document();
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let select = |name: &str, parameter_name: &str, member: &str| {
            let parameter = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Parameter && entity.canonical_name == parameter_name
                })
                .unwrap();
            let start = text.find(member).unwrap();
            let written = at(start, start + name.len());
            let full = at(start, start + member.len());
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Definition && site.source == written)
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1, "{mode:?} {name}");
            let site = sites[0];
            assert_eq!(
                site.syntax_kind,
                "typescript.parameter_field.property_identifier.definition"
            );
            assert_eq!(site.evidence.source.as_ref(), Some(&written));
            let OccurrenceTarget::Resolved { symbol } = site.target else {
                panic!("certified Parameter-owned Field resolves")
            };
            assert_eq!(site.enclosing, Some(symbol));
            let entity = doc
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            assert_eq!(entity.kind, EntityKind::Field);
            assert_eq!(
                entity.container,
                Some(rootlight_ir::ContainerRef::Entity(parameter.id))
            );
            assert_eq!(entity.evidence.source.as_ref(), Some(&full));
            assert!(doc.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(parameter.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&full)
            }));
            (parameter.id, symbol)
        };
        let healthy = select("healthy", "other", "healthy: number");
        let children = doc
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "child")
            .collect::<Vec<_>>();
        if mode == ParameterIntersectionOwnerMode::Healthy {
            let child = select("child", "arg", "child: string");
            assert_eq!(children.len(), 1);
            assert_ne!(healthy.0, child.0);
            assert_ne!(healthy.1, child.1);
        } else {
            assert!(
                children.is_empty(),
                "{mode:?} must not donate a callable or Module owner"
            );
            let start = text.find("child: string").unwrap();
            for domain in [
                FactDomain::Entities,
                FactDomain::Occurrences,
                FactDomain::Relations,
            ] {
                assert!(
                    doc.skipped_regions.iter().any(|gap| {
                        gap.domain == domain
                            && gap.source == at(start, start + "child: string".len())
                            && gap.detail == "typescript-parameter-field-owner-unavailable"
                    }),
                    "{mode:?} {domain:?}"
                );
            }
        }
    }
}

#[test]
fn typescript_function_return_operators_keep_actual_functions_and_value_bindings() {
    struct WrittenFunction {
        name: &'static str,
        full: &'static str,
        declaration: &'static str,
        fields: &'static [(&'static str, &'static str)],
    }
    let functions: &[WrittenFunction] = &[
        WrittenFunction {
            name: "stable",
            full: "function stable(): Box<Base> & { [key: string]: Function } & { readonly $stable: boolean; only: string } { throw 0; }",
            declaration: "typescript.function.declaration",
            fields: &[
                ("$stable", "readonly $stable: boolean"),
                ("only", "only: string"),
            ],
        },
        WrittenFunction {
            name: "maybe",
            full: "function maybe(): { readonly proxy: number } | null | { other: string } { return null; }",
            declaration: "typescript.function.declaration",
            fields: &[
                ("proxy", "readonly proxy: number"),
                ("other", "other: string"),
            ],
        },
        WrittenFunction {
            name: "ambient",
            full: "function ambient(): null | { supplied: number };",
            declaration: "typescript.function_signature.declaration",
            fields: &[("supplied", "supplied: number")],
        },
        WrittenFunction {
            name: "ambientStable",
            full: "function ambientStable(): { head: number } & Box<Base>;",
            declaration: "typescript.function_signature.declaration",
            fields: &[("head", "head: number")],
        },
    ];
    for path in ["src/return-operators.ts", "test/return-operators.tsx"] {
        for bom in [false, true] {
            let text = [
                if bom { "\u{feff}" } else { "" },
                "// \u{3bb}\u{1f642}\nimport { supplied } from './provided';\nconst proxy = 1;\nfunction $stable() { return 2; }\ntype Base = {};\ntype Box<T> = T;\n",
                functions[0].full, "\n", functions[1].full, "\ndeclare ",
                functions[2].full, "\ndeclare ", functions[3].full, "\n",
                "const kept: { legacy: boolean } = { legacy: true };\nproxy; $stable(); supplied(); only; only(); other; other(); head; head();\n",
            ].concat();
            let library_path = if path.starts_with("test/") {
                "test/provided.ts"
            } else {
                "src/provided.ts"
            };
            let fixture = ProjectFixture::new(
                [path, library_path],
                [text.as_str(), "export function supplied() { return 3; }"],
                SemanticProjectLanguage::TypeScript,
            );
            let limits = real_parser_limits();
            let provider = Arc::new(real_parser());
            let request = AnalysisRequest::new_with_parse_context(
                GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
                LanguageId::new("typescript").unwrap(),
                EncodingId::utf8(),
                Vec::new(),
                AnalysisTier::TierD,
                fixture.build_context,
                &limits,
            )
            .unwrap()
            .with_generated_status(false);
            let parsed = rootlight_adapter_sdk::execute_parse(
                provider.as_ref(),
                &request.to_parse_request(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let analyzer = TreeSitterAnalyzer::new(
                provider,
                producer_identity(),
                LanguageId::new("typescript").unwrap(),
                "typescript",
                content_hash(b"real-parser-binary"),
            )
            .unwrap();
            let native = execute_analysis(
                &analyzer,
                &request,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            let project = analyze_with_real_parser(&fixture);
            let file = fixture.snapshots[0].file();
            let at = |start, end| {
                SourceRef::new(
                    fixture.sources[0].repository(),
                    fixture.sources[0].generation(),
                    span(file, start, end),
                    fixture.sources[0].content_hash(),
                    None,
                )
            };
            let select = |doc: &rootlight_ir::NormalizedIrDocument, project_definitions: bool| {
                let binding = |name: &str, full: &str, start, name_start, kind, label: &str| {
                    let written = at(name_start, name_start + name.len());
                    let context = at(start, start + full.len());
                    let definitions = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == OccurrenceRole::Definition && site.source == written
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(definitions.len(), 1, "{name} project={project_definitions}");
                    let definition = definitions[0];
                    assert_eq!(definition.syntax_kind, label);
                    assert_eq!(
                        definition.syntactic_text_hash,
                        content_hash(name.as_bytes())
                    );
                    assert_eq!(
                        definition.evidence.source.as_ref(),
                        Some(if project_definitions {
                            &written
                        } else {
                            &context
                        })
                    );
                    let OccurrenceTarget::Resolved { symbol } = definition.target else {
                        panic!("written Definition resolves")
                    };
                    let entity = doc
                        .entities
                        .iter()
                        .find(|entity| entity.id == symbol)
                        .unwrap();
                    assert_eq!(entity.kind, kind);
                    assert_eq!(entity.canonical_name, name);
                    assert_eq!(entity.evidence.source.as_ref(), Some(&context));
                    let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container else {
                        panic!("actual materialized Entity owner")
                    };
                    assert_eq!(
                        definition.enclosing,
                        Some(if project_definitions { symbol } else { parent })
                    );
                    (symbol, parent)
                };
                let owned = |parent, child, predicate, start, full: &str| {
                    let edges = doc
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == predicate
                                && edge.subject == rootlight_ir::RelationEndpoint::Entity(parent)
                                && edge.object == rootlight_ir::RelationEndpoint::Entity(child)
                                && edge.evidence.source.as_ref()
                                    == Some(&at(start, start + full.len()))
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(edges.len(), 1);
                };
                let mut owners = BTreeSet::new();
                let mut members = BTreeSet::new();
                let mut structures = Vec::new();
                for function in functions {
                    let start = text.find(function.full).unwrap();
                    let function_name = start + function.full.find(function.name).unwrap();
                    let (owner, module) = binding(
                        function.name,
                        function.full,
                        start,
                        function_name,
                        EntityKind::Function,
                        "typescript.identifier.definition",
                    );
                    assert!(owners.insert(owner));
                    let module_entity = doc
                        .entities
                        .iter()
                        .find(|entity| entity.id == module)
                        .unwrap();
                    assert_eq!(module_entity.kind, EntityKind::Module);
                    assert_eq!(
                        module_entity.evidence.source.as_ref(),
                        Some(&at(0, text.len()))
                    );
                    assert_eq!(
                        module_entity.container,
                        Some(rootlight_ir::ContainerRef::File(file))
                    );
                    owned(
                        module,
                        owner,
                        if project_definitions {
                            RelationPredicate::Declares
                        } else {
                            RelationPredicate::Contains
                        },
                        start,
                        function.full,
                    );
                    let declarations = parsed
                        .facts()
                        .iter()
                        .filter(|fact| {
                            fact.kind() == SyntaxFactKind::Declaration
                                && fact.syntax_kind().as_str() == function.declaration
                                && fact.span() == span(file, start, start + function.full.len())
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(declarations.len(), 1);
                    for &(name, field) in function.fields {
                        let inner = start + function.full.find(field).unwrap();
                        let name_start = inner + field.find(name).unwrap();
                        let declarations_for_field = parsed
                            .facts()
                            .iter()
                            .filter(|fact| {
                                fact.kind() == SyntaxFactKind::Declaration
                                    && fact.syntax_kind().as_str() == "typescript.field.declaration"
                                    && fact.span() == span(file, inner, inner + field.len())
                            })
                            .collect::<Vec<_>>();
                        assert_eq!(declarations_for_field.len(), 1);
                        assert_eq!(
                            declarations_for_field[0].parent(),
                            Some(declarations[0].local_id())
                        );
                        let (member, parent) = binding(
                            name,
                            field,
                            inner,
                            name_start,
                            EntityKind::Field,
                            "typescript.function_return_field.property_identifier.definition",
                        );
                        assert_eq!(parent, owner);
                        assert!(members.insert(member));
                        owned(owner, member, RelationPredicate::Contains, inner, field);
                        structures.push((
                            function.name.to_owned(),
                            at(start, start + function.full.len()),
                            name.to_owned(),
                            at(name_start, name_start + name.len()),
                            at(inner, inner + field.len()),
                        ));
                    }
                }
                assert_eq!(owners.len(), 4);
                assert_eq!(members.len(), 6);
                let index = text.find("[key: string]: Function").unwrap();
                let index_end = index + "[key: string]: Function".len();
                assert!(
                    !doc.entities.iter().any(|entity| {
                        entity.kind == EntityKind::Field
                            && entity.evidence.source.as_ref().is_some_and(|source| {
                                source.span().file() == file
                                    && index <= usize::try_from(source.span().start_byte()).unwrap()
                                    && usize::try_from(source.span().end_byte()).unwrap()
                                        <= index_end
                            })
                    }),
                    "the index-signature peer supplies no invented ordinary Field"
                );
                let legacy_full = "kept: { legacy: boolean } = { legacy: true }";
                let legacy_start = text.find(legacy_full).unwrap();
                let (legacy_owner, module) = binding(
                    "kept",
                    legacy_full,
                    legacy_start,
                    legacy_start,
                    EntityKind::Variable,
                    "typescript.identifier.definition",
                );
                owned(
                    module,
                    legacy_owner,
                    if project_definitions {
                        RelationPredicate::Declares
                    } else {
                        RelationPredicate::Contains
                    },
                    legacy_start,
                    legacy_full,
                );
                let legacy_field = "legacy: boolean";
                let legacy_start = legacy_start + legacy_full.find(legacy_field).unwrap();
                let (legacy, parent) = binding(
                    "legacy",
                    legacy_field,
                    legacy_start,
                    legacy_start,
                    EntityKind::Field,
                    "typescript.variable_field.property_identifier.definition",
                );
                assert_eq!(parent, legacy_owner);
                owned(
                    legacy_owner,
                    legacy,
                    RelationPredicate::Contains,
                    legacy_start,
                    legacy_field,
                );
                (owners, members, structures)
            };
            let native_ids = select(native.document(), false);
            let project_ids = select(project.document(), true);
            assert_eq!(
                native_ids.2, project_ids.2,
                "authored structures agree independently of producer-local IDs"
            );
            for (doc, ids) in [
                (native.document(), &native_ids),
                (project.document(), &project_ids),
            ] {
                for site in doc
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::CallSite)
                {
                    match &site.target {
                        OccurrenceTarget::Resolved { symbol } => assert!(!ids.1.contains(symbol)),
                        OccurrenceTarget::Candidates { symbols, .. } => {
                            assert!(symbols.iter().all(|symbol| !ids.1.contains(symbol)))
                        }
                        OccurrenceTarget::Unresolved { .. } => {}
                    }
                }
                for name in ["only", "other", "head"] {
                    for (role, suffix) in [
                        (OccurrenceRole::Reference, ";"),
                        (OccurrenceRole::CallSite, "();"),
                    ] {
                        let needle = format!("{name}{suffix}");
                        let start = text.rfind(&needle).unwrap();
                        let sites = doc
                            .occurrences
                            .iter()
                            .filter(|site| {
                                site.role == role && site.source == at(start, start + name.len())
                            })
                            .collect::<Vec<_>>();
                        assert_eq!(sites.len(), 1);
                        match &sites[0].target {
                            OccurrenceTarget::Resolved { symbol } => {
                                assert!(!ids.1.contains(symbol))
                            }
                            OccurrenceTarget::Candidates {
                                symbols,
                                completeness,
                                ..
                            } => {
                                assert_eq!(*completeness, CoverageStatus::Complete);
                                assert!(symbols.iter().all(|symbol| !ids.1.contains(symbol)));
                            }
                            OccurrenceTarget::Unresolved { .. } => {}
                        }
                    }
                }
            }
            let doc = project.document();
            let proxy = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Variable && entity.canonical_name == "proxy"
                })
                .unwrap();
            let proxy_use = text.rfind("proxy; $stable();").unwrap();
            let uses = doc
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.source == at(proxy_use, proxy_use + "proxy".len())
                })
                .collect::<Vec<_>>();
            assert_eq!(uses.len(), 1);
            assert_eq!(
                uses[0].target,
                OccurrenceTarget::Resolved { symbol: proxy.id }
            );
            for (name, target_file) in
                [("$stable", file), ("supplied", fixture.snapshots[1].file())]
            {
                let target = doc
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == EntityKind::Function
                            && entity.canonical_name == name
                            && entity
                                .evidence
                                .source
                                .as_ref()
                                .is_some_and(|source| source.span().file() == target_file)
                    })
                    .unwrap();
                let start = text.rfind(&format!("{name}();")).unwrap();
                let calls = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::CallSite
                            && site.source == at(start, start + name.len())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(calls.len(), 1);
                assert_eq!(
                    calls[0].target,
                    OccurrenceTarget::Resolved { symbol: target.id }
                );
            }
        }
    }
}

#[test]
fn typescript_function_return_operators_refuse_crossed_wrappers_and_ambiguous_names() {
    let healthy = "function healthy(): { retained: boolean } { return { retained: true }; }";
    for refused in [
        "function wrong(): Base & { hidden: string } | null { return null; }",
        "declare function wrong(): Base | { hidden: string } & Other;",
        "declare function wrong(): ({ hidden: string }) | null;",
        "function wrong(): ({ hidden: string } | null)[] { return []; }",
        "declare function wrong(): Box<{ hidden: string } | null>;",
        "declare function wrong(): [{ hidden: string }] | null;",
        "declare function wrong(): Flag extends true ? { hidden: string } | null : never;",
        "declare function wrong(): { box: { hidden: string } } | null;",
        "function wrong(arg: { hidden: string } | null) { return arg; }",
        "const wrong = (): { hidden: string } | null => null;",
        "const wrong = function named(): { hidden: string } | null { return null; };",
        "type Wrong = () => { hidden: string } | null;",
        "class Wrong { method(): { hidden: string } | null { return null; } }",
        "interface Wrong { method(): { hidden: string } | null }",
        "function* wrong(): { hidden: string } | null { return null; }",
        "declare function wrong(): { hidden: string } & { hidden: number };",
        "declare function wrong(): { hidden: string } | { hidden: number } | null;",
        r"declare function wrong(): { hidden: string } | { h\u0069dden: number } | null;",
    ] {
        let text = format!(
            "type Base = {{}}; type Other = {{}}; type Flag = true; type Box<T> = T;\n{healthy}\n{refused}\n"
        );
        let fixture = ProjectFixture::new(
            ["src/refused-return-operators.ts"],
            [text.as_str()],
            SemanticProjectLanguage::TypeScript,
        );
        let project = analyze_with_real_parser(&fixture);
        let doc = project.document();
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let owner_start = text.find(healthy).unwrap();
        let owner_source = at(owner_start, owner_start + healthy.len());
        let owners = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Function
                    && entity.canonical_name == "healthy"
                    && entity.evidence.source.as_ref() == Some(&owner_source)
            })
            .collect::<Vec<_>>();
        assert_eq!(owners.len(), 1, "{refused}");
        let owner = owners[0];
        let written = "retained: boolean";
        let start = owner_start + healthy.find(written).unwrap();
        let full_source = at(start, start + written.len());
        let name_source = at(start, start + "retained".len());
        let sites = doc
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::Definition && site.source == name_source)
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1, "{refused}");
        let site = sites[0];
        assert_eq!(
            site.syntax_kind,
            "typescript.function_return_field.property_identifier.definition"
        );
        assert_eq!(site.evidence.source.as_ref(), Some(&name_source));
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("healthy old direct Field remains materialized")
        };
        assert_eq!(site.enclosing, Some(symbol));
        let field = doc
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(field.kind, EntityKind::Field);
        assert_eq!(
            field.container,
            Some(rootlight_ir::ContainerRef::Entity(owner.id))
        );
        assert_eq!(field.evidence.source.as_ref(), Some(&full_source));
        let edges = doc
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&full_source)
            })
            .collect::<Vec<_>>();
        assert_eq!(edges.len(), 1, "{refused}");
        assert!(!doc.entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "hidden"), "{refused}");
        for definition in doc.occurrences.iter().filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.syntax_kind
                    == "typescript.function_return_field.property_identifier.definition"
        }) {
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                panic!("a native certificate resolves to its actual Field")
            };
            let entity = doc
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            assert_eq!(entity.kind, EntityKind::Field);
            assert_ne!(entity.canonical_name, "hidden", "{refused}");
        }
    }
}

#[test]
fn typescript_interface_field_unions_keep_actual_field_owners_and_project_bindings() {
    let interface_text = "interface Options<T> { duration?: | number | string | { readonly enter: T; leave: number }; other: { enter: string } | null; legacy: { retained: boolean }; rows: { element: number }[]; callback: () => { result: boolean } }";
    type PropertyGroup<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);
    let groups: &[PropertyGroup<'_>] = &[
        (
            "duration",
            "duration?: | number | string | { readonly enter: T; leave: number }",
            &[("enter", "readonly enter: T"), ("leave", "leave: number")],
        ),
        (
            "other",
            "other: { enter: string } | null",
            &[("enter", "enter: string")],
        ),
        (
            "legacy",
            "legacy: { retained: boolean }",
            &[("retained", "retained: boolean")],
        ),
        (
            "rows",
            "rows: { element: number }[]",
            &[("element", "element: number")],
        ),
        (
            "callback",
            "callback: () => { result: boolean }",
            &[("result", "result: boolean")],
        ),
    ];
    for path in ["src/interface-unions.ts", "test/interface-unions.tsx"] {
        for imported in [false, true] {
            for bom in [false, true] {
                let prefix = if imported {
                    "import { supplied as enter } from './provided';"
                } else {
                    "function enter() { return 1; }"
                };
                let text = format!(
                    "{}// λ🙂\n{prefix}\n{interface_text}\nconst leave = 1;\nconst before = enter; enter(); leave; leave(); retained; retained(); element; element(); result; result();\n",
                    if bom { "\u{feff}" } else { "" }
                );
                let library = if path.starts_with("test/") {
                    "test/provided.ts"
                } else {
                    "src/provided.ts"
                };
                let fixture = ProjectFixture::new(
                    [path, library],
                    [text.as_str(), "export function supplied() { return 2; }"],
                    SemanticProjectLanguage::TypeScript,
                );
                let limits = real_parser_limits();
                let provider = Arc::new(real_parser());
                let request = AnalysisRequest::new_with_parse_context(
                    GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0])
                        .unwrap(),
                    LanguageId::new("typescript").unwrap(),
                    EncodingId::utf8(),
                    Vec::new(),
                    AnalysisTier::TierD,
                    fixture.build_context,
                    &limits,
                )
                .unwrap()
                .with_generated_status(false);
                let parsed = rootlight_adapter_sdk::execute_parse(
                    provider.as_ref(),
                    &request.to_parse_request(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
                let analyzer = TreeSitterAnalyzer::new(
                    provider,
                    producer_identity(),
                    LanguageId::new("typescript").unwrap(),
                    "typescript",
                    content_hash(b"real-parser-binary"),
                )
                .unwrap();
                let native = execute_analysis(
                    &analyzer,
                    &request,
                    ExtensionSupport::default(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
                let project = analyze_with_real_parser(&fixture);
                let file = fixture.snapshots[0].file();
                let at = |start, end| {
                    SourceRef::new(
                        fixture.sources[0].repository(),
                        fixture.sources[0].generation(),
                        span(file, start, end),
                        fixture.sources[0].content_hash(),
                        None,
                    )
                };
                let select = |doc: &rootlight_ir::NormalizedIrDocument,
                              project_definitions: bool| {
                    let binding = |name: &str, full: &str, start, name_start, kind, label: &str| {
                        let written = at(name_start, name_start + name.len());
                        let context = at(start, start + full.len());
                        let definitions = doc
                            .occurrences
                            .iter()
                            .filter(|site| {
                                site.role == OccurrenceRole::Definition && site.source == written
                            })
                            .collect::<Vec<_>>();
                        assert_eq!(definitions.len(), 1, "{name} project={project_definitions}");
                        let definition = definitions[0];
                        assert_eq!(definition.syntax_kind, label);
                        assert_eq!(
                            definition.syntactic_text_hash,
                            content_hash(name.as_bytes())
                        );
                        assert_eq!(
                            definition.evidence.source.as_ref(),
                            Some(if project_definitions {
                                &written
                            } else {
                                &context
                            })
                        );
                        let OccurrenceTarget::Resolved { symbol } = definition.target else {
                            panic!("actual source-owned Definition resolves")
                        };
                        let entity = doc
                            .entities
                            .iter()
                            .find(|entity| entity.id == symbol)
                            .unwrap();
                        assert_eq!(entity.kind, kind);
                        assert_eq!(entity.canonical_name, name);
                        assert_eq!(entity.evidence.source.as_ref(), Some(&context));
                        let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container
                        else {
                            panic!("actual Entity container")
                        };
                        assert_eq!(
                            definition.enclosing,
                            Some(if project_definitions { symbol } else { parent })
                        );
                        (symbol, parent)
                    };
                    let owned = |parent, child, predicate, start, full: &str| {
                        let edges = doc
                            .relations
                            .iter()
                            .filter(|edge| {
                                edge.predicate == predicate
                                    && edge.subject
                                        == rootlight_ir::RelationEndpoint::Entity(parent)
                                    && edge.object == rootlight_ir::RelationEndpoint::Entity(child)
                                    && edge.evidence.source.as_ref()
                                        == Some(&at(start, start + full.len()))
                            })
                            .collect::<Vec<_>>();
                        assert_eq!(edges.len(), 1);
                    };
                    let start = text.find(interface_text).unwrap();
                    let (interface, module) = binding(
                        "Options",
                        interface_text,
                        start,
                        start + "interface ".len(),
                        EntityKind::Interface,
                        "typescript.type_identifier.definition",
                    );
                    let module_entity = doc
                        .entities
                        .iter()
                        .find(|entity| entity.id == module)
                        .unwrap();
                    assert_eq!(module_entity.kind, EntityKind::Module);
                    assert_eq!(
                        module_entity.evidence.source.as_ref(),
                        Some(&at(0, text.len()))
                    );
                    assert_eq!(
                        module_entity.container,
                        Some(rootlight_ir::ContainerRef::File(file))
                    );
                    let declarations = if project_definitions {
                        RelationPredicate::Declares
                    } else {
                        RelationPredicate::Contains
                    };
                    owned(module, interface, declarations, start, interface_text);
                    let binder_start = start + interface_text.find("<T>").unwrap() + 1;
                    let (_, binder_owner) = binding(
                        "T",
                        "T",
                        binder_start,
                        binder_start,
                        EntityKind::TypeParameter,
                        "typescript.type_identifier.definition",
                    );
                    assert_eq!(binder_owner, interface);
                    let mut outer_ids = BTreeSet::new();
                    let mut field_ids = BTreeSet::new();
                    let mut structures = Vec::new();
                    for &(outer_name, outer_full, fields) in groups {
                        let outer_start = start + interface_text.find(outer_full).unwrap();
                        let outer_name_start = outer_start + outer_full.find(outer_name).unwrap();
                        let (outer, parent) = binding(
                            outer_name,
                            outer_full,
                            outer_start,
                            outer_name_start,
                            EntityKind::Field,
                            "typescript.property_identifier.definition",
                        );
                        assert_eq!(parent, interface);
                        assert!(outer_ids.insert(outer));
                        owned(interface, outer, declarations, outer_start, outer_full);
                        for &(name, full) in fields {
                            let field_start = outer_start + outer_full.find(full).unwrap();
                            let name_start = field_start + full.find(name).unwrap();
                            let (field, parent) = binding(
                                name,
                                full,
                                field_start,
                                name_start,
                                EntityKind::Field,
                                "typescript.interface_field.property_identifier.definition",
                            );
                            assert_eq!(parent, outer);
                            assert!(field_ids.insert(field));
                            owned(outer, field, RelationPredicate::Contains, field_start, full);
                            structures.push((
                                at(start, start + interface_text.len()),
                                outer_name.to_owned(),
                                at(outer_start, outer_start + outer_full.len()),
                                name.to_owned(),
                                at(name_start, name_start + name.len()),
                                at(field_start, field_start + full.len()),
                            ));
                            if matches!(outer_name, "duration" | "other") {
                                let outer_facts = parsed
                                    .facts()
                                    .iter()
                                    .filter(|fact| {
                                        fact.kind() == SyntaxFactKind::Declaration
                                            && fact.syntax_kind().as_str()
                                                == "typescript.field.declaration"
                                            && fact.span()
                                                == span(
                                                    file,
                                                    outer_start,
                                                    outer_start + outer_full.len(),
                                                )
                                    })
                                    .collect::<Vec<_>>();
                                assert_eq!(outer_facts.len(), 1);
                                assert_eq!(
                                    parsed
                                        .facts()
                                        .iter()
                                        .filter(|fact| {
                                            fact.kind() == SyntaxFactKind::Declaration
                                                && fact.syntax_kind().as_str()
                                                    == "typescript.field.declaration"
                                                && fact.span()
                                                    == span(
                                                        file,
                                                        field_start,
                                                        field_start + full.len(),
                                                    )
                                                && fact.parent() == Some(outer_facts[0].local_id())
                                        })
                                        .count(),
                                    1,
                                    "pure union operands keep the direct FULL Field parent"
                                );
                            }
                        }
                    }
                    assert_eq!(outer_ids.len(), 5);
                    assert_eq!(field_ids.len(), 6);
                    assert!(outer_ids.is_disjoint(&field_ids));
                    (interface, outer_ids, field_ids, structures)
                };
                let native_ids = select(native.document(), false);
                let project_ids = select(project.document(), true);
                assert_eq!(
                    native_ids.3, project_ids.3,
                    "authored ownership structures agree; producer-local IDs are independent"
                );
                for (doc, own_fields) in [
                    (native.document(), &native_ids.2),
                    (project.document(), &project_ids.2),
                ] {
                    for site in doc.occurrences.iter().filter(|site| {
                        matches!(
                            site.role,
                            OccurrenceRole::Reference | OccurrenceRole::CallSite
                        )
                    }) {
                        match &site.target {
                            OccurrenceTarget::Resolved { symbol } => {
                                assert!(!own_fields.contains(symbol))
                            }
                            OccurrenceTarget::Candidates { symbols, .. } => {
                                assert!(symbols.iter().all(|symbol| !own_fields.contains(symbol)));
                            }
                            OccurrenceTarget::Unresolved { .. } => {}
                        }
                    }
                }
                let doc = project.document();
                let callable_name = if imported { "supplied" } else { "enter" };
                let callable_file = fixture.snapshots[usize::from(imported)].file();
                let callable = doc
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == EntityKind::Function
                            && entity.canonical_name == callable_name
                            && entity
                                .evidence
                                .source
                                .as_ref()
                                .is_some_and(|source| source.span().file() == callable_file)
                    })
                    .unwrap();
                for (role, start) in [
                    (
                        OccurrenceRole::Reference,
                        text.find("before = enter").unwrap() + "before = ".len(),
                    ),
                    (
                        OccurrenceRole::CallSite,
                        text.find("enter(); leave").unwrap(),
                    ),
                ] {
                    let sites = doc
                        .occurrences
                        .iter()
                        .filter(|site| {
                            site.role == role && site.source == at(start, start + "enter".len())
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(sites.len(), 1);
                    assert_eq!(
                        sites[0].target,
                        OccurrenceTarget::Resolved {
                            symbol: callable.id
                        }
                    );
                }
                let leave = doc
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == EntityKind::Variable && entity.canonical_name == "leave"
                    })
                    .unwrap();
                let start = text.rfind("leave; leave();").unwrap();
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Reference
                            && site.source == at(start, start + "leave".len())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(sites.len(), 1);
                assert_eq!(
                    sites[0].target,
                    OccurrenceTarget::Resolved { symbol: leave.id }
                );
            }
        }
    }
}

#[test]
fn typescript_interface_field_unions_require_exact_owners_and_refuse_crossed_wrappers() {
    let healthy = "interface Healthy { safe: { retained: boolean } }";
    for refused in [
        "interface Wrong { box: ({ hidden: string }) | null }",
        "interface Wrong { box: { hidden: string }[] | null }",
        "interface Wrong { box: () => { hidden: string } | null }",
        "interface Wrong { box: { hidden: string } & Other }",
        "interface Wrong { box: ({ hidden: string } & Other) | null }",
        "interface Wrong { box: Box<{ hidden: string }> | null }",
        "interface Wrong { box: [{ hidden: string }] | null }",
        "interface Wrong { box: Flag extends true ? { hidden: string } | null : never }",
        "interface Wrong { box: { deeper: { hidden: string } } | null }",
        "interface Wrong { 'box': { hidden: string } | null }",
        "interface Wrong { box: { hidden: string } | null; box: number }",
        "interface Wrong { box: { hidden: string } | { hidden: number } }",
        r"interface Wrong { box: { hidden: string } | { h\u0069dden: number } }",
        "interface Wrong { method(): { hidden: string } | null }",
        "type Wrong = { box: { hidden: string } | null };",
        "class Wrong { box!: { hidden: string } | null }",
    ] {
        let text = format!(
            "type Other = unknown; type Flag = true; type Box<T> = T;\n{healthy}\n{refused}\n"
        );
        let fixture = ProjectFixture::new(
            ["src/refused-interface-unions.ts"],
            [text.as_str()],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let doc = output.document();
        let file = fixture.snapshots[0].file();
        let at = |start, end| {
            SourceRef::new(
                fixture.sources[0].repository(),
                fixture.sources[0].generation(),
                span(file, start, end),
                fixture.sources[0].content_hash(),
                None,
            )
        };
        let owner_start = text.find("safe: { retained: boolean }").unwrap();
        let owner_full = "safe: { retained: boolean }";
        let outer = doc
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Field
                    && entity.canonical_name == "safe"
                    && entity.evidence.source.as_ref()
                        == Some(&at(owner_start, owner_start + owner_full.len()))
            })
            .unwrap();
        let inner_start = owner_start + owner_full.find("retained: boolean").unwrap();
        let sites = doc
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source == at(inner_start, inner_start + "retained".len())
            })
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1, "{refused}");
        assert_eq!(
            sites[0].syntax_kind,
            "typescript.interface_field.property_identifier.definition"
        );
        let OccurrenceTarget::Resolved { symbol } = sites[0].target else {
            panic!("healthy old direct Field resolves")
        };
        let inner = doc
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(
            inner.container,
            Some(rootlight_ir::ContainerRef::Entity(outer.id))
        );
        assert!(
            doc.relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Contains
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(outer.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(inner.id))
        );
        assert!(!doc.entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "hidden"), "{refused}");
    }
    let owner = "interface Owner { box: { child: string } | null }";
    let text = format!("{owner}\n{healthy}\n");
    let fixture = ProjectFixture::new(
        ["src/interface-union-owner.ts"],
        [text.as_str()],
        SemanticProjectLanguage::TypeScript,
    );
    let limits = real_parser_limits();
    let real = Arc::new(real_parser());
    let request = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
        LanguageId::new("typescript").unwrap(),
        EncodingId::utf8(),
        Vec::new(),
        AnalysisTier::TierD,
        fixture.build_context,
        &limits,
    )
    .unwrap()
    .with_generated_status(false);
    let parsed = rootlight_adapter_sdk::execute_parse(
        real.as_ref(),
        &request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let file = fixture.snapshots[0].file();
    let outer_full = "box: { child: string } | null";
    let outer_start = text.find(outer_full).unwrap();
    let declaration = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.field.declaration"
                && fact.span() == span(file, outer_start, outer_start + outer_full.len())
        })
        .unwrap();
    let definition = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.parent() == Some(declaration.local_id())
                && fact.syntax_kind().as_str() == "typescript.property_identifier.definition"
        })
        .unwrap();
    for mode in [
        "healthy",
        "missing",
        "ambiguous",
        "wrong-label",
        "wrong-kind",
        "unmaterialized",
    ] {
        let mut facts = parsed.facts().to_vec();
        match mode {
            "missing" => facts.retain(|fact| fact.local_id() != definition.local_id()),
            "ambiguous" => {
                let id = facts
                    .iter()
                    .map(SyntaxFact::local_id)
                    .max()
                    .unwrap()
                    .checked_add(1)
                    .unwrap();
                facts.push(SyntaxFact::new(
                    id,
                    definition.parent(),
                    definition.kind(),
                    definition.span(),
                    definition.depth(),
                    SyntaxKindLabel::new("typescript.identifier.definition").unwrap(),
                ));
            }
            "wrong-label" => {
                let target = facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == definition.local_id())
                    .unwrap();
                *target = SyntaxFact::new(
                    target.local_id(),
                    target.parent(),
                    target.kind(),
                    target.span(),
                    target.depth(),
                    SyntaxKindLabel::new("typescript.type_alias.property_identifier.definition")
                        .unwrap(),
                );
            }
            "wrong-kind" | "unmaterialized" => {
                let target = facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == declaration.local_id())
                    .unwrap();
                *target = SyntaxFact::new(
                    target.local_id(),
                    target.parent(),
                    target.kind(),
                    target.span(),
                    target.depth(),
                    SyntaxKindLabel::new(if mode == "wrong-kind" {
                        "typescript.variable.declaration"
                    } else {
                        "typescript.unavailable.declaration"
                    })
                    .unwrap(),
                );
                if mode == "unmaterialized" {
                    assert!(rootlight_adapter_sdk::structural_entity_kind(target).is_none());
                }
            }
            "healthy" => {}
            _ => unreachable!(),
        }
        let parser: Arc<dyn ParseProvider> = Arc::new(
            rootlight_adapter_sdk::testkit::MockParseProvider::new(
                real.capabilities().clone(),
                facts,
                parsed.diagnostics().to_vec(),
                parsed.report().coverage().clone(),
            )
            .with_syntax_nodes(
                parsed
                    .report()
                    .resources()
                    .syntax_nodes()
                    .checked_add(1)
                    .unwrap(),
            ),
        );
        let analyzer = SemanticProjectAnalyzer::new(
            fixture.language,
            parser,
            producer_identity(),
            content_hash(b"interface-union-owner-provider"),
            fixture.build_context,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &fixture.request(&limits, AnalysisTier::TierB),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let doc = output.document();
        let child = doc
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "child")
            .collect::<Vec<_>>();
        if mode == "healthy" {
            assert_eq!(child.len(), 1);
            let outer = doc
                .entities
                .iter()
                .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "box")
                .unwrap();
            assert_eq!(
                child[0].container,
                Some(rootlight_ir::ContainerRef::Entity(outer.id))
            );
            assert!(
                doc.relations
                    .iter()
                    .any(|edge| edge.predicate == RelationPredicate::Contains
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(outer.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(child[0].id))
            );
        } else {
            assert!(
                child.is_empty(),
                "{mode}: no Interface or Module donation after direct owner refusal"
            );
            for domain in [
                FactDomain::Entities,
                FactDomain::Occurrences,
                FactDomain::Relations,
            ] {
                assert!(
                    doc.skipped_regions.iter().any(|gap| gap.domain == domain
                        && gap.detail == "typescript-interface-field-owner-unavailable"),
                    "{mode}"
                );
            }
        }
        let retained = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Field && entity.canonical_name == "retained"
            })
            .collect::<Vec<_>>();
        assert_eq!(
            retained.len(),
            1,
            "{mode}: healthy independent Interface neighbor"
        );
        let safe = doc
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "safe")
            .unwrap();
        assert_eq!(
            retained[0].container,
            Some(rootlight_ir::ContainerRef::Entity(safe.id))
        );
    }
}

#[test]
fn typescript_method_parameter_intersections_keep_actual_owners_and_bindings() {
    use rootlight_ir::RelationEndpoint;

    struct MethodCase {
        name: &'static str,
        full: &'static str,
        parameter: &'static str,
        field: &'static str,
    }
    const METHODS: &[MethodCase] = &[
        MethodCase {
            name: "enter",
            full: "enter(node: Base & { readonly scopeIds?: Set<string> }) { return node; }",
            parameter: "node: Base & { readonly scopeIds?: Set<string> }",
            field: "readonly scopeIds?: Set<string>",
        },
        MethodCase {
            name: "leave",
            full: "leave(node: { scopeIds: number } & Base) { return node; }",
            parameter: "node: { scopeIds: number } & Base",
            field: "scopeIds: number",
        },
    ];
    for path in ["src/method-parameters.ts", "test/method-parameters.tsx"] {
        for imported in [false, true] {
            for bom in [false, true] {
                let prefix = if imported {
                    "import { supplied as scopeIds } from './provided';"
                } else {
                    "function scopeIds() { return 1; }"
                };
                let text = format!(
                    "{}// λ🙂\n{prefix}\ninterface Base {{}}\nconst visitor = {{ {} }};\nclass Owner {{ {} }}\nfunction generic<T>(options: Base & {{ retained: T }}) {{ return options; }}\nfunction healthy(other: {{ stable: boolean }}) {{ return other; }}\nconst before = scopeIds; scopeIds(); retained; retained(); stable; stable();\n",
                    if bom { "\u{feff}" } else { "" },
                    METHODS[0].full,
                    METHODS[1].full,
                );
                let library = if path.starts_with("test/") {
                    "test/provided.ts"
                } else {
                    "src/provided.ts"
                };
                let fixture = ProjectFixture::new(
                    [path, library],
                    [text.as_str(), "export function supplied() { return 2; }"],
                    SemanticProjectLanguage::TypeScript,
                );
                let limits = real_parser_limits();
                let provider = Arc::new(real_parser());
                let request = AnalysisRequest::new_with_parse_context(
                    GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0])
                        .unwrap(),
                    LanguageId::new("typescript").unwrap(),
                    EncodingId::utf8(),
                    Vec::new(),
                    AnalysisTier::TierD,
                    fixture.build_context,
                    &limits,
                )
                .unwrap()
                .with_generated_status(false);
                let parsed = rootlight_adapter_sdk::execute_parse(
                    provider.as_ref(),
                    &request.to_parse_request(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
                let analyzer = TreeSitterAnalyzer::new(
                    provider,
                    producer_identity(),
                    LanguageId::new("typescript").unwrap(),
                    "typescript",
                    content_hash(b"real-parser-binary"),
                )
                .unwrap();
                let native = execute_analysis(
                    &analyzer,
                    &request,
                    ExtensionSupport::default(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
                let project = analyze_with_real_parser(&fixture);
                let file = fixture.snapshots[0].file();
                let at = |start, end| {
                    SourceRef::new(
                        fixture.sources[0].repository(),
                        fixture.sources[0].generation(),
                        span(file, start, end),
                        fixture.sources[0].content_hash(),
                        None,
                    )
                };
                let select = |doc: &rootlight_ir::NormalizedIrDocument,
                              project_definitions: bool| {
                    let binding = |name: &str,
                                   full: &str,
                                   full_start,
                                   name_start,
                                   kind,
                                   label: &str,
                                   parameter_name_only: bool| {
                        let own = at(name_start, name_start + name.len());
                        let sites = doc
                            .occurrences
                            .iter()
                            .filter(|site| {
                                site.role == OccurrenceRole::Definition && site.source == own
                            })
                            .collect::<Vec<_>>();
                        assert_eq!(sites.len(), 1, "own {name} at {name_start}");
                        let site = sites[0];
                        assert_eq!(site.syntax_kind, label);
                        assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                        let evidence = if project_definitions || parameter_name_only {
                            own.clone()
                        } else {
                            at(full_start, full_start + full.len())
                        };
                        assert_eq!(site.evidence.source.as_ref(), Some(&evidence));
                        let OccurrenceTarget::Resolved { symbol } = site.target else {
                            panic!("own written Definition resolves")
                        };
                        let entity = doc
                            .entities
                            .iter()
                            .find(|entity| entity.id == symbol)
                            .unwrap();
                        assert_eq!(entity.kind, kind);
                        assert_eq!(entity.canonical_name, name);
                        assert_eq!(entity.language, "typescript");
                        assert_eq!(entity.repository, fixture.sources[0].repository());
                        assert_eq!(entity.generation, fixture.sources[0].generation());
                        let entity_source = if parameter_name_only {
                            own
                        } else {
                            at(full_start, full_start + full.len())
                        };
                        assert_eq!(entity.evidence.source.as_ref(), Some(&entity_source));
                        let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container
                        else {
                            panic!("actual source-owned Entity container")
                        };
                        assert_eq!(
                            site.enclosing,
                            Some(if project_definitions { symbol } else { parent })
                        );
                        (symbol, parent)
                    };
                    let contains = |parent, child, predicate, start, full: &str| {
                        let edges = doc
                            .relations
                            .iter()
                            .filter(|edge| {
                                edge.predicate == predicate
                                    && edge.subject == RelationEndpoint::Entity(parent)
                                    && edge.object == RelationEndpoint::Entity(child)
                            })
                            .collect::<Vec<_>>();
                        assert_eq!(edges.len(), 1);
                        assert_eq!(
                            edges[0].evidence.source.as_ref(),
                            Some(&at(start, start + full.len()))
                        );
                    };
                    let rooted = |method, method_start, method_full: &str| {
                        let mut current = method;
                        let mut seen = BTreeSet::new();
                        loop {
                            assert!(seen.insert(current));
                            assert!(seen.len() <= doc.entities.len());
                            let entity = doc
                                .entities
                                .iter()
                                .find(|entity| entity.id == current)
                                .unwrap();
                            let source = entity.evidence.source.as_ref().unwrap();
                            assert_eq!(source.span().file(), file);
                            assert_eq!(source.repository(), fixture.sources[0].repository());
                            assert_eq!(source.generation(), fixture.sources[0].generation());
                            assert_eq!(source.content_hash(), fixture.sources[0].content_hash());
                            assert!(source.span().start_byte() <= method_start as u64);
                            assert!(
                                (method_start + method_full.len()) as u64
                                    <= source.span().end_byte()
                            );
                            if entity.kind == EntityKind::Module {
                                assert_eq!(source, &at(0, text.len()));
                                assert_eq!(
                                    entity.container,
                                    Some(rootlight_ir::ContainerRef::File(file))
                                );
                                break;
                            }
                            let Some(rootlight_ir::ContainerRef::Entity(parent)) = entity.container
                            else {
                                panic!("actual Method ancestry reaches its Module")
                            };
                            current = parent;
                        }
                    };
                    let mut methods = BTreeSet::new();
                    let mut parameters = BTreeSet::new();
                    let mut fields = BTreeSet::new();
                    let mut structures = Vec::new();
                    for case in METHODS {
                        let method_start = text.find(case.full).unwrap();
                        let parameter_start =
                            method_start + case.full.find(case.parameter).unwrap();
                        let field_start = method_start + case.full.find(case.field).unwrap();
                        let name_start = field_start + case.field.find("scopeIds").unwrap();
                        let (method, parent) = binding(
                            case.name,
                            case.full,
                            method_start,
                            method_start,
                            EntityKind::Method,
                            "typescript.property_identifier.definition",
                            false,
                        );
                        let (parameter, owner) = binding(
                            "node",
                            "node",
                            parameter_start,
                            parameter_start,
                            EntityKind::Parameter,
                            "typescript.identifier.definition",
                            true,
                        );
                        let (field_id, field_parent) = binding(
                            "scopeIds",
                            case.field,
                            field_start,
                            name_start,
                            EntityKind::Field,
                            "typescript.parameter_field.property_identifier.definition",
                            false,
                        );
                        assert_eq!(owner, method);
                        assert_eq!(field_parent, parameter);
                        contains(
                            method,
                            parameter,
                            RelationPredicate::Contains,
                            parameter_start,
                            "node",
                        );
                        contains(
                            parameter,
                            field_id,
                            RelationPredicate::Contains,
                            field_start,
                            case.field,
                        );
                        contains(
                            parent,
                            method,
                            if project_definitions {
                                RelationPredicate::Declares
                            } else {
                                RelationPredicate::Contains
                            },
                            method_start,
                            case.full,
                        );
                        rooted(method, method_start, case.full);
                        assert!(methods.insert(method));
                        assert!(parameters.insert(parameter));
                        assert!(fields.insert(field_id));
                        structures.push((
                            method_start,
                            method_start + case.full.len(),
                            parameter_start,
                            name_start,
                            field_start,
                            field_start + case.field.len(),
                        ));
                        let raw = parsed
                            .facts()
                            .iter()
                            .find(|fact| {
                                fact.kind() == SyntaxFactKind::Declaration
                                    && fact.syntax_kind().as_str()
                                        == "typescript.method.declaration"
                                    && fact.span()
                                        == span(file, method_start, method_start + case.full.len())
                            })
                            .unwrap();
                        let parameter_fact = parsed
                            .facts()
                            .iter()
                            .find(|fact| {
                                fact.kind() == SyntaxFactKind::Declaration
                                    && fact.syntax_kind().as_str()
                                        == "typescript.parameter.declaration"
                                    && fact.span()
                                        == span(file, parameter_start, parameter_start + 4)
                            })
                            .unwrap();
                        let inner = parsed
                            .facts()
                            .iter()
                            .find(|fact| {
                                fact.kind() == SyntaxFactKind::Declaration
                                    && fact.syntax_kind().as_str() == "typescript.field.declaration"
                                    && fact.span()
                                        == span(file, field_start, field_start + case.field.len())
                            })
                            .unwrap();
                        assert_eq!(parameter_fact.parent(), Some(raw.local_id()));
                        assert_eq!(inner.parent(), Some(raw.local_id()));
                        assert_ne!(inner.parent(), Some(parameter_fact.local_id()));
                    }
                    assert_eq!((methods.len(), parameters.len(), fields.len()), (2, 2, 2));
                    for (function_name, function_full, parameter_full, field_name, field_full) in [
                        (
                            "generic",
                            "function generic<T>(options: Base & { retained: T }) { return options; }",
                            "options: Base & { retained: T }",
                            "retained",
                            "retained: T",
                        ),
                        (
                            "healthy",
                            "function healthy(other: { stable: boolean }) { return other; }",
                            "other: { stable: boolean }",
                            "stable",
                            "stable: boolean",
                        ),
                    ] {
                        let start = text.find(function_full).unwrap();
                        let parameter_name = parameter_full.split(':').next().unwrap();
                        let parameter_start = start + function_full.find(parameter_full).unwrap();
                        let field_start = start + function_full.find(field_full).unwrap();
                        let (function, _) = binding(
                            function_name,
                            function_full,
                            start,
                            start + 9,
                            EntityKind::Function,
                            "typescript.identifier.definition",
                            false,
                        );
                        let (parameter, parent) = binding(
                            parameter_name,
                            parameter_name,
                            parameter_start,
                            parameter_start,
                            EntityKind::Parameter,
                            "typescript.identifier.definition",
                            true,
                        );
                        assert_eq!(parent, function);
                        let (field, parent) = binding(
                            field_name,
                            field_full,
                            field_start,
                            field_start,
                            EntityKind::Field,
                            "typescript.parameter_field.property_identifier.definition",
                            false,
                        );
                        assert_eq!(parent, parameter);
                        contains(
                            function,
                            parameter,
                            RelationPredicate::Contains,
                            parameter_start,
                            parameter_name,
                        );
                        contains(
                            parameter,
                            field,
                            RelationPredicate::Contains,
                            field_start,
                            field_full,
                        );
                        assert!(fields.insert(field));
                        if function_name == "generic" {
                            let t = start + function_full.find("<T>").unwrap() + 1;
                            let (_, owner) = binding(
                                "T",
                                "T",
                                t,
                                t,
                                EntityKind::TypeParameter,
                                "typescript.type_identifier.definition",
                                false,
                            );
                            assert_eq!(owner, function);
                        }
                    }
                    for site in doc.occurrences.iter().filter(|site| {
                        matches!(
                            site.role,
                            OccurrenceRole::Reference | OccurrenceRole::CallSite
                        )
                    }) {
                        let targets = match &site.target {
                            OccurrenceTarget::Resolved { symbol } => vec![*symbol],
                            OccurrenceTarget::Candidates { symbols, .. } => symbols.clone(),
                            OccurrenceTarget::Unresolved { .. } => Vec::new(),
                        };
                        assert!(targets.iter().all(|target| !fields.contains(target)));
                    }
                    assert!(!doc.relations.iter().any(|edge| {
                        edge.predicate == RelationPredicate::RefersTo
                            && matches!(edge.object, RelationEndpoint::Entity(id) if fields.contains(&id))
                    }));
                    (fields, structures)
                };
                let (native_fields, native_structures) = select(native.document(), false);
                let (project_fields, project_structures) = select(project.document(), true);
                assert_eq!(native_structures, project_structures);
                assert_eq!(native_fields.len(), 4);
                assert_eq!(project_fields.len(), 4);
                let doc = project.document();
                let callable_file = fixture.snapshots[usize::from(imported)].file();
                let callable_name = if imported { "supplied" } else { "scopeIds" };
                let callable = doc
                    .entities
                    .iter()
                    .filter(|entity| {
                        entity.kind == EntityKind::Function
                            && entity.canonical_name == callable_name
                            && entity
                                .evidence
                                .source
                                .as_ref()
                                .is_some_and(|source| source.span().file() == callable_file)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(callable.len(), 1);
                let call = text.find("scopeIds();").unwrap();
                let references = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::CallSite && site.source == at(call, call + 8)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(references.len(), 1);
                assert_eq!(
                    references[0].target,
                    OccurrenceTarget::Resolved {
                        symbol: callable[0].id
                    }
                );
                assert!(!project_fields.contains(&callable[0].id));
            }
        }
    }
}

#[test]
fn typescript_method_parameter_intersections_require_exact_method_carriers() {
    let healthy = "function healthy(other: { retained: boolean }) { return other; }";
    for refused in [
        "class Wrong { method(node: { hidden: string }) {} }",
        "class Wrong { method<T>(node: Base & { hidden: T }) {} }",
        "class Wrong { constructor(node: Base & { hidden: string }) {} }",
        "class Wrong { #method(node: Base & { hidden: string }) {} }",
        "class Wrong { static method(node: Base & { hidden: string }) {} }",
        "const wrong = { 'method'(node: Base & { hidden: string }) {} };",
        "const wrong = { ['method'](node: Base & { hidden: string }) {} };",
        "interface Wrong { method(node: Base & { hidden: string }): void }",
        "const wrong = (node: Base & { hidden: string }) => node;",
        "type Wrong = (node: Base & { hidden: string }) => void;",
        "class Wrong { method(node: (Base & { hidden: string })) {} }",
        "class Wrong { method(node: Base & ({ hidden: string })) {} }",
        "class Wrong { method(node: Base & Box<{ hidden: string }>) {} }",
        "class Wrong { method(node: Base & { hidden: string } | null) {} }",
        "class Wrong { method(...node: (Base & { hidden: string })[]) {} }",
        "class Wrong { method(node: Base & { hidden: string } = value) {} }",
        "class Wrong { method({ node }: Base & { hidden: string }) {} }",
    ] {
        let text = format!("type Base = unknown; type Box<T> = T;\n{refused}\n{healthy}\n");
        let fixture = ProjectFixture::new(
            ["src/refused-method-parameters.ts"],
            [text.as_str()],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let doc = output.document();
        assert!(!doc.entities.iter().any(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "hidden"), "{refused}");
        let retained = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Field && entity.canonical_name == "retained"
            })
            .collect::<Vec<_>>();
        assert_eq!(
            retained.len(),
            1,
            "{refused}: independent healthy Field survives"
        );
        let Some(rootlight_ir::ContainerRef::Entity(parent)) = retained[0].container else {
            panic!("healthy Field has its actual Parameter")
        };
        assert_eq!(
            doc.entities
                .iter()
                .find(|entity| entity.id == parent)
                .unwrap()
                .kind,
            EntityKind::Parameter
        );
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Mode {
        Healthy,
        MissingMethodDefinition,
        AmbiguousMethodDefinitions,
        WrongMethodDefinitionLabel,
        WrongMethodScope,
        WrongMethodScopeSpan,
        ForgedMethodPairOverFunction,
    }
    for mode in [
        Mode::Healthy,
        Mode::MissingMethodDefinition,
        Mode::AmbiguousMethodDefinitions,
        Mode::WrongMethodDefinitionLabel,
        Mode::WrongMethodScope,
        Mode::WrongMethodScopeSpan,
        Mode::ForgedMethodPairOverFunction,
    ] {
        let broken = if mode == Mode::ForgedMethodPairOverFunction {
            "function broken(node: Base & { child: string }) { return node; }"
        } else {
            "const visitor = { broken(node: Base & { child: string }) { return node; } };"
        };
        let text = format!("type Base = unknown;\n{broken}\n{healthy}\n");
        let fixture = ProjectFixture::new(
            ["src/method-owner.ts"],
            [text.as_str()],
            SemanticProjectLanguage::TypeScript,
        );
        let limits = real_parser_limits();
        let real = Arc::new(real_parser());
        let request = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
            LanguageId::new("typescript").unwrap(),
            EncodingId::utf8(),
            Vec::new(),
            AnalysisTier::TierD,
            fixture.build_context,
            &limits,
        )
        .unwrap()
        .with_generated_status(false);
        let parsed = rootlight_adapter_sdk::execute_parse(
            real.as_ref(),
            &request.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let file = fixture.snapshots[0].file();
        let method_text = if mode == Mode::ForgedMethodPairOverFunction {
            broken
        } else {
            "broken(node: Base & { child: string }) { return node; }"
        };
        let method_start = text.find(method_text).unwrap();
        let method_range = span(file, method_start, method_start + method_text.len());
        let method_name_start = method_start + method_text.find("broken").unwrap();
        let method_name_range = span(file, method_name_start, method_name_start + 6);
        let parameter_start = method_start + method_text.find("node: Base").unwrap();
        let parameter_range = span(file, parameter_start, parameter_start + 4);
        let field_start = method_start + method_text.find("child: string").unwrap();
        let field_range = span(file, field_start, field_start + "child: string".len());
        let field_name_range = span(file, field_start, field_start + 5);
        let callable_label = if mode == Mode::ForgedMethodPairOverFunction {
            "typescript.function.declaration"
        } else {
            "typescript.method.declaration"
        };
        let scope_label = if mode == Mode::ForgedMethodPairOverFunction {
            "typescript.function.scope"
        } else {
            "typescript.method.scope"
        };
        let method = parsed
            .facts()
            .iter()
            .find(|fact| {
                fact.kind() == SyntaxFactKind::Declaration
                    && fact.syntax_kind().as_str() == callable_label
                    && fact.span() == method_range
            })
            .unwrap()
            .clone();
        let scope = parsed
            .facts()
            .iter()
            .find(|fact| {
                fact.kind() == SyntaxFactKind::Scope
                    && fact.syntax_kind().as_str() == scope_label
                    && fact.span() == method_range
            })
            .unwrap()
            .clone();
        let name = parsed
            .facts()
            .iter()
            .find(|fact| {
                fact.kind() == SyntaxFactKind::Occurrence
                    && fact.parent() == Some(method.local_id())
                    && fact.span() == method_name_range
                    && fact.syntax_kind().as_str().ends_with(".definition")
            })
            .unwrap()
            .clone();
        let mut facts = parsed.facts().to_vec();
        let mutate = |fact: &SyntaxFact, range, label: &str| {
            SyntaxFact::new(
                fact.local_id(),
                fact.parent(),
                fact.kind(),
                range,
                fact.depth(),
                SyntaxKindLabel::new(label).unwrap(),
            )
        };
        match mode {
            Mode::MissingMethodDefinition => {
                facts.retain(|fact| fact.local_id() != name.local_id())
            }
            Mode::AmbiguousMethodDefinitions => {
                let next = facts.iter().map(SyntaxFact::local_id).max().unwrap() + 1;
                facts.push(SyntaxFact::new(
                    next,
                    name.parent(),
                    name.kind(),
                    name.span(),
                    name.depth(),
                    SyntaxKindLabel::new(name.syntax_kind().as_str()).unwrap(),
                ));
            }
            Mode::WrongMethodDefinitionLabel => {
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == name.local_id())
                    .unwrap() = mutate(&name, name.span(), "typescript.identifier.definition");
            }
            Mode::WrongMethodScope => {
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == scope.local_id())
                    .unwrap() = mutate(&scope, scope.span(), "typescript.function.scope");
            }
            Mode::WrongMethodScopeSpan => {
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == scope.local_id())
                    .unwrap() = mutate(
                    &scope,
                    span(file, method_start - 1, method_start + method_text.len()),
                    "typescript.method.scope",
                );
            }
            Mode::ForgedMethodPairOverFunction => {
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == method.local_id())
                    .unwrap() = mutate(&method, method.span(), "typescript.method.declaration");
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == scope.local_id())
                    .unwrap() = mutate(&scope, scope.span(), "typescript.method.scope");
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == name.local_id())
                    .unwrap() = mutate(
                    &name,
                    name.span(),
                    "typescript.property_identifier.definition",
                );
            }
            Mode::Healthy => {}
        }
        let parser: Arc<dyn ParseProvider> = Arc::new(
            rootlight_adapter_sdk::testkit::MockParseProvider::new(
                real.capabilities().clone(),
                facts,
                parsed.diagnostics().to_vec(),
                parsed.report().coverage().clone(),
            )
            .with_syntax_nodes(
                parsed
                    .report()
                    .resources()
                    .syntax_nodes()
                    .checked_add(1)
                    .unwrap(),
            ),
        );
        let analyzer = SemanticProjectAnalyzer::new(
            fixture.language,
            parser,
            producer_identity(),
            content_hash(b"method-parameter-owner-provider"),
            fixture.build_context,
        )
        .unwrap();
        let output = execute_project_analysis(
            &analyzer,
            &fixture.request(&limits, AnalysisTier::TierB),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let doc = output.document();
        let parameter = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Parameter
                    && entity.canonical_name == "node"
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span() == parameter_range)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            parameter.len(),
            1,
            "{mode:?}: the actual NAME Parameter survives"
        );
        let own_parameter = doc
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.source.span() == parameter_range
                    && site.syntax_kind == "typescript.identifier.definition"
                    && site.target
                        == OccurrenceTarget::Resolved {
                            symbol: parameter[0].id,
                        }
            })
            .collect::<Vec<_>>();
        assert_eq!(own_parameter.len(), 1);
        let child = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Field
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span() == field_range)
            })
            .collect::<Vec<_>>();
        if mode == Mode::Healthy {
            assert_eq!(child.len(), 1);
            assert_eq!(
                child[0].container,
                Some(rootlight_ir::ContainerRef::Entity(parameter[0].id))
            );
            let Some(rootlight_ir::ContainerRef::Entity(method_id)) = parameter[0].container else {
                panic!("healthy Parameter belongs to actual Method")
            };
            let method = doc
                .entities
                .iter()
                .find(|entity| entity.id == method_id)
                .unwrap();
            assert_eq!(method.kind, EntityKind::Method);
            assert_eq!(
                method.evidence.source.as_ref().unwrap().span(),
                method_range
            );
        } else {
            assert!(child.is_empty(), "{mode:?}");
            assert!(
                !doc.occurrences.iter().any(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.source.span() == field_name_range
                        && site.syntax_kind
                            == "typescript.parameter_field.property_identifier.definition"
                        && matches!(site.target, OccurrenceTarget::Resolved { .. })
                }),
                "{mode:?}: only the child Field certificate must be withheld"
            );
            for domain in [
                FactDomain::Entities,
                FactDomain::Occurrences,
                FactDomain::Relations,
            ] {
                assert!(
                    doc.skipped_regions.iter().any(|gap| {
                        gap.domain == domain
                            && gap.source.span() == field_range
                            && gap.detail == "typescript-parameter-field-owner-unavailable"
                    }),
                    "{mode:?}: source gap for {domain:?}"
                );
            }
        }
        let retained = doc
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Field && entity.canonical_name == "retained"
            })
            .collect::<Vec<_>>();
        assert_eq!(
            retained.len(),
            1,
            "{mode:?}: independent healthy Field survives"
        );
        let Some(rootlight_ir::ContainerRef::Entity(healthy_parameter)) = retained[0].container
        else {
            panic!("healthy Field has its actual Parameter")
        };
        let healthy_parameter = doc
            .entities
            .iter()
            .find(|entity| entity.id == healthy_parameter)
            .unwrap();
        assert_eq!(healthy_parameter.kind, EntityKind::Parameter);
        let Some(rootlight_ir::ContainerRef::Entity(healthy_function)) =
            healthy_parameter.container
        else {
            panic!("healthy Parameter has its actual Function")
        };
        assert_eq!(
            doc.entities
                .iter()
                .find(|entity| entity.id == healthy_function)
                .unwrap()
                .kind,
            EntityKind::Function
        );
    }
}

mod declaration_identity_controls {
    use super::*;
    use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind};
    use rootlight_ir::{
        ContainerRef, EntityRecord, FactRef, LexicalEvidenceKind, RelationEndpoint,
    };

    fn parsed(fixture: &ProjectFixture) -> ParseOutput {
        let limits = real_parser_limits();
        let request = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
            LanguageId::new("typescript").unwrap(),
            EncodingId::utf8(),
            Vec::new(),
            AnalysisTier::TierD,
            fixture.build_context,
            &limits,
        )
        .unwrap()
        .with_generated_status(false);
        rootlight_adapter_sdk::execute_parse(
            &real_parser(),
            &request.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap()
    }

    fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
        outer.file() == inner.file()
            && outer.start_byte() <= inner.start_byte()
            && inner.end_byte() <= outer.end_byte()
    }

    fn raw_text(source: &str, span: SourceSpan) -> &str {
        &source
            [usize::try_from(span.start_byte()).unwrap()..usize::try_from(span.end_byte()).unwrap()]
    }

    struct Written<'a> {
        declaration: &'a SyntaxFact,
        name: &'a SyntaxFact,
        formals: &'a SyntaxFact,
    }

    fn written(parsed: &ParseOutput, start: usize) -> Written<'_> {
        let names = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Occurrence
                    && fact.syntax_kind().as_str().ends_with(".definition")
                    && fact.span().start_byte() == u64::try_from(start).unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(names.len(), 1, "exact raw own NAME");
        let name = names[0];
        let declaration = parsed
            .facts()
            .iter()
            .find(|fact| {
                Some(fact.local_id()) == name.parent() && fact.kind() == SyntaxFactKind::Declaration
            })
            .unwrap();
        let scopes = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Scope
                    && fact.span() == declaration.span()
                    && declaration.parent() == Some(fact.local_id())
            })
            .collect::<Vec<_>>();
        assert_eq!(scopes.len(), 1, "actual callable FULL Scope");
        let mut parent = declaration.parent();
        let mut seen = BTreeSet::new();
        let mut module = false;
        while let Some(id) = parent {
            assert!(seen.insert(id));
            let fact = parsed
                .facts()
                .iter()
                .find(|fact| fact.local_id() == id)
                .unwrap();
            module |= fact.kind() == SyntaxFactKind::Module;
            parent = fact.parent();
        }
        assert!(module, "actual rooted Module ancestry");
        let formals = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Signature
                    && fact.syntax_kind().as_str() == "typescript.parameters.signature"
                    && contains(declaration.span(), fact.span())
            })
            .min_by_key(|fact| fact.span().start_byte())
            .unwrap();
        Written {
            declaration,
            name,
            formals,
        }
    }

    fn binding<'a>(
        fixture: &ProjectFixture,
        doc: &'a rootlight_ir::NormalizedIrDocument,
        name: &SyntaxFact,
        full: SourceSpan,
        kind: EntityKind,
    ) -> &'a EntityRecord {
        let sites = doc
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition && site.source.span() == name.span()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            sites.len(),
            1,
            "own {kind:?} Definition at {:?}",
            name.span()
        );
        let site = sites[0];
        assert_eq!(
            site.evidence.source.as_ref(),
            Some(&site.source),
            "project Definition evidence remains NAME"
        );
        assert_eq!(
            site.source.content_hash(),
            fixture.sources[0].content_hash()
        );
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("own Definition resolves")
        };
        let entity = doc
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(entity.kind, kind);
        assert_eq!(entity.evidence.source.as_ref().unwrap().span(), full);
        assert_eq!(
            entity.canonical_name,
            raw_text(
                std::str::from_utf8(fixture.snapshots[0].content()).unwrap(),
                name.span()
            )
        );
        assert_eq!(site.enclosing, Some(entity.id));
        let Some(ContainerRef::Entity(parent)) = entity.container else {
            panic!("actual entity parent")
        };
        let declared = doc
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Declares
                    && edge.subject == RelationEndpoint::Entity(parent)
                    && edge.object == RelationEndpoint::Entity(entity.id)
                    && edge.evidence.source.as_ref() == entity.evidence.source.as_ref()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            declared.len(),
            1,
            "the actual container declares this exact FULL source entity"
        );
        let claims = doc
            .extensions
            .iter()
            .filter_map(|envelope| decode_symbol_identity_claim_envelope(envelope).ok())
            .filter(|claim| claim.symbol == entity.id)
            .collect::<Vec<_>>();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].container, entity.container);
        assert_eq!(claims[0].kind, entity.kind);
        assert_eq!(claims[0].declared_identity, entity.canonical_name);
        assert_eq!(claims[0].derived_symbol(), entity.id);
        let mut parent_identity = vec![2];
        parent_identity.extend_from_slice(parent.as_bytes());
        assert!(claims[0].container_identity.starts_with(&parent_identity));
        if kind == EntityKind::Parameter {
            assert_eq!(
                doc.relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(parent)
                            && edge.object == RelationEndpoint::Entity(entity.id)
                            && edge.evidence.source.as_ref() == entity.evidence.source.as_ref()
                    })
                    .count(),
                1,
                "Parameters retain the project's additional Contains edge"
            );
        }
        entity
    }

    fn callable<'a>(
        fixture: &ProjectFixture,
        doc: &'a rootlight_ir::NormalizedIrDocument,
        proof: &Written<'_>,
    ) -> &'a EntityRecord {
        let kind = if proof.declaration.syntax_kind().as_str() == "typescript.method.declaration" {
            EntityKind::Method
        } else {
            EntityKind::Function
        };
        let entity = binding(fixture, doc, proof.name, proof.declaration.span(), kind);
        let signatures = doc
            .extensions
            .iter()
            .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
            .filter_map(|envelope| {
                let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
                (lexical.kind() == LexicalEvidenceKind::Signature
                    && lexical.subject() == FactRef::Entity(entity.id))
                .then(|| {
                    assert!(!lexical.is_truncated());
                    let source = envelope.evidence.source.as_ref().unwrap();
                    assert_eq!(source.content_hash(), fixture.sources[0].content_hash());
                    assert!(contains(proof.declaration.span(), source.span()));
                    assert_eq!(
                        source.span().start_byte(),
                        proof.declaration.span().start_byte()
                    );
                    assert_eq!(
                        lexical.text(),
                        raw_text(
                            std::str::from_utf8(fixture.snapshots[0].content()).unwrap(),
                            source.span()
                        )
                    );
                    lexical.text().to_owned()
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(
            signatures.len(),
            1,
            "one source-backed existing project header Signature"
        );
        assert_eq!(proof.formals.parent(), Some(proof.declaration.local_id()));
        assert!(contains(proof.declaration.span(), proof.formals.span()));
        entity
    }

    #[test]
    fn typescript_original_overloads_and_static_methods_keep_source_owned_identities() {
        let source = include_str!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_function_type_return_properties/src/v3/reactivity/ref.ts"
        );
        assert_eq!(source.len(), 7242);
        let fixture = ProjectFixture::new(
            ["src/v3/reactivity/ref.ts"],
            [source],
            SemanticProjectLanguage::TypeScript,
        );
        let parsed = parsed(&fixture);
        let proofs = [1022, 1071, 1454, 1510].map(|start| written(&parsed, start));
        let output = analyze_with_real_parser(&fixture);
        let doc = output.document();
        let mut ids = BTreeSet::new();
        for proof in &proofs {
            let owner = callable(&fixture, doc, proof);
            assert!(ids.insert(owner.id));
            let mut children = 0;
            for declaration in parsed.facts().iter().filter(|fact| {
                fact.kind() == SyntaxFactKind::Declaration
                    && contains(proof.declaration.span(), fact.span())
                    && matches!(
                        fact.syntax_kind().as_str(),
                        "typescript.type_parameter.declaration"
                            | "typescript.parameter.declaration"
                    )
            }) {
                let name = parsed
                    .facts()
                    .iter()
                    .find(|fact| {
                        fact.kind() == SyntaxFactKind::Occurrence
                            && fact.parent() == Some(declaration.local_id())
                            && fact.syntax_kind().as_str().ends_with(".definition")
                    })
                    .unwrap();
                let kind = if declaration.syntax_kind().as_str()
                    == "typescript.type_parameter.declaration"
                {
                    EntityKind::TypeParameter
                } else {
                    EntityKind::Parameter
                };
                let child = binding(&fixture, doc, name, declaration.span(), kind);
                assert_eq!(child.container, Some(ContainerRef::Entity(owner.id)));
                assert!(ids.insert(child.id));
                children += 1;
            }
            assert_eq!(children, 2);
        }
        assert_eq!(ids.len(), 12);

        let source = include_str!(
            "../../../rootlight-adapter-treesitter/tests/fixtures/typescript_nested_class_properties/types/test/vue-test.ts"
        );
        assert_eq!(source.len(), 5871);
        let fixture = ProjectFixture::new(
            ["types/test/vue-test.ts"],
            [source],
            SemanticProjectLanguage::TypeScript,
        );
        let parsed = self::parsed(&fixture);
        let proofs = [748, 1908, 1950, 2419, 2583].map(|start| written(&parsed, start));
        let output = analyze_with_real_parser(&fixture);
        let doc = output.document();
        let methods = proofs
            .iter()
            .map(|proof| callable(&fixture, doc, proof))
            .collect::<Vec<_>>();
        assert_eq!(
            methods
                .iter()
                .map(|entity| entity.id)
                .collect::<BTreeSet<_>>()
                .len(),
            5
        );
        assert_eq!(methods[0].container, methods[1].container);
        assert_ne!(methods[0].id, methods[1].id);
        for method in &methods[2..] {
            assert_eq!(method.container, Some(ContainerRef::Entity(methods[1].id)));
        }
        for start in [929, 942, 1067, 2454, 2590] {
            let name = parsed
                .facts()
                .iter()
                .find(|fact| {
                    fact.kind() == SyntaxFactKind::Occurrence
                        && fact.syntax_kind().as_str() == "typescript.identifier.definition"
                        && fact.span().start_byte() == start
                })
                .unwrap();
            let entity = binding(&fixture, doc, name, name.span(), EntityKind::Parameter);
            let owner = if start < 1901 {
                methods[0].id
            } else if start < 2583 {
                methods[1].id
            } else {
                methods[4].id
            };
            assert_eq!(entity.container, Some(ContainerRef::Entity(owner)));
        }
    }

    #[test]
    fn typescript_declaration_identity_preserves_literal_boundaries_static_roles_and_duplicate_policy()
     {
        let headers = [
            "function choose<T extends { a: number }>(value: T): T;",
            "function choose<T extends { b: number }>(value: T): T;",
            "function choose<T>(value: T): 'a b';",
            "function choose<T>(value: T): 'ab';",
            "function choose<T = string>(value: T): T;",
            "function choose<T = number>(value: T): T;",
            "async function awaited<T>(input: T): Promise<T>;",
        ];
        for path in ["src/identities.ts", "src/identities.tsx"] {
            let mut expected = None;
            for variant in 0..3 {
                let mut ordered = headers.to_vec();
                if variant > 0 {
                    ordered.reverse();
                }
                let source = format!(
                    "{}\nfunction choose(value: unknown) {{ return value; }}\nclass Pair {{ same(value: number) {{ return value; }} static same(value: number) {{ return value; }} static() {{ return 1; }} static static() {{ return 2; }} }}\nfunction healthy() {{ return 1; }}\nchoose(1); healthy();\n",
                    ordered.join("\n")
                );
                let source = if variant == 2 {
                    source
                        .replace("<T", "</* header */ T")
                        .replace("value: T", "value /* formal */ : T")
                        .replace("return value;", "/* body */ return value + 1;")
                } else {
                    source
                };
                let fixture = ProjectFixture::new(
                    [path],
                    [source.as_str()],
                    SemanticProjectLanguage::TypeScript,
                );
                let parsed = parsed(&fixture);
                let proofs = parsed
                    .facts()
                    .iter()
                    .filter(|name| {
                        name.kind() == SyntaxFactKind::Occurrence
                            && name.syntax_kind().as_str().ends_with(".definition")
                            && parsed.facts().iter().any(|owner| {
                                Some(owner.local_id()) == name.parent()
                                    && matches!(
                                        owner.syntax_kind().as_str(),
                                        "typescript.function_signature.declaration"
                                            | "typescript.method.declaration"
                                    )
                            })
                    })
                    .map(|name| {
                        written(&parsed, usize::try_from(name.span().start_byte()).unwrap())
                    })
                    .collect::<Vec<_>>();
                assert_eq!(proofs.len(), 11);
                let output = analyze_with_real_parser(&fixture);
                let doc = output.document();
                let ids = proofs
                    .iter()
                    .map(|proof| callable(&fixture, doc, proof).id)
                    .collect::<BTreeSet<_>>();
                assert_eq!(ids.len(), 11);
                if let Some(expected) = &expected {
                    assert_eq!(&ids, expected);
                } else {
                    expected = Some(ids);
                }
                let call = u64::try_from(source.rfind("choose(1)").unwrap()).unwrap();
                let sites = doc
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::CallSite
                            && site.source.span().start_byte() == call
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    sites.len(),
                    1,
                    "the authored overloaded call retains one CallSite"
                );
                assert!(
                    sites
                        .iter()
                        .all(|site| !matches!(site.target, OccurrenceTarget::Resolved { .. }))
                );
                assert!(!doc.relations.iter().any(|edge| edge.predicate == RelationPredicate::Calls
                    && matches!(edge.object, RelationEndpoint::Entity(id) if doc.entities.iter().any(|entity| entity.id == id && entity.canonical_name == "choose"))));
            }
            let source = "function repeated<T>(value: T): T;\nfunction repeated<T>(value: T): T;\nfunction sameParts<T>(value: T): Promise<T>;\nasync function sameParts<T>(value: T): Promise<T>;\nfunction healthy() {}\nrepeated(1); healthy();\n";
            let fixture =
                ProjectFixture::new([path], [source], SemanticProjectLanguage::TypeScript);
            let output = analyze_with_real_parser(&fixture);
            let doc = output.document();
            for name in ["repeated", "sameParts"] {
                let duplicates = doc
                    .entities
                    .iter()
                    .filter(|entity| {
                        entity.kind == EntityKind::Function && entity.canonical_name == name
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    duplicates.len(),
                    1,
                    "equal three-part headers share the existing project symbol"
                );
                let definitions = doc.occurrences.iter().filter(|site| site.role == OccurrenceRole::Definition
                    && matches!(site.target, OccurrenceTarget::Resolved { symbol } if symbol == duplicates[0].id)).collect::<Vec<_>>();
                assert_eq!(
                    definitions.len(),
                    2,
                    "both written declaration sites remain source-owned"
                );
                assert_ne!(definitions[0].source.span(), definitions[1].source.span());
            }
            let call = u64::try_from(source.rfind("repeated(1)").unwrap()).unwrap();
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::CallSite && site.source.span().start_byte() == call
                })
                .collect::<Vec<_>>();
            assert_eq!(sites.len(), 1);
            let repeated = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function && entity.canonical_name == "repeated"
                })
                .unwrap();
            assert_eq!(
                sites[0].target,
                OccurrenceTarget::Resolved {
                    symbol: repeated.id
                },
                "identical prototypes bind to their one existing shared public symbol"
            );
            let calls = doc
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Calls
                        && edge.evidence.source.as_ref() == Some(&sites[0].source)
                })
                .collect::<Vec<_>>();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].subject, RelationEndpoint::Occurrence(sites[0].id));
            assert_eq!(calls[0].object, RelationEndpoint::Entity(repeated.id));
        }
    }
}

fn imported_call_definition(
    document: &rootlight_ir::NormalizedIrDocument,
    source: SourceSpan,
    kind: EntityKind,
) -> rootlight_ids::SymbolId {
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == source)
        .collect::<Vec<_>>();
    let [definition] = definitions.as_slice() else {
        panic!("one authored Definition at {source:?}")
    };
    let OccurrenceTarget::Resolved { symbol } = definition.target else {
        panic!("the written Definition owns its entity")
    };
    let entity = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(entity.kind, kind);
    assert_eq!(
        entity.evidence.source.as_ref().unwrap().span().file(),
        source.file()
    );
    symbol
}

fn assert_imported_callable_site(
    document: &rootlight_ir::NormalizedIrDocument,
    source: &SourceRef,
    target: rootlight_ids::SymbolId,
    owner_name: &str,
) {
    use rootlight_ir::{EvidenceKind, RelationEndpoint};
    for (role, label, predicate) in [
        (
            OccurrenceRole::Reference,
            "typescript.identifier.reference",
            RelationPredicate::RefersTo,
        ),
        (
            OccurrenceRole::CallSite,
            "typescript.call.call",
            RelationPredicate::Calls,
        ),
    ] {
        let sites = document
            .occurrences
            .iter()
            .filter(|site| site.role == role && site.source.span() == source.span())
            .collect::<Vec<_>>();
        let [site] = sites.as_slice() else {
            panic!("one {role:?} at the written callee")
        };
        assert_eq!(site.syntax_kind, label);
        assert_eq!(&site.source, source);
        assert_eq!(site.evidence.source.as_ref(), Some(source));
        assert!(site.evidence.derivation.is_empty());
        let observed = match &site.target {
            OccurrenceTarget::Candidates { symbols, .. } => document
                .entities
                .iter()
                .filter(|entity| symbols.contains(&entity.id))
                .map(|entity| {
                    (
                        entity.kind,
                        entity.canonical_name.as_str(),
                        &entity.evidence.source,
                    )
                })
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        };
        assert_eq!(
            site.target,
            OccurrenceTarget::Resolved { symbol: target },
            "the imported {role:?} must not borrow sibling declarations: {observed:?}"
        );
        let owner = document
            .entities
            .iter()
            .find(|entity| Some(entity.id) == site.enclosing)
            .unwrap();
        assert_eq!(owner.kind, EntityKind::Function);
        assert_eq!(owner.canonical_name, owner_name);
        let enclosing = owner.evidence.source.as_ref().unwrap();
        assert_eq!(enclosing.content_hash(), source.content_hash());
        assert_eq!(enclosing.span().file(), source.span().file());
        assert!(
            enclosing.span().start_byte() <= source.span().start_byte()
                && enclosing.span().end_byte() >= source.span().end_byte()
        );
        let edges = document
            .relations
            .iter()
            .filter(|edge| edge.subject == RelationEndpoint::Occurrence(site.id))
            .collect::<Vec<_>>();
        let [edge] = edges.as_slice() else {
            panic!("one own {predicate:?} edge")
        };
        assert_eq!(edge.predicate, predicate);
        assert_eq!(edge.object, RelationEndpoint::Entity(target));
        assert_eq!(edge.evidence_kind, EvidenceKind::Derived);
        assert_eq!(edge.evidence.source.as_ref(), Some(source));
        assert!(edge.evidence.derivation.is_empty());
        assert_eq!(edge.provenance, site.provenance);
        assert_eq!(edge.confidence, site.confidence);
        assert_eq!(
            rootlight_ir::derive_relation_record_id(edge).unwrap(),
            edge.id
        );
    }
}

#[test]
fn typescript_named_import_calls_ignore_sibling_parameters_with_the_alias_spelling() {
    let provider = "export function deliver(stamp: number) { return stamp; }\n";
    let source = concat!(
        "// λ😀 lexical call scopes\n",
        "import { deliver as runPacket } from './provider';\n",
        "export function selectPacket() { return runPacket(1); }\n",
        "export function sibling(runPacket: number) { return runPacket; }\n",
    );
    let fixture = ProjectFixture::new(
        ["src/main.ts", "src/provider.ts"],
        [source, provider],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.snapshots[0].file();
    let written = |marker: &str, token: &str| {
        let start = source.find(marker).unwrap() + marker.find(token).unwrap();
        span(file, start, start + token.len())
    };
    let start = provider.find("deliver").unwrap();
    let target = imported_call_definition(
        document,
        span(fixture.snapshots[1].file(), start, start + "deliver".len()),
        EntityKind::Function,
    );
    let sibling = imported_call_definition(
        document,
        written("sibling(runPacket:", "runPacket"),
        EntityKind::Parameter,
    );
    assert_ne!(target, sibling);
    let read = written("return runPacket;", "runPacket");
    let sibling_reference = document
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::Reference && site.source.span() == read)
        .unwrap();
    assert_eq!(
        sibling_reference.target,
        OccurrenceTarget::Resolved { symbol: sibling }
    );
    let callee = written("return runPacket(1)", "runPacket");
    let source = SourceRef::new(
        fixture.sources[0].repository(),
        fixture.sources[0].generation(),
        callee,
        fixture.sources[0].content_hash(),
        None,
    );
    assert_imported_callable_site(document, &source, target, "selectPacket");
}

#[test]
fn typescript_imported_call_targets_yield_to_a_visible_local_function() {
    let provider = "export function deliver(stamp: number) { return stamp; }\n";
    let source = concat!(
        "// λ😀 local callable\n",
        "import { deliver as runPacket } from './provider';\n",
        "export function selectLocal() {\n",
        "  function runPacket(stamp: number) { return stamp + 1; }\n",
        "  return runPacket(2);\n}\n",
    );
    let fixture = ProjectFixture::new(
        ["src/main.ts", "src/provider.ts"],
        [source, provider],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.snapshots[0].file();
    let start = source.find("function runPacket").unwrap() + "function ".len();
    let target = imported_call_definition(
        document,
        span(file, start, start + "runPacket".len()),
        EntityKind::Function,
    );
    let start = provider.find("deliver").unwrap();
    let external = imported_call_definition(
        document,
        span(fixture.snapshots[1].file(), start, start + "deliver".len()),
        EntityKind::Function,
    );
    assert_ne!(target, external);
    let start = source.find("return runPacket(2)").unwrap() + "return ".len();
    let callee = SourceRef::new(
        fixture.sources[0].repository(),
        fixture.sources[0].generation(),
        span(file, start, start + "runPacket".len()),
        fixture.sources[0].content_hash(),
        None,
    );
    assert_imported_callable_site(document, &callee, target, "selectLocal");
    assert!(!document.relations.iter().any(|edge| {
        edge.evidence.source.as_ref() == Some(&callee)
            && edge.object == rootlight_ir::RelationEndpoint::Entity(external)
    }));
}

#[test]
fn typescript_relative_augmentation_owns_distinct_native_and_project_declarations() {
    let augmentation = concat!(
        "import './events';\nimport './mirror';\n\n",
        "declare module './events' {\n  interface Notice { archived: number }\n}\n\n",
        "declare module './mirror' {\n  interface Notice { reflected: string }\n}\n",
        "declare module 'bare-package' { interface Bare { x: number } }\n",
        "namespace Internal { export interface Scoped { x: number } }\n",
    );
    let consumer = "import { Notice as Leaked } from './augmentation';";
    let fixture = ProjectFixture::new(
        ["augmentation.ts", "events.ts", "mirror.ts", "consumer.ts"],
        [
            augmentation,
            "export interface Notice { id: number }",
            "export interface Notice { code: string }",
            consumer,
        ],
        SemanticProjectLanguage::TypeScript,
    );
    let limits = real_parser_limits();
    let provider = Arc::new(real_parser());
    let request = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
        LanguageId::new("typescript").unwrap(),
        EncodingId::utf8(),
        Vec::new(),
        AnalysisTier::TierD,
        fixture.build_context,
        &limits,
    )
    .unwrap()
    .with_generated_status(false);
    let parsed = rootlight_adapter_sdk::execute_parse(
        provider.as_ref(),
        &request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let structural = TreeSitterAnalyzer::new(
        provider,
        producer_identity(),
        LanguageId::new("typescript").unwrap(),
        "typescript",
        content_hash(b"real-parser-binary"),
    )
    .unwrap();
    let native = execute_analysis(
        &structural,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let project = analyze_with_real_parser(&fixture);
    let file = fixture.snapshots[0].file();
    let expected = [
        ("./events", 39, 108, 54, 64, 69, 106, 79, 85),
        ("./mirror", 110, 180, 125, 135, 140, 178, 150, 156),
    ];
    let fact = |label, start, end| {
        let mut matches = parsed.facts().iter().filter(|fact| {
            fact.syntax_kind().as_str() == label && fact.span() == span(file, start, end)
        });
        let first = matches
            .next()
            .unwrap_or_else(|| panic!("missing {label} at {start}..{end}"));
        assert!(
            matches.next().is_none(),
            "duplicate {label} at {start}..{end}"
        );
        first
    };
    for (_, owner_start, owner_end, literal_start, literal_end, start, end, name_start, name_end) in
        expected
    {
        let owner = fact(
            "typescript.module_augmentation.declaration",
            owner_start,
            owner_end,
        );
        let declaration = fact("typescript.interface.declaration", start, end);
        let mut parent = declaration.parent();
        while let Some(scope) = parsed
            .facts()
            .iter()
            .find(|fact| Some(fact.local_id()) == parent && fact.kind() == SyntaxFactKind::Scope)
        {
            parent = scope.parent();
        }
        assert_eq!(parent, Some(owner.local_id()));
        assert_eq!(
            fact(
                "typescript.module_augmentation_name.definition",
                literal_start,
                literal_end
            )
            .parent(),
            Some(owner.local_id())
        );
        assert_eq!(
            fact(
                "typescript.type_identifier.definition",
                name_start,
                name_end
            )
            .parent(),
            Some(declaration.local_id())
        );
    }
    for (document, project_definitions) in [(native.document(), false), (project.document(), true)]
    {
        let entity_at = |kind, name: &str, start, end| {
            let mut matches = document.entities.iter().filter(|entity| {
                entity.kind == kind
                    && entity.canonical_name == name
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span() == span(file, start, end))
            });
            let entity = matches
                .next()
                .unwrap_or_else(|| panic!("missing {kind:?} {name} at {start}..{end}"));
            assert!(matches.next().is_none(), "duplicate {kind:?} {name}");
            entity
        };
        let mut owners = BTreeSet::new();
        let mut children = BTreeSet::new();
        for (
            module,
            owner_start,
            owner_end,
            literal_start,
            literal_end,
            start,
            end,
            name_start,
            name_end,
        ) in expected
        {
            let owner = entity_at(EntityKind::Namespace, module, owner_start, owner_end);
            assert_eq!(owner.display_name, module);
            let child = entity_at(EntityKind::Interface, "Notice", start, end);
            let Some(rootlight_ir::ContainerRef::Entity(parent)) = owner.container else {
                panic!("the augmentation has a physical file module owner");
            };
            assert!(
                document
                    .entities
                    .iter()
                    .any(|entity| { entity.id == parent && entity.kind == EntityKind::Module })
            );
            assert_eq!(
                child.container,
                Some(rootlight_ir::ContainerRef::Entity(owner.id))
            );
            assert!(owners.insert(owner.id));
            assert!(children.insert(child.id));
            for (token, declaration, symbol, enclosing) in [
                (
                    span(file, literal_start, literal_end),
                    span(file, owner_start, owner_end),
                    owner.id,
                    parent,
                ),
                (
                    span(file, name_start, name_end),
                    span(file, start, end),
                    child.id,
                    owner.id,
                ),
            ] {
                let definitions = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && site.source.span() == token
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    definitions.len(),
                    1,
                    "{module} {token:?} project={project_definitions}"
                );
                let definition = definitions[0];
                assert_eq!(definition.target, OccurrenceTarget::Resolved { symbol });
                let name_range = usize::try_from(token.start_byte()).unwrap()
                    ..usize::try_from(token.end_byte()).unwrap();
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(&augmentation.as_bytes()[name_range])
                );
                assert_eq!(
                    definition.enclosing,
                    Some(if project_definitions {
                        symbol
                    } else {
                        enclosing
                    })
                );
                assert_eq!(
                    definition.evidence.source.as_ref().unwrap().span(),
                    if project_definitions {
                        token
                    } else {
                        declaration
                    }
                );
            }
        }
        let namespace = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Namespace && entity.canonical_name == "Internal"
            })
            .unwrap();
        assert!(document.entities.iter().any(|entity| {
            entity.kind == EntityKind::Interface
                && entity.canonical_name == "Scoped"
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(namespace.id))
        }));
        assert!(!document.entities.iter().any(|entity| {
            entity.kind == EntityKind::Namespace && entity.canonical_name == "bare-package"
        }));
        let bare = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Interface && entity.canonical_name == "Bare")
            .unwrap();
        assert!(document.entities.iter().any(|entity| {
            entity.kind == EntityKind::Module
                && bare.container == Some(rootlight_ir::ContainerRef::Entity(entity.id))
        }));
    }
    let consumer_file = fixture.snapshots[3].file();
    let imported = consumer.find("Notice").unwrap();
    let sites = project
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.source.span() == span(consumer_file, imported, imported + "Notice".len())
        })
        .filter(|site| {
            matches!(
                site.role,
                OccurrenceRole::Reference | OccurrenceRole::ImportUse
            )
        })
        .collect::<Vec<_>>();
    assert!(!sites.is_empty());
    assert!(
        sites
            .iter()
            .all(|site| matches!(site.target, OccurrenceTarget::Unresolved { .. }))
    );
}

#[test]
fn typescript_relative_augmentation_requires_an_external_module_and_retains_local_exports() {
    let consumer = "import { AmbientOnly as Leaked } from './meta';\nimport { Notice as Retained } from './events';";
    let fixture = ProjectFixture::new(
        [
            "script.ts",
            "umd-marker.d.ts",
            "meta.ts",
            "events.ts",
            "consumer.ts",
        ],
        [
            "function locate() { return new.target; }\ndeclare module './events' { interface ScriptOnly {} }",
            "export as namespace Library;\ndeclare module './events' { interface UmdOnly {} }",
            r"const where = import.meta.url;
declare module '.\u002fevents' { export interface AmbientOnly {} }",
            "export interface Notice {}",
            consumer,
        ],
        SemanticProjectLanguage::TypeScript,
    );
    let project = analyze_with_real_parser(&fixture);
    let document = project.document();
    let owners = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Namespace && entity.canonical_name == "./events"
        })
        .collect::<Vec<_>>();
    assert_eq!(owners.len(), 1);
    let owner = owners[0];
    let source = owner.evidence.source.as_ref().unwrap().span();
    assert_eq!(source.file(), fixture.snapshots[2].file());
    assert!(document.entities.iter().any(|entity| {
        entity.kind == EntityKind::Interface
            && entity.canonical_name == "AmbientOnly"
            && entity.container == Some(rootlight_ir::ContainerRef::Entity(owner.id))
    }));
    for (name, should_resolve) in [("AmbientOnly", false), ("Notice", true)] {
        let start = consumer.find(name).unwrap();
        let authored = span(fixture.snapshots[4].file(), start, start + name.len());
        let sites = document
            .occurrences
            .iter()
            .filter(|site| {
                site.source.span() == authored
                    && matches!(
                        site.role,
                        OccurrenceRole::ImportUse | OccurrenceRole::Reference
                    )
            })
            .collect::<Vec<_>>();
        assert!(!sites.is_empty());
        for site in sites {
            if should_resolve {
                let OccurrenceTarget::Resolved { symbol } = site.target else {
                    panic!("the target module still exports Notice");
                };
                assert!(
                    document
                        .entities
                        .iter()
                        .any(|entity| { entity.id == symbol && entity.canonical_name == name })
                );
            } else {
                assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            }
        }
    }
}
