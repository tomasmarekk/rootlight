//! Native module-name fields bind through their own import and export graph.
//! These project-stage checks run before generic resolution, keeping unrelated
//! declarations from supplying authority for a missing module or public name.

use super::*;
use rootlight_ids::SymbolId;
use rootlight_ir::{ContainerRef, NormalizedIrDocument, RelationEndpoint};

#[test]
fn literal_dynamic_imports_resolve_written_modules_without_function_calls() {
    const COMMON: &str = concat!(
        "// λ😀 prefix\r\n",
        "export const known = () => import(/* split */ './provider');\r\n",
        "export const unknown = () => import('./missing');\r\n",
        "export const bare = () => import('provider');\r\n",
        "export const escape = () => import('../../provider');\r\n",
        "export const runtime = (path) => import(path);\r\n",
        "export const metadata = import.meta;\r\n",
    );
    for (language, paths) in [
        (
            SemanticProjectLanguage::TypeScript,
            ["src/client.ts", "src/provider.ts", "provider.ts"],
        ),
        (
            SemanticProjectLanguage::JavaScript,
            ["src/client.js", "src/provider.js", "provider.js"],
        ),
    ] {
        let mut source = COMMON.to_owned();
        if language == SemanticProjectLanguage::TypeScript {
            source.push_str("type Imported = import('./provider').Value;\r\n");
        }
        let fixture = ProjectFixture::new(
            paths,
            [
                &source,
                "export const visible = true;\n",
                "export const unrelated = false;\n",
            ],
            language,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let client = fixture.snapshots[0].file();
        let provider = fixture.snapshots[1].file();
        let module = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Module
                    && entity.container == Some(ContainerRef::File(provider))
            })
            .unwrap();
        let expected = [
            ("'./provider'", Some(module.id)),
            ("'./missing'", None),
            ("'provider'", None),
            ("'../../provider'", None),
        ];
        let import_sites = document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::ImportUse)
            .collect::<Vec<_>>();
        assert_eq!(import_sites.len(), expected.len());
        for (text, target) in expected {
            let start = source.find(text).unwrap();
            let written = span(client, start, start + text.len());
            let sites = import_sites
                .iter()
                .filter(|site| site.source.span() == written)
                .collect::<Vec<_>>();
            let [site] = sites.as_slice() else {
                panic!("{language:?}: one written module specifier {text}: {sites:?}");
            };
            assert_eq!(
                site.source.content_hash(),
                fixture.sources[0].content_hash()
            );
            assert_eq!(
                site.target,
                target.map_or(
                    OccurrenceTarget::Unresolved {
                        text_hash: content_hash(text.as_bytes())
                    },
                    |symbol| OccurrenceTarget::Resolved { symbol },
                )
            );
        }
        let imported = document
            .relations
            .iter()
            .filter(|edge| edge.predicate == RelationPredicate::Imports)
            .collect::<Vec<_>>();
        let [edge] = imported.as_slice() else {
            panic!("{language:?}: exactly one import dependency: {imported:?}");
        };
        assert_eq!(edge.subject, RelationEndpoint::File(client));
        assert_eq!(edge.object, RelationEndpoint::Entity(module.id));
        let literal = source.find("'./provider'").unwrap();
        assert_eq!(
            edge.evidence.source.as_ref().unwrap().span(),
            span(client, literal, literal + "'./provider'".len())
        );
        assert!(
            !document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls
                    && edge.object == RelationEndpoint::Entity(module.id))
        );
    }
}

#[test]
fn typescript_ambient_module_contains_its_written_function_signature() {
    const SOURCE: &str = concat!(
        "declare module 'example-tool' {\n",
        "  export default function transform(input: string): string\n",
        "}\n",
        "declare function outside(input: string): string;\n",
    );
    let fixture = ProjectFixture::new(
        ["types/tool.d.ts"],
        [SOURCE],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let entity = |kind, name: &str| {
        let matches = document
            .entities
            .iter()
            .filter(|row| row.kind == kind && row.canonical_name == name)
            .collect::<Vec<_>>();
        let [entity] = matches.as_slice() else {
            panic!("one written {kind:?} {name}: {matches:?}");
        };
        *entity
    };
    let module = entity(EntityKind::Module, "example-tool");
    let function = entity(EntityKind::Function, "transform");
    let outside = entity(EntityKind::Function, "outside");
    assert_eq!(function.container, Some(ContainerRef::Entity(module.id)));
    assert_ne!(outside.container, Some(ContainerRef::Entity(module.id)));

    let edge = |predicate, child| {
        document
            .relations
            .iter()
            .filter(|row| {
                row.predicate == predicate
                    && row.subject == RelationEndpoint::Entity(module.id)
                    && row.object == RelationEndpoint::Entity(child)
            })
            .count()
    };
    assert_eq!(edge(RelationPredicate::Declares, function.id), 1);
    assert_eq!(edge(RelationPredicate::Contains, function.id), 1);
    assert_eq!(edge(RelationPredicate::Contains, outside.id), 0);

    let name_offset = SOURCE.find("transform").unwrap();
    let name_span = span(
        fixture.snapshots[0].file(),
        name_offset,
        name_offset + "transform".len(),
    );
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == name_span)
        .collect::<Vec<_>>();
    let [definition] = definitions.as_slice() else {
        panic!("one Definition at the written Function name: {definitions:?}");
    };
    assert_eq!(
        definition.target,
        OccurrenceTarget::Resolved {
            symbol: function.id
        }
    );
}

#[derive(Clone, Copy, Debug)]
enum Context {
    Verified,
    MissingConfiguration,
    InvalidConfigurationHash,
    ChangedConfigurationPath,
    MissingExport,
}

fn project(
    language: SemanticProjectLanguage,
    name: &str,
    prefix: &str,
    context: Context,
) -> (
    ProjectFixture,
    rootlight_adapter_sdk::ProjectAnalysisOutput,
    String,
    String,
) {
    let public = format!("{name}Public");
    let local = format!("{name}Local");
    let client = format!(
        "{prefix}import {{{public} as {local}}} from '@surface/api';\nexport {{{local} as outward}};\nconst retained = {local};\n"
    );
    let origin = if language == SemanticProjectLanguage::TypeScript {
        format!(
            "{prefix}export function {name}(value: number): number;\nexport function {name}(value: string): string;\nexport function {name}(value: unknown) {{ return value; }}\n"
        )
    } else {
        format!("{prefix}export function {name}(value) {{ return value; }}\n")
    };
    let origin = if matches!(context, Context::MissingExport) {
        origin.replace("export ", "")
    } else {
        origin
    };
    let barrel = format!("{prefix}export {{{name} as {public}}} from '@implementation/core';\n");
    let mut distractors = format!(
        "export function {name}() {{}}\nexport function {public}() {{}}\nexport function {local}() {{}}\nclass Other {{ {name}() {{}} {public}() {{}} }}\nconst fields = {{{name}: 1, {public}: 2}};\n"
    );
    if language == SemanticProjectLanguage::TypeScript {
        distractors.push_str(&format!("class OtherFields {{ {public} = 2; }}\n"));
    }
    let imports = format!(
        "import {{{name}, {public}, {local}}} from './distractors';\nexport {{{name}, {public}, {local}}};\n"
    );
    let extension = if language == SemanticProjectLanguage::TypeScript {
        "ts"
    } else {
        "js"
    };
    let fixture = ProjectFixture::new_owned(
        vec![
            format!("src/client.{extension}"),
            format!("src/implementation/core.{extension}"),
            format!("src/surface/api.{extension}"),
            format!("src/distractors.{extension}"),
            format!("src/imports.{extension}"),
        ],
        vec![client.clone(), origin, barrel.clone(), distractors, imports],
        language,
    );
    let surface = if matches!(context, Context::ChangedConfigurationPath) {
        "src/absent/*"
    } else {
        "src/surface/*"
    };
    let config = serde_json::json!({"compilerOptions": {
        "baseUrl": ".",
        "paths": {
            "@surface/*": [surface],
            "@implementation/*": ["src/implementation/*"],
        },
    }})
    .to_string();
    let configuration_hash = if matches!(context, Context::InvalidConfigurationHash) {
        content_hash(b"different configuration")
    } else {
        content_hash(config.as_bytes())
    };
    let configs = if matches!(context, Context::MissingConfiguration) {
        serde_json::json!({"configs": []})
    } else {
        serde_json::json!({"configs": [{
            "path": "tsconfig.json",
            "content_hash": configuration_hash,
            "content": config,
        }]})
    };
    let mut manifest = b"module-field-fixture".to_vec();
    manifest.extend_from_slice(PROJECT_MODULE_RESOLUTION_MARKER);
    manifest.extend_from_slice(&serde_json::to_vec(&configs).unwrap());
    let output = analyze_with_real_parser_manifest(&fixture, &real_parser_limits(), &manifest);
    (fixture, output, client, barrel)
}

fn targets(target: &OccurrenceTarget) -> BTreeSet<SymbolId> {
    match target {
        OccurrenceTarget::Resolved { symbol } => BTreeSet::from([*symbol]),
        OccurrenceTarget::Candidates {
            symbols,
            total_count,
            completeness,
        } => {
            assert_eq!(usize::try_from(*total_count).unwrap(), symbols.len());
            assert_eq!(*completeness, CoverageStatus::Complete);
            symbols.iter().copied().collect()
        }
        OccurrenceTarget::Unresolved { .. } => BTreeSet::new(),
    }
}

fn field_targets(
    fixture: &ProjectFixture,
    document: &NormalizedIrDocument,
    input: usize,
    text: &str,
    name: &str,
    role: OccurrenceRole,
    label: &str,
) -> BTreeSet<SymbolId> {
    let start = text.find(name).unwrap();
    let field = span(fixture.snapshots[input].file(), start, start + name.len());
    source_field_targets(document, text, field, role, label)
}

fn source_field_targets(
    document: &NormalizedIrDocument,
    text: &str,
    field: SourceSpan,
    role: OccurrenceRole,
    label: &str,
) -> BTreeSet<SymbolId> {
    let sites = document
        .occurrences
        .iter()
        .filter(|site| site.source.span() == field && site.role == role)
        .collect::<Vec<_>>();
    assert_eq!(sites.len(), 1, "{role:?} at {field:?} in {text}");
    assert_eq!(sites[0].syntax_kind, label);
    assert_eq!(
        sites[0].source.content_hash(),
        content_hash(text.as_bytes())
    );
    assert_eq!(sites[0].evidence.source.as_ref(), Some(&sites[0].source));
    targets(&sites[0].target)
}

fn origin_targets(
    fixture: &ProjectFixture,
    document: &NormalizedIrDocument,
    name: &str,
) -> BTreeSet<SymbolId> {
    document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Function
                && entity.canonical_name == name
                && entity.evidence.source.as_ref().unwrap().span().file()
                    == fixture.snapshots[1].file()
        })
        .map(|entity| entity.id)
        .collect()
}

fn check_valid_fields(language: SemanticProjectLanguage, name: &str, prefix: &str) {
    let (fixture, output, client, barrel) = project(language, name, prefix, Context::Verified);
    let document = output.document();
    let expected = origin_targets(&fixture, document, name);
    assert_eq!(
        expected.len(),
        if language == SemanticProjectLanguage::TypeScript {
            3
        } else {
            1
        }
    );
    let public = format!("{name}Public");
    for kind in [EntityKind::Function, EntityKind::Method, EntityKind::Field] {
        // Native-authoritative object fields are outside the project-stage pool;
        // TypeScript additionally captures source-owned named class fields here.
        if kind == EntityKind::Field && language == SemanticProjectLanguage::JavaScript {
            continue;
        }
        assert!(
            document.entities.iter().any(|entity| {
                entity.canonical_name == public
                    && entity.kind == kind
                    && entity.evidence.source.as_ref().unwrap().span().file()
                        == fixture.snapshots[3].file()
            }),
            "source fixture must retain its {kind:?} distractor"
        );
    }
    for role in [OccurrenceRole::ImportUse, OccurrenceRole::Reference] {
        assert_eq!(
            field_targets(
                &fixture,
                document,
                0,
                &client,
                &public,
                role,
                &format!("{}.import_name.reference", language.as_str()),
            ),
            expected,
            "{role:?} must use the remote public export"
        );
    }
    for field in [name, &public] {
        assert_eq!(
            field_targets(
                &fixture,
                document,
                2,
                &barrel,
                field,
                OccurrenceRole::Reference,
                &format!("{}.export_name.reference", language.as_str()),
            ),
            expected
        );
    }
    assert_eq!(
        field_targets(
            &fixture,
            document,
            0,
            &client,
            "outward",
            OccurrenceRole::Reference,
            &format!("{}.export_name.reference", language.as_str()),
        ),
        expected
    );
    let local = format!("{name}Local");
    let start = client.find("export {").unwrap() + "export {".len();
    assert_eq!(
        source_field_targets(
            document,
            &client,
            span(fixture.snapshots[0].file(), start, start + local.len()),
            OccurrenceRole::Reference,
            &format!("{}.export_local.reference", language.as_str()),
        ),
        expected,
        "the imported local export reference follows the original module binding"
    );
    let local_targets = field_targets(
        &fixture,
        document,
        0,
        &client,
        &local,
        OccurrenceRole::Definition,
        &format!("{}.identifier.definition", language.as_str()),
    );
    assert_eq!(local_targets.len(), 1);
    assert!(document.entities.iter().any(|entity| {
        local_targets.contains(&entity.id)
            && entity.kind == EntityKind::Import
            && entity.evidence.source.as_ref().unwrap().span().file() == fixture.snapshots[0].file()
    }));
}

#[test]
fn remote_import_and_export_fields_preserve_all_overloads() {
    for (name, prefix) in [("dispatch", ""), ("choose", "// λ\n")] {
        check_valid_fields(SemanticProjectLanguage::TypeScript, name, prefix);
    }
}

#[test]
fn javascript_remote_fields_follow_the_same_source_owned_module_graph() {
    check_valid_fields(SemanticProjectLanguage::JavaScript, "transmit", "// λ\n");
}

#[test]
fn unaliased_import_fields_keep_local_definitions_and_remote_targets() {
    for language in [
        SemanticProjectLanguage::TypeScript,
        SemanticProjectLanguage::JavaScript,
    ] {
        let client = "// λ\nimport {transmit} from './provider';\n";
        let origin = if language == SemanticProjectLanguage::TypeScript {
            "export function transmit(value: number): number;\nexport function transmit(value: string): string;\nexport function transmit(value: any): any { return value; }\n"
        } else {
            "export function transmit(value) { return value; }\n"
        };
        let fixture = ProjectFixture::new(
            ["src/client.ts", "src/provider.ts"],
            [client, origin],
            language,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let expected = origin_targets(&fixture, document, "transmit");
        assert_eq!(
            expected.len(),
            if language == SemanticProjectLanguage::TypeScript {
                3
            } else {
                1
            }
        );
        for role in [OccurrenceRole::ImportUse, OccurrenceRole::Reference] {
            assert_eq!(
                field_targets(
                    &fixture,
                    document,
                    0,
                    client,
                    "transmit",
                    role,
                    &format!("{}.import_name.reference", language.as_str()),
                ),
                expected
            );
        }
        let definition = field_targets(
            &fixture,
            document,
            0,
            client,
            "transmit",
            OccurrenceRole::Definition,
            &format!("{}.identifier.definition", language.as_str()),
        );
        assert_eq!(definition.len(), 1);
        assert!(definition.is_disjoint(&expected));
        assert!(document.entities.iter().any(|entity| {
            definition.contains(&entity.id)
                && entity.kind == EntityKind::Import
                && entity.canonical_name == "transmit"
                && entity.evidence.source.as_ref().unwrap().span().file()
                    == fixture.snapshots[0].file()
        }));
    }
}

fn assert_named_type_import_field(
    fixture: &ProjectFixture,
    document: &NormalizedIrDocument,
    client: &str,
    provider: &str,
    name: &str,
    kind: EntityKind,
) {
    let remote = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == kind
                && entity.canonical_name == name
                && entity.evidence.source.as_ref().unwrap().span().file()
                    == fixture.snapshots[1].file()
        })
        .collect::<Vec<_>>();
    let [remote] = remote.as_slice() else {
        panic!("one own-module {kind:?} declaration for {name}");
    };
    assert!(document.entities.iter().any(|entity| {
        entity.kind == kind
            && entity.canonical_name == name
            && entity.evidence.source.as_ref().unwrap().span().file() == fixture.snapshots[2].file()
    }));
    let declaration_start = provider.find(name).unwrap();
    let declaration = span(
        fixture.snapshots[1].file(),
        declaration_start,
        declaration_start + name.len(),
    );
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == declaration)
        .collect::<Vec<_>>();
    let [definition] = definitions.as_slice() else {
        panic!("one exact remote name Definition for {name}");
    };
    assert_eq!(
        definition.target,
        OccurrenceTarget::Resolved { symbol: remote.id }
    );
    assert_eq!(
        definition.source.content_hash(),
        content_hash(provider.as_bytes())
    );
    let expected = BTreeSet::from([remote.id]);
    let field_start = client.find(name).unwrap();
    let field = span(
        fixture.snapshots[0].file(),
        field_start,
        field_start + name.len(),
    );
    for role in [OccurrenceRole::Reference, OccurrenceRole::ImportUse] {
        assert_eq!(
            source_field_targets(
                document,
                client,
                field,
                role,
                "typescript.import_name.reference",
            ),
            expected,
            "{role:?} must select the own-module {kind:?} {name}"
        );
        let site = document
            .occurrences
            .iter()
            .find(|site| site.role == role && site.source.span() == field)
            .unwrap();
        let relations = document
            .relations
            .iter()
            .filter(|edge| edge.subject == rootlight_ir::RelationEndpoint::Occurrence(site.id))
            .collect::<Vec<_>>();
        let [relation] = relations.as_slice() else {
            panic!("one derived relation for {role:?} {name}");
        };
        assert_eq!(relation.predicate, RelationPredicate::RefersTo);
        assert_eq!(
            relation.object,
            rootlight_ir::RelationEndpoint::Entity(remote.id)
        );
        assert_eq!(relation.evidence_kind, rootlight_ir::EvidenceKind::Derived);
        assert_eq!(relation.evidence.source.as_ref(), Some(&site.source));
        assert!(relation.evidence.derivation.is_empty());
        assert_eq!(relation.provenance, site.provenance);
        assert_eq!(relation.confidence, site.confidence);
        let producer = document
            .provenance
            .iter()
            .find(|producer| producer.id == site.provenance)
            .unwrap();
        assert_eq!(producer.producer_kind, ProducerKind::Derivation);
        assert_eq!(
            producer.rule.as_deref(),
            Some("rootlight.project-structural.v1")
        );
    }
    let local = field_targets(
        fixture,
        document,
        0,
        client,
        name,
        OccurrenceRole::Definition,
        "typescript.identifier.definition",
    );
    assert_eq!(local.len(), 1);
    assert!(local.is_disjoint(&expected));
    assert!(document.entities.iter().any(|entity| {
        local.contains(&entity.id)
            && entity.kind == EntityKind::Import
            && entity.canonical_name == name
            && entity.evidence.source.as_ref().unwrap().span() == field
    }));
}

#[test]
fn explicit_named_type_import_fields_bind_their_own_interface() {
    let client = "// λ\nimport type { ServiceAPI } from './provider';\nlet value: ServiceAPI;\n";
    let provider = "export interface ServiceAPI { enabled: boolean }\n";
    let decoy = "export interface ServiceAPI { unrelated: number }\n";
    let fixture = ProjectFixture::new(
        ["src/client.ts", "src/provider.ts", "src/decoy.ts"],
        [client, provider, decoy],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    assert_named_type_import_field(
        &fixture,
        output.document(),
        client,
        provider,
        "ServiceAPI",
        EntityKind::Interface,
    );
}

#[test]
fn unused_named_type_import_fields_bind_alongside_used_siblings() {
    let provider = concat!(
        "export type Data = { value: unknown };\n",
        "export type HasDefined<T> = T extends undefined ? false : true;\n",
    );
    let decoy = "export type Data = number;\nexport type HasDefined<T> = T;\n";
    let config =
        r#"{"compilerOptions":{"baseUrl":".","paths":{"@fixture/provider":["types/provider"]}}}"#;
    for (module, provider_path, decoy_path) in [
        ("./provider", "types/provider.d.ts", "types/decoy.d.ts"),
        ("./folder", "types/folder/index.d.ts", "types/decoy.d.ts"),
        (
            "@fixture/provider",
            "types/provider.d.ts",
            "types/decoy.d.ts",
        ),
        ("./provider", "types/provider.ts", "types/provider.d.ts"),
    ] {
        let client = format!(
            "import {{ Data, HasDefined }} from '{module}';\ntype Result = HasDefined<string>;\n"
        );
        assert_eq!(client.match_indices("Data").count(), 1);
        assert_eq!(client.match_indices("HasDefined").count(), 2);
        let fixture = ProjectFixture::new(
            ["types/client.d.ts", provider_path, decoy_path],
            [client.as_str(), provider, decoy],
            SemanticProjectLanguage::TypeScript,
        );
        let configs = serde_json::json!({"configs": [{
            "path": "tsconfig.json",
            "content_hash": content_hash(config.as_bytes()),
            "content": config,
        }]});
        let mut manifest = b"declaration-module-fixture".to_vec();
        manifest.extend_from_slice(PROJECT_MODULE_RESOLUTION_MARKER);
        manifest.extend_from_slice(&serde_json::to_vec(&configs).unwrap());
        let output = analyze_with_real_parser_manifest(&fixture, &real_parser_limits(), &manifest);
        for name in ["Data", "HasDefined"] {
            assert_named_type_import_field(
                &fixture,
                output.document(),
                &client,
                provider,
                name,
                EntityKind::TypeAlias,
            );
        }
    }
}

#[test]
fn declaration_provider_needs_a_supported_specifier_or_current_alias() {
    let provider = "export interface Item { size: number }\n";
    let config = r#"{"compilerOptions":{"baseUrl":".","paths":{"@fixture/*":["types/*"]}}}"#;
    let current = content_hash(config.as_bytes());
    for (module, configuration_hash) in [
        ("./provider.d.ts", current),
        ("@fixture/provider.d.ts", current),
        ("@fixture/provider", content_hash(b"stale configuration")),
        ("../../../types/provider", current),
    ] {
        let client = format!("import {{ Item }} from '{module}';\n");
        let fixture = ProjectFixture::new(
            ["types/client.d.ts", "types/provider.d.ts"],
            [client.as_str(), provider],
            SemanticProjectLanguage::TypeScript,
        );
        let configs = serde_json::json!({"configs": [{
            "path": "tsconfig.json",
            "content_hash": configuration_hash,
            "content": config,
        }]});
        let mut manifest = b"declaration-module-refusal-fixture".to_vec();
        manifest.extend_from_slice(PROJECT_MODULE_RESOLUTION_MARKER);
        manifest.extend_from_slice(&serde_json::to_vec(&configs).unwrap());
        let output = analyze_with_real_parser_manifest(&fixture, &real_parser_limits(), &manifest);
        for role in [OccurrenceRole::Reference, OccurrenceRole::ImportUse] {
            assert!(
                field_targets(
                    &fixture,
                    output.document(),
                    0,
                    &client,
                    "Item",
                    role,
                    "typescript.import_name.reference"
                )
                .is_empty(),
                "{module} must preserve unresolved {role:?}"
            );
        }
    }
}

#[test]
fn explicit_type_imports_do_not_bind_runtime_value_references() {
    let client = concat!(
        "import type { Service } from './provider';\n",
        "let accepted: Service;\nconst rejected = Service;\n",
    );
    let fixture = ProjectFixture::new(
        ["src/client.ts", "src/provider.ts"],
        [client, "export class Service {}\n"],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let target = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Class
                && entity.canonical_name == "Service"
                && entity.evidence.source.as_ref().unwrap().span().file()
                    == fixture.snapshots[1].file()
        })
        .unwrap();
    let accepted_start = client.find(": Service").unwrap() + ": ".len();
    assert_eq!(
        source_field_targets(
            document,
            client,
            span(
                fixture.snapshots[0].file(),
                accepted_start,
                accepted_start + "Service".len(),
            ),
            OccurrenceRole::TypeUse,
            "typescript.type_identifier.reference",
        ),
        BTreeSet::from([target.id])
    );
    let start = client.rfind("Service").unwrap();
    let value = span(fixture.snapshots[0].file(), start, start + "Service".len());
    assert!(
        source_field_targets(
            document,
            client,
            value,
            OccurrenceRole::Reference,
            "typescript.identifier.reference",
        )
        .is_empty()
    );
    let site = document
        .occurrences
        .iter()
        .find(|site| site.role == OccurrenceRole::Reference && site.source.span() == value)
        .unwrap();
    assert!(!document.relations.iter().any(|edge| {
        edge.subject == rootlight_ir::RelationEndpoint::Occurrence(site.id)
            || edge.object == rootlight_ir::RelationEndpoint::Occurrence(site.id)
    }));
    assert_eq!(
        document
            .skipped_regions
            .iter()
            .filter(|gap| {
                gap.source.span() == value && gap.detail == "ecmascript-type-only-value-use"
            })
            .count(),
        1
    );
}

#[test]
fn missing_type_only_import_names_are_not_runtime_value_uses() {
    let source = "import type {Missing} from './absent';\nconst rejected = Missing;\n";
    let fixture = ProjectFixture::new(
        ["src/client.ts"],
        [source],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let start = source.find("Missing").unwrap();
    let field = span(fixture.snapshots[0].file(), start, start + "Missing".len());
    for role in [OccurrenceRole::ImportUse, OccurrenceRole::Reference] {
        assert!(
            source_field_targets(
                document,
                source,
                field,
                role,
                "typescript.import_name.reference",
            )
            .is_empty()
        );
    }
    assert_eq!(
        document
            .skipped_regions
            .iter()
            .filter(|gap| {
                gap.source.span() == field
                    && gap.detail == "ecmascript-import-name-target-unavailable"
            })
            .count(),
        1
    );
    assert!(!document.skipped_regions.iter().any(|gap| {
        gap.source.span() == field && gap.detail == "ecmascript-type-only-value-use"
    }));

    let start = source.rfind("Missing").unwrap();
    let value = span(fixture.snapshots[0].file(), start, start + "Missing".len());
    assert!(
        source_field_targets(
            document,
            source,
            value,
            OccurrenceRole::Reference,
            "typescript.identifier.reference",
        )
        .is_empty()
    );
    assert_eq!(
        document
            .skipped_regions
            .iter()
            .filter(|gap| {
                gap.source.span() == value && gap.detail == "ecmascript-type-only-value-use"
            })
            .count(),
        1
    );
}

#[test]
fn remote_import_fields_never_borrow_unrelated_declarations() {
    for context in [
        Context::MissingConfiguration,
        Context::InvalidConfigurationHash,
        Context::ChangedConfigurationPath,
        Context::MissingExport,
    ] {
        let (fixture, output, client, barrel) = project(
            SemanticProjectLanguage::TypeScript,
            "dispatch",
            "// λ\n",
            context,
        );
        let document = output.document();
        assert_eq!(origin_targets(&fixture, document, "dispatch").len(), 3);
        assert!(document.entities.iter().any(|entity| {
            entity.canonical_name == "dispatchPublic"
                && entity.kind == EntityKind::Import
                && entity.evidence.source.as_ref().unwrap().span().file()
                    == fixture.snapshots[4].file()
        }));
        for role in [OccurrenceRole::ImportUse, OccurrenceRole::Reference] {
            assert!(
                field_targets(
                    &fixture,
                    document,
                    0,
                    &client,
                    "dispatchPublic",
                    role,
                    "typescript.import_name.reference",
                )
                .is_empty(),
                "{context:?} must not borrow same-spelled declarations"
            );
        }
        let start = client.find("dispatchPublic").unwrap();
        let field = span(
            fixture.snapshots[0].file(),
            start,
            start + "dispatchPublic".len(),
        );
        assert_eq!(
            document
                .skipped_regions
                .iter()
                .filter(|gap| {
                    gap.source.span() == field
                        && gap.detail == "ecmascript-import-name-target-unavailable"
                })
                .count(),
            1,
            "the two unresolved roles share one source-owned field gap"
        );
        let start = client.find("export {").unwrap() + "export {".len();
        let local_field = span(
            fixture.snapshots[0].file(),
            start,
            start + "dispatchLocal".len(),
        );
        assert!(
            source_field_targets(
                document,
                &client,
                local_field,
                OccurrenceRole::Reference,
                "typescript.export_local.reference",
            )
            .is_empty()
        );
        assert_eq!(
            document
                .skipped_regions
                .iter()
                .filter(|gap| {
                    gap.source.span() == local_field
                        && gap.detail == "ecmascript-export-target-unavailable"
                })
                .count(),
            1
        );
        assert!(
            field_targets(
                &fixture,
                document,
                0,
                &client,
                "outward",
                OccurrenceRole::Reference,
                "typescript.export_name.reference",
            )
            .is_empty()
        );
        let exported = field_targets(
            &fixture,
            document,
            2,
            &barrel,
            "dispatchPublic",
            OccurrenceRole::Reference,
            "typescript.export_name.reference",
        );
        if matches!(context, Context::ChangedConfigurationPath) {
            assert_eq!(exported, origin_targets(&fixture, document, "dispatch"));
        } else {
            assert!(
                exported.is_empty(),
                "{context:?} cannot expose an unproved export"
            );
        }
    }
}
