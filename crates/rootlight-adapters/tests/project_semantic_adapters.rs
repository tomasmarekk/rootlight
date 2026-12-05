//! Public behavior tests for the audited whole-project semantic adapters.
//!
//! Fixture providers and native query packs exercise structural facts through
//! deterministic project contracts, including source-backed cross-file targets.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use rootlight_adapter_sdk::{
    AdapterDiagnostic, AdapterError, AnalysisLimits, AnalysisRequest, AnalysisUnitId,
    BatchThresholds, BuildTargetId, CoverageReport, DiagnosticCode, EncodingId,
    GeneratedOriginMapping, GenerationBoundSnapshot, LanguageId, MemoryAdmissionPolicy,
    MemoryEnforcement, ParseCapabilities, ParseProvider, ParseReport, ParseRequest,
    ProjectAnalysisLimits, ProjectAnalysisRequest, ProjectSourceInput, ResourceUsage, StreamEnd,
    StreamLimits, SyntaxFact, SyntaxFactKind, SyntaxFactSink, SyntaxKindLabel, TransformationId,
    WorkReport, execute_analysis, execute_project_analysis,
};
use rootlight_adapter_treesitter::{
    ParserSettings, RuntimeConfig, TreeSitterAnalyzer, TreeSitterProvider,
};
use rootlight_adapters::{
    PROJECT_MODULE_RESOLUTION_MARKER, PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC,
    SemanticProjectAnalyzer, SemanticProjectLanguage,
};
use rootlight_cancel::{Cancellation, CancellationReason};
use rootlight_ids::{GenerationId, RepositoryId, content_hash};
use rootlight_ir::{
    AnalysisTier, BuildContextIdentity, CoverageStatus, DiagnosticSeverity, EntityFlag, EntityKind,
    ExtensionSupport, FILE_IDENTITY_CLAIM_NAMESPACE, FactDomain, FactRef, IrLimits, OccurrenceRole,
    OccurrenceTarget, ProducerIdentity, ProducerKind, RelationEndpoint, RelationPredicate,
    SYMBOL_IDENTITY_CLAIM_NAMESPACE, SourceMappingKind, SourceRef, SourceSpan,
    decode_symbol_identity_claim_envelope,
};
use rootlight_vfs::{RelativePath, RepositoryRoot, SourceSnapshot};
use tempfile::{TempDir, tempdir_in};

#[path = "project_semantic_adapters/cpp_const_formals.rs"]
mod cpp_const_formals;
#[path = "project_semantic_adapters/dart.rs"]
mod dart;
#[path = "project_semantic_adapters/declaration_boundaries.rs"]
mod declaration_boundaries;
#[path = "project_semantic_adapters/escaped_names.rs"]
mod escaped_names;
#[path = "project_semantic_adapters/formal_context.rs"]
mod formal_context;
#[path = "project_semantic_adapters/infer_bindings.rs"]
mod infer_bindings;
#[path = "project_semantic_adapters/inheritance.rs"]
mod inheritance;
#[path = "project_semantic_adapters/inner_type_bindings.rs"]
mod inner_type_bindings;
#[path = "project_semantic_adapters/module_names.rs"]
mod module_names;
#[path = "project_semantic_adapters/php_written_methods.rs"]
mod php_written_methods;
#[path = "project_semantic_adapters/project_budgets.rs"]
mod project_budgets;
#[path = "project_semantic_adapters/receiver_dispatch.rs"]
mod receiver_dispatch;
#[path = "project_semantic_adapters/reexports.rs"]
mod reexports;
#[path = "project_semantic_adapters/repeated_jsx_written_sites.rs"]
mod repeated_jsx_written_sites;
#[path = "project_semantic_adapters/rust_bindings.rs"]
mod rust_bindings;
#[path = "project_semantic_adapters/rust_module_calls.rs"]
mod rust_module_calls;
#[path = "project_semantic_adapters/rust_test_imports.rs"]
mod rust_test_imports;
#[path = "project_semantic_adapters/rust_trait_candidates.rs"]
mod rust_trait_candidates;
#[path = "project_semantic_adapters/type_parameters.rs"]
mod type_parameters;

#[path = "project_semantic_adapters/computed_methods.rs"]
mod computed_methods;
#[path = "project_semantic_adapters/typescript_formal_receivers.rs"]
mod typescript_formal_receivers;
#[path = "project_semantic_adapters/typescript_object_computed.rs"]
mod typescript_object_computed;
#[path = "project_semantic_adapters/typescript_object_fields.rs"]
mod typescript_object_fields;
#[path = "project_semantic_adapters/typescript_object_literal_keys.rs"]
mod typescript_object_literal_keys;
#[path = "project_semantic_adapters/typescript_object_shorthand.rs"]
mod typescript_object_shorthand;
#[path = "project_semantic_adapters/typescript_signatures.rs"]
mod typescript_signatures;

#[test]
fn markdown_guest_import_receivers_keep_their_local_bindings() {
    let source = "# Examples\n\n\
                  ```js\nimport Lens, { marker } from 'first';\nLens.marker;\n```\n\n\
                  ```js\nimport Lens, { marker } from 'second';\nLens.marker;\n```\n\n\
                  ```js\nimport Lens from 'shadow';\nfunction wrap(Lens) { return Lens.shadowed; }\n```\n\n\
                  ```js\nLens.unknown;\n```\n\n\
                  ```js\nimport Lens from 'one';\nimport Lens from 'two';\nLens.duplicate;\n```\n\n\
                  - Alias example\n\n  ```js\n  import { written as Lens } from 'alias';\n  Lens.call(); // external member\n  ```\n\n\
                  ```js\nimport * as Lens from 'namespace';\nLens['item'];\n```\n";
    let fixture = ProjectFixture::new(
        ["examples.md"],
        [source],
        SemanticProjectLanguage::JavaScript,
    );
    let analyzer = TreeSitterAnalyzer::new(
        Arc::new(real_parser()),
        producer_identity(),
        LanguageId::new("markdown").unwrap(),
        "tree-sitter-markdown-test",
        content_hash(b"markdown-import-receiver-test"),
    )
    .unwrap();
    let limits = real_parser_limits();
    let request = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
        LanguageId::new("markdown").unwrap(),
        EncodingId::utf8(),
        Vec::new(),
        AnalysisTier::TierD,
        fixture.build_context,
        &limits,
    )
    .unwrap()
    .with_generated_status(false);
    let native = execute_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let cancellation = Cancellation::new();
    let resolved = rootlight_resolve::ResolutionEngine::default()
        .apply_document(
            native.document().clone(),
            rootlight_resolve::ResolverFactContext::new(content_hash(source.as_bytes())),
            &cancellation,
        )
        .unwrap();
    let at = |position, syntax: &str| {
        let position = u64::try_from(position).unwrap();
        let mut rows = resolved.occurrences.iter().filter(|site| {
            site.source.span().start_byte() == position && site.syntax_kind == syntax
        });
        let occurrence = rows.next().expect("one written occurrence");
        assert!(rows.next().is_none());
        occurrence
    };
    let assert_local_binding = |declaration, reference| {
        let local = at(declaration, "javascript.identifier.definition");
        let receiver = at(reference, "javascript.identifier.reference");
        let OccurrenceTarget::Resolved { symbol } = local.target else {
            panic!("the written import must have a native definition");
        };
        assert_eq!(
            receiver.target,
            OccurrenceTarget::Resolved { symbol },
            "receiver at byte {reference} and import at byte {declaration}"
        );
        assert_eq!(receiver.enclosing, local.enclosing);
        let module = local.enclosing.expect("written guest Module");
        assert!(resolved.entities.iter().any(|entity| {
            entity.id == module
                && entity.kind == EntityKind::Module
                && entity.language == "javascript"
        }));
        assert!(resolved.entities.iter().any(|entity| {
            entity.id == symbol
                && entity.kind == EntityKind::Import
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(module))
        }));
        assert_eq!(
            resolved
                .relations
                .iter()
                .filter(|relation| {
                    relation.predicate == RelationPredicate::RefersTo
                        && relation.subject
                            == rootlight_ir::RelationEndpoint::Occurrence(receiver.id)
                        && relation.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                })
                .count(),
            1
        );
        symbol
    };
    let mut default_imports = source
        .match_indices("import Lens,")
        .zip(source.match_indices("Lens.marker"))
        .map(|((declaration, _), (reference, _))| {
            let symbol = assert_local_binding(declaration + "import ".len(), reference);
            let member = at(
                reference + "Lens.".len(),
                "javascript.member_name.reference",
            );
            assert!(matches!(member.target, OccurrenceTarget::Unresolved { .. }));
            symbol
        });
    assert_ne!(
        default_imports.next().unwrap(),
        default_imports.next().unwrap()
    );
    assert!(default_imports.next().is_none());
    assert_local_binding(
        source.find("Lens } from 'alias'").unwrap(),
        source.find("Lens.call()").unwrap(),
    );
    assert_local_binding(
        source.find("Lens from 'namespace'").unwrap(),
        source.find("Lens['item']").unwrap(),
    );
    for spelling in ["Lens.shadowed", "Lens.unknown", "Lens.duplicate"] {
        let receiver = at(
            source.find(spelling).unwrap(),
            "javascript.identifier.reference",
        );
        assert!(
            !matches!(receiver.target, OccurrenceTarget::Resolved { symbol }
            if resolved.entities.iter().any(|entity| entity.id == symbol && entity.kind == EntityKind::Import))
        );
    }
}

#[test]
fn native_local_export_names_cannot_be_string_literals() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        let provider = "function Actual() {} export {'Actual' as Public};";
        let source = "import {Public as Local} from './provider'; const value = Local;";
        let fixture = ProjectFixture::new(
            ["src/main.ts", "src/provider.ts"],
            [source, provider],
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
                .any(
                    |gap| gap.detail == "ecmascript-export-entry-target-unavailable"
                        && gap.source.content_hash() == content_hash(provider.as_bytes())
                )
        );
    }
}

#[test]
fn native_named_imports_require_source_backed_export_entries() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for (provider, exported, expected) in [
            ("export default function Actual() {}", "Actual", None),
            ("function Actual() {}", "Actual", None),
            ("{ function Actual() {} } export {Actual};", "Actual", None),
            ("{ const Actual = 1; } export {Actual};", "Actual", None),
            (
                "function Actual() {} export {Actual as '\\uD800'};",
                "Actual",
                None,
            ),
            ("export function Actual() {}", "Actual", Some("Actual")),
            (
                "function Actual() {} export {Actual as Public};",
                "Public",
                Some("Actual"),
            ),
            (
                "export default function Actual() {} export {Actual};",
                "Actual",
                Some("Actual"),
            ),
            (
                "function Actual() {} export {Actual as default};",
                "default",
                Some("Actual"),
            ),
            (
                "function Actual() {} export {Actual as 'public-name'};",
                "'public-name'",
                Some("Actual"),
            ),
            (
                "function Actual() {} export {Actual as 'pub\\u006cic'};",
                "public",
                Some("Actual"),
            ),
            (
                "export function Outer() { function Actual() {} }",
                "Actual",
                None,
            ),
            (
                "export const Actual = 1, Second = 2;",
                "Second",
                Some("Second"),
            ),
            (
                "export const {key: Actual} = {key: 1};",
                "Actual",
                Some("Actual"),
            ),
        ] {
            let source =
                format!("import {{{exported} as Local}} from './provider'; const value = Local;");
            let fixture = ProjectFixture::new(
                ["src/main.ts", "src/provider.ts"],
                [source.as_str(), provider],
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
            if let Some(name) = expected {
                let target = output
                    .document()
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.canonical_name == name
                            && !entity.flags.contains(&rootlight_ir::EntityFlag::Synthetic)
                    })
                    .unwrap();
                assert_eq!(
                    reference.target,
                    OccurrenceTarget::Resolved { symbol: target.id },
                    "{language:?}: {provider}"
                );
            } else {
                assert!(
                    matches!(reference.target, OccurrenceTarget::Unresolved { .. }),
                    "{language:?}: {provider}: {:?}",
                    reference.target
                );
            }
            assert_eq!(
                reference.source.content_hash(),
                content_hash(source.as_bytes())
            );
        }
    }
}

#[test]
fn native_namespace_calls_use_public_export_names_only() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for (provider, member, resolved) in [
            (
                "function Actual() {} export {Actual as Public};",
                "Public",
                true,
            ),
            (
                "function Actual() {} export {Actual as Public};",
                "Actual",
                false,
            ),
            ("export default function Actual() {}", "Actual", false),
            ("export function Actual() {}", "Actual", true),
        ] {
            let source = format!(
                "import * as Space from './provider'; function run() {{ Space.{member}(); }}"
            );
            let fixture = ProjectFixture::new(
                ["src/main.ts", "src/provider.ts"],
                [source.as_str(), provider],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let call = output
                .document()
                .occurrences
                .iter()
                .find(|occurrence| occurrence.role == OccurrenceRole::CallSite)
                .unwrap();
            assert_eq!(
                call.syntax_kind,
                format!(
                    "{}.member_call.call",
                    if language == SemanticProjectLanguage::TypeScript {
                        "typescript"
                    } else {
                        "javascript"
                    }
                )
            );
            if resolved {
                let target = output
                    .document()
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.canonical_name == "Actual" && entity.kind == EntityKind::Function
                    })
                    .unwrap();
                assert_eq!(
                    call.target,
                    OccurrenceTarget::Resolved { symbol: target.id }
                );
                assert!(
                    output
                        .document()
                        .relations
                        .iter()
                        .any(|relation| relation.predicate == RelationPredicate::Calls
                            && relation.object
                                == rootlight_ir::RelationEndpoint::Entity(target.id))
                );
            } else {
                assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
            }
        }
    }
}

#[test]
fn typescript_type_only_export_aliases_do_not_expose_runtime_values() {
    for export in [
        "export type {Actual as Public};",
        "export {type Actual as Public};",
    ] {
        let provider = format!("class Actual {{}} {export}");
        let source =
            "import {Public as Local} from './provider'; let item: Local; const invalid = Local;";
        let fixture = ProjectFixture::new(
            ["src/main.ts", "src/provider.ts"],
            [source, provider.as_str()],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let target = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.canonical_name == "Actual" && entity.kind == EntityKind::Class)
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
                })
                .unwrap();
            if resolved {
                assert_eq!(
                    reference.target,
                    OccurrenceTarget::Resolved { symbol: target.id }
                );
            } else {
                assert!(matches!(
                    reference.target,
                    OccurrenceTarget::Unresolved { .. }
                ));
            }
        }
    }
}

#[test]
fn native_default_exports_resolve_the_exact_declared_symbol() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for (provider, kind) in [
            (
                "export default function Actual(value) { return value; }",
                EntityKind::Function,
            ),
            (
                "export /* default decoy */ default class Actual {}",
                EntityKind::Class,
            ),
            (
                "export default async function Actual(value) { return value; }",
                EntityKind::Function,
            ),
            (
                "export default function* Actual(value) { yield value; }",
                EntityKind::Function,
            ),
        ] {
            let source = "import Local from './provider'; import {default as Named} from './provider'; const a = Local; const b = Named;";
            let fixture = ProjectFixture::new(
                ["src/main.ts", "src/provider.ts"],
                [source, provider],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let actual = output
                .document()
                .entities
                .iter()
                .find(|entity| entity.canonical_name == "Actual" && entity.kind == kind)
                .unwrap();
            for name in ["Local", "Named"] {
                let start = u64::try_from(source.find(&format!("= {name};")).unwrap() + 2).unwrap();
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
                assert_eq!(
                    reference.target,
                    OccurrenceTarget::Resolved { symbol: actual.id },
                    "{language:?}: {provider}"
                );
                assert_eq!(
                    reference.source.content_hash(),
                    content_hash(source.as_bytes())
                );
            }
        }
    }
}

#[test]
fn native_default_namespace_calls_require_an_actual_default_export() {
    for (provider, resolved) in [
        (
            "export default function Actual(value) { return value; }",
            true,
        ),
        ("export function Actual(value) { return value; }", false),
    ] {
        let source = "import * as Space from './provider'; export function run() { return Space.default(2); }";
        let fixture = ProjectFixture::new(
            ["src/main.ts", "src/provider.ts"],
            [source, provider],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let actual = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.canonical_name == "Actual" && entity.kind == EntityKind::Function)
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
        assert_eq!(call.syntax_kind, "typescript.member_call.call");
        if resolved {
            assert_eq!(
                call.target,
                OccurrenceTarget::Resolved { symbol: actual.id }
            );
            assert!(
                output
                    .document()
                    .relations
                    .iter()
                    .any(|relation| relation.predicate == RelationPredicate::Calls
                        && relation.object == rootlight_ir::RelationEndpoint::Entity(actual.id))
            );
        } else {
            assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
        }
    }
}

#[test]
fn typescript_default_identifier_keeps_the_written_local_binding() {
    let source = "import Local from './provider'; const item = Local;";
    let fixture = ProjectFixture::new(
        ["src/main.ts", "src/provider.ts"],
        [source, "const Actual = 1; export default Actual;"],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let target = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "Actual")
        .expect("the written local declaration is indexed");
    let start = u64::try_from(source.find("= Local;").unwrap() + 2).unwrap();
    let occurrence = document
        .occurrences
        .iter()
        .find(|site| {
            site.file == fixture.snapshots[0].file()
                && site.role == OccurrenceRole::Reference
                && site.source.span().start_byte() == start
        })
        .expect("the importer retains its written reference");
    assert_eq!(
        occurrence.target,
        OccurrenceTarget::Resolved { symbol: target.id }
    );
    assert!(document.relations.iter().any(|edge| {
        edge.subject == rootlight_ir::RelationEndpoint::Occurrence(occurrence.id)
            && edge.predicate == RelationPredicate::RefersTo
            && edge.object == rootlight_ir::RelationEndpoint::Entity(target.id)
    }));
    let local = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Import && entity.canonical_name == "Local")
        .expect("the importer retains its declaration");
    let read = document
        .occurrences
        .iter()
        .find(|site| {
            site.file == fixture.snapshots[0].file()
                && site.role == OccurrenceRole::Read
                && site.source.span().start_byte() == start
        })
        .expect("a module with only top-level statements retains its load");
    assert_eq!(read.target, OccurrenceTarget::Resolved { symbol: local.id });
    assert!(document.relations.iter().any(|edge| {
        edge.subject == rootlight_ir::RelationEndpoint::Occurrence(read.id)
            && edge.predicate == RelationPredicate::Reads
            && edge.object == rootlight_ir::RelationEndpoint::Entity(local.id)
            && edge.evidence.source == read.evidence.source
    }));
}

#[test]
fn typescript_loads_bind_to_the_local_runtime_import() {
    let source = concat!(
        "import { actual as local } from './provider';\n",
        "import * as group from './provider';\n",
        "import missing from './missing';\n",
        "import type { Shape } from './provider';\n",
        "export const list = [local, group, missing, Shape];\n",
        "export function shadow(local: number) { return local; }\n",
        "local = 4;",
    );
    let fixture = ProjectFixture::new(
        ["src/main.ts", "src/provider.ts"],
        [source, "export let actual = 1; export interface Shape {}"],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.snapshots[0].file();
    let target = |name: &str, kind| {
        document
            .entities
            .iter()
            .find(|entity| entity.canonical_name == name && entity.kind == kind)
            .map(|entity| entity.id)
            .unwrap_or_else(|| panic!("expected {name} ({kind:?})"))
    };
    let list = source.find("[local, group, missing, Shape]").unwrap();
    let at = |prefix: &str, name: &str| u64::try_from(prefix.find(name).unwrap() + list).unwrap();
    let expectation = &source[list..];
    let assert_import_reads = |document: &rootlight_ir::NormalizedIrDocument| {
        for name in ["local", "group", "missing"] {
            let symbol = target(name, EntityKind::Import);
            let mut reads = document.occurrences.iter().filter(|site| {
                site.file == file
                    && site.source.span().start_byte() == at(expectation, name)
                    && site.role == OccurrenceRole::Read
            });
            let read = reads.next().expect("one written load");
            assert!(reads.next().is_none(), "duplicate load of {name}");
            assert_eq!(read.target, OccurrenceTarget::Resolved { symbol }, "{name}");
            assert!(document.relations.iter().any(|edge| edge.subject
                == rootlight_ir::RelationEndpoint::Occurrence(read.id)
                && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                && edge.predicate == RelationPredicate::Reads
                && edge.evidence.source == read.evidence.source));
        }
    };
    assert_import_reads(document);
    let local = target("local", EntityKind::Import);
    let actual = target("actual", EntityKind::Variable);
    assert!(document.occurrences.iter().any(|site| {
        site.file == file
            && site.source.span().start_byte() == at(expectation, "local")
            && site.role == OccurrenceRole::Reference
            && site.target == OccurrenceTarget::Resolved { symbol: actual }
    }));
    let shadow = u64::try_from(source.find("return local").unwrap() + "return ".len()).unwrap();
    let parameter = target("local", EntityKind::Parameter);
    assert!(document.occurrences.iter().any(|site| {
        site.file == file
            && site.source.span().start_byte() == shadow
            && site.role == OccurrenceRole::Read
            && site.target == OccurrenceTarget::Resolved { symbol: parameter }
    }));
    let type_load = at(expectation, "Shape");
    assert!(!document.occurrences.iter().any(|site| site.file == file
        && site.source.span().start_byte() == type_load
        && site.role == OccurrenceRole::Read
        && matches!(site.target, OccurrenceTarget::Resolved { .. })));
    assert!(!document.occurrences.iter().any(|site| site.file == file
        && site.role == OccurrenceRole::Write
        && site.target == OccurrenceTarget::Resolved { symbol: local }));

    let resolved = rootlight_resolve::ResolutionEngine::default()
        .apply_document(
            document.clone(),
            rootlight_resolve::ResolverFactContext::new(content_hash(source.as_bytes())),
            &Cancellation::new(),
        )
        .expect("ordinary resolution preserves local import effects");
    assert_import_reads(&resolved);
}

#[test]
fn typescript_enum_members_follow_the_visible_enum_and_written_read_context() {
    const SOURCE: &str = concat!(
        "import { Remote as Imported } from './flags';\n",
        "import type { Remote as TypeOnly } from './flags';\n",
        "import * as Space from './flags';\n",
        "export enum Local { First = 1 }\n",
        "export interface Marker { [Local.First]: boolean }\n",
        "export const values = [Local.First, Imported.Second, Space.Remote.Second];\n",
        "export function shadow(Local: { First: number }) { return Local.First; }\n",
        "export const blocked = TypeOnly.Second;\n",
    );
    let fixture = ProjectFixture::new(
        ["src/main.ts", "src/flags.ts"],
        [SOURCE, "export const enum Remote { Second = 2 }"],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.snapshots[0].file();
    let sites = |witness: &str, member: &str, role| {
        let start = SOURCE.find(witness).unwrap() + witness.find(member).unwrap();
        let lo = u64::try_from(start).unwrap();
        let hi = u64::try_from(start + member.len()).unwrap();
        document
            .occurrences
            .iter()
            .filter(|site| {
                site.file == file
                    && site.role == role
                    && site.source.span().start_byte() == lo
                    && site.source.span().end_byte() == hi
            })
            .collect::<Vec<_>>()
    };
    for (witness, member, owner, runtime) in [
        ("[Local.First]:", "First", "Local", false),
        ("[Local.First,", "First", "Local", true),
        ("Imported.Second", "Second", "Remote", true),
        ("Space.Remote.Second", "Second", "Remote", true),
    ] {
        let enum_owner = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Enum && entity.canonical_name == owner)
            .unwrap();
        let target = document
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Constant
                    && entity.canonical_name == member
                    && entity.container == Some(rootlight_ir::ContainerRef::Entity(enum_owner.id))
            })
            .unwrap();
        let assert_role = |role, predicate| {
            let occurrences = sites(witness, member, role);
            let [site] = occurrences.as_slice() else {
                panic!("expected one {role:?} at {witness}: {occurrences:?}");
            };
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol: target.id }
            );
            assert!(document.relations.iter().any(|edge| {
                edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.predicate == predicate
                    && edge.object == RelationEndpoint::Entity(target.id)
                    && edge.evidence.source == site.evidence.source
            }));
        };
        assert_role(OccurrenceRole::Reference, RelationPredicate::RefersTo);
        if runtime {
            assert_role(OccurrenceRole::Read, RelationPredicate::Reads);
        } else {
            assert!(sites(witness, member, OccurrenceRole::Read).is_empty());
        }
    }
    for (witness, member) in [
        ("return Local.First", "First"),
        ("TypeOnly.Second", "Second"),
    ] {
        let references = sites(witness, member, OccurrenceRole::Reference);
        let [reference] = references.as_slice() else {
            panic!("expected one written Reference at {witness}: {references:?}");
        };
        assert!(matches!(
            reference.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        assert!(sites(witness, member, OccurrenceRole::Read).is_empty());
    }
}

#[test]
fn typescript_asserted_defaults_keep_the_written_runtime_operand() {
    let source = "import Local from './provider'; const item = Local;";
    for (provider, kind, declaration) in [
        (
            "const Actual = { value: 1 }; export default (Actual as unknown) as Shape;",
            EntityKind::Variable,
            "Actual = { value: 1 }",
        ),
        (
            "export default ({ value: 1 }) as Shape;",
            EntityKind::Export,
            "{ value: 1 }",
        ),
        (
            "export default { value: 1 };",
            EntityKind::Export,
            "{ value: 1 }",
        ),
    ] {
        let fixture = ProjectFixture::new(
            ["src/main.ts", "src/provider.ts"],
            [source, provider],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let start = u64::try_from(source.find("= Local;").unwrap() + 2).unwrap();
        let reference = document
            .occurrences
            .iter()
            .find(|site| {
                site.file == fixture.snapshots[0].file()
                    && site.role == OccurrenceRole::Reference
                    && site.source.span().start_byte() == start
            })
            .unwrap();
        let OccurrenceTarget::Resolved { symbol } = reference.target else {
            panic!(
                "the asserted default must resolve to its runtime operand in {provider}; got {:?}; gaps {:?}",
                reference.target,
                document
                    .skipped_regions
                    .iter()
                    .map(|gap| (gap.source.span(), gap.detail.as_str()))
                    .collect::<Vec<_>>(),
            );
        };
        let target = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(target.kind, kind);
        let span = target.evidence.source.as_ref().unwrap().span();
        assert_eq!(span.file(), fixture.snapshots[1].file());
        assert_eq!(
            &provider[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()],
            declaration
        );
        assert!(document.relations.iter().any(|edge| {
            edge.subject == RelationEndpoint::Occurrence(reference.id)
                && edge.predicate == RelationPredicate::RefersTo
                && edge.object == RelationEndpoint::Entity(symbol)
        }));
        assert!(
            !document
                .skipped_regions
                .iter()
                .any(|gap| gap.detail == "ecmascript-default-export-target-unavailable")
        );
    }
}

#[test]
fn typescript_default_expression_bindings_preserve_static_and_dynamic_call_targets() {
    let consumer = "import Default from './provider'; const saved = Default; Default();";
    let value_site = u64::try_from(consumer.find("= Default;").unwrap() + 2).unwrap();
    let call_site = u64::try_from(consumer.find("Default();").unwrap()).unwrap();
    for (provider, expression, kind) in [
        ("export default () => 1;", "() => 1", EntityKind::Function),
        ("export default [1, 2];", "[1, 2]", EntityKind::Export),
        ("export default create();", "create()", EntityKind::Export),
        (
            "export default enabled ? left : right;",
            "enabled ? left : right",
            EntityKind::Export,
        ),
    ] {
        let fixture = ProjectFixture::new(
            ["src/main.ts", "src/provider.ts"],
            [consumer, provider],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let binding =
            document
                .entities
                .iter()
                .find(|entity| {
                    entity.canonical_name == "default"
                        && entity.kind == kind
                        && entity.evidence.source.as_ref().is_some_and(|source| {
                            source.span().file() == fixture.snapshots[1].file()
                        })
                })
                .unwrap();
        let span = binding.evidence.source.as_ref().unwrap().span();
        assert_eq!(
            &provider[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()],
            expression
        );
        for (role, start) in [
            (OccurrenceRole::Reference, value_site),
            (OccurrenceRole::CallSite, call_site),
        ] {
            let site = document
                .occurrences
                .iter()
                .find(|site| {
                    site.file == fixture.snapshots[0].file()
                        && site.source.span().start_byte() == start
                        && site.role == role
                })
                .unwrap();
            if role == OccurrenceRole::Reference || kind == EntityKind::Function {
                assert_eq!(
                    site.target,
                    OccurrenceTarget::Resolved { symbol: binding.id }
                );
            } else {
                assert!(
                    matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                    "the dynamic result in {provider} must keep its call target unresolved; got {:?}",
                    site.target
                );
                assert!(!document.relations.iter().any(|relation| {
                    relation.predicate == RelationPredicate::Calls
                        && relation.subject == RelationEndpoint::Occurrence(site.id)
                }));
            }
        }
    }
}

#[test]
fn native_default_export_arrow_in_companion_javascript_binds_the_written_function() {
    let source = "import Local from './provider.js'; const item = Local();";
    let provider = "export default (() => 1);";
    let fixture = ProjectFixture::new(
        ["src/main.js", "src/provider.js", "src/provider.mjs"],
        [source, provider, "export default () => 2;"],
        SemanticProjectLanguage::JavaScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let target = document
        .entities
        .iter()
        .find(|row| {
            row.kind == EntityKind::Function
                && row.canonical_name == "default"
                && row
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() == fixture.snapshots[1].file())
        })
        .expect("expected the default callable binding");
    let span = target.evidence.source.as_ref().unwrap().span();
    assert_eq!(span.file(), fixture.snapshots[1].file());
    let start = usize::try_from(span.start_byte()).unwrap();
    let end = usize::try_from(span.end_byte()).unwrap();
    assert_eq!(&provider[start..end], "() => 1");
    let site = document
        .occurrences
        .iter()
        .find(|site| {
            site.file == fixture.snapshots[0].file() && site.role == OccurrenceRole::CallSite
        })
        .expect("expected the native direct CallSite");
    assert_eq!(
        site.target,
        OccurrenceTarget::Resolved { symbol: target.id }
    );
    assert!(
        document
            .relations
            .iter()
            .any(|row| row.subject == RelationEndpoint::Occurrence(site.id)
                && row.predicate == RelationPredicate::Calls
                && row.object == RelationEndpoint::Entity(target.id))
    );
}

#[test]
fn native_default_export_expressions_and_duplicates_do_not_guess_targets() {
    for (provider, gaps) in [
        ("const Actual = 1; export default Actual + 1;", 1),
        (
            "const Actual = 1; export default (Actual + 1) as number;",
            1,
        ),
        ("export default null;", 1),
        (
            "export default function First() {} export default function Second() {}",
            2,
        ),
    ] {
        let source = "import Local from './provider'; const item = Local;";
        let fixture = ProjectFixture::new(
            ["src/main.ts", "src/provider.ts"],
            [source, provider],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let start = u64::try_from(source.find("= Local;").unwrap() + 2).unwrap();
        let occurrence = output
            .document()
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.file == fixture.snapshots[0].file()
                    && occurrence.source.span().start_byte() == start
            })
            .unwrap();
        assert!(matches!(
            occurrence.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        let skipped: Vec<_> = output
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "ecmascript-default-export-target-unavailable")
            .collect();
        assert_eq!(skipped.len(), gaps);
        assert!(skipped.iter().all(|gap| gap.domain == FactDomain::Relations
            && gap.source.content_hash() == content_hash(provider.as_bytes())));
        assert_eq!(
            output.report().work().coverage().status(),
            CoverageStatus::Bounded
        );
    }
}

#[test]
fn typescript_default_interface_imports_resolve_only_in_the_type_namespace() {
    let source = "import Local from './provider'; let item: Local; const invalid = Local;";
    let fixture = ProjectFixture::new(
        ["src/main.ts", "src/provider.ts"],
        [source, "export default interface Actual { value: string; }"],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let actual = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.canonical_name == "Actual" && entity.kind == EntityKind::Interface)
        .unwrap();
    for (needle, offset, resolved) in [(": Local;", 2, true), ("= Local;", 2, false)] {
        let start = u64::try_from(source.find(needle).unwrap() + offset).unwrap();
        let occurrence = output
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
                occurrence.target,
                OccurrenceTarget::Resolved { symbol: actual.id }
            );
        } else {
            assert!(matches!(
                occurrence.target,
                OccurrenceTarget::Unresolved { .. }
            ));
        }
    }
}

#[test]
fn native_ecmascript_import_paths_do_not_replace_unpaired_surrogates() {
    let source = "import {Item} from './pro\\uD800ider'; const value = Item;\n";
    let fixture = ProjectFixture::new(
        ["src/main.ts", "src/provider.ts"],
        [source, "export class Item {}"],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let gaps: Vec<_> = output
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "ecmascript-import-evidence-unavailable")
        .collect();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].domain, FactDomain::Relations);
    assert_eq!(
        gaps[0].source.content_hash(),
        content_hash(source.as_bytes())
    );
    let start = u64::try_from(source.find("= Item;").unwrap() + 2).unwrap();
    let reference = output
        .document()
        .occurrences
        .iter()
        .find(|occurrence| {
            occurrence.file == fixture.snapshots[0].file()
                && occurrence.source.span().start_byte() == start
        })
        .unwrap();
    assert!(matches!(
        reference.target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert_eq!(
        output.report().work().coverage().status(),
        CoverageStatus::Bounded
    );
}

#[test]
fn native_ecmascript_import_literals_resolve_decoded_names_with_original_source() {
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        for (module, path) in [
            ("'./pro\\u0076ider'", "src/provider.ts"),
            ("'./pro\\x76ider'", "src/provider.ts"),
            ("'./pro\\u{76}ider'", "src/provider.ts"),
            ("'./\\provider'", "src/provider.ts"),
            ("'./pro\\\r\nvider'", "src/provider.ts"),
            ("'./p\\uD83D\\uDE80'", "src/p🚀.ts"),
            ("'./p\\u{1F680}'", "src/p🚀.ts"),
        ] {
            let source =
                format!("import {{'It\\u0065m' as Local}} from {module}; const value = Local;\r\n");
            let fixture = ProjectFixture::new(
                ["src/main.ts", path],
                [&source, "export class Item {}"],
                language,
            );
            let output = analyze_with_real_parser(&fixture);
            let item = output
                .document()
                .entities
                .iter()
                .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Item")
                .unwrap();
            let start = u64::try_from(source.find("= Local;").unwrap() + 2).unwrap();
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
            assert_eq!(
                reference.target,
                OccurrenceTarget::Resolved { symbol: item.id },
                "{language:?}: {module}"
            );
            assert_eq!(
                reference.source.content_hash(),
                content_hash(source.as_bytes())
            );
            assert!(
                !output
                    .document()
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.detail == "ecmascript-import-evidence-unavailable"),
                "{module}"
            );
            assert!(
                output
                    .document()
                    .relations
                    .iter()
                    .any(|relation| relation.predicate == RelationPredicate::Imports
                        && relation
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|evidence| evidence.content_hash()
                                == content_hash(source.as_bytes()))),
                "{module}"
            );
        }
    }
}

#[test]
fn native_typescript_imports_preserve_type_modifiers_and_trivia() {
    let source = "import /* 'wrong-module' */ { type Item as Typed, Item as Value, type as ordinary }\nfrom './provider'; import type {Item as Whole} from './provider'; let first: Typed; let second: Whole; const valid = Value; const named = ordinary; const invalid = Typed; const alsoInvalid = Whole; type Constructor = typeof Typed;\n";
    let fixture = ProjectFixture::new(
        ["src/main.ts", "src/provider.ts"],
        [source, "export class Item {} export const type = 1;"],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    assert_eq!(
        output
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "ecmascript-type-only-value-use")
            .count(),
        2
    );
    let item = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Item")
        .unwrap()
        .id;
    let ordinary = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "type")
        .unwrap()
        .id;
    for (needle, offset, expected) in [
        ("first: Typed", 7, Some(item)),
        ("second: Whole", 8, Some(item)),
        ("= Value;", 2, Some(item)),
        ("= ordinary;", 2, Some(ordinary)),
        ("= Typed;", 2, None),
        ("= Whole;", 2, None),
        ("typeof Typed;", 7, Some(item)),
    ] {
        let start = u64::try_from(source.find(needle).unwrap() + offset).unwrap();
        let occurrence = output
            .document()
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.file == fixture.snapshots[0].file()
                    && occurrence.source.span().start_byte() == start
            })
            .unwrap();
        if let Some(symbol) = expected {
            assert_eq!(
                occurrence.target,
                OccurrenceTarget::Resolved { symbol },
                "{needle}"
            );
        } else {
            assert!(
                matches!(occurrence.target, OccurrenceTarget::Unresolved { .. }),
                "{needle}: {occurrence:?}"
            );
        }
    }
    assert!(output.document().relations.iter().any(|relation| {
        relation.predicate == RelationPredicate::Imports
            && relation
                .evidence
                .source
                .as_ref()
                .is_some_and(|source| source.span().file() == fixture.snapshots[0].file())
    }));
}

#[test]
fn typescript_imported_references_preserve_both_declaration_namespaces() {
    let source = "import {Token as Local, Both} from './provider'; let typed: Local = Local; type Query = typeof Local; let instance: Both; const constructor = Both;\n";
    let provider =
        "export type Token = string; export const Token = 'value'; export class Both {}\n";
    let fixture = ProjectFixture::new(
        ["src/main.ts", "src/provider.ts"],
        [source, provider],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    for (needle, offset, name, role, kind) in [
        (
            "typed: Local",
            7,
            "Token",
            OccurrenceRole::TypeUse,
            EntityKind::TypeAlias,
        ),
        (
            "= Local;",
            2,
            "Token",
            OccurrenceRole::Reference,
            EntityKind::Variable,
        ),
        (
            "typeof Local",
            7,
            "Token",
            OccurrenceRole::Reference,
            EntityKind::Variable,
        ),
        (
            "instance: Both",
            10,
            "Both",
            OccurrenceRole::TypeUse,
            EntityKind::Class,
        ),
        (
            "= Both;",
            2,
            "Both",
            OccurrenceRole::Reference,
            EntityKind::Class,
        ),
    ] {
        let target = output
            .document()
            .entities
            .iter()
            .find(|entity| {
                entity.kind == kind
                    && entity.canonical_name == name
                    && entity.evidence.source.as_ref().unwrap().span().file()
                        == fixture.snapshots[1].file()
            })
            .unwrap()
            .id;
        let start = u64::try_from(source.find(needle).unwrap() + offset).unwrap();
        let occurrence = output
            .document()
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.file == fixture.snapshots[0].file()
                    && occurrence.source.span().start_byte() == start
                    && occurrence.role == role
            })
            .unwrap();
        assert_eq!(occurrence.role, role, "{needle}");
        assert_eq!(
            occurrence.target,
            OccurrenceTarget::Resolved { symbol: target },
            "{needle}"
        );
    }
}

#[test]
fn typescript_export_names_do_not_become_local_value_references() {
    let source = "type Token = string; const Public = 1; export {Token}; export type {Token as Public}; export {Token as Remote} from './provider';\n";
    let fixture = ProjectFixture::new(
        ["src/main.ts", "src/provider.ts"],
        [source, "export const Token = 1;"],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let entry_gaps: Vec<_> = output
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "ecmascript-export-entry-target-unavailable")
        .collect();
    assert!(entry_gaps.is_empty());
    let gaps: Vec<_> = output
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "ecmascript-export-target-unavailable")
        .collect();
    assert!(gaps.is_empty());
    let token = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::TypeAlias && entity.canonical_name == "Token")
        .unwrap()
        .id;
    let remote = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Variable
                && entity.canonical_name == "Token"
                && entity.evidence.source.as_ref().unwrap().span().file()
                    == fixture.snapshots[1].file()
        })
        .unwrap()
        .id;
    for (needle, offset, role, target) in [
        ("export {Token}", 8, OccurrenceRole::Reference, token),
        ("type {Token", 6, OccurrenceRole::TypeUse, token),
        ("as Public", 3, OccurrenceRole::Reference, token),
        (
            "export {Token as Remote",
            8,
            OccurrenceRole::Reference,
            remote,
        ),
        ("as Remote", 3, OccurrenceRole::Reference, remote),
    ] {
        let start = u64::try_from(source.find(needle).unwrap() + offset).unwrap();
        let occurrence = output
            .document()
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.file == fixture.snapshots[0].file()
                    && occurrence.source.span().start_byte() == start
            })
            .unwrap();
        assert_eq!(occurrence.role, role, "{needle}");
        assert_eq!(
            occurrence.target,
            OccurrenceTarget::Resolved { symbol: target },
            "{needle}"
        );
        assert_eq!(
            occurrence.source.content_hash(),
            content_hash(source.as_bytes())
        );
    }
}

#[test]
fn typescript_references_select_the_written_type_or_value_namespace() {
    let source = "type Token = string; const Token = 'value'; let typed: Token = Token; type Query = typeof Token; const object = {Token};\n";
    let language = SemanticProjectLanguage::TypeScript;
    let fixture = ProjectFixture::new(
        ["src/main.ts", "src/other.ts"],
        [source, "export const unrelated = 0;"],
        language,
    );
    let output = analyze_with_real_parser(&fixture);
    let target = |kind| {
        output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == kind && entity.canonical_name == "Token")
            .unwrap()
            .id
    };
    for (needle, offset, role, kind) in [
        (
            "typed: Token",
            "typed: ".len(),
            OccurrenceRole::TypeUse,
            EntityKind::TypeAlias,
        ),
        (
            "= Token;",
            "= ".len(),
            OccurrenceRole::Reference,
            EntityKind::Variable,
        ),
        (
            "typeof Token",
            "typeof ".len(),
            OccurrenceRole::Reference,
            EntityKind::Variable,
        ),
        (
            "{Token}",
            1,
            OccurrenceRole::Reference,
            EntityKind::Variable,
        ),
    ] {
        let start = u64::try_from(source.find(needle).unwrap() + offset).unwrap();
        let occurrence = output
            .document()
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.file == fixture.snapshots[0].file()
                    && occurrence.source.span().start_byte() == start
                    && occurrence.source.span().end_byte() == start + 5
            })
            .unwrap();
        assert_eq!(occurrence.role, role, "{needle}");
        assert_eq!(
            occurrence.target,
            OccurrenceTarget::Resolved {
                symbol: target(kind)
            },
            "{needle}"
        );
        assert_eq!(
            occurrence.source.content_hash(),
            content_hash(source.as_bytes())
        );
    }
}

#[test]
fn every_language_reports_source_bound_tier_b_project_semantics() {
    for case in language_cases() {
        let fixture = ProjectFixture::new(case.paths, case.sources, case.language);
        let limits = limits();
        let request = fixture.request(&limits, AnalysisTier::TierA);
        let analyzer = analyzer(case.language, fixture.build_context);

        let output = execute_project_analysis(
            &analyzer,
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .expect("reviewed project semantics commit");
        assert_eq!(
            output.report().work().coverage().tier(),
            AnalysisTier::TierB
        );
        assert_eq!(
            output.report().work().coverage().status(),
            if case.language == SemanticProjectLanguage::Rust {
                CoverageStatus::Bounded
            } else {
                CoverageStatus::Complete
            }
        );
        assert_eq!(output.report().build_context(), fixture.build_context);
        assert_eq!(output.report().work().coverage().domains().len(), 8);
        assert!(FactDomain::Files <= FactDomain::Extensions);
        assert!(
            output
                .document()
                .relations
                .iter()
                .any(|relation| relation.predicate == RelationPredicate::Imports),
            "{} import was not materialized",
            case.language.as_str()
        );
        if case.language == SemanticProjectLanguage::Rust {
            let calls: Vec<_> = output
                .document()
                .occurrences
                .iter()
                .filter(|occurrence| occurrence.role == OccurrenceRole::CallSite)
                .collect();
            assert!(!calls.is_empty(), "Rust call syntax is retained");
            for call in calls {
                rust_bindings::assert_unproven_call_with_gap(
                    output.document(),
                    call,
                    "rust-written-module-call-proof-unavailable",
                );
            }
        } else {
            assert!(
                output.document().occurrences.iter().any(|occurrence| {
                    occurrence.role == OccurrenceRole::CallSite
                        && matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
                }),
                "{} call was not resolved",
                case.language.as_str()
            );
        }
        assert!(
            output
                .document()
                .entities
                .iter()
                .any(|entity| entity.display_name == "<lexical scope>"),
            "{} lexical scope was not retained",
            case.language.as_str()
        );
        assert!(
            !output.document().extensions.is_empty(),
            "{} signature evidence was not retained",
            case.language.as_str()
        );
        assert_eq!(
            output
                .document()
                .extensions
                .iter()
                .filter(|extension| extension.namespace == FILE_IDENTITY_CLAIM_NAMESPACE)
                .count(),
            output.document().files.len(),
            "{} file identity proofs were incomplete",
            case.language.as_str()
        );
        assert_eq!(
            output
                .document()
                .extensions
                .iter()
                .filter(|extension| extension.namespace == SYMBOL_IDENTITY_CLAIM_NAMESPACE)
                .count(),
            output.document().entities.len(),
            "{} symbol identity proofs were incomplete",
            case.language.as_str()
        );
    }
}

#[test]
fn function_identity_is_stable_when_only_its_body_changes() {
    let first = ProjectFixture::new(
        ["src/lib.rs", "src/other.rs"],
        ["pub fn run() -> u32 {\n    42\n}\n", "pub fn other() {}\n"],
        SemanticProjectLanguage::Rust,
    );
    let second = ProjectFixture::new(
        ["src/lib.rs", "src/other.rs"],
        ["pub fn run() -> u32 {\n    43\n}\n", "pub fn other() {}\n"],
        SemanticProjectLanguage::Rust,
    );
    let limits = limits();
    let first_request = first.request(&limits, AnalysisTier::TierB);
    let second_request = second.request(&limits, AnalysisTier::TierB);
    let first_analyzer = analyzer(SemanticProjectLanguage::Rust, first.build_context);
    let second_analyzer = analyzer(SemanticProjectLanguage::Rust, second.build_context);

    let first_output = execute_project_analysis(
        &first_analyzer,
        &first_request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("first project analysis commits");
    let second_output = execute_project_analysis(
        &second_analyzer,
        &second_request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("second project analysis commits");
    let first_symbol = first_output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "run")
        .expect("first run symbol is present")
        .id;
    let second_symbol = second_output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "run")
        .expect("second run symbol is present")
        .id;

    assert_eq!(first_symbol, second_symbol);
}

#[test]
fn repeated_declarations_retain_each_resolved_definition_site() {
    let source = "export function shared(value) { return value; }\n\
                  export function shared(value) { return value; }\n";
    let fixture = ProjectFixture::new(
        ["src/shared.js"],
        [source],
        SemanticProjectLanguage::JavaScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let entities = output
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Function && entity.display_name == "shared")
        .collect::<Vec<_>>();
    assert_eq!(
        entities.len(),
        1,
        "repeated declarations share one public entity"
    );
    let symbol = entities[0].id;
    let definition_sites = output
        .document()
        .occurrences
        .iter()
        .filter(|occurrence| {
            occurrence.role == OccurrenceRole::Definition
                && occurrence.target == OccurrenceTarget::Resolved { symbol }
        })
        .map(|occurrence| occurrence.source.span())
        .collect::<BTreeSet<_>>();
    let expected_sites = source
        .match_indices("shared")
        .map(|(start, name)| {
            SourceSpan::new(
                fixture.snapshots[0].file(),
                u64::try_from(start).expect("fixture offset fits"),
                u64::try_from(start + name.len()).expect("fixture offset fits"),
            )
            .expect("fixture span is valid")
        })
        .collect::<BTreeSet<_>>();

    assert_eq!(
        definition_sites, expected_sites,
        "every repeated declaration retains its distinct resolved name site"
    );
}

#[test]
fn tsx_nested_import_calls_preserve_project_targets_and_source_evidence() {
    for target_path in ["src/provider.ts", "src/provider.tsx"] {
        let fixture = ProjectFixture::new(
            ["src/view.tsx", target_path],
            [
                "import {provide} from './provider';\nexport function View() { return <Panel title={provide()}><span>Hello</span></Panel>; }\n",
                "export function provide(): number { return 1; }\n",
            ],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        assert!(
            output
                .document()
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.code != "syntax-error-recovery")
        );
        let caller = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.canonical_name == "View")
            .expect("TSX component is materialized");
        let target =
            output
                .document()
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Function
                        && entity.canonical_name == "provide"
                        && entity.evidence.source.as_ref().is_some_and(|source| {
                            source.span().file() == fixture.snapshots[1].file()
                        })
                })
                .expect("TypeScript import target is materialized");
        let target_module =
            output
                .document()
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Module
                        && entity.evidence.source.as_ref().is_some_and(|source| {
                            source.span().file() == fixture.snapshots[1].file()
                        })
                })
                .expect("imported module retains its source identity");
        assert!(
            output
                .document()
                .relations
                .iter()
                .any(|relation| relation.subject
                    == rootlight_ir::RelationEndpoint::File(fixture.snapshots[0].file())
                    && relation.predicate == RelationPredicate::Imports
                    && relation.object == rootlight_ir::RelationEndpoint::Entity(target_module.id))
        );
        let call = output
            .document()
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.role == OccurrenceRole::CallSite
                    && occurrence.enclosing == Some(caller.id)
                    && occurrence.target == OccurrenceTarget::Resolved { symbol: target.id }
            })
            .expect("call nested in JSX resolves across files");
        let start = usize::try_from(call.source.span().start_byte()).expect("fixture offset fits");
        let end = usize::try_from(call.source.span().end_byte()).expect("fixture offset fits");
        let consumer =
            std::str::from_utf8(fixture.snapshots[0].content()).expect("fixture is UTF-8");
        assert_eq!(start, consumer.find("provide()").expect("JSX call exists"));
        assert_eq!(
            fixture.snapshots[0].content().get(start..end),
            Some(b"provide".as_slice())
        );
        assert!(
            output
                .document()
                .relations
                .iter()
                .any(|relation| relation.subject
                    == rootlight_ir::RelationEndpoint::Occurrence(call.id)
                    && relation.predicate == RelationPredicate::Calls
                    && relation.object == rootlight_ir::RelationEndpoint::Entity(target.id))
        );
    }
}

#[test]
fn javascript_closed_prefix_materializes_nested_import_call() {
    let retained_prefix = concat!(
        "import {provide} from './provider';\n",
        "export function outer() {\n",
        "  function caller() {\n",
        "    const result = provide();\n",
        "    return result;\n",
        "  }\n",
    );
    let projected_consumer = format!("{retained_prefix}}}\n");
    let fixture = ProjectFixture::new(
        ["src/consumer.js", "src/provider.js"],
        [
            projected_consumer.as_str(),
            "export function provide() { return 1; }\n",
        ],
        SemanticProjectLanguage::JavaScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let caller = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "caller")
        .expect("nested caller is materialized");
    let target = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "provide")
        .expect("import target is materialized");
    assert!(
        output.document().entities.iter().any(|entity| {
            entity.kind == EntityKind::Variable && entity.display_name == "result"
        })
    );
    let call = output
        .document()
        .occurrences
        .iter()
        .find(|occurrence| {
            occurrence.role == OccurrenceRole::CallSite
                && occurrence.enclosing == Some(caller.id)
                && occurrence.target == OccurrenceTarget::Resolved { symbol: target.id }
        })
        .expect("nested imported call is resolved");

    assert!(output.document().relations.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Occurrence(call.id)
            && relation.predicate == RelationPredicate::Calls
            && relation.object == rootlight_ir::RelationEndpoint::Entity(target.id)
    }));
}

#[test]
fn javascript_typed_nested_call_belongs_to_function_not_local_binding() {
    let fixture = ProjectFixture::new(
        ["src/consumer.js", "src/provider.js"],
        [
            concat!(
                "import {provide} from './provider';\n",
                "export function outer(): number {\n",
                "  function caller(input: number): number {\n",
                "    const created = provide(input);\n",
                "    return created;\n",
                "  }\n",
                "  return caller(1);\n",
                "}\n",
            ),
            "export function provide(input: number): number { return input; }\n",
        ],
        SemanticProjectLanguage::JavaScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let caller = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "caller")
        .expect("typed nested caller is materialized");
    let local = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.display_name == "created")
        .expect("local binding is materialized");
    let target = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "provide")
        .expect("typed import target is materialized");
    let call = output
        .document()
        .occurrences
        .iter()
        .find(|occurrence| {
            occurrence.role == OccurrenceRole::CallSite
                && occurrence.target == OccurrenceTarget::Resolved { symbol: target.id }
        })
        .expect("typed nested import call is resolved");

    assert_eq!(call.enclosing, Some(caller.id));
    assert_ne!(call.enclosing, Some(local.id));
}

#[test]
fn nested_same_name_declarations_bind_their_own_definition_sites() {
    let fixture = ProjectFixture::new(
        ["src/shared.rs"],
        ["mod shared {\n    pub fn shared() {}\n}\n"],
        SemanticProjectLanguage::Rust,
    );
    let output = analyze_with_real_parser(&fixture);
    let declarations = output
        .document()
        .entities
        .iter()
        .filter(|entity| {
            entity.display_name == "shared"
                && matches!(entity.kind, EntityKind::Module | EntityKind::Function)
        })
        .map(|entity| entity.id)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        declarations.len(),
        2,
        "the module and nested function are distinct declarations"
    );

    let definition_targets = output
        .document()
        .occurrences
        .iter()
        .filter(|occurrence| {
            occurrence.role == OccurrenceRole::Definition
                && occurrence.syntactic_text_hash == content_hash(b"shared")
        })
        .map(|occurrence| {
            let OccurrenceTarget::Resolved { symbol } = occurrence.target else {
                panic!("a definition must bind directly to its own declaration");
            };
            symbol
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        definition_targets, declarations,
        "an enclosing same-name module cannot contaminate the function definition"
    );
}

#[test]
fn python_symbol_identity_matches_structural_and_project_analysis() {
    let fixture = ProjectFixture::new(
        ["Lib/asyncio/helpers.py", "Lib/asyncio/base_events.py"],
        [
            "def helper():\n    return None\n",
            concat!(
                "class BaseEventLoop:\n    def run_until_complete(self, future):\n        return future\n\n",
                "def _run_once(loop):\n    def nested():\n        return loop\n    return nested()\n\n",
                "def collect(values, key=lambda selection: selection):\n",
                "    return [key(value) for value in values]\n",
            ),
        ],
        SemanticProjectLanguage::Python,
    );
    assert_real_parser_symbol_identity(
        &fixture,
        "python",
        &[
            (EntityKind::Module, "Lib/asyncio/base_events.py"),
            (EntityKind::Class, "BaseEventLoop"),
            (EntityKind::Method, "run_until_complete"),
            (EntityKind::Function, "_run_once"),
            (EntityKind::Function, "nested"),
            (EntityKind::Closure, "<lambda>"),
            (EntityKind::Parameter, "selection"),
            (EntityKind::Closure, "<listcomp>"),
        ],
    );
}

#[test]
fn python_base_expressions_do_not_split_class_or_child_symbol_ids() {
    let fixture = ProjectFixture::new(
        ["shapes.py", "storage.py"],
        [
            "class Interface:\n    pass\n",
            concat!(
                "from shapes import Interface as Parent\n",
                "class Collection(Parent):\n",
                "    def formatted(self):\n",
                "        return ','.join(str(item) for item in self.items)\n",
                "class Entries(Source[Key, Value]):\n",
                "    def values(self):\n",
                "        return list(self.entries)\n",
            ),
        ],
        SemanticProjectLanguage::Python,
    );
    assert_real_parser_symbol_identity(
        &fixture,
        "python",
        &[
            (EntityKind::Class, "Collection"),
            (EntityKind::Class, "Entries"),
            (EntityKind::Method, "formatted"),
            (EntityKind::Method, "values"),
            (EntityKind::Closure, "<genexpr>"),
        ],
    );
}

#[test]
fn python_body_effects_do_not_split_written_callable_ids() {
    for (name, value) in [("combine", "part"), ("aggregate", "sample")] {
        let source = format!(
            "def {name}({value}: int) -> list[int]:\n    \
             total = 0\n    for unit in range({value}):\n        total += unit\n    \
             return [unit for unit in range(total)]\n"
        );
        let fixture = ProjectFixture::new(
            ["projection.py"],
            [source.as_str()],
            SemanticProjectLanguage::Python,
        );
        assert_real_parser_symbol_identity(
            &fixture,
            "python",
            &[
                (EntityKind::Function, name),
                (EntityKind::Closure, "<listcomp>"),
            ],
        );
    }
}

#[test]
fn rust_impl_method_identity_matches_structural_and_project_analysis() {
    let fixture = ProjectFixture::new(
        ["src/lib.rs", "src/other.rs"],
        [
            "pub struct Demo;\nimpl Demo {\n    pub fn answer(&self) -> u32 { 42 }\n}\npub fn top_level() {}\n",
            "pub fn other() {}\n",
        ],
        SemanticProjectLanguage::Rust,
    );
    assert_real_parser_symbol_identity(
        &fixture,
        "rust",
        &[
            (EntityKind::Struct, "Demo"),
            (EntityKind::Method, "answer"),
            (EntityKind::Function, "top_level"),
        ],
    );
}

#[test]
fn rust_local_function_inside_method_matches_structural_identity() {
    let fixture = ProjectFixture::new(
        ["src/lib.rs", "src/other.rs"],
        [
            "pub struct Demo;\nimpl Demo {\n    pub fn answer(&self) -> u32 {\n        fn local() -> u32 { 42 }\n        local()\n    }\n}\n",
            "pub fn other() {}\n",
        ],
        SemanticProjectLanguage::Rust,
    );
    assert_real_parser_symbol_identity(
        &fixture,
        "rust",
        &[
            (EntityKind::Struct, "Demo"),
            (EntityKind::Method, "answer"),
            (EntityKind::Function, "local"),
        ],
    );
}

#[test]
fn nested_rust_impl_identity_matches_structural_and_project_analysis() {
    let fixture = ProjectFixture::new(
        ["src/lib.rs", "src/other.rs"],
        [
            "pub struct Outer;\npub struct Local;\nimpl Outer {\n    pub fn create(&self) {\n        impl Local {\n            pub fn nested(&self) {}\n        }\n    }\n}\n",
            "pub fn other() {}\n",
        ],
        SemanticProjectLanguage::Rust,
    );
    assert_real_parser_symbol_identity(
        &fixture,
        "rust",
        &[
            (EntityKind::Struct, "Outer"),
            (EntityKind::Struct, "Local"),
            (EntityKind::Method, "nested"),
        ],
    );
}

#[test]
fn call_occurrences_are_owned_by_the_declaring_function() {
    let fixture = ProjectFixture::new(
        ["src/dep.rs", "src/main.rs"],
        [
            "pub fn ping() {}\n",
            "use crate::dep::ping;\npub fn run() {\n    ping();\n}\n",
        ],
        SemanticProjectLanguage::Rust,
    );
    let output = analyze_with_real_parser(&fixture);
    let run = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "run")
        .expect("caller function is materialized");
    let _ping = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "ping")
        .expect("callee function is materialized");
    let call = output
        .document()
        .occurrences
        .iter()
        .find(|occurrence| {
            occurrence.role == OccurrenceRole::CallSite
                && occurrence.file == fixture.snapshots[1].file()
        })
        .expect("imported call syntax is materialized");

    assert_eq!(call.enclosing, Some(run.id));
    rust_bindings::assert_unproven_call(output.document(), call);
}

#[test]
fn rust_type_qualified_calls_retain_exact_source_without_unproven_targets() {
    let fixture = ProjectFixture::new(
        ["src/cli.rs", "src/lib.rs"],
        [
            concat!(
                "pub struct CliOptions;\n",
                "impl CliOptions {\n",
                "    pub fn from_flags() -> Self { Self }\n",
                "}\n",
                "pub struct CliFactory;\n",
                "impl CliFactory {\n",
                "    pub fn from_flags() -> Self { Self }\n",
                "}\n",
                "pub fn check() {\n",
                "    let _ = CliFactory::from_flags();\n",
                "}\n",
            ),
            "",
        ],
        SemanticProjectLanguage::Rust,
    );
    let output = analyze_with_real_parser(&fixture);
    let mut methods = output
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Method && entity.display_name == "from_flags")
        .collect::<Vec<_>>();
    methods.sort_by_key(|entity| {
        entity
            .evidence
            .source
            .as_ref()
            .expect("method has source evidence")
            .span()
            .start_byte()
    });
    let [options_method, factory_method] = methods.as_slice() else {
        panic!("both same-name impl methods are materialized");
    };
    let call = output
        .document()
        .occurrences
        .iter()
        .find(|occurrence| {
            occurrence.role == OccurrenceRole::CallSite
                && occurrence.file == fixture.snapshots[0].file()
                && fixture.snapshots[0].content().get(
                    usize::try_from(occurrence.source.span().start_byte()).unwrap()
                        ..usize::try_from(occurrence.source.span().end_byte()).unwrap(),
                ) == Some(b"CliFactory::from_flags")
        })
        .expect("type-qualified call is materialized");
    assert_eq!(
        call.syntactic_text_hash,
        content_hash(b"CliFactory::from_flags")
    );
    assert_eq!(
        call.source.content_hash(),
        fixture.snapshots[0].content_hash()
    );
    rust_bindings::assert_unproven_call(output.document(), call);
    assert!(output.document().relations.iter().all(|relation| {
        relation.subject != rootlight_ir::RelationEndpoint::Occurrence(call.id)
            || ![options_method.id, factory_method.id]
                .iter()
                .any(|method| relation.object == rootlight_ir::RelationEndpoint::Entity(*method))
    }));
}

#[test]
fn python_future_features_keep_the_written_import_alias_positions() {
    for (source, names) in [
        (
            "from __future__ import annotations\n\nlabel = 'annotations'\n",
            &["annotations"][..],
        ),
        (
            "from __future__ import (\n    annotations as delayed,\n    generator_stop,\n)\n\nlabel = 'delayed generator_stop'\n",
            &["delayed", "generator_stop"][..],
        ),
    ] {
        let fixture =
            ProjectFixture::new(["features.py"], [source], SemanticProjectLanguage::Python);
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        for &name in names {
            let start = source.find(name).unwrap() as u64;
            let end = start + name.len() as u64;
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::ImportUse
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == end
                })
                .collect();
            assert_eq!(sites.len(), 1, "missing future import alias {name}");
            assert!(matches!(
                sites[0].target,
                OccurrenceTarget::Unresolved { .. }
            ));
            let string_use = source.rfind(name).unwrap() as u64;
            assert!(!document.occurrences.iter().any(|site| {
                site.role == OccurrenceRole::ImportUse
                    && site.source.span().start_byte() == string_use
            }));
        }
    }
}

#[test]
fn python_written_import_paths_keep_the_exact_package_root() {
    let consumer = "from .helper import select as sibling\nfrom chart.pkg.helper import select as absolute\nfrom ....helper import select as outside\n";
    let provider = "def select():\n    return 17\n";
    let other = "def select():\n    return 29\n";
    let fixture = ProjectFixture::new(
        [
            "archive/chart/pkg/helper.py",
            "chart/pkg/helper.py",
            "chart/pkg/reader.py",
            "helper.py",
        ],
        [other, provider, consumer, other],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = |path| {
        document
            .files
            .iter()
            .find(|row| row.path == path)
            .unwrap()
            .id
    };
    let provider_file = file("chart/pkg/helper.py");
    let symbol = document
        .entities
        .iter()
        .find(|row| {
            row.kind == EntityKind::Function
                && row.canonical_name == "select"
                && row
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() == provider_file)
        })
        .unwrap()
        .id;
    for (name, resolved) in [("sibling", true), ("absolute", true), ("outside", false)] {
        let start = consumer.find(name).unwrap() as u64;
        let end = start + name.len() as u64;
        let occurrences: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.file == file("chart/pkg/reader.py")
                    && site.role == OccurrenceRole::ImportUse
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == end
            })
            .collect();
        let [imported] = occurrences.as_slice() else {
            panic!("expected one written alias {name}")
        };
        if resolved {
            assert_eq!(
                imported.target,
                OccurrenceTarget::Resolved { symbol },
                "{name}"
            );
        } else {
            assert!(
                matches!(imported.target, OccurrenceTarget::Unresolved { .. }),
                "{name}"
            );
        }
    }
}

#[test]
fn python_written_receiver_union_excludes_unrelated_methods() {
    let consumer = "from choices import First, Second\n\n\
        def undecided(receiver: First | Second):\n    receiver.choose()\n\n\
        def rebound(receiver: First | Second):\n    receiver = 7\n    receiver.choose()\n\n\
        def untyped(receiver):\n    receiver.choose()\n";
    let choices = "class First:\n    def choose(self):\n        return 1\n\n\
        class Second:\n    def choose(self):\n        return 2\n\n\
        class Unrelated:\n    def choose(self):\n        return 3\n";
    let fixture = ProjectFixture::new(
        ["consumer.py", "choices.py"],
        [consumer, choices],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let owners: BTreeSet<_> = document
        .entities
        .iter()
        .filter(|entity| matches!(entity.canonical_name.as_str(), "First" | "Second"))
        .map(|entity| entity.id)
        .collect();
    let expected: BTreeSet<_> = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Method
                && entity.canonical_name == "choose"
                && matches!(entity.container, Some(rootlight_ir::ContainerRef::Entity(owner)) if owners.contains(&owner))
        })
        .map(|entity| entity.id)
        .collect();
    assert_eq!(expected.len(), 2);

    let mut calls: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == "python.qualified_call.call")
        .collect();
    calls.sort_unstable_by_key(|site| site.source.span().start_byte());
    let [typed, rebound, untyped] = calls.as_slice() else {
        panic!("expected three written qualified calls");
    };
    let OccurrenceTarget::Candidates {
        symbols,
        total_count: 2,
        completeness: CoverageStatus::Unknown,
    } = &typed.target
    else {
        panic!("expected uncertain dispatch to both annotated classes");
    };
    assert_eq!(symbols.iter().copied().collect::<BTreeSet<_>>(), expected);
    for site in [rebound, untyped] {
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    }
}

#[test]
fn python_package_child_bindings_keep_the_written_alias_and_provider() {
    let consumer = concat!(
        "from chart import compass\n",
        "from . import scale as local_scale\n",
        "from chart import missing\n\n",
        "def missing():\n    return 17\n",
    );
    let fixture = ProjectFixture::new(
        [
            "chart/__init__.py",
            "chart/compass.py",
            "chart/reader.py",
            "chart/scale.py",
            "outside/missing.py",
        ],
        ["", "def compass():\n    return 11\n", consumer, "", ""],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = |path| {
        document
            .files
            .iter()
            .find(|row| row.path == path)
            .unwrap()
            .id
    };
    for (name, provider) in [
        ("compass", Some("chart/compass.py")),
        ("local_scale", Some("chart/scale.py")),
        ("missing", None),
    ] {
        let start = consumer.find(name).unwrap() as u64;
        let end = start + name.len() as u64;
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.file == file("chart/reader.py")
                    && site.role == OccurrenceRole::ImportUse
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == end
            })
            .collect();
        let [site] = sites.as_slice() else {
            panic!("expected one written alias {name}")
        };
        if let Some(provider) = provider {
            let module = document
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Module
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| source.span().file() == file(provider))
                })
                .unwrap();
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol: module.id },
                "{name}"
            );
        } else {
            assert!(
                matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                "{name}"
            );
        }
    }
}

#[test]
fn python_missing_import_retains_the_exact_directive_for_partition_recovery() {
    let directive = "from .children import compass as direction";
    let source = format!("# {directive}\n{directive}\n");
    let fixture = ProjectFixture::new(
        ["chart/reader.py"],
        [source.as_str()],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let statements: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.syntax_kind == rootlight_adapters::PYTHON_IMPORT_STATEMENT)
        .collect();
    let [statement] = statements.as_slice() else {
        panic!("expected one real import directive")
    };
    let start = source.rfind(directive).unwrap() as u64;
    assert_eq!(statement.role, OccurrenceRole::ImportUse);
    assert_eq!(statement.source.span().start_byte(), start);
    assert_eq!(
        statement.source.span().end_byte(),
        start + directive.len() as u64
    );
    let aliases: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::ImportUse
                && site.syntax_kind == rootlight_adapters::PYTHON_IMPORT_BINDING
        })
        .collect();
    let [alias] = aliases.as_slice() else {
        panic!("expected one authored binding")
    };
    assert!(matches!(alias.target, OccurrenceTarget::Unresolved { .. }));
    assert_eq!(
        alias.source.span().start_byte(),
        source.rfind("direction").unwrap() as u64
    );
    let routes = rootlight_adapters::python_import_routes("chart/reader.py", directive);
    let [route] = routes.as_slice() else {
        panic!("expected one source package route")
    };
    assert_eq!(route.initializer, "chart/children/__init__.py");
    assert_eq!(route.module.as_deref(), Some("chart/children.py"));
    assert_eq!(
        route.children,
        vec![(
            "chart/children/compass/__init__.py".to_owned(),
            Some("chart/children/compass.py".to_owned())
        )]
    );
}

#[test]
fn python_same_module_calls_resolve_to_the_declared_function() {
    let fixture = ProjectFixture::new(
        ["Lib/bisect.py", "Lib/__init__.py"],
        [
            concat!(
                "def bisect_left(a, x, lo=0, hi=None, *, key=None):\n",
                "    return lo\n\n",
                "def insort_left(a, x, lo=0, hi=None, *, key=None):\n",
                "    lo = bisect_left(a, x, lo, hi, key=key)\n",
                "    a.insert(lo, x)\n",
            ),
            "",
        ],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let caller = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "insort_left")
        .expect("caller function is materialized");
    let callee = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "bisect_left")
        .expect("callee function is materialized");

    assert!(output.document().occurrences.iter().any(|occurrence| {
        occurrence.role == OccurrenceRole::CallSite
            && occurrence.enclosing == Some(caller.id)
            && matches!(
                occurrence.target,
                OccurrenceTarget::Resolved { symbol } if symbol == callee.id
            )
    }));
    assert!(output.document().relations.iter().any(|relation| {
        relation.subject
            == rootlight_ir::RelationEndpoint::Occurrence(
                output
                    .document()
                    .occurrences
                    .iter()
                    .find(|occurrence| {
                        occurrence.role == OccurrenceRole::CallSite
                            && occurrence.enclosing == Some(caller.id)
                            && matches!(
                                occurrence.target,
                                OccurrenceTarget::Resolved { symbol } if symbol == callee.id
                            )
                    })
                    .expect("resolved call occurrence is materialized")
                    .id,
            )
            && relation.predicate == RelationPredicate::Calls
            && relation.object == rootlight_ir::RelationEndpoint::Entity(callee.id)
    }));
    let file = output
        .document()
        .files
        .iter()
        .find(|file| file.path == "Lib/bisect.py")
        .expect("Python source file is materialized");
    let relationship_coverage = output
        .document()
        .coverage_records
        .iter()
        .find(|coverage| {
            coverage.scope == rootlight_ir::CoverageScope::File(file.id)
                && coverage.domain == FactDomain::Relations
        })
        .expect("relationship coverage is materialized");
    assert_eq!(relationship_coverage.status, CoverageStatus::Bounded);
    assert!(relationship_coverage.skipped >= 1);
    assert_eq!(
        output.report().work().coverage().status(),
        CoverageStatus::Bounded
    );
}

#[test]
fn python_package_child_calls_bind_only_stable_written_exports() {
    let consumer = concat!(
        "from chart import vectors as provider\n",
        "from chart import tempo as modified\n",
        "def evaluate():\n",
        "    return provider.normalize(4), provider.Point()\n",
        "def through_parameter(provider):\n",
        "    return provider.normalize(8)\n",
        "unwritten = provider.missing()\n",
        "replaced = provider.shadowed()\n",
        "modified.normalize = callback\n",
        "dynamic = modified.normalize(16)\n",
    );
    let provider = concat!(
        "def normalize(value):\n    return value * 2\n",
        "class Point:\n    pass\n",
        "def shadowed():\n    return 17\n",
        "shadowed = replacement\n",
    );
    let fixture = ProjectFixture::new(
        [
            "reader.py",
            "chart/__init__.py",
            "chart/vectors.py",
            "chart/tempo.py",
            "noise.py",
        ],
        [
            consumer,
            "",
            provider,
            "def normalize(value):\n    return value\n",
            "def normalize(value):\n    return 0\ndef missing():\n    pass\n",
        ],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let doc = output.document();
    let reader = fixture.sources[0].span().file();
    let provider = fixture.sources[2].span().file();
    for (expression, head, name) in [
        (
            "provider.normalize(4)",
            "provider.normalize",
            Some("normalize"),
        ),
        ("provider.Point()", "provider.Point", Some("Point")),
        ("provider.normalize(8)", "provider.normalize", None),
        ("provider.missing()", "provider.missing", None),
        ("provider.shadowed()", "provider.shadowed", None),
        ("modified.normalize(16)", "modified.normalize", None),
    ] {
        let start = consumer.find(expression).unwrap();
        let extent = span(reader, start, start + head.len());
        let sites = doc
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::CallSite && site.source.span() == extent)
            .collect::<Vec<_>>();
        let [call] = sites.as_slice() else {
            panic!("expected one call at {expression}")
        };
        let edges = doc
            .relations
            .iter()
            .filter(|edge| {
                matches!(
                    edge.predicate,
                    RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                ) && edge.evidence.source.as_ref() == Some(&call.source)
            })
            .collect::<Vec<_>>();
        if let Some(name) = name {
            let target = doc
                .entities
                .iter()
                .find(|entity| {
                    entity.canonical_name == name
                        && entity
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| source.span().file() == provider)
                })
                .unwrap()
                .id;
            assert_eq!(
                call.target,
                OccurrenceTarget::Resolved { symbol: target },
                "{expression}"
            );
            assert_eq!(
                edges
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Calls
                            && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(call.id)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(target)
                    })
                    .count(),
                1,
                "{expression}"
            );
        } else {
            assert!(
                matches!(call.target, OccurrenceTarget::Unresolved { .. }),
                "{expression}"
            );
            assert!(edges.is_empty(), "{expression}");
        }
    }
}

#[test]
fn python_returned_function_dispatch_uses_the_nested_definition_in_project_analysis() {
    let source = concat!(
        "\"\"\"\n>>> forge(1)(2)\n3\n\"\"\"\n",
        "def forge(base):\n",
        "    def increment(step):\n        return base + step\n",
        "    return increment\n",
        "answer = forge(2)(3)\n",
    );
    let project = ProjectFixture::new(
        ["operations.py", "unrelated.py"],
        [source, "def increment(step):\n    return step\n"],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&project);
    let doc = output.document();
    let file = project.sources[0].span().file();
    let start = source.find("def increment").unwrap() + "def ".len();
    let definition = doc
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span() == span(file, start, start + "increment".len())
        })
        .unwrap();
    let OccurrenceTarget::Resolved { symbol } = definition.target else {
        panic!("nested declaration has no written identity")
    };
    for head in ["forge(1)", "forge(2)"] {
        let start = source.find(head).unwrap();
        let extent = span(file, start, start + head.len());
        let calls = doc
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::CallSite && site.source.span() == extent)
            .collect::<Vec<_>>();
        let [call] = calls.as_slice() else {
            panic!("expected one outer call for {head}")
        };
        assert_eq!(call.target, OccurrenceTarget::Resolved { symbol }, "{head}");
        assert_eq!(
            doc.relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Calls
                        && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(call.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                        && edge.evidence.source.as_ref() == Some(&call.source)
                })
                .count(),
            1,
            "{head}"
        );
    }
}

#[test]
fn python_comprehension_calls_distinguish_parameter_reads_from_runtime_dispatch() {
    let source = concat!(
        "def apply(values, callback):\n",
        "    listed = [callback(item) for item in values]\n",
        "    delayed = (callback(item + 1) for item in values)\n",
        "    shadowed = [callback(21) for callback in values]\n",
        "    return listed, delayed, shadowed\n",
    );
    let project = ProjectFixture::new(
        ["apply.py", "other.py"],
        [source, "def callback(item):\n    return item\n"],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&project);
    let doc = output.document();
    let file = project.sources[0].span().file();
    let formal = source.find("callback").unwrap();
    let definition = doc
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span() == span(file, formal, formal + "callback".len())
        })
        .unwrap();
    let OccurrenceTarget::Resolved { symbol } = definition.target else {
        panic!("the parameter requires a written identity")
    };
    for (written, captured) in [
        ("callback(item)", true),
        ("callback(item + 1)", true),
        ("callback(21)", false),
    ] {
        let start = source.find(written).unwrap();
        let extent = span(file, start, start + "callback".len());
        let site = |role| {
            let matching = doc
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source.span() == extent)
                .collect::<Vec<_>>();
            let [exact] = matching.as_slice() else {
                panic!("one {role:?} at {written}")
            };
            *exact
        };
        let call = site(OccurrenceRole::CallSite);
        assert!(
            matches!(call.target, OccurrenceTarget::Unresolved { .. }),
            "{written}"
        );
        assert!(
            doc.entities
                .iter()
                .any(|entity| Some(entity.id) == call.enclosing
                    && entity.kind == EntityKind::Closure)
        );
        assert!(
            !doc.relations.iter().any(|edge| {
                matches!(
                    edge.predicate,
                    RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                ) && edge.evidence.source.as_ref() == Some(&call.source)
            }),
            "{written}"
        );
        for (role, predicate) in [
            (OccurrenceRole::Read, RelationPredicate::Reads),
            (OccurrenceRole::Reference, RelationPredicate::RefersTo),
        ] {
            let effect = site(role);
            assert_eq!(effect.enclosing, call.enclosing, "{written} {role:?}");
            let OccurrenceTarget::Resolved { symbol: target } = effect.target else {
                panic!("expected a written name binding at {written}")
            };
            assert_eq!(target == symbol, captured, "{written} {role:?}");
            assert_eq!(
                doc.relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == predicate
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(target)
                            && edge.evidence.source.as_ref() == Some(&effect.source)
                    })
                    .count(),
                1,
                "{written} {role:?}"
            );
        }
    }
}

#[test]
fn python_comprehension_calls_reach_their_own_written_local_callable() {
    let source = concat!(
        "def direct(values):\n",
        "    def selected(item):\n        return item * 2\n",
        "    return [selected(item) for item in values]\n",
        "def wrapped(values):\n",
        "    @decorate\n    def selected(item):\n        return item * 3\n",
        "    return (selected(item + 1) for item in values)\n",
    );
    let project = ProjectFixture::new(
        ["apply.py", "decoy.py"],
        [source, "def selected(item):\n    return item\n"],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&project);
    let doc = output.document();
    let file = project.sources[0].span().file();
    for (expression, prefix, exact) in [
        ("selected(item) for", "def direct", true),
        ("selected(item + 1)", "def wrapped", false),
    ] {
        let container = source.find(prefix).unwrap();
        let definition =
            container + source[container..].find("def selected").unwrap() + "def ".len();
        let use_start = source.find(expression).unwrap();
        let width = "selected".len();
        let at = |start, role| {
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == role && site.source.span() == span(file, start, start + width)
                })
                .collect::<Vec<_>>();
            let [site] = sites.as_slice() else {
                panic!("expected one {role:?} at {expression}")
            };
            *site
        };
        let binding = at(definition, OccurrenceRole::Definition);
        let OccurrenceTarget::Resolved { symbol } = binding.target else {
            panic!("expected the written local function identity")
        };
        let call = at(use_start, OccurrenceRole::CallSite);
        for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
            let effect = at(use_start, role);
            assert_eq!(effect.enclosing, call.enclosing);
            assert_eq!(effect.target, OccurrenceTarget::Resolved { symbol });
        }
        let edges = doc
            .relations
            .iter()
            .filter(|edge| {
                matches!(
                    edge.predicate,
                    RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                ) && edge.evidence.source.as_ref() == Some(&call.source)
            })
            .collect::<Vec<_>>();
        if exact {
            assert_eq!(call.target, OccurrenceTarget::Resolved { symbol });
            assert_eq!(
                edges
                    .iter()
                    .filter(|edge| edge.predicate == RelationPredicate::Calls
                        && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(call.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol))
                    .count(),
                1
            );
        } else {
            assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
            assert!(edges.is_empty());
        }
    }
}

#[test]
fn python_module_decorated_functions_keep_their_slot_without_claiming_dispatch() {
    let source = concat!(
        "from registry import decorator as wrap\n",
        "@wrap\ndef configured(value):\n    return value * 2\n",
        "answer = configured(3)\n",
        "def evaluate():\n    return configured(5)\n",
        "def shadow(configured):\n    return configured(7)\n",
    );
    let project = ProjectFixture::new(
        ["application.py", "decoy.py"],
        [source, "def configured(value):\n    return value\n"],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&project);
    let doc = output.document();
    let file = project.sources[0].span().file();
    let location = |start| span(file, start, start + "configured".len());
    let definition = doc
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span()
                    == location(source.find("def configured").unwrap() + "def ".len())
        })
        .unwrap();
    let OccurrenceTarget::Resolved { symbol } = definition.target else {
        panic!("expected a lexical definition for the decorated module slot")
    };
    for (expression, written_module_slot) in [
        ("configured(3)", true),
        ("configured(5)", true),
        ("configured(7)", false),
    ] {
        let extent = location(source.find(expression).unwrap());
        let at = |role| {
            let sites = doc
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source.span() == extent)
                .collect::<Vec<_>>();
            let [exact] = sites.as_slice() else {
                panic!("expected one {role:?} at {expression}")
            };
            *exact
        };
        let call = at(OccurrenceRole::CallSite);
        assert!(
            matches!(call.target, OccurrenceTarget::Unresolved { .. }),
            "{expression}"
        );
        assert!(
            !doc.relations.iter().any(|edge| {
                matches!(
                    edge.predicate,
                    RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                ) && edge.evidence.source.as_ref() == Some(&call.source)
            }),
            "{expression}"
        );
        for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
            let effect = at(role);
            let OccurrenceTarget::Resolved { symbol: target } = effect.target else {
                panic!("expected the visible lexical slot at {expression}")
            };
            assert_eq!(effect.enclosing, call.enclosing);
            assert_eq!(target == symbol, written_module_slot, "{expression}");
        }
    }
}

#[test]
fn python_module_decorated_calls_reach_the_written_wrapper() {
    for (factory, decorated, wrapper) in [
        ("instrument", "calculate", "measure"),
        ("record", "transform", "invoke"),
    ] {
        let source = format!(
            "def {factory}(callback):\n    def {wrapper}(value):\n        return callback(value)\n    return {wrapper}\n\n@{factory}\ndef {decorated}(value):\n    return value * 2\n\ndef run():\n    return {decorated}(3)\n",
        );
        let decoy = format!("def {wrapper}(value):\n    return value\n");
        let project = ProjectFixture::new(
            ["application.py", "decoy.py"],
            [source.as_str(), decoy.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&project);
        let doc = output.document();
        let file = project.sources[0].span().file();
        let definition = |name: &str| {
            let start = source.find(&format!("def {name}(")).unwrap() + "def ".len();
            let occurrence = doc
                .occurrences
                .iter()
                .find(|site| {
                    site.role == OccurrenceRole::Definition
                        && site.source.span() == span(file, start, start + name.len())
                })
                .unwrap();
            let OccurrenceTarget::Resolved { symbol } = occurrence.target else {
                panic!("expected a definition for {name}")
            };
            symbol
        };
        let start = source.find(&format!("{decorated}(3)")).unwrap();
        let extent = span(file, start, start + decorated.len());
        let calls = doc
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::CallSite && site.source.span() == extent)
            .collect::<Vec<_>>();
        let [call] = calls.as_slice() else {
            panic!("expected one call site")
        };
        let wrapper = definition(wrapper);
        assert_eq!(call.target, OccurrenceTarget::Resolved { symbol: wrapper });
        assert!(doc.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.object == rootlight_ir::RelationEndpoint::Entity(wrapper)
                && edge.evidence.source.as_ref() == Some(&call.source)
        }));
        let original = definition(decorated);
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let uses = doc
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source.span() == extent)
                .collect::<Vec<_>>();
            let [use_site] = uses.as_slice() else {
                panic!("expected one {role:?}")
            };
            assert_eq!(use_site.enclosing, call.enclosing);
            assert_eq!(
                use_site.target,
                OccurrenceTarget::Resolved { symbol: original }
            );
        }
    }
}

#[test]
fn python_call_geometry_retains_parenthesized_and_computed_callees() {
    for (routine, registry, body) in [
        ("prepare", "table", "lambda value: value + 1"),
        ("assemble", "commands", "lambda item: item * 2"),
    ] {
        let source = format!(
            concat!(
                "def {routine}(item):\n    return item\n\n",
                "def run({registry}, key, factory, receiver):\n",
                "    plain = (({routine}))(1)\n",
                "    chosen = {registry}[key]()\n",
                "    returned = factory()()\n",
                "    direct = (({body}))(2)\n",
                "    indirect = ((lambda value: value),)[key]()\n",
                "    return (receiver.value)()\n",
            ),
            routine = routine,
            registry = registry,
            body = body,
        );
        let fixture = ProjectFixture::new(
            ["scripts/entry.py"],
            [source.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let published = output.document();
        let caller = published
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "run")
            .unwrap();
        let callee = published
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.display_name == routine)
            .unwrap();
        let selected = format!("{registry}[key]");
        let expected = [
            (routine, false),
            (selected.as_str(), true),
            ("factory", false),
            ("factory()", true),
            (body, false),
            ("((lambda value: value),)[key]", true),
            ("receiver.value", false),
        ];
        let sites = published
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::CallSite);
        assert_eq!(sites.clone().count(), expected.len());
        for (text, dynamic) in expected {
            let start = source.rfind(text).unwrap();
            let (start, end) = (start as u64, (start + text.len()) as u64);
            let site = sites
                .clone()
                .find(|site| {
                    let span = site.source.span();
                    (span.start_byte(), span.end_byte()) == (start, end)
                })
                .unwrap_or_else(|| panic!("expected a call for {text}"));
            assert_eq!(site.enclosing, Some(caller.id), "{text}");
            if text == routine {
                assert_eq!(
                    site.target,
                    OccurrenceTarget::Resolved { symbol: callee.id }
                );
            } else if text == body {
                let lambda = published
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == EntityKind::Closure
                            && entity.evidence.source.as_ref() == Some(&site.source)
                    })
                    .expect("written lambda");
                assert_eq!(
                    site.target,
                    OccurrenceTarget::Resolved { symbol: lambda.id }
                );
                let edges: Vec<_> = published
                    .relations
                    .iter()
                    .filter(|relation| {
                        relation.subject == RelationEndpoint::Occurrence(site.id)
                            && matches!(
                                relation.predicate,
                                RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                            )
                    })
                    .collect();
                assert_eq!(edges.len(), 1);
                assert_eq!(edges[0].predicate, RelationPredicate::Calls);
                assert_eq!(edges[0].object, RelationEndpoint::Entity(lambda.id));
            } else if dynamic {
                assert!(
                    matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                    "{text}"
                );
            }
        }
    }
}

#[test]
fn python_written_effect_positions_distinguish_assignments_and_annotation_only() {
    let source = concat!(
        "untouched: int\n",
        "class Record:\n",
        "    plain: int\n",
        "    staged: int = 0\n",
        "def update(record, queue, index, inputs, open_resource):\n",
        "    count = 0\n",
        "    no_value: int\n",
        "    record.annotated: int\n",
        "    for first, *others in inputs:\n",
        "        queue[index] += first\n",
        "        record.value, total = first, index\n",
        "    with open_resource() as handle:\n",
        "        count += 1\n",
        "    try:\n",
        "        pass\n",
        "    except ValueError as fault:\n",
        "        count = (memo := 2)\n",
        "    result = [element for element in inputs]\n",
        "    match record:\n",
        "        case Record(field=captured) if captured: pass\n",
        "        case {Meta.key: [first_found, *rest], **more} as full: pass\n",
        "        case _: pass\n",
    );
    let fixture = ProjectFixture::new(
        ["tools/reader.py"],
        [source],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let owner = |name| {
        document
            .entities
            .iter()
            .find(|entity| entity.display_name == name)
            .unwrap()
            .id
    };
    let expected = [
        ("staged: int", "staged", Some(owner("Record")), false),
        ("count = 0", "count", Some(owner("update")), false),
        ("first, *others", "first", Some(owner("update")), false),
        ("*others", "others", Some(owner("update")), false),
        (
            "queue[index] +=",
            "queue[index]",
            Some(owner("update")),
            true,
        ),
        ("record.value,", "value", Some(owner("update")), false),
        ("total = first", "total", Some(owner("update")), false),
        ("as handle:", "handle", Some(owner("update")), false),
        ("count += 1", "count", Some(owner("update")), true),
        ("as fault:", "fault", Some(owner("update")), false),
        ("count = (memo", "count", Some(owner("update")), false),
        ("memo := 2", "memo", Some(owner("update")), false),
        ("result = [", "result", Some(owner("update")), false),
        ("field=captured", "captured", Some(owner("update")), false),
        (
            "[first_found, *rest]",
            "first_found",
            Some(owner("update")),
            false,
        ),
        ("*rest]", "rest", Some(owner("update")), false),
        ("**more}", "more", Some(owner("update")), false),
        ("as full:", "full", Some(owner("update")), false),
        ("field=captured", "field", None, false),
        ("case _:", "_", None, false),
        ("untouched: int", "untouched", None, false),
        ("plain: int", "plain", None, false),
        ("no_value: int", "no_value", None, false),
        ("record.annotated:", "annotated", None, false),
    ];
    let iteration = source.find("for element in").unwrap() + "for ".len();
    assert_eq!(
        document
            .occurrences
            .iter()
            .filter(|site| {
                let span = site.source.span();
                site.role == OccurrenceRole::Write
                    && (span.start_byte(), span.end_byte())
                        == (iteration as u64, (iteration + "element".len()) as u64)
            })
            .count(),
        1,
    );
    for (anchor, target, lexical_owner, augmented) in expected {
        let start = source.find(anchor).unwrap() + anchor.find(target).unwrap();
        let end = start + target.len();
        let at_site = document.occurrences.iter().filter(|site| {
            let span = site.source.span();
            (span.start_byte(), span.end_byte()) == (start as u64, end as u64)
        });
        for (role, expected_owner) in [
            (OccurrenceRole::Write, lexical_owner),
            (OccurrenceRole::Read, lexical_owner.filter(|_| augmented)),
        ] {
            let effects = at_site
                .clone()
                .filter(|site| site.role == role)
                .collect::<Vec<_>>();
            if let Some(expected) = expected_owner {
                let [effect] = effects.as_slice() else {
                    panic!("expected one {role:?} at {anchor}")
                };
                assert_eq!(effect.enclosing, Some(expected), "{anchor}");
            } else {
                assert!(effects.is_empty(), "unexpected {role:?} at {anchor}");
            }
        }
    }
    let file = fixture.sources[0].span().file();
    for (context, name) in [("case Record", "Record"), ("Meta.key:", "key")] {
        let start = source.find(context).unwrap() + context.find(name).unwrap();
        let effects = document
            .occurrences
            .iter()
            .filter(|site| {
                matches!(site.role, OccurrenceRole::Read | OccurrenceRole::Write)
                    && site.source.span() == span(file, start, start + name.len())
            })
            .map(|site| (site.role, site.enclosing))
            .collect::<Vec<_>>();
        assert_eq!(effects, [(OccurrenceRole::Read, Some(owner("update")))]);
    }
}

#[test]
fn python_initialization_retains_definition_and_exact_write_at_the_same_span() {
    for (name, amount) in [("capacity", 5), ("retries", 9)] {
        let module = format!("{name} = {amount}\n");
        let body = format!("def choose(limit):\n    {name} = limit\n    return {name}\n");
        let fixture = ProjectFixture::new(
            ["config.py", "runtime.py"],
            [module.as_str(), body.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        for (index, source) in [module.as_str(), body.as_str()].into_iter().enumerate() {
            let start = source.find(name).unwrap();
            let span = span(
                fixture.sources[index].span().file(),
                start,
                start + name.len(),
            );
            let sites = document
                .occurrences
                .iter()
                .filter(|site| site.source.span() == span);
            let definition = sites
                .clone()
                .find(|site| site.role == OccurrenceRole::Definition)
                .unwrap();
            let writes = sites
                .filter(|site| site.role == OccurrenceRole::Write)
                .collect::<Vec<_>>();
            let [write] = writes.as_slice() else {
                panic!("expected one written initializer at {span:?}");
            };
            assert_ne!(write.id, definition.id);
            assert_eq!(write.target, definition.target);
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                panic!("initializer lacks an exact local definition");
            };
            let variable = document
                .entities
                .iter()
                .find(|entity| entity.id == symbol)
                .unwrap();
            assert_eq!(variable.kind, EntityKind::Variable);
            let owner = document
                .entities
                .iter()
                .find(|entity| Some(entity.id) == write.enclosing)
                .unwrap();
            assert_eq!(
                owner.kind,
                if index == 0 {
                    EntityKind::Module
                } else {
                    EntityKind::Function
                }
            );
            assert!(document.relations.iter().any(|edge| {
                edge.subject == rootlight_ir::RelationEndpoint::Occurrence(write.id)
                    && edge.predicate == RelationPredicate::Writes
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
            }));
        }
    }
}

#[test]
fn python_project_parameter_assignments_keep_exact_roles_and_targets() {
    let source = concat!(
        "def adjust(count, record):\n",
        "    (count, spare) = (2, 3)\n",
        "    (count) += 4\n",
        "    record.count = spare\n",
        "    return count\n",
    );
    let fixture = ProjectFixture::new(
        ["limits.py", "runner.py"],
        ["count = 9\n", source],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let owner = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "adjust")
        .expect("written function");
    let target = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Parameter && entity.display_name == "count")
        .expect("written parameter");
    let file = fixture.sources[1].span().file();
    for (marker, roles) in [
        ("(count, spare)", &[OccurrenceRole::Write][..]),
        (
            "(count) +=",
            &[
                OccurrenceRole::Write,
                OccurrenceRole::Read,
                OccurrenceRole::Reference,
            ],
        ),
    ] {
        let start = source.find(marker).unwrap() + 1;
        let written = span(file, start, start + "count".len());
        let sites = document
            .occurrences
            .iter()
            .filter(|site| site.source.span() == written)
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), roles.len(), "{marker}: {sites:?}");
        for role in roles {
            let mut matching = sites.iter().copied().filter(|site| site.role == *role);
            let site = matching.next().expect("written parameter effect");
            assert!(matching.next().is_none(), "{marker} duplicated {role:?}");
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol: target.id }
            );
            assert_eq!(site.enclosing, Some(owner.id));
            let (subject, predicate) = match role {
                OccurrenceRole::Read => (
                    rootlight_ir::RelationEndpoint::Entity(owner.id),
                    RelationPredicate::Reads,
                ),
                OccurrenceRole::Write => (
                    rootlight_ir::RelationEndpoint::Occurrence(site.id),
                    RelationPredicate::Writes,
                ),
                _ => (
                    rootlight_ir::RelationEndpoint::Occurrence(site.id),
                    RelationPredicate::RefersTo,
                ),
            };
            assert!(document.relations.iter().any(|edge| {
                edge.subject == subject
                    && edge.predicate == predicate
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(target.id)
                    && edge.evidence.source.as_ref() == Some(&site.source)
            }));
        }
    }
    let member = source.find("record.count").unwrap() + "record.".len();
    assert!(!document.occurrences.iter().any(|site| {
        site.source.span() == span(file, member, member + "count".len())
            && site.target == (OccurrenceTarget::Resolved { symbol: target.id })
    }));
}

#[test]
fn python_project_captured_bindings_keep_a_lexical_target_without_claiming_dispatch() {
    check_python_project_captured_binding("def factory(task):\n", EntityKind::Parameter);
    check_python_project_captured_binding(
        "def factory(handler):\n    task = handler\n",
        EntityKind::Variable,
    );
}

fn check_python_project_captured_binding(header: &str, binding_kind: EntityKind) {
    let source = format!(
        "{header}{}",
        concat!(
            "    def schedule(delay):\n",
            "        calculated = task(delay)\n",
            "        return calculated\n",
            "    return schedule\n",
        )
    );
    let fixture = ProjectFixture::new(
        ["other.py", "runner.py"],
        ["def task(delay):\n    return delay\n", source.as_str()],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let owner = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "schedule")
        .expect("written reader");
    let binding = document
        .entities
        .iter()
        .find(|entity| entity.kind == binding_kind && entity.display_name == "task")
        .expect("written enclosing binding");
    let start = source.find("task(delay)").unwrap();
    let read = span(
        fixture.sources[1].span().file(),
        start,
        start + "task".len(),
    );
    let sites: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| site.source.span() == read)
        .collect();
    assert_eq!(sites.len(), 3);
    for (role, predicate) in [
        (OccurrenceRole::Reference, RelationPredicate::RefersTo),
        (OccurrenceRole::Read, RelationPredicate::Reads),
    ] {
        let mut matching = sites.iter().copied().filter(|site| site.role == role);
        let site = matching.next().expect("written captured use");
        assert!(matching.next().is_none());
        assert_eq!(site.enclosing, Some(owner.id));
        assert_eq!(
            site.target,
            OccurrenceTarget::Resolved { symbol: binding.id }
        );
        let subject = if role == OccurrenceRole::Read {
            rootlight_ir::RelationEndpoint::Entity(owner.id)
        } else {
            rootlight_ir::RelationEndpoint::Occurrence(site.id)
        };
        assert!(document.relations.iter().any(|edge| {
            edge.predicate == predicate
                && edge.subject == subject
                && edge.object == rootlight_ir::RelationEndpoint::Entity(binding.id)
                && edge.evidence.source.as_ref() == Some(&site.source)
        }));
    }
    let call = sites
        .iter()
        .find(|site| site.role == OccurrenceRole::CallSite)
        .expect("written call through an enclosing binding");
    assert_eq!(call.enclosing, Some(owner.id));
    assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
    assert!(!document.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::Calls
            && edge.evidence.source.as_ref() == Some(&call.source)
    }));
}

#[test]
fn python_formal_reads_in_index_and_control_flow_keep_their_binding() {
    for (receiver, bound) in [("values", "limit"), ("samples", "end_at")] {
        let source = format!(
            concat!(
                "def select({receiver}, {bound}):\n",
                "    head = {receiver}[:{bound}]\n",
                "    {receiver}[0] = head\n",
                "    while {bound} > 0:\n",
                "        return {receiver}[{bound}]\n",
                "    return {receiver}[-{bound}:]\n",
            ),
            receiver = receiver,
            bound = bound,
        );
        let fixture = ProjectFixture::new(
            ["written.py"],
            [source.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let function = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "select")
            .unwrap();
        for name in [receiver, bound] {
            let formal = document
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Parameter && entity.canonical_name == name
                })
                .unwrap();
            let locations = source.match_indices(name).skip(1).map(|(start, _)| {
                span(fixture.sources[0].span().file(), start, start + name.len())
            });
            for expected in locations {
                let effects = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.source.span() == expected && site.role == OccurrenceRole::Read
                    })
                    .collect::<Vec<_>>();
                let [read] = effects.as_slice() else {
                    panic!("expected one read at {expected:?}")
                };
                assert_eq!(
                    read.target,
                    OccurrenceTarget::Resolved { symbol: formal.id }
                );
                assert_eq!(read.enclosing, Some(function.id));
                assert!(document.relations.iter().any(|edge| {
                    edge.predicate == RelationPredicate::Reads
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(function.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(formal.id)
                        && edge.evidence.source.as_ref() == Some(&read.source)
                }));
            }
        }
    }
}

#[test]
fn python_direct_calls_exclude_unreachable_class_and_sibling_bindings() {
    for (name, value) in [("adjust", 4), ("rebalance", 7)] {
        let source = format!(
            "def {name}():\n    return {value}\n\n\
             class Steps:\n    def {name}(self):\n        return 2\n\n\
             def other({name}):\n    return {name}\n\n\
             def caller():\n    return {name}()\n\n\
             answer = {name}()\n"
        );
        let fixture = ProjectFixture::new(
            ["workflow.py"],
            [source.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let provider = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == name)
            .unwrap();
        let caller = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "caller")
            .unwrap();
        for (prefix, enclosing) in [("    return ", Some(caller.id)), ("answer = ", None)] {
            let start = source.find(&format!("{prefix}{name}()")).unwrap() + prefix.len();
            let expected = span(fixture.sources[0].span().file(), start, start + name.len());
            let sites = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::CallSite && site.source.span() == expected
                })
                .collect::<Vec<_>>();
            let [call] = sites.as_slice() else {
                panic!("expected one call at {expected:?}");
            };
            assert_eq!(
                call.target,
                OccurrenceTarget::Resolved {
                    symbol: provider.id
                }
            );
            if let Some(owner) = enclosing {
                assert_eq!(call.enclosing, Some(owner));
            }
        }
    }
}

#[test]
fn python_written_local_reads_preserve_the_exact_slot_and_owner() {
    for (name, value) in [("level", "2"), ("color", "\"red\" \"blue\"")] {
        let authored = format!(
            "def selected():\n    {name} = {value}\n    copied = {name}\n    return {name}\n\ndef rebound():\n    {name} = 0\n    {name} = 1\n    return {name}\n"
        );
        let fixture = ProjectFixture::new(
            ["locals.py"],
            [authored.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let file = fixture.sources[0].span().file();
        let at = |text: &str, prefix: &str, width, role| {
            let start = authored.find(text).unwrap() + prefix.len();
            let source = span(file, start, start + width);
            document
                .occurrences
                .iter()
                .filter(move |fact| fact.role == role && fact.source.span() == source)
        };
        let written = at(
            &format!("{name} = {value}"),
            "",
            name.len(),
            OccurrenceRole::Definition,
        )
        .next()
        .expect("written local variable");
        let scope = at(
            "def selected(",
            "def ",
            "selected".len(),
            OccurrenceRole::Definition,
        )
        .next()
        .expect("written callable");
        let (OccurrenceTarget::Resolved { symbol }, OccurrenceTarget::Resolved { symbol: owner }) =
            (written.target.clone(), scope.target.clone())
        else {
            panic!("local identity and owner must resolve")
        };
        for prefix in ["copied = ", "return "] {
            let mut rows = at(
                &format!("{prefix}{name}"),
                prefix,
                name.len(),
                OccurrenceRole::Read,
            );
            let read = rows.next().expect("written read");
            assert!(rows.next().is_none());
            assert_eq!(read.target, written.target, "{prefix}{name}");
            assert_eq!(read.enclosing, Some(owner));
            assert!(document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::Reads
                    && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&read.source)
            }));
        }
        let last = authored.rfind(&format!("return {name}")).unwrap() + "return ".len();
        let other = span(file, last, last + name.len());
        assert!(
            document
                .occurrences
                .iter()
                .filter(|row| row.role == OccurrenceRole::Read && row.source.span() == other)
                .all(|row| row.target != written.target)
        );
    }
}

#[test]
fn python_unique_local_reads_follow_method_and_coroutine_evaluation_scopes() {
    for (name, value) in [("samples", "(1, 2)"), ("colors", "('red', 'green')")] {
        let authored = format!(
            "class Catalog:\n    def selected(self):\n        {name} = {value}\n        if {name}:\n            return [{name} for {name} in {name}]\n\n@instrument\nasync def choose(load):\n    {name} = await load()\n    return f'{{{name}}}'\n\ndef rebound():\n    {name} = {value}\n    import other as {name}\n    return {name}\n"
        );
        let fixture = ProjectFixture::new(
            ["catalog.py"],
            [authored.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let file = fixture.sources[0].span().file();
        let at = |text: &str, prefix: &str, width, role| {
            let start = authored.find(text).unwrap() + prefix.len();
            let source = span(file, start, start + width);
            document
                .occurrences
                .iter()
                .filter(move |fact| fact.role == role && fact.source.span() == source)
                .collect::<Vec<_>>()
        };
        let cases = [
            ("selected", format!("{name} = {value}"), vec!["if ", " in "]),
            ("choose", format!("{name} = await"), vec!["f'{"]),
        ];
        for (function, binder, uses) in cases {
            let [owner] = at(
                &format!("def {function}("),
                "def ",
                function.len(),
                OccurrenceRole::Definition,
            )[..] else {
                panic!("one written function definition for {function}");
            };
            let [local] = at(&binder, "", name.len(), OccurrenceRole::Definition)[..] else {
                panic!("one written variable definition at {binder}");
            };
            let (
                OccurrenceTarget::Resolved { symbol: variable },
                OccurrenceTarget::Resolved { symbol: callable },
            ) = (&local.target, &owner.target)
            else {
                panic!("written callable and variable identities");
            };
            for prefix in uses {
                for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
                    let [read] = at(&format!("{prefix}{name}"), prefix, name.len(), role)[..]
                    else {
                        panic!("one {role:?} at {prefix}{name}");
                    };
                    assert_eq!(read.target, local.target);
                    assert_eq!(read.enclosing, Some(*callable));
                    if role == OccurrenceRole::Read {
                        assert!(document.relations.iter().any(|edge| {
                            edge.predicate == RelationPredicate::Reads
                                && edge.subject == rootlight_ir::RelationEndpoint::Entity(*callable)
                                && edge.object == rootlight_ir::RelationEndpoint::Entity(*variable)
                                && edge.evidence.source.as_ref() == Some(&read.source)
                        }));
                    }
                }
            }
        }
        let [inner] = at(&format!("[{name}"), "[", name.len(), OccurrenceRole::Read)[..] else {
            panic!("one comprehension body read");
        };
        let [outer] = at(
            &format!(" in {name}"),
            " in ",
            name.len(),
            OccurrenceRole::Read,
        )[..] else {
            panic!("one first-iterable read");
        };
        assert_ne!(inner.target, outer.target);
        assert_ne!(inner.enclosing, outer.enclosing);
        let [rebound] = at(
            &format!("return {name}"),
            "return ",
            name.len(),
            OccurrenceRole::Read,
        )[..] else {
            panic!("one rebound read");
        };
        assert_ne!(rebound.target, outer.target);
    }
}

#[test]
fn python_comprehension_iterator_reads_keep_their_lexical_slots() {
    for (row, value) in [("entry", "part"), ("element", "fragment")] {
        let authored = format!(
            "from peer import {row}\n\ndef selected(source):\n    return [({row}, {value}) for {row} in source for {value} in {row} if {value}]\n\ndef shadow({row}):\n    return [{row} for {row} in {row}]\n"
        );
        let other = format!("{row} = 11\n");
        let fixture = ProjectFixture::new(
            ["iterations.py", "peer.py"],
            [authored.as_str(), other.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let file = fixture.sources[0].span().file();
        let at = |start, width, role| {
            let source = span(file, start, start + width);
            let mut rows = document
                .occurrences
                .iter()
                .filter(|fact| fact.role == role && fact.source.span() == source);
            let site = rows
                .next()
                .unwrap_or_else(|| panic!("missing {role:?} at {source:?}"));
            assert!(rows.next().is_none(), "duplicate {role:?} at {source:?}");
            site
        };
        let open = authored.find(" for ").unwrap() + 1;
        let scope = at(open, 3, OccurrenceRole::Definition);
        let OccurrenceTarget::Resolved { symbol: owner } = scope.target else {
            panic!("written comprehension scope");
        };
        let row_start = authored.find(&format!("for {row}")).unwrap() + "for ".len();
        let value_start = authored.find(&format!("for {value}")).unwrap() + "for ".len();
        let row_binding = at(row_start, row.len(), OccurrenceRole::Definition);
        let value_binding = at(value_start, value.len(), OccurrenceRole::Definition);
        assert_ne!(row_binding.target, value_binding.target);
        for (start, width, binding) in [
            (row_start, row.len(), row_binding),
            (value_start, value.len(), value_binding),
        ] {
            let write = at(start, width, OccurrenceRole::Write);
            assert_eq!(write.target, binding.target);
            assert_eq!(write.enclosing, Some(owner));
        }
        let body = authored.find(&format!("[({row}, {value})")).unwrap() + 2;
        let iterable = authored.find(&format!(" in {row} if ")).unwrap() + " in ".len();
        let condition = authored.find(&format!(" if {value}")).unwrap() + " if ".len();
        let controls = [
            (body, row.len(), row_binding),
            (body + row.len() + 2, value.len(), value_binding),
            (iterable, row.len(), row_binding),
            (condition, value.len(), value_binding),
        ];
        for (start, width, binding) in controls {
            let OccurrenceTarget::Resolved { symbol } = binding.target else {
                panic!("resolved written iteration variable");
            };
            for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
                let read = at(start, width, role);
                assert_eq!(read.target, binding.target);
                assert_eq!(read.enclosing, Some(owner));
                if role == OccurrenceRole::Read {
                    assert!(document.relations.iter().any(|edge| {
                        edge.predicate == RelationPredicate::Reads
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner)
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&read.source)
                    }));
                }
            }
        }
        let shadow_body = authored.rfind(&format!("[{row}")).unwrap() + 1;
        let shadow_binder = authored.rfind(&format!("for {row}")).unwrap() + "for ".len();
        let first_iterable = authored.rfind(&format!("in {row}")).unwrap() + "in ".len();
        let formal = authored.find(&format!("shadow({row}")).unwrap() + "shadow(".len();
        let iteration_target = at(shadow_binder, row.len(), OccurrenceRole::Definition);
        let formal_target = at(formal, row.len(), OccurrenceRole::Definition);
        assert_eq!(
            at(shadow_body, row.len(), OccurrenceRole::Read).target,
            iteration_target.target
        );
        assert_eq!(
            at(first_iterable, row.len(), OccurrenceRole::Read).target,
            formal_target.target
        );
        assert_ne!(iteration_target.target, formal_target.target);
    }
}

#[test]
fn python_project_unused_comprehension_binders_have_exact_writes() {
    for (name, expression) in [
        ("unused", "[0 for unused in items]"),
        ("ignored", "sum(1 for ignored in items)"),
    ] {
        let authored =
            format!("from peer import {name}\n\ndef count(items):\n    return {expression}\n");
        let other = format!("{name} = 11\n");
        let fixture = ProjectFixture::new(
            ["iterations.py", "peer.py"],
            [authored.as_str(), other.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let file = fixture.sources[0].span().file();
        let start = authored.find("for ").unwrap();
        let binder = span(file, start + 4, start + 4 + name.len());
        let scope = span(file, start, start + 3);
        let at = |source, role| {
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| site.source.span() == source && site.role == role)
                .collect();
            let [site] = sites.as_slice() else {
                panic!("one {role:?} in {expression}");
            };
            *site
        };
        let definition = at(binder, OccurrenceRole::Definition);
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("written variable in {expression}");
        };
        let owner = at(scope, OccurrenceRole::Definition);
        let OccurrenceTarget::Resolved { symbol: owner } = owner.target else {
            panic!("written comprehension in {expression}");
        };
        let write = at(binder, OccurrenceRole::Write);
        assert_eq!(write.target, definition.target, "{expression}");
        assert_eq!(write.enclosing, Some(owner));
        assert!(document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Writes
                && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(write.id)
                && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                && edge.evidence.source.as_ref() == Some(&write.source)
        }));
    }
}

#[test]
fn python_function_loop_targets_follow_the_written_slot() {
    for (name, tail, header, indent, iteration) in [
        (
            "entry",
            "detail",
            "def collect(items, preview):\n",
            "    ",
            "for",
        ),
        (
            "element",
            "fragment",
            "class Collector:\n    async def collect(self, items, preview):\n",
            "        ",
            "async for",
        ),
    ] {
        let authored = format!(
            "from peer import {name}\n\n{header}{indent}if preview:\n{indent}    observe({name})\n{indent}{iteration} ({name}, {tail}) in items:\n{indent}    keep({name}, {tail})\n{indent}return {name}(), {tail}\n"
        );
        let other = format!("def {name}():\n    return 17\n");
        let fixture = ProjectFixture::new(
            ["entry.py", "peer.py"],
            [authored.as_str(), other.as_str()],
            SemanticProjectLanguage::Python,
        );
        let analyzed = analyze_with_real_parser(&fixture);
        let document = analyzed.document();
        let file = fixture.sources[0].span().file();
        let at = |start, width, role| {
            let position = span(file, start, start + width);
            let rows: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source.span() == position)
                .collect();
            let [site] = rows.as_slice() else {
                panic!("expected one {role:?} at {position:?}, got {rows:?}");
            };
            *site
        };
        let owner = at(
            authored.find("collect(").unwrap(),
            "collect".len(),
            OccurrenceRole::Definition,
        );
        let OccurrenceTarget::Resolved { symbol: owner } = owner.target else {
            panic!("written function owner");
        };
        let start = authored.find("for (").unwrap() + "for (".len();
        let detail = start + name.len() + 2;
        let mut slots = Vec::new();
        for (binding, spelling) in [(start, name), (detail, tail)] {
            let definition = at(binding, spelling.len(), OccurrenceRole::Definition);
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                panic!("written loop variable {spelling}");
            };
            assert!(document.entities.iter().any(|entity| {
                entity.id == symbol
                    && entity.kind == EntityKind::Variable
                    && entity.container == Some(rootlight_ir::ContainerRef::Entity(owner))
            }));
            slots.push(symbol);
            let write = at(binding, spelling.len(), OccurrenceRole::Write);
            assert_eq!(write.target, definition.target);
            assert_eq!(write.enclosing, Some(owner));
            assert!(document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::Writes
                    && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(write.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                    && edge.evidence.source.as_ref() == Some(&write.source)
            }));
        }
        let in_body = authored.find("keep(").unwrap() + "keep(".len();
        let callee = authored.find("return ").unwrap() + "return ".len();
        for (position, spelling, symbol) in [
            (
                authored.find("observe(").unwrap() + "observe(".len(),
                name,
                slots[0],
            ),
            (in_body, name, slots[0]),
            (in_body + name.len() + 2, tail, slots[1]),
            (callee, name, slots[0]),
            (callee + name.len() + "(), ".len(), tail, slots[1]),
        ] {
            for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
                let site = at(position, spelling.len(), role);
                assert_eq!(site.target, OccurrenceTarget::Resolved { symbol });
                assert_eq!(site.enclosing, Some(owner));
            }
        }
        let call = at(callee, name.len(), OccurrenceRole::CallSite);
        assert_eq!(call.enclosing, Some(owner));
        assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
        assert!(document.relations.iter().all(|edge| {
            edge.predicate != RelationPredicate::Calls
                || edge.evidence.source.as_ref() != Some(&call.source)
        }));
    }
}

#[test]
fn python_unique_assignment_slots_survive_blocks_and_shared_rhs() {
    for (name, header, indent) in [
        ("entry", "def choose(items, enabled):\n", "    "),
        (
            "element",
            "class Collector:\n    def choose(self, items, enabled):\n",
            "        ",
        ),
    ] {
        let authored = format!(
            "from peer import {name}\n\n{header}{indent}if enabled:\n{indent}    ({name}, detail) = items\n{indent}    limit: int = size(detail)\n{indent}    result = copy = limit\n{indent}    keep({name}, detail, limit, result, copy)\n"
        );
        let peer = format!("{name} = 11\n");
        let fixture = ProjectFixture::new(
            ["source.py", "peer.py"],
            [authored.as_str(), peer.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let file = fixture.sources[0].span().file();
        let at = |start, width, role| {
            let range = span(file, start, start + width);
            let mut matching = document
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source.span() == range);
            let site = matching
                .next()
                .unwrap_or_else(|| panic!("missing {role:?} at {range:?}"));
            assert!(matching.next().is_none(), "duplicate {role:?} at {range:?}");
            site
        };
        let owner = at(
            authored.find("choose(").unwrap(),
            "choose".len(),
            OccurrenceRole::Definition,
        );
        let OccurrenceTarget::Resolved { symbol: owner } = owner.target else {
            panic!("written callable owner");
        };
        let reads = authored.find("keep(").unwrap() + "keep(".len();
        for (binding, spelling) in [
            (authored.find(&format!("({name},")).unwrap() + 1, name),
            (authored.find("detail) = items").unwrap(), "detail"),
            (authored.find("limit: int").unwrap(), "limit"),
            (authored.find("result = copy").unwrap(), "result"),
            (authored.find("copy = limit").unwrap(), "copy"),
        ] {
            let definition = at(binding, spelling.len(), OccurrenceRole::Definition);
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                panic!("written variable {spelling}");
            };
            assert!(document.entities.iter().any(|entity| {
                entity.id == symbol
                    && entity.kind == EntityKind::Variable
                    && entity.container == Some(rootlight_ir::ContainerRef::Entity(owner))
            }));
            let read = reads + authored[reads..].find(spelling).unwrap();
            for (position, role) in [
                (binding, OccurrenceRole::Write),
                (read, OccurrenceRole::Read),
                (read, OccurrenceRole::Reference),
            ] {
                let site = at(position, spelling.len(), role);
                assert_eq!(site.target, definition.target, "{spelling}");
                assert_eq!(site.enclosing, Some(owner), "{spelling}");
            }
        }
    }
}

#[test]
fn python_context_targets_and_named_expressions_bind_their_written_local_slots() {
    let authored = "from peer import resource\n\ndef select(factory, items):\n    with factory() as (resource, label):\n        if (selected := take(label)):\n            resource()\n    values = [found for item in items if (found := item) > 2]\n    return resource, label, selected, found\n";
    let fixture = ProjectFixture::new(
        ["source.py", "peer.py"],
        [authored, "def resource():\n    return 17\n"],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.sources[0].span().file();
    let at = |start, width, role| {
        let range = span(file, start, start + width);
        let mut sites = document
            .occurrences
            .iter()
            .filter(|site| site.source.span() == range && site.role == role);
        let site = sites
            .next()
            .unwrap_or_else(|| panic!("missing {role:?} at {range:?}"));
        assert!(sites.next().is_none(), "duplicate {role:?} at {range:?}");
        site
    };
    let function = at(
        authored.find("select(").unwrap(),
        "select".len(),
        OccurrenceRole::Definition,
    );
    let OccurrenceTarget::Resolved { symbol: function } = function.target else {
        panic!("written function scope");
    };
    let comprehension = at(
        authored.find("for item").unwrap(),
        3,
        OccurrenceRole::Definition,
    );
    let OccurrenceTarget::Resolved {
        symbol: comprehension,
    } = comprehension.target
    else {
        panic!("written comprehension scope");
    };
    let body = authored.find("return resource").unwrap() + "return ".len();
    for (name, binder, write_owner) in [
        (
            "resource",
            authored.find("(resource,").unwrap() + 1,
            function,
        ),
        ("label", authored.find("label):").unwrap(), function),
        ("selected", authored.find("selected :=").unwrap(), function),
        ("found", authored.find("found :=").unwrap(), comprehension),
    ] {
        let definition = at(binder, name.len(), OccurrenceRole::Definition);
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("written variable for {name}");
        };
        assert!(document.entities.iter().any(|entity| {
            entity.id == symbol
                && entity.kind == EntityKind::Variable
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(function))
        }));
        let write = at(binder, name.len(), OccurrenceRole::Write);
        assert_eq!(write.target, definition.target, "{name}");
        assert_eq!(write.enclosing, Some(write_owner), "{name}");
        let use_start = body + authored[body..].find(name).unwrap();
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let use_site = at(use_start, name.len(), role);
            assert_eq!(use_site.target, definition.target, "{name}");
            assert_eq!(use_site.enclosing, Some(function), "{name}");
        }
    }
    let invocation = at(
        authored.find("resource()").unwrap(),
        "resource".len(),
        OccurrenceRole::CallSite,
    );
    assert!(matches!(
        invocation.target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(document.relations.iter().all(|edge| {
        edge.predicate != RelationPredicate::Calls
            || edge.evidence.source.as_ref() != Some(&invocation.source)
    }));
    let assignment = at(
        authored.find("found :=").unwrap(),
        "found".len(),
        OccurrenceRole::Definition,
    );
    let projection = authored.find("[found").unwrap() + 1;
    for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
        let occurrence = at(projection, "found".len(), role);
        assert_eq!(occurrence.target, assignment.target);
        assert_eq!(occurrence.enclosing, Some(comprehension));
    }
}

#[test]
fn python_module_context_targets_and_named_expressions_bind_to_the_module_slot() {
    let authored = "items = (1, 2)\ndef previous(handle, token, seed=items):\n    return handle, token, seed\n\nwith open_cache() as (handle, key):\n    carry(handle, key)\nif (token := take()):\n    send(token)\ncopied = [entry for entry in items]\n";
    let fixture = ProjectFixture::new(["source.py"], [authored], SemanticProjectLanguage::Python);
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.sources[0].span().file();
    let at = |start, name: &str, role| {
        let range = span(file, start, start + name.len());
        let mut sites = document
            .occurrences
            .iter()
            .filter(|site| site.source.span() == range && site.role == role);
        let selected = sites
            .next()
            .unwrap_or_else(|| panic!("missing {role:?} at {range:?}"));
        assert!(sites.next().is_none(), "duplicate {role:?} at {range:?}");
        selected
    };
    let module = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module)
        .expect("written source module");
    let alias = authored.find("as (handle, key)").unwrap() + "as (".len();
    let use_alias = authored.find("carry(handle, key)").unwrap() + "carry(".len();
    let items = at(0, "items", OccurrenceRole::Definition);
    let OccurrenceTarget::Resolved { symbol: slot } = items.target else {
        panic!("written module slot for items");
    };
    let initial = at(0, "items", OccurrenceRole::Write);
    assert_eq!(initial.target, items.target);
    assert_eq!(initial.enclosing, Some(module.id));
    for before in ["seed=", "entry in "] {
        let start = authored.find(before).unwrap() + before.len();
        for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
            let site = at(start, "items", role);
            assert_eq!(site.target, items.target);
            assert_eq!(site.enclosing, Some(module.id));
            let (predicate, subject) = if role == OccurrenceRole::Read {
                (
                    RelationPredicate::Reads,
                    RelationEndpoint::Entity(module.id),
                )
            } else {
                (
                    RelationPredicate::RefersTo,
                    RelationEndpoint::Occurrence(site.id),
                )
            };
            assert!(document.relations.iter().any(|edge| {
                edge.predicate == predicate
                    && edge.subject == subject
                    && edge.object == RelationEndpoint::Entity(slot)
                    && edge.evidence.source.as_ref() == Some(&site.source)
            }));
        }
    }
    for (name, binder, load) in [
        ("handle", alias, use_alias),
        (
            "key",
            alias + "handle, ".len(),
            use_alias + "handle, ".len(),
        ),
        (
            "token",
            authored.find("token :=").unwrap(),
            authored.find("send(token)").unwrap() + "send(".len(),
        ),
    ] {
        let definition = at(binder, name, OccurrenceRole::Definition);
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("written module slot for {name}");
        };
        assert!(document.entities.iter().any(|entity| {
            entity.id == symbol
                && entity.kind == EntityKind::Variable
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(module.id))
        }));
        let write = at(binder, name, OccurrenceRole::Write);
        assert_eq!(write.target, definition.target);
        assert_eq!(write.enclosing, Some(module.id));
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let use_site = at(load, name, role);
            assert_eq!(use_site.target, definition.target);
            assert_eq!(use_site.enclosing, Some(module.id));
        }
    }
}

#[test]
fn python_repeated_plain_assignments_keep_one_lexical_slot() {
    let authored = "def previous(action):\n    return action\n\ndef choose(enabled, retry, factory, fallback):\n    factory.action = None\n    observe(action)\n    if enabled:\n        action = factory()\n    else:\n        action = fallback()\n    if retry:\n        action = change(action)\n        retry.action = action\n    return action()\n";
    let fixture = ProjectFixture::new(["source.py"], [authored], SemanticProjectLanguage::Python);
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.sources[0].span().file();
    let at = |start, name: &str, role| {
        let range = span(file, start, start + name.len());
        document
            .occurrences
            .iter()
            .filter(|site| site.source.span() == range && site.role == role)
            .collect::<Vec<_>>()
    };
    let owner = at(
        authored.find("choose(").unwrap(),
        "choose",
        OccurrenceRole::Definition,
    );
    let [owner] = owner.as_slice() else {
        panic!("one written containing function");
    };
    let OccurrenceTarget::Resolved { symbol: function } = owner.target else {
        panic!("written function scope");
    };
    let writes: Vec<_> = authored
        .match_indices(" action =")
        .map(|(start, _)| start + 1)
        .collect();
    let first = at(writes[0], "action", OccurrenceRole::Definition);
    let [first] = first.as_slice() else {
        panic!("one lexical definition at the first assignment");
    };
    let OccurrenceTarget::Resolved { symbol } = first.target else {
        panic!("assignment's written local");
    };
    assert!(document.entities.iter().any(|entity| {
        entity.id == symbol
            && entity.kind == EntityKind::Variable
            && entity.container == Some(rootlight_ir::ContainerRef::Entity(function))
    }));
    for (index, start) in writes.into_iter().enumerate() {
        assert_eq!(
            at(start, "action", OccurrenceRole::Definition).len(),
            usize::from(index == 0)
        );
        let write = at(start, "action", OccurrenceRole::Write);
        let [write] = write.as_slice() else {
            panic!("one authored write");
        };
        assert_eq!(write.target, first.target);
        assert_eq!(write.enclosing, Some(function));
    }
    for (receiver, _) in authored.match_indices(".action =") {
        let writes = at(receiver + 1, "action", OccurrenceRole::Write);
        let [write] = writes.as_slice() else {
            panic!("one authored member write");
        };
        assert!(matches!(write.target, OccurrenceTarget::Unresolved { .. }));
        assert_eq!(write.enclosing, Some(function));
    }
    let callee = authored.find("action()").unwrap();
    for start in [
        authored.find("observe(action)").unwrap() + "observe(".len(),
        authored.find("change(action)").unwrap() + "change(".len(),
        callee,
    ] {
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let reads = at(start, "action", role);
            let [read] = reads.as_slice() else {
                panic!("one authored {role:?}");
            };
            assert_eq!(read.target, first.target);
            assert_eq!(read.enclosing, Some(function));
        }
    }
    let calls = at(callee, "action", OccurrenceRole::CallSite);
    let [call] = calls.as_slice() else {
        panic!("one authored call");
    };
    assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
    assert_eq!(call.enclosing, Some(function));
}

#[test]
fn python_augmented_local_read_and_write_share_the_same_project_target() {
    let authored = "from peer import score\n\nclass Counter:\n    def move(self, seed):\n        score, step = seed, 2\n        score -= step\n        self.score += score\n        return score\n";
    let fixture = ProjectFixture::new(
        ["source.py", "peer.py"],
        [authored, "score = 500\n"],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.sources[0].span().file();
    let at = |start, name: &str, role| {
        let range = span(file, start, start + name.len());
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| site.source.span() == range && site.role == role)
            .collect();
        let [site] = sites.as_slice() else {
            panic!("one authored {role:?} at {start}");
        };
        *site
    };
    let owner = at(
        authored.find("move(").unwrap(),
        "move",
        OccurrenceRole::Definition,
    );
    let OccurrenceTarget::Resolved { symbol: method } = owner.target else {
        panic!("written method owner");
    };
    let initial = authored.find("score, step").unwrap();
    let declaration = at(initial, "score", OccurrenceRole::Definition);
    let OccurrenceTarget::Resolved { symbol } = declaration.target else {
        panic!("written local definition");
    };
    assert!(document.entities.iter().any(|entity| {
        entity.id != symbol
            && entity.canonical_name == "score"
            && entity
                .evidence
                .source
                .as_ref()
                .is_some_and(|source| source.span().file() == fixture.sources[1].span().file())
    }));
    assert!(document.entities.iter().any(|entity| {
        entity.id == symbol
            && entity.kind == EntityKind::Variable
            && entity.container == Some(rootlight_ir::ContainerRef::Entity(method))
    }));
    let update = authored.find("score -=").unwrap();
    let member = authored.find(".score +=").unwrap() + 1;
    for role in [OccurrenceRole::Read, OccurrenceRole::Write] {
        let lexical = at(update, "score", role);
        assert_eq!(lexical.target, declaration.target);
        assert_eq!(lexical.enclosing, Some(method));
        let attribute = at(member, "score", role);
        assert!(matches!(
            attribute.target,
            OccurrenceTarget::Unresolved { .. }
        ));
        assert_eq!(attribute.enclosing, Some(method));
    }
    let reference = at(update, "score", OccurrenceRole::Reference);
    assert_eq!(reference.target, declaration.target);
    assert_eq!(reference.enclosing, Some(method));
}

#[test]
fn python_repeated_iterator_targets_share_a_slot_with_plain_and_augmented_changes() {
    let authored = "class Counter:\n    def move(self, values, cube):\n        score = 0\n        for score in values:\n            self.score = score\n        for score in cube:\n            score += 1\n        return score\n";
    let fixture = ProjectFixture::new(["source.py"], [authored], SemanticProjectLanguage::Python);
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.sources[0].span().file();
    let at = |start, name: &str, role| {
        let range = span(file, start, start + name.len());
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| site.source.span() == range && site.role == role)
            .collect();
        let [site] = sites.as_slice() else {
            panic!("one written {role:?} at {start}");
        };
        *site
    };
    let owner = at(
        authored.find("move(").unwrap(),
        "move",
        OccurrenceRole::Definition,
    );
    let OccurrenceTarget::Resolved { symbol: method } = owner.target else {
        panic!("written function owner");
    };
    let first = authored.find("score = 0").unwrap();
    let definition = at(first, "score", OccurrenceRole::Definition);
    assert!(matches!(
        definition.target,
        OccurrenceTarget::Resolved { .. }
    ));
    let update = authored.find("score += 1").unwrap();
    let binding_writes = authored
        .match_indices("for score in")
        .map(|(at, _)| at + 4)
        .chain([first]);
    for write in binding_writes.clone().chain([update]) {
        let target = at(write, "score", OccurrenceRole::Write);
        assert_eq!(target.target, definition.target);
        assert_eq!(target.enclosing, Some(method));
    }
    for write in binding_writes {
        assert!(!document.occurrences.iter().any(|site| {
            site.source.span() == span(file, write, write + "score".len())
                && matches!(site.role, OccurrenceRole::Read | OccurrenceRole::Reference)
        }));
    }
    for read in [
        authored.find("= score").unwrap() + 2,
        update,
        authored.rfind("score").unwrap(),
    ] {
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let target = at(read, "score", role);
            assert_eq!(target.target, definition.target);
            assert_eq!(target.enclosing, Some(method));
        }
    }
    let member = at(
        authored.find(".score =").unwrap() + 1,
        "score",
        OccurrenceRole::Write,
    );
    assert!(matches!(member.target, OccurrenceTarget::Unresolved { .. }));
    assert_eq!(member.enclosing, Some(method));
}

#[test]
fn python_repeated_annotated_local_keeps_context_aliases_in_one_project_slot() {
    let authored = "class Loader:\n    def read(self, first, second):\n        entry: int = 0\n        with first as (entry, tag):\n            note(entry)\n        with second as entry:\n            entry += 1\n        self.entry = entry\n        return entry\n";
    let fixture = ProjectFixture::new(["source.py"], [authored], SemanticProjectLanguage::Python);
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.sources[0].span().file();
    let at = |start, name: &str, role| {
        let range = span(file, start, start + name.len());
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| site.source.span() == range && site.role == role)
            .collect();
        let [site] = sites.as_slice() else {
            panic!("one written {role:?} at {start}");
        };
        *site
    };
    let owner = at(
        authored.find("read(").unwrap(),
        "read",
        OccurrenceRole::Definition,
    );
    let OccurrenceTarget::Resolved { symbol: method } = owner.target else {
        panic!("written method owner");
    };
    let initial = authored.find("entry: int").unwrap();
    let definition = at(initial, "entry", OccurrenceRole::Definition);
    let OccurrenceTarget::Resolved { symbol: slot } = definition.target else {
        panic!("written local definition");
    };
    assert!(document.entities.iter().any(|entity| {
        entity.id == slot
            && entity.kind == EntityKind::Variable
            && entity.container == Some(rootlight_ir::ContainerRef::Entity(method))
    }));
    let update = authored.find("entry +=").unwrap();
    for start in [
        initial,
        authored.find("(entry, tag)").unwrap() + 1,
        authored.find("as entry:").unwrap() + 3,
        update,
    ] {
        let write = at(start, "entry", OccurrenceRole::Write);
        assert_eq!(write.target, definition.target);
        assert_eq!(write.enclosing, Some(method));
    }
    for start in [
        authored.find("note(entry)").unwrap() + 5,
        update,
        authored.rfind("entry").unwrap(),
    ] {
        for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
            let read = at(start, "entry", role);
            assert_eq!(read.target, definition.target);
            assert_eq!(read.enclosing, Some(method));
        }
    }
    let member = at(
        authored.find(".entry =").unwrap() + 1,
        "entry",
        OccurrenceRole::Write,
    );
    assert!(matches!(member.target, OccurrenceTarget::Unresolved { .. }));
}

#[test]
fn python_docstring_calls_follow_the_written_default_namespace() {
    for (name, foreign) in [("scale", "return 100"), ("blend", "return None")] {
        let authored = format!(
            r#"def scenario():
    """Run the examples.

    >>> {name}(1)
    >>> {name} = lambda value: value + 1
    >>> {name}(2)
    """

def independent():
    """
    >>> {name}(3)
    """

def {name}(value):
    return value * 2
"#,
        );
        let unrelated = format!("def {name}(value):\n    {foreign}\n");
        let fixture = ProjectFixture::new(
            ["example.py", "unrelated.py"],
            [authored.as_str(), unrelated.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let document_file = fixture.sources[0].span().file();
        let definition_start = authored.find(&format!("def {name}(")).unwrap() + "def ".len();
        let authored_definition = span(
            document_file,
            definition_start,
            definition_start + name.len(),
        );
        let declaration = document
            .occurrences
            .iter()
            .find(|row| {
                row.role == OccurrenceRole::Definition && row.source.span() == authored_definition
            })
            .expect("same-module callable definition");
        let OccurrenceTarget::Resolved { symbol } = declaration.target else {
            panic!("written callable has no symbol");
        };
        for (argument, exact) in [(1, true), (2, false), (3, true)] {
            let start = authored.find(&format!(">>> {name}({argument})")).unwrap() + ">>> ".len();
            let location = span(document_file, start, start + name.len());
            let sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|row| row.role == OccurrenceRole::CallSite && row.source.span() == location)
                .collect();
            let [call] = sites.as_slice() else {
                panic!("one authored example call expected")
            };
            if exact {
                assert_eq!(call.target, declaration.target);
                assert!(document.relations.iter().any(|edge| {
                    edge.predicate == RelationPredicate::Calls
                        && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(call.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                }));
            } else {
                assert!(
                    !matches!(call.target, OccurrenceTarget::Resolved { symbol: target } if target == symbol)
                );
                assert!(!document.relations.iter().any(|edge| {
                    edge.predicate == RelationPredicate::Calls
                        && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(call.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                }));
            }
        }
    }
}

#[test]
fn python_docstring_code_retains_each_call_at_its_authored_bytes() {
    for (first, nested, later) in [("blend", "resolve", "rest"), ("shape", "decode", "drain")] {
        let source = format!(
            "def session():\n    \"\"\"Example.\\n    >>> ({first})(\\\n        {nested}(2))\n    value(pretend())\n    >>> {later}()\n    \"\"\"\n    return external()\n"
        );
        let fixture = ProjectFixture::new(
            ["workflow.py"],
            [source.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let file = fixture.sources[0].span().file();
        for expected in [first, nested, later] {
            let start = source.find(expected).unwrap();
            let location = span(file, start, start + expected.len());
            let exact = document
                .occurrences
                .iter()
                .filter(|row| row.role == OccurrenceRole::CallSite && row.source.span() == location)
                .collect::<Vec<_>>();
            let [call] = exact.as_slice() else {
                panic!("expected one embedded call at {location:?}")
            };
            assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
        }
        let start = source.find("pretend").unwrap();
        assert!(
            document
                .occurrences
                .iter()
                .all(|row| row.role != OccurrenceRole::CallSite
                    || row.source.span() != span(file, start, start + "pretend".len()))
        );
        let start = source.find("external").unwrap();
        assert!(
            document
                .occurrences
                .iter()
                .any(|row| row.role == OccurrenceRole::CallSite
                    && row.source.span() == span(file, start, start + "external".len()))
        );
    }
}

#[test]
fn python_generic_annotation_uses_reach_their_written_type_parameters() {
    for (owner, name) in [("Registry", "Item"), ("Buffer", "Element")] {
        let authored = format!(
            "class {name}: pass\n\nclass {owner}[{name}]:\n    stored: list[{name}]\n    def move(self, value: {name}) -> {name}:\n        copied: list[{name}] = []\n        return value\n\ndef separate(value: {name}):\n    return value\n"
        );
        let fixture = ProjectFixture::new(
            ["annotation.py"],
            [authored.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let file = fixture.sources[0].span().file();
        let binder = authored.find('[').unwrap() + 1;
        let definition = document
            .occurrences
            .iter()
            .find(|row| {
                row.role == OccurrenceRole::Definition
                    && row.source.span() == span(file, binder, binder + name.len())
            })
            .expect("written type parameter definition");
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("expected written type parameter symbol")
        };
        for prefix in ["stored: list[", "value: ", " -> ", "copied: list["] {
            let start = authored.find(prefix).unwrap() + prefix.len();
            let location = span(file, start, start + name.len());
            let facts: Vec<_> = document
                .occurrences
                .iter()
                .filter(|row| row.source.span() == location && row.role == OccurrenceRole::TypeUse)
                .collect();
            let [use_site] = facts.as_slice() else {
                panic!("expected one type use at {prefix}{name}")
            };
            assert_eq!(use_site.target, definition.target);
            assert!(document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::UsesType
                    && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(use_site.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
            }));
        }
        let prefix = "def separate(value: ";
        let start = authored.find(prefix).unwrap() + prefix.len();
        assert!(document.occurrences.iter().all(|row| {
            row.source.span() != span(file, start, start + name.len())
                || row.target != definition.target
        }));
    }
}

#[test]
fn python_generic_declarations_keep_their_own_type_parameter_definitions() {
    for (header, owner, parameter, signature) in [
        ("class Registry[Item]:", "Registry", "Item", "class"),
        (
            "def transfer[Item: Model](value: Item) -> Item:",
            "transfer",
            "Item",
            "def",
        ),
        (
            "def collect[*Items](*values: *Items):",
            "collect",
            "Items",
            "def",
        ),
        (
            "def invoke[**Inputs](callable: Callable[Inputs, None]):",
            "invoke",
            "Inputs",
            "def",
        ),
    ] {
        let source = format!("{header}\n    pass\n");
        let fixture = ProjectFixture::new(
            ["generic.py"],
            [source.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let file = fixture.sources[0].span().file();
        let opening = source.find('[').unwrap();
        let start = opening + source[opening..].find(parameter).unwrap();
        let parameter_span = span(file, start, start + parameter.len());
        let matches = document
            .occurrences
            .iter()
            .filter(|row| row.source.span() == parameter_span)
            .collect::<Vec<_>>();
        let [definition] = matches.as_slice() else {
            panic!("expected one authored type parameter at {parameter_span:?}, {source}");
        };
        assert_eq!(definition.role, OccurrenceRole::Definition, "{source}");
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("written type parameter was not identified, {source}");
        };
        let entity = document
            .entities
            .iter()
            .find(|row| row.id == symbol)
            .unwrap();
        let owner_start = signature.len() + 1;
        let written_owner = document
            .occurrences
            .iter()
            .find(|row| {
                row.role == OccurrenceRole::Definition
                    && row.source.span() == span(file, owner_start, owner_start + owner.len())
            })
            .unwrap();
        let OccurrenceTarget::Resolved { symbol: owner } = written_owner.target else {
            panic!("written generic has no identity");
        };
        assert_eq!(entity.kind, EntityKind::TypeParameter);
        assert_eq!(entity.canonical_name, parameter);
        assert_eq!(
            entity.container,
            Some(rootlight_ir::ContainerRef::Entity(owner))
        );
        assert_real_parser_symbol_identity(
            &fixture,
            "python",
            &[(EntityKind::TypeParameter, parameter)],
        );
    }
}

#[test]
fn python_scope_directives_keep_the_written_module_and_enclosing_function_bindings() {
    let source = "\
def publish():
    global state, missing
    state = 1
    return state

if __name__ == '__main__':
    state: int = 0

def wrapper():
    limit: int = 1
    class Shadow:
        limit = 2
        def capture(self):
            nonlocal limit
            return limit
    return Shadow
";
    let fixture = ProjectFixture::new(
        ["directives.py", "peer.py"],
        [source, "state = 10\nmissing = 20\nlimit = 30\n"],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.sources[0].span().file();
    let at = |text: &str, prefix: &str, name: &str| {
        let start = text.find(prefix).expect("fixture syntax") + prefix.len();
        assert_eq!(&text[start..start + name.len()], name);
        span(file, start, start + name.len())
    };
    for (name, directive, owner) in [
        ("state", "global ", "publish"),
        ("limit", "nonlocal ", "capture"),
    ] {
        let declaration = format!("\n    {name}:");
        let start = source.find(&declaration).unwrap() + "\n    ".len();
        let binding_span = span(file, start, start + name.len());
        let site_span = at(source, directive, name);
        let references = document
            .occurrences
            .iter()
            .filter(|row| row.role == OccurrenceRole::Reference && row.source.span() == site_span)
            .collect::<Vec<_>>();
        let [reference] = references.as_slice() else {
            panic!("expected exactly one reference for {directive}{name}");
        };
        let binding = document
            .occurrences
            .iter()
            .find(|row| row.role == OccurrenceRole::Definition && row.source.span() == binding_span)
            .expect("written binding definition");
        let OccurrenceTarget::Resolved { symbol } = binding.target else {
            panic!("the written binding needs an exact symbol");
        };
        let owning_callable = document
            .entities
            .iter()
            .find(|row| row.canonical_name == owner)
            .unwrap();
        assert_eq!(reference.enclosing, Some(owning_callable.id));
        assert_eq!(reference.target, binding.target, "{directive}{name}");
        let read = source.find(&format!("return {name}")).unwrap() + "return ".len();
        let reads: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Read
                    && site.source.span() == span(file, read, read + name.len())
            })
            .collect();
        let [read] = reads.as_slice() else {
            panic!("expected one written scope read")
        };
        assert_eq!(read.target, binding.target);
        assert_eq!(read.enclosing, Some(owning_callable.id));
        assert!(document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Reads
                && edge.subject == rootlight_ir::RelationEndpoint::Entity(owning_callable.id)
                && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                && edge
                    .evidence
                    .derivation
                    .contains(&rootlight_ir::FactRef::Fact(read.id))
        }));
        assert_eq!(
            document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::RefersTo
                        && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(reference.id)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                        && edge.evidence.source.as_ref() == Some(&reference.source)
                })
                .count(),
            1
        );
    }
    let unresolved_span = at(source, "global state, ", "missing");
    let unresolved = document
        .occurrences
        .iter()
        .find(|row| row.role == OccurrenceRole::Reference && row.source.span() == unresolved_span)
        .unwrap();
    assert!(matches!(
        unresolved.target,
        OccurrenceTarget::Unresolved { .. }
    ));
    let write = source.find("state = 1").unwrap();
    let written = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Write && site.source.span() == span(file, write, write + 5)
        })
        .unwrap();
    let OccurrenceTarget::Resolved { symbol } = written.target else {
        panic!("written global effect must retain the exact module variable");
    };
    assert!(document.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::Writes
            && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(written.id)
            && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
    }));
}

#[test]
fn python_chained_directive_binders_keep_distinct_module_slots() {
    let source = "def step():
    global east, north, west
    return east, north, west

east = north = west = 0
";
    let fixture = ProjectFixture::new(["directions.py"], [source], SemanticProjectLanguage::Python);
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let module = document
        .entities
        .iter()
        .find(|row| row.kind == EntityKind::Module)
        .unwrap();
    let file = fixture.sources[0].span().file();
    let mut symbols = std::collections::BTreeSet::new();
    for name in ["east", "north", "west"] {
        let binding = source.find(&format!("{name} =")).unwrap();
        let use_at = source.find("global ").unwrap() + "global ".len();
        let directive = use_at + source[use_at..].find(name).unwrap();
        let at = |start, role| {
            document
                .occurrences
                .iter()
                .filter(move |site| {
                    site.role == role && site.source.span() == span(file, start, start + name.len())
                })
                .collect::<Vec<_>>()
        };
        let definitions = at(binding, OccurrenceRole::Definition);
        let [definition] = definitions.as_slice() else {
            panic!("missing chained definition of {name}")
        };
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("missing written symbol for {name}");
        };
        assert!(symbols.insert(symbol));
        let variable = document
            .entities
            .iter()
            .find(|row| row.id == symbol)
            .unwrap();
        assert_eq!(
            variable.container,
            Some(rootlight_ir::ContainerRef::Entity(module.id))
        );
        for (start, role) in [
            (directive, OccurrenceRole::Reference),
            (binding, OccurrenceRole::Write),
        ] {
            let sites = at(start, role);
            let [site] = sites.as_slice() else {
                panic!("missing {role:?} for {name}")
            };
            assert_eq!(site.target, definition.target);
        }
    }
}

#[test]
fn python_formal_callee_preserves_the_lexical_read_and_leaves_dispatch_unresolved() {
    for (name, foreign) in [("transform", "return 42"), ("project", "return None")] {
        let provider = format!("def {name}(item):\n    {foreign}\n");
        let source =
            format!("from peer import {name}\n\ndef invoke({name}):\n    return {name}(42)\n");
        let fixture = ProjectFixture::new(
            ["peer.py", "sample.py"],
            [provider.as_str(), source.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let file = fixture.sources[1].span().file();
        let argument = source.find("def invoke(").unwrap() + "def invoke(".len();
        let callee = source.rfind(name).unwrap();
        let site = span(file, callee, callee + name.len());
        let formal = document
            .occurrences
            .iter()
            .find(|row| {
                row.role == OccurrenceRole::Definition
                    && row.source.span() == span(file, argument, argument + name.len())
            })
            .unwrap();
        let reads: Vec<_> = document
            .occurrences
            .iter()
            .filter(|row| row.role == OccurrenceRole::Read && row.source.span() == site)
            .collect();
        let calls: Vec<_> = document
            .occurrences
            .iter()
            .filter(|row| row.role == OccurrenceRole::CallSite && row.source.span() == site)
            .collect();
        let [read] = reads.as_slice() else {
            panic!("expected one lexical read at {site:?}");
        };
        let [call] = calls.as_slice() else {
            panic!("expected one call at {site:?}");
        };
        assert_eq!(read.target, formal.target);
        assert_eq!(read.enclosing, call.enclosing);
        assert!(matches!(read.target, OccurrenceTarget::Resolved { .. }));
        assert!(
            matches!(call.target, OccurrenceTarget::Unresolved { .. }),
            "{call:?}"
        );
        assert!(!document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Calls
                && edge.evidence.source.as_ref() == Some(&call.source)
        }));
    }
}

#[test]
fn python_formal_reads_keep_their_lexical_binding_after_reassignment() {
    for (name, body) in [
        ("initial", "    initial >>= 1\n    return initial\n"),
        (
            "value",
            "    def helper():\n        global value\n        value = 2\n    value = value + 1\n    return value\n",
        ),
    ] {
        let source = format!("from peer import {name}\n\n@trace\ndef transform({name}):\n{body}");
        let peer = format!("{name} = 0\n");
        let fixture = ProjectFixture::new(
            ["peer.py", "transform.py"],
            [peer.as_str(), source.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let file = fixture.sources[1].span().file();
        let definition_start = source.find("def transform(").unwrap() + "def transform(".len();
        let read_start = source.rfind(name).unwrap();
        let definition = document
            .occurrences
            .iter()
            .find(|row| {
                row.role == OccurrenceRole::Definition
                    && row.source.span()
                        == span(file, definition_start, definition_start + name.len())
            })
            .expect("written parameter definition");
        let enclosing = document
            .entities
            .iter()
            .find(|entity| entity.canonical_name == "transform")
            .expect("written function")
            .id;
        let reads = document
            .occurrences
            .iter()
            .filter(|row| {
                row.role == OccurrenceRole::Read
                    && row.source.span() == span(file, read_start, read_start + name.len())
            })
            .collect::<Vec<_>>();
        let [read] = reads.as_slice() else {
            panic!("one typed read of the written binding, {source}");
        };
        assert_eq!(read.target, definition.target);
        assert_eq!(read.enclosing, Some(enclosing));
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("written parameter has a stable symbol, {source}");
        };
        assert_eq!(
            document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Reads
                        && edge.subject == rootlight_ir::RelationEndpoint::Entity(enclosing)
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)
                        && edge.evidence.source.as_ref() == Some(&read.source)
                })
                .count(),
            1,
        );
    }
}

#[test]
fn python_lambda_parameters_keep_distinct_source_owners_and_reads() {
    for (name, body) in [("entry", "entry * 3"), ("sample", "f\"value-{sample}\"")] {
        let source = format!(
            "def project(items, key=lambda {name}: {name} + 1):\n    return list(map(lambda {name}: {body}, items))\n"
        );
        let fixture = ProjectFixture::new(
            ["projection.py"],
            [source.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let file = fixture.sources[0].span().file();
        let module = document
            .entities
            .iter()
            .find(|row| row.kind == EntityKind::Module)
            .unwrap();
        let function = document
            .entities
            .iter()
            .find(|row| row.kind == EntityKind::Function && row.canonical_name == "project")
            .unwrap();
        let identifiers = source
            .match_indices(name)
            .map(|(start, _)| span(file, start, start + name.len()))
            .collect::<Vec<_>>();
        let mut lambda_ids = Vec::new();
        let (pairs, remainder) = identifiers.as_chunks::<2>();
        assert!(remainder.is_empty());
        for (index, written) in pairs.iter().enumerate() {
            let definition = document
                .occurrences
                .iter()
                .find(|row| {
                    row.role == OccurrenceRole::Definition && row.source.span() == written[0]
                })
                .expect("exact written lambda parameter");
            let OccurrenceTarget::Resolved { symbol } = definition.target else {
                panic!("lambda parameter target")
            };
            let formal = document
                .entities
                .iter()
                .find(|row| row.id == symbol)
                .unwrap();
            assert_eq!(formal.kind, EntityKind::Parameter);
            let Some(rootlight_ir::ContainerRef::Entity(lambda_id)) = formal.container else {
                panic!("lambda owner")
            };
            let lambda = document
                .entities
                .iter()
                .find(|row| row.id == lambda_id)
                .unwrap();
            assert!(matches!(
                lambda.kind,
                EntityKind::Closure | EntityKind::Function
            ));
            assert_eq!(lambda.canonical_name, "<lambda>");
            let parent = [module.id, function.id][index];
            assert_eq!(
                lambda.container,
                Some(rootlight_ir::ContainerRef::Entity(parent))
            );
            let load = document
                .occurrences
                .iter()
                .find(|row| row.role == OccurrenceRole::Read && row.source.span() == written[1])
                .expect("exact lambda body read");
            assert_eq!(load.target, definition.target);
            assert_eq!(load.enclosing, Some(lambda_id));
            lambda_ids.push(lambda_id);
        }
        assert_eq!(lambda_ids.len(), 2);
        assert_ne!(lambda_ids[0], lambda_ids[1]);
    }
}

#[test]
fn python_comprehension_first_iterable_keeps_outer_evaluation_owner() {
    let source = concat!(
        "def select(value):\n    return value\n",
        "def seed(items):\n    return items\n",
        "def project(items):\n",
        "    return [(lambda choice: choice)(select(it)) for it in seed((lambda pick: pick)(items))]\n",
    );
    let fixture = ProjectFixture::new(["projection.py"], [source], SemanticProjectLanguage::Python);
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let project = document
        .entities
        .iter()
        .find(|row| row.canonical_name == "project")
        .unwrap();
    let comprehension = document
        .entities
        .iter()
        .find(|row| row.canonical_name == "<listcomp>")
        .unwrap();
    assert_eq!(
        comprehension.container,
        Some(rootlight_ir::ContainerRef::Entity(project.id))
    );
    let file = fixture.sources[0].span().file();
    for (text, owner) in [
        ("select(it)", comprehension.id),
        ("seed((lambda", project.id),
    ] {
        let start = source.find(text).unwrap();
        let end = start + text.find('(').unwrap();
        let call = document
            .occurrences
            .iter()
            .find(|row| {
                row.role == OccurrenceRole::CallSite && row.source.span() == span(file, start, end)
            })
            .expect("exact written comprehension call");
        assert_eq!(call.enclosing, Some(owner), "{text}");
    }
    let mut owners = document
        .entities
        .iter()
        .filter(|row| row.canonical_name == "<lambda>")
        .map(|row| {
            (
                row.evidence.source.as_ref().unwrap().span().start_byte(),
                row.container,
            )
        })
        .collect::<Vec<_>>();
    owners.sort_by_key(|row| row.0);
    let expected = ["lambda choice", "lambda pick"]
        .into_iter()
        .zip([comprehension.id, project.id])
        .map(|(text, owner)| {
            (
                span(
                    file,
                    source.find(text).unwrap(),
                    source.find(text).unwrap() + text.len(),
                )
                .start_byte(),
                Some(rootlight_ir::ContainerRef::Entity(owner)),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(owners, expected);
}

#[test]
fn python_written_member_and_subscription_reads_exclude_binding_targets() {
    for (receiver, item) in [("record", "item"), ("packet", "offset")] {
        let source = format!(
            "def inspect({receiver}, {item}: containers.Index):\n    \
             {receiver}.items[{item}].assigned = {receiver}.entries[{item}].loaded\n    \
             del {receiver}.items[{item}].removed\n    \
             {receiver}.items[{item}].updated += 1\n    \
             return {receiver}.items[{item}].returned\n"
        );
        let fixture = ProjectFixture::new(
            ["inspection.py"],
            [source.as_str()],
            SemanticProjectLanguage::Python,
        );
        let output = analyze_with_real_parser(&fixture);
        let file = fixture.sources[0].span().file();
        let document = output.document();
        let expected = ["Index", "items", "entries", "loaded", "updated", "returned"]
            .into_iter()
            .map(str::to_owned)
            .chain(
                ["items", "entries"]
                    .into_iter()
                    .map(|name| format!("{receiver}.{name}[{item}]")),
            );
        for written in expected {
            for (start, _) in source.match_indices(&written) {
                let effect = span(file, start, start + written.len());
                assert_eq!(
                    document
                        .occurrences
                        .iter()
                        .filter(
                            |row| row.role == OccurrenceRole::Read && row.source.span() == effect
                        )
                        .count(),
                    1,
                    "{written} at {start}"
                );
            }
        }
        for written in ["assigned", "removed", "inspect"] {
            let start = source.find(written).unwrap();
            let effect = span(file, start, start + written.len());
            assert!(
                !document
                    .occurrences
                    .iter()
                    .any(|row| row.role == OccurrenceRole::Read && row.source.span() == effect),
                "{written}"
            );
        }
    }
}

#[test]
fn python_written_name_reads_distinguish_uses_and_binders() {
    let source = concat!(
        "type Answer = list[int]\n",
        "def apply(callback, input):\n",
        "    saved = callback(choice=input)\n",
        "    del obsolete\n",
        "    match saved:\n",
        "        case marker.Option(flag=bound):\n",
        "            return f\"found {bound}\"\n",
        "def pure(witness):\n",
        "    return witness + 1\n",
        "def handles():\n",
        "    try: pass\n",
        "    except LookupError, TypeError: pass\n",
        "    except RuntimeError as failure: raise failure\n",
    );
    let fixture = ProjectFixture::new(["binding.py"], [source], SemanticProjectLanguage::Python);
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.sources[0].span().file();
    let reads_at = |context: &str, name: &str| {
        let start = source.find(context).unwrap() + context.find(name).unwrap();
        document
            .occurrences
            .iter()
            .filter(|row| {
                row.role == OccurrenceRole::Read
                    && row.source.span() == span(file, start, start + name.len())
            })
            .collect::<Vec<_>>()
    };
    for (context, name) in [
        ("list[int]", "list"),
        ("list[int]", "int"),
        ("callback(choice", "callback"),
        ("choice=input)", "input"),
        ("match saved:", "saved"),
        ("marker.Option", "marker"),
        ("{bound}", "bound"),
        ("return witness +", "witness"),
        ("except LookupError, TypeError", "LookupError"),
        ("except LookupError, TypeError", "TypeError"),
        ("except RuntimeError as", "RuntimeError"),
        ("raise failure", "failure"),
    ] {
        assert_eq!(reads_at(context, name).len(), 1, "{context}");
    }
    for (context, name) in [
        ("type Answer", "Answer"),
        ("apply(callback", "callback"),
        ("input):", "input"),
        ("saved =", "saved"),
        ("choice=input", "choice"),
        ("del obsolete", "obsolete"),
        ("flag=bound", "flag"),
        ("flag=bound", "bound"),
        ("pure(witness", "witness"),
        ("as failure:", "failure"),
    ] {
        assert!(reads_at(context, name).is_empty(), "{context}");
    }
    assert!(matches!(
        reads_at("return witness +", "witness")[0].target,
        OccurrenceTarget::Resolved { .. }
    ));
}

#[test]
fn bounded_python_syntax_retains_late_local_call_relationship() {
    let mut paths = vec!["Lib/search.py".to_owned()];
    let mut sources = vec![String::from(concat!(
        "from dependency import helper\n\n",
        "def choose(values):\n",
        "    return 0\n\n",
        "def insert(values):\n",
        "    return choose(values)\n",
    ))];
    for index in 0..127 {
        paths.push(format!("Lib/filler_{index:03}.py"));
        sources.push(format!(
            "from dependency import helper\n{}",
            "helper()\n".repeat(10)
        ));
    }
    let fixture = ProjectFixture::new_owned(paths, sources, SemanticProjectLanguage::Python);
    let limits = real_parser_limits_with_project_files(128);
    let output = analyze_with_real_parser_limits(&fixture, &limits);
    let caller = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "insert")
        .expect("caller function is materialized");
    let callee = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "choose")
        .expect("callee function is materialized");

    assert!(
        !output
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code.as_str() == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC })
    );
    assert!(output.document().occurrences.iter().any(|occurrence| {
        occurrence.role == OccurrenceRole::CallSite
            && occurrence.enclosing == Some(caller.id)
            && matches!(
                occurrence.target,
                OccurrenceTarget::Resolved { symbol } if symbol == callee.id
            )
    }));
    assert!(output.document().relations.iter().any(|relation| {
        relation.predicate == RelationPredicate::Calls
            && relation.object == rootlight_ir::RelationEndpoint::Entity(callee.id)
    }));
}

#[test]
fn bounded_python_syntax_reserves_late_file_local_call_relationship() {
    let mut paths = Vec::new();
    let mut sources = Vec::new();
    for index in 0..31 {
        paths.push(format!("Lib/noisy_{index:03}.py"));
        sources.push(format!(
            concat!(
                "from dependency import imported_a, imported_b, imported_c\n\n",
                "def local_{index}():\n",
                "    return 0\n\n",
                "def consume_{index}():\n",
                "    local_{index}()\n",
                "    local_{index}()\n",
                "    imported_a()\n",
                "    imported_b()\n",
                "    imported_c()\n",
            ),
            index = index,
        ));
    }
    paths.push("Lib/zzzzz_999.py".to_owned());
    sources.push(String::from(concat!(
        "def choose(values):\n",
        "    return 0\n\n",
        "def frequent(values):\n",
        "    return 0\n\n",
        "def insert(values):\n",
        "    values.insert(choose(values))\n",
        "    frequent(values)\n",
        "    frequent(values)\n",
    )));
    let fixture = ProjectFixture::new_owned(paths, sources, SemanticProjectLanguage::Python);
    let limits = real_parser_limits_with_project_files(32);
    let output = analyze_with_real_parser_limits(&fixture, &limits);
    let caller = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "insert")
        .expect("late caller function is materialized");
    let callee = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "choose")
        .expect("late callee function is materialized");

    assert!(
        !output
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code.as_str() == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC })
    );
    assert!(output.document().occurrences.iter().any(|occurrence| {
        occurrence.role == OccurrenceRole::CallSite
            && occurrence.enclosing == Some(caller.id)
            && matches!(
                occurrence.target,
                OccurrenceTarget::Resolved { symbol } if symbol == callee.id
            )
    }));
    assert!(output.document().relations.iter().any(|relation| {
        relation.predicate == RelationPredicate::Calls
            && relation.object == rootlight_ir::RelationEndpoint::Entity(callee.id)
    }));
}

#[test]
fn bounded_javascript_syntax_retains_local_and_import_diverse_calls() {
    let mut paths = vec![
        "src/000_consumer.js".to_owned(),
        "src/001_provider.js".to_owned(),
        "src/002_provider.js".to_owned(),
        "src/003_provider.js".to_owned(),
    ];
    let mut sources = vec![
        String::from(concat!(
            "import {earlyBusy} from './002_provider';\n",
            "import {middleBusy} from './003_provider';\n",
            "import {frequent, occasional} from './001_provider';\n",
            "export function localValue() { return 1; }\n",
            "export function firstCaller() {\n",
            "  const local = localValue();\n",
            "  earlyBusy(1); earlyBusy(2); earlyBusy(3); earlyBusy(4);\n",
            "  earlyBusy(5); earlyBusy(6); earlyBusy(7);\n",
            "  middleBusy(1); middleBusy(2); middleBusy(3);\n",
            "  middleBusy(4); middleBusy(5);\n",
            "  occasional(local);\n",
            "  return frequent(local);\n",
            "}\n",
            "export function secondCaller() { return frequent(2); }\n",
            "export function thirdCaller() { return frequent(3); }\n",
        )),
        String::from(concat!(
            "export function frequent(value) { return value; }\n",
            "export function occasional(value) { return value; }\n",
        )),
        String::from("export function earlyBusy(value) { return value; }\n"),
        String::from("export function middleBusy(value) { return value; }\n"),
    ];
    for index in 0..124 {
        paths.push(format!("src/zz_filler_{index:03}.js"));
        sources.push(format!(
            "export function local{index}() {{ return {index}; }}\n\
             export function run{index}() {{ return local{index}(); }}\n"
        ));
    }
    let fixture = ProjectFixture::new_owned(paths, sources, SemanticProjectLanguage::JavaScript);
    let limits = real_parser_limits_with_project_files(128);
    let output = analyze_with_real_parser_limits(&fixture, &limits);
    let local_callee = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "localValue")
        .expect("local callee is materialized");
    let local_caller = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "firstCaller")
        .expect("local caller is materialized");
    let imported_callee = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "frequent")
        .expect("imported callee is materialized");
    let later_imported_caller = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "secondCaller")
        .expect("later imported caller is materialized");

    assert!(
        !output
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code.as_str() == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC })
    );
    assert!(
        output
            .document()
            .skipped_regions
            .iter()
            .all(|region| region.reason != rootlight_ir::SkippedRegionReason::ParseError)
    );
    assert_eq!(
        output.report().work().coverage().status(),
        CoverageStatus::Complete
    );
    assert!(output.document().occurrences.iter().any(|occurrence| {
        occurrence.role == OccurrenceRole::CallSite
            && occurrence.enclosing == Some(local_caller.id)
            && matches!(
                occurrence.target,
                OccurrenceTarget::Resolved { symbol } if symbol == local_callee.id
            )
    }));
    assert!(output.document().relations.iter().any(|relation| {
        relation.predicate == RelationPredicate::Calls
            && relation.object == rootlight_ir::RelationEndpoint::Entity(local_callee.id)
    }));
    assert!(output.document().occurrences.iter().any(|occurrence| {
        occurrence.role == OccurrenceRole::CallSite
            && occurrence.enclosing == Some(later_imported_caller.id)
            && matches!(
                occurrence.target,
                OccurrenceTarget::Resolved { symbol } if symbol == imported_callee.id
            )
    }));
    assert!(output.document().relations.iter().any(|relation| {
        relation.predicate == RelationPredicate::Calls
            && relation.object == rootlight_ir::RelationEndpoint::Entity(imported_callee.id)
    }));
}

#[test]
fn bounded_javascript_syntax_retains_each_called_grouped_import_binding() {
    for import in [
        "import {frequent, occasional} from './zzz_provider';",
        "import /* 'decoy' */ {frequent, occasional}\nfrom './zzz_provider';",
    ] {
        let mut paths = Vec::new();
        let mut sources = Vec::new();
        for index in 0..254 {
            paths.push(format!("src/{index:03}_local.js"));
            sources.push(format!(
                "export function local{index}() {{ return {index}; }}\n\
             export function run{index}() {{ return local{index}(); }}\n"
            ));
        }
        paths.push("src/zzz_consumer.js".to_owned());
        sources.push(format!(
            "{import}\n{}",
            concat!(
                "export function frequentCaller() {\n",
                "  frequent(1); frequent(2); frequent(3); frequent(4);\n",
                "  frequent(5); frequent(6); frequent(7);\n",
                "}\n",
                "export function secondaryFrequentCaller() { return frequent(8); }\n",
                "export function occasionalCaller() { return occasional(9); }\n",
            )
        ));
        paths.push("src/zzz_provider.js".to_owned());
        sources.push(
            concat!(
                "export function frequent(value) { return value; }\n",
                "export function occasional(value) { return value; }\n",
            )
            .to_owned(),
        );
        let fixture =
            ProjectFixture::new_owned(paths, sources, SemanticProjectLanguage::JavaScript);
        let limits = real_parser_limits_with_project_files(256);
        let output = analyze_with_real_parser_limits(&fixture, &limits);
        let caller = output
            .document()
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Function && entity.display_name == "occasionalCaller"
            })
            .expect("less frequent imported caller is materialized");
        let callee = output
            .document()
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Function && entity.display_name == "occasional"
            })
            .expect("less frequent imported callee is materialized");
        let secondary_caller = output
            .document()
            .entities
            .iter()
            .find(|entity| {
                entity.kind == EntityKind::Function
                    && entity.display_name == "secondaryFrequentCaller"
            })
            .expect("second caller of a repeated imported binding is materialized");
        let frequent_callee = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "frequent")
            .expect("repeated imported callee is materialized");

        assert!(!output.document().diagnostics.iter().any(|diagnostic| {
            diagnostic.code.as_str() == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC
        }));
        assert!(output.document().occurrences.iter().any(|occurrence| {
            occurrence.role == OccurrenceRole::CallSite
                && occurrence.enclosing == Some(caller.id)
                && matches!(
                    occurrence.target,
                    OccurrenceTarget::Resolved { symbol } if symbol == callee.id
                )
        }));
        assert!(output.document().relations.iter().any(|relation| {
            relation.predicate == RelationPredicate::Calls
                && relation.object == rootlight_ir::RelationEndpoint::Entity(callee.id)
        }));
        assert!(output.document().occurrences.iter().any(|occurrence| {
            occurrence.role == OccurrenceRole::CallSite
                && occurrence.enclosing == Some(secondary_caller.id)
                && matches!(
                    occurrence.target,
                    OccurrenceTarget::Resolved { symbol } if symbol == frequent_callee.id
                )
        }));
    }
}

#[test]
fn bounded_javascript_syntax_prioritizes_imported_calls_over_local_fanout() {
    let mut paths = Vec::new();
    let mut sources = Vec::new();
    for index in 0..254 {
        paths.push(format!("src/{index:03}_local.js"));
        sources.push(format!(
            "export function local{index}() {{ return {index}; }}\n\
             export function run{index}() {{\n\
               local{index}(); local{index}(); local{index}(); local{index}();\n\
               local{index}(); local{index}(); local{index}(); local{index}();\n\
             }}\n"
        ));
    }
    paths.push("src/zzz_consumer.js".to_owned());
    sources.push(
        "import {remoteValue} from './zzz_provider';\n\
         export function consume() { return remoteValue(2); }\n"
            .to_owned(),
    );
    paths.push("src/zzz_provider.js".to_owned());
    sources.push("export function remoteValue(value) { return value; }\n".to_owned());
    let fixture = ProjectFixture::new_owned(paths, sources, SemanticProjectLanguage::JavaScript);
    let limits = real_parser_limits_with_project_files(256);
    let analyzer = SemanticProjectAnalyzer::new(
        fixture.language,
        Arc::new(real_parser()),
        producer_identity(),
        content_hash(b"real-parser-binary"),
        fixture.build_context,
    )
    .unwrap();
    let error = execute_project_analysis(
        &analyzer,
        &fixture.request(&limits, AnalysisTier::TierB),
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect_err("the default output record quota refuses the complete transaction");
    assert_eq!(
        error,
        AdapterError::Sink(rootlight_adapter_sdk::SinkError::StreamLimit {
            resource: rootlight_adapter_sdk::ResourceKind::Records,
            observed: 16_385,
            limit: 16_384,
        })
    );
    let output = limits.ir_stream();
    let complete_stream = StreamLimits::new(
        output.max_batches(),
        32 * 1024,
        output.max_output_bytes(),
        output.max_diagnostics(),
        output.max_diagnostic_bytes(),
        output.max_string_bytes(),
        output.batch(),
    )
    .unwrap();
    let complete_limits = AnalysisLimits::new(
        limits.max_source_bytes(),
        limits.max_syntax_nodes(),
        limits.max_syntax_depth(),
        limits.max_embedded_ranges(),
        limits.max_reported_memory_bytes(),
        limits.syntax_stream().clone(),
        complete_stream,
        limits.ir().clone(),
    )
    .unwrap()
    .with_project_limits(limits.project().unwrap());
    let output = analyze_with_real_parser_limits(&fixture, &complete_limits);
    assert_eq!(
        output
            .document()
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::CallSite)
            .count(),
        2_033,
        "the explicitly admitted record capacity retains every authored call"
    );
    let caller = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "consume")
        .expect("consumer is materialized");
    let callee = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.display_name == "remoteValue")
        .expect("imported provider is materialized");

    assert!(
        !output
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code.as_str() == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC })
    );
    assert!(output.document().occurrences.iter().any(|occurrence| {
        occurrence.role == OccurrenceRole::CallSite
            && occurrence.enclosing == Some(caller.id)
            && matches!(
                occurrence.target,
                OccurrenceTarget::Resolved { symbol } if symbol == callee.id
            )
    }));
    assert!(output.document().relations.iter().any(|relation| {
        relation.predicate == RelationPredicate::Calls
            && relation.object == rootlight_ir::RelationEndpoint::Entity(callee.id)
    }));
}

#[test]
fn project_semantics_preserve_test_classification() {
    let fixture = ProjectFixture::new(
        ["src/lib.rs", "tests/semantic.rs"],
        [
            "pub fn production() {}\n",
            "use crate::production;\n#[test]\nfn semantic_behavior() {\n    production();\n}\n",
        ],
        SemanticProjectLanguage::Rust,
    );
    let output = analyze_with_real_parser(&fixture);
    let test = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "semantic_behavior")
        .expect("test function is materialized");

    assert!(test.flags.contains(&EntityFlag::Test));
}

#[test]
fn go_project_semantics_preserve_test_calls() {
    let fixture = ProjectFixture::new(
        ["server/handlers.go", "server/handlers_test.go"],
        [
            "package server\nfunc GenerateHandler() {}\n",
            concat!(
                "package server\n",
                "import \"testing\"\n",
                "func TestGenerateHandler(t *testing.T) {\n",
                "    GenerateHandler()\n",
                "}\n",
            ),
        ],
        SemanticProjectLanguage::Go,
    );
    let output = analyze_with_real_parser(&fixture);
    let production = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "GenerateHandler")
        .expect("production function is materialized");
    let test = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "TestGenerateHandler")
        .expect("Go test function is materialized");

    assert!(test.flags.contains(&EntityFlag::Test));
    assert!(
        output.document().occurrences.iter().any(|occurrence| {
            occurrence.role == OccurrenceRole::CallSite
                && occurrence.enclosing == Some(test.id)
                && matches!(
                    occurrence.target,
                    OccurrenceTarget::Resolved { symbol } if symbol == production.id
                )
        }),
        "Go test call resolves through its package scope"
    );
}

#[test]
fn bounded_go_calls_prefer_cross_symbol_edges_over_recursion() {
    let recursive_calls = "    visit()\n".repeat(400);
    let source = format!(
        "package sample\nfunc visit() {{\n{recursive_calls}}}\nfunc infer() {{ visit() }}\n"
    );
    let fixture = ProjectFixture::new(
        ["thinking/visit.go"],
        [source.as_str()],
        SemanticProjectLanguage::Go,
    );
    let output = analyze_with_real_parser(&fixture);
    let visit = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "visit")
        .expect("visited function is materialized");
    let infer = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "infer")
        .expect("non-recursive caller is materialized");

    assert!(!output.document().diagnostics.iter().any(|diagnostic| {
        diagnostic.code == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC
            && diagnostic.coverage_effect == CoverageStatus::Bounded
    }));
    let cross_symbol_call = output
        .document()
        .occurrences
        .iter()
        .find(|occurrence| {
            occurrence.role == OccurrenceRole::CallSite
                && occurrence.enclosing == Some(infer.id)
                && matches!(
                    occurrence.target,
                    OccurrenceTarget::Resolved { symbol } if symbol == visit.id
                )
        })
        .expect("bounded syntax retains a cross-symbol call site");
    assert!(output.document().relations.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Occurrence(cross_symbol_call.id)
            && relation.predicate == RelationPredicate::Calls
            && relation.object == rootlight_ir::RelationEndpoint::Entity(visit.id)
    }));
}

#[test]
fn bounded_go_domain_routes_do_not_hide_production_local_relationships() {
    let routes = (0..120)
        .map(|index| format!("    router.GET(\"/route-{index}\", handle)\n"))
        .collect::<String>();
    let route_source = format!(
        "package sample\nimport \"github.com/gin-gonic/gin\"\nfunc handle() {{}}\nfunc Routes() {{\n    router := gin.Default()\n{routes}}}\n"
    );
    let recursive_calls = "    walk()\n".repeat(8);
    let relationship_source =
        format!("package sample\nfunc walk() {{\n{recursive_calls}}}\nfunc infer() {{ walk() }}\n");
    let mut paths = vec!["sample/a_routes.go".to_owned()];
    let mut sources = vec![route_source];
    for index in 0..30 {
        paths.push(format!("sample/b_worker_{index:02}.go"));
        let repeated = format!("    helper{index}()\n").repeat(24);
        sources.push(format!(
            "package sample\nfunc helper{index}() {{}}\nfunc worker{index}() {{\n{repeated}}}\n"
        ));
    }
    paths.push("sample/z_relationships.go".to_owned());
    sources.push(relationship_source);
    let fixture = ProjectFixture::new_owned(paths, sources, SemanticProjectLanguage::Go);
    let limits = real_parser_limits_with_project_files(128);
    let output = analyze_with_real_parser_limits(&fixture, &limits);
    let walk = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "walk")
        .expect("callee is materialized");
    let infer = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "infer")
        .expect("caller is materialized");

    assert!(output.document().occurrences.iter().any(|occurrence| {
        occurrence.role == OccurrenceRole::CallSite
            && occurrence.enclosing == Some(infer.id)
            && matches!(
                occurrence.target,
                OccurrenceTarget::Resolved { symbol } if symbol == walk.id
            )
    }));
}

#[test]
fn go_project_semantics_do_not_cross_package_directories() {
    let fixture = ProjectFixture::new(
        ["first/worker.go", "second/caller.go"],
        [
            "package shared\nfunc Work() {}\n",
            "package shared\nfunc Call() { Work() }\n",
        ],
        SemanticProjectLanguage::Go,
    );
    let output = analyze_with_real_parser(&fixture);
    let caller = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "Call")
        .expect("caller function is materialized");

    assert!(output.document().occurrences.iter().any(|occurrence| {
        occurrence.role == OccurrenceRole::CallSite
            && occurrence.enclosing == Some(caller.id)
            && matches!(occurrence.target, OccurrenceTarget::Unresolved { .. })
    }));
}

#[test]
fn java_test_calls_require_annotation_and_exact_receiver_type() {
    let fixture = ProjectFixture::new(
        ["src/FibonacciSearch.java", "src/FibonacciSearchTest.java"],
        [
            concat!(
                "class FibonacciSearch {\n",
                "  int search(int[] values, int target) { return target; }\n",
                "}\n",
                "class OtherSearch {\n",
                "  int search(int[] values, int target) { return -1; }\n",
                "}\n",
            ),
            concat!(
                "import org.junit.jupiter.api.Test;\n",
                "class FibonacciSearchTest {\n",
                "  @Test void findsValue() {\n",
                "    FibonacciSearch search = new FibonacciSearch();\n",
                "    search.search(new int[]{1, 2}, 2);\n",
                "  }\n",
                "  void helper() {\n",
                "    FibonacciSearch search = new FibonacciSearch();\n",
                "    search.search(new int[]{1, 2}, 2);\n",
                "  }\n",
                "}\n",
            ),
        ],
        SemanticProjectLanguage::Java,
    );
    let output = analyze_with_real_parser(&fixture);
    let target = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.display_name == "search"
                && entity.qualified_name.contains("FibonacciSearch::search")
        })
        .expect("Java target is materialized");
    let spurious = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.display_name == "search" && entity.qualified_name.contains("OtherSearch::search")
        })
        .expect("same-terminal Java decoy is materialized");
    let test = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "findsValue")
        .expect("annotated Java test is materialized");
    let helper = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "helper")
        .expect("unannotated Java helper is materialized");

    assert!(test.flags.contains(&EntityFlag::Test));
    assert!(!helper.flags.contains(&EntityFlag::Test));
    assert!(output.document().relations.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Entity(test.id)
            && relation.predicate == RelationPredicate::Tests
            && relation.object == rootlight_ir::RelationEndpoint::Entity(target.id)
            && relation.evidence.source.is_some()
    }));
    assert!(!output.document().relations.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Entity(helper.id)
            && relation.predicate == RelationPredicate::Tests
    }));
    assert!(!output.document().relations.iter().any(|relation| {
        relation.predicate == RelationPredicate::Calls
            && relation.object == rootlight_ir::RelationEndpoint::Entity(spurious.id)
    }));
}

#[test]
fn bounded_java_project_prioritizes_annotated_test_relationships() {
    let mut paths = Vec::new();
    let mut sources = Vec::new();
    for index in 0..126 {
        paths.push(format!("src/early/Filler{index:03}.java"));
        sources.push(format!(
            "class Filler{index:03} {{\n\
               int value{index:03}() {{ return {index}; }}\n\
               int exercise{index:03}() {{\n\
                 if (true) {{ if (true) {{ return value{index:03}(); }} }}\n\
                 return 0;\n\
               }}\n\
             }}\n"
        ));
    }
    paths.extend([
        "src/zzzzz/Worker.java".to_owned(),
        "src/zzzzz/WorkerTest.java".to_owned(),
    ]);
    sources.extend([
        concat!(
            "interface WorkerApi {\n",
            "  <T extends Comparable<T>> int execute(T[] values, T target);\n",
            "}\n",
            "@SuppressWarnings({\"rawtypes\", \"unchecked\"})\n",
            "class Worker implements WorkerApi {\n",
            "  @Override\n",
            "  public <T extends Comparable<T>> int execute(T[] values, T target) {\n",
            "    return values.length;\n",
            "  }\n",
            "}\n",
        )
        .to_owned(),
        concat!(
            "import org.junit.jupiter.api.Test;\n",
            "class WorkerTest {\n",
            "  void assertResult(int actual, String message) {}\n",
            "  @Test void exercisesReceiver() {\n",
            "    Worker worker = new Worker();\n",
            "    Worker alternate = new Worker();\n",
            "    Worker fallback = new Worker();\n",
            "    Integer[] values = {1, 2, 3};\n",
            "    assertResult(worker.execute(values, values[0]), \"first\");\n",
            "    assertResult(worker.execute(values, values[1]), \"second\");\n",
            "    assertResult(worker.execute(values, values[2]), \"third\");\n",
            "  }\n",
            "}\n",
        )
        .to_owned(),
    ]);
    let fixture = ProjectFixture::new_owned(paths, sources, SemanticProjectLanguage::Java);
    let limits = real_parser_limits_with_project_files(128);
    let output = analyze_with_real_parser_limits(&fixture, &limits);
    let target = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.display_name == "execute" && entity.qualified_name.contains("Worker::execute")
        })
        .expect("Java target is materialized");
    let test = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "exercisesReceiver")
        .expect("annotated Java test is materialized");

    assert!(
        !output
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC)
    );
    assert!(test.flags.contains(&EntityFlag::Test));
    assert!(output.document().relations.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Entity(test.id)
            && relation.predicate == RelationPredicate::Tests
            && relation.object == rootlight_ir::RelationEndpoint::Entity(target.id)
            && relation.evidence.source.is_some()
    }));
}

#[test]
fn cpp_gtest_calls_require_positive_macro_and_exact_local_type() {
    let fixture = ProjectFixture::new(
        ["src/raw_props.cpp", "src/raw_props_test.cpp"],
        [
            concat!(
                "class RawProps {\n",
                "public:\n",
                "  bool has(int key) { return key > 0; }\n",
                "};\n",
                "class OtherProps {\n",
                "public:\n",
                "  bool has(int key) { return false; }\n",
                "};\n",
            ),
            concat!(
                "TEST(RawProps, Has) {\n",
                "  RawProps props;\n",
                "  props.has(1);\n",
                "}\n",
                "TEST_F(RawPropsFixture, Has) {\n",
                "  RawProps props;\n",
                "  props.has(2);\n",
                "}\n",
            ),
        ],
        SemanticProjectLanguage::Cpp,
    );
    let output = analyze_with_real_parser(&fixture);
    let target = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.display_name == "has" && entity.qualified_name.contains("RawProps::has")
        })
        .expect("C++ target is materialized");
    let spurious = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.display_name == "has" && entity.qualified_name.contains("OtherProps::has")
        })
        .expect("same-terminal C++ decoy is materialized");
    let test = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.flags.contains(&EntityFlag::Test))
        .expect("reviewed TEST macro is classified");
    assert_eq!(
        output
            .document()
            .entities
            .iter()
            .filter(|entity| entity.flags.contains(&EntityFlag::Test))
            .count(),
        2,
        "both TEST and TEST_F are positively classified"
    );

    assert!(output.document().relations.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Entity(test.id)
            && relation.predicate == RelationPredicate::Tests
            && relation.object == rootlight_ir::RelationEndpoint::Entity(target.id)
    }));
    assert!(!output.document().relations.iter().any(|relation| {
        relation.predicate == RelationPredicate::Calls
            && relation.object == rootlight_ir::RelationEndpoint::Entity(spurious.id)
    }));
}

#[test]
fn cpp_gtest_resolves_auto_constructed_templated_receiver() {
    let fixture = ProjectFixture::new(
        ["src/parser.h", "src/parser_test.cpp"],
        [
            concat!(
                "namespace sample::detail {\n",
                "class Value {};\n",
                "class Parser final {\n",
                "public:\n",
                "  Parser() = default;\n",
                "  [[deprecated]] explicit Parser(bool) : Parser() {}\n",
                "  template <typename Item>\n",
                "  void prepare() noexcept { postPrepare(); }\n",
                "private:\n",
                "  friend class Helper;\n",
                "  template <class Derived>\n",
                "  friend class Descriptor;\n",
                "  void preparse(const Value &value) const noexcept;\n",
                "  void postPrepare() noexcept;\n",
                "  const Value *lookup(const Value &value) const noexcept;\n",
                "  const Value &peek() const noexcept;\n",
                "  void (*callback)();\n",
                "  bool ready_{false};\n",
                "};\n",
                "}\n",
            ),
            concat!(
                "namespace sample::detail {\n",
                "TEST(ParserTest, PreparesValue) {\n",
                "  auto parser = Parser();\n",
                "  parser.prepare<Value>();\n",
                "}\n",
                "}\n",
            ),
        ],
        SemanticProjectLanguage::Cpp,
    );
    let output = analyze_with_real_parser(&fixture);
    let target = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.display_name == "prepare" && entity.qualified_name.contains("Parser::prepare")
        })
        .expect("templated C++ method is materialized under its declaring type");
    let declared_method = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.display_name == "postPrepare"
                && entity.qualified_name.contains("Parser::postPrepare")
        })
        .expect("declared C++ method is materialized under its declaring type");
    let pointer_return_method = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.display_name == "lookup" && entity.qualified_name.contains("Parser::lookup")
        })
        .expect("pointer-return C++ method is materialized under its declaring type");
    let reference_return_method = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.display_name == "peek" && entity.qualified_name.contains("Parser::peek")
        })
        .expect("reference-return C++ method is materialized under its declaring type");
    let test = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.flags.contains(&EntityFlag::Test))
        .expect("reviewed TEST macro is classified");

    assert_eq!(target.kind, EntityKind::Method);
    assert_eq!(declared_method.kind, EntityKind::Method);
    assert_eq!(pointer_return_method.kind, EntityKind::Method);
    assert_eq!(reference_return_method.kind, EntityKind::Method);
    assert!(
        !output.document().entities.iter().any(|entity| {
            entity.kind == EntityKind::Method && entity.display_name == "callback"
        })
    );
    assert!(output.document().relations.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Entity(test.id)
            && relation.predicate == RelationPredicate::Tests
            && relation.object == rootlight_ir::RelationEndpoint::Entity(target.id)
    }));
}

#[test]
fn bounded_cpp_syntax_retains_late_test_call_relationship() {
    let mut consumer = String::from(
        "namespace sample {\n\
         TEST(ParserTest, PreparesValue) {\n\
           int accumulator = 0;\n",
    );
    for _ in 0..1_200 {
        consumer.push_str("  accumulator += unresolved_value;\n");
    }
    consumer.push_str(
        "  auto parser = Parser();\n\
           parser.prepare<Value>();\n\
         }\n\
         }\n",
    );
    let fixture = ProjectFixture::new(
        ["src/parser.h", "src/parser_test.cpp"],
        [
            concat!(
                "namespace sample {\n",
                "class Value {};\n",
                "class Parser {\n",
                "public:\n",
                "  template <typename Item>\n",
                "  void prepare() noexcept {}\n",
                "};\n",
                "}\n",
            ),
            consumer.as_str(),
        ],
        SemanticProjectLanguage::Cpp,
    );
    let output = analyze_with_real_parser(&fixture);
    let target = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.display_name == "prepare" && entity.qualified_name.contains("Parser::prepare")
        })
        .expect("late-call target is materialized");
    let test = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.flags.contains(&EntityFlag::Test))
        .expect("reviewed TEST macro is classified");

    assert!(
        !output
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code.as_str() == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC })
    );
    assert!(output.document().relations.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Entity(test.id)
            && relation.predicate == RelationPredicate::Tests
            && relation.object == rootlight_ir::RelationEndpoint::Entity(target.id)
    }));
}

#[test]
fn go_gin_literal_route_requires_reviewed_import_receiver_path_and_handler() {
    let fixture = ProjectFixture::new(
        ["routes/other.go", "routes/routes.go"],
        [
            "package routes\n",
            concat!(
                "package routes\n",
                "import \"github.com/gin-gonic/gin\"\n",
                "func Generate() {}\n",
                "func Register() {\n",
                "  router := gin.Default()\n",
                "  router.POST(\"/api/generate\", middleware.Wrap(Generate))\n",
                "}\n",
            ),
        ],
        SemanticProjectLanguage::Go,
    );
    let output = analyze_with_real_parser(&fixture);
    let handler = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "Generate")
        .expect("Gin handler is materialized");
    let route = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Route && entity.display_name == "POST /api/generate"
        })
        .expect("literal Gin route is synthesized");

    assert!(output.document().relations.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Entity(handler.id)
            && relation.predicate == RelationPredicate::ServesRoute
            && relation.object == rootlight_ir::RelationEndpoint::Entity(route.id)
            && relation.evidence.source.is_some()
    }));

    let dynamic = ProjectFixture::new(
        ["routes/other.go", "routes/routes.go"],
        [
            "package routes\n",
            concat!(
                "package routes\n",
                "import \"github.com/gin-gonic/gin\"\n",
                "func Generate() {}\n",
                "func Register(path string) {\n",
                "  router := gin.Default()\n",
                "  router.POST(path, Generate)\n",
                "  handler := Generate\n",
                "  router.POST(\"/api/generate\", handler)\n",
                "}\n",
            ),
        ],
        SemanticProjectLanguage::Go,
    );
    let dynamic_output = analyze_with_real_parser(&dynamic);
    assert!(
        !dynamic_output
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Route)
    );
    assert!(
        dynamic_output
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "go-gin-route-incomplete")
    );
}

#[test]
fn bounded_go_syntax_retains_reviewed_literal_route_relationship() {
    let mut tests = String::from("package routes\nfunc TestNoise() {\n");
    for index in 0..400 {
        tests.push_str(&format!("  testNoise{index}()\n"));
    }
    tests.push_str("}\n");
    let mut routes = String::from(concat!(
        "package routes\n",
        "import (\n",
        "  \"net/http\"\n",
        "  \"github.com/gin-gonic/gin\"\n",
        ")\n",
        "func PublishReport() {}\n",
        "func Wrap(path string, handler func()) func() { return handler }\n",
        "func Register() {\n",
    ));
    for index in 0..400 {
        routes.push_str(&format!("  unresolved{index}()\n"));
    }
    routes.push_str(concat!(
        "  router := gin.Default()\n",
        "  router.POST(\"/reports/publish\", Wrap(\"/reports/publish\", PublishReport))\n",
        "  _ = http.StatusOK\n",
        "}\n",
    ));
    let fixture = ProjectFixture::new_owned(
        vec![
            "web/endpoints.go".to_owned(),
            "web/endpoints_test.go".to_owned(),
        ],
        vec![routes, tests],
        SemanticProjectLanguage::Go,
    );
    let limits = real_parser_limits_with_project_files(2);
    let output = analyze_with_real_parser_limits(&fixture, &limits);
    let handler = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.display_name == "PublishReport")
        .expect("bounded Gin handler is materialized");
    let route = output
        .document()
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Route && entity.display_name == "POST /reports/publish"
        })
        .expect("bounded literal Gin route is synthesized");

    assert!(
        !output
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code.as_str() == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC })
    );
    assert!(output.document().relations.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Entity(handler.id)
            && relation.predicate == RelationPredicate::ServesRoute
            && relation.object == rootlight_ir::RelationEndpoint::Entity(route.id)
    }));
}

#[test]
fn c_function_prototypes_preserve_structural_and_project_identity() {
    let fixture = ProjectFixture::new(
        ["include/reader.h"],
        [
            "#define PUBLIC_API\nPUBLIC_API const char* describe_status(int status);\nint read_value(void);\nint (*callback_slot)(int);\nint data_value;\n",
        ],
        SemanticProjectLanguage::C,
    );
    assert_real_parser_symbol_identity(
        &fixture,
        "c",
        &[
            (EntityKind::Function, "describe_status"),
            (EntityKind::Function, "read_value"),
        ],
    );
    let output = analyze_with_real_parser(&fixture);
    assert!(!output.document().entities.iter().any(|entity| {
        entity.kind == EntityKind::Function
            && matches!(entity.display_name.as_str(), "callback_slot" | "data_value")
    }));
}

#[test]
fn bounded_c_repeated_local_calls_preserve_distinct_external_relationships() {
    let mut files = vec![
        (
            "reader.h".to_owned(),
            "int read_value(int key);\n".to_owned(),
        ),
        (
            "worker.c".to_owned(),
            format!(
                "#include \"reader.h\"\nstatic int local_value(void) {{ return 1; }}\nint invoke(void) {{\n{}    return read_value(7);\n}}\n",
                "    local_value();\n".repeat(24)
            ),
        ),
    ];
    for index in 0..16 {
        files.push((
            format!("load_{index:02}.c"),
            format!(
                "static int helper_{index}(void) {{ return 1; }}\nint work_{index}(void) {{\n{}    return 0;\n}}\n",
                format!("    helper_{index}();\n").repeat(24)
            ),
        ));
    }
    files.sort_by_cached_key(|(path, _)| {
        RelativePath::parse(Path::new(path))
            .expect("fixture path is valid")
            .identity_bytes()
            .to_vec()
    });
    let (paths, sources) = files.into_iter().unzip();
    let fixture = ProjectFixture::new_owned(paths, sources, SemanticProjectLanguage::C);
    let output =
        analyze_with_real_parser_limits(&fixture, &real_parser_limits_with_project_files(32));
    let document = output.document();
    assert!(
        !document
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code.as_str() == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC })
    );
    let caller = document
        .entities
        .iter()
        .find(|entity| entity.display_name == "invoke")
        .expect("caller identity is retained");
    let callee = document
        .entities
        .iter()
        .find(|entity| entity.display_name == "read_value")
        .expect("external declaration identity is retained");
    let call = document.occurrences.iter().find(|occurrence| {
        occurrence.role == OccurrenceRole::CallSite
            && occurrence.enclosing == Some(caller.id)
            && matches!(occurrence.target, OccurrenceTarget::Resolved { symbol } if symbol == callee.id)
    }).expect("repeated local sites must not hide the distinct external relationship");
    assert!(document.relations.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Occurrence(call.id)
            && relation.predicate == RelationPredicate::Calls
            && relation.object == rootlight_ir::RelationEndpoint::Entity(callee.id)
    }));
}

#[test]
fn bounded_rust_call_selection_preserves_owners_and_unknown_targets() {
    let source = format!(
        "fn local() {{}}\nfn read_data(key: i32) -> i32 {{ key }}\nfn run() {{\n{}    read_data(7);\n}}\nfn again() {{ read_data(8); }}\nfn dispatch() {{ unknown(9); }}\n",
        "    local();\n".repeat(200)
    );
    let fixture = ProjectFixture::new(["src/lib.rs"], [&source], SemanticProjectLanguage::Rust);
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    assert!(
        !document
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code.as_str() == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC })
    );
    let callee = document
        .entities
        .iter()
        .find(|entity| entity.display_name == "read_data")
        .expect("callee identity is retained");
    for name in ["run", "again"] {
        let caller = document
            .entities
            .iter()
            .find(|entity| entity.display_name == name)
            .expect("caller identity is retained");
        let retained = document
            .occurrences
            .iter()
            .find(|occurrence| {
                occurrence.role == OccurrenceRole::CallSite
                    && occurrence.enclosing == Some(caller.id)
                    && fixture.snapshots[0].content().get(
                        usize::try_from(occurrence.source.span().start_byte()).unwrap()
                            ..usize::try_from(occurrence.source.span().end_byte()).unwrap(),
                    ) == Some(b"read_data")
            })
            .unwrap_or_else(|| panic!("distinct callable owner {name} must retain its call"));
        rust_bindings::assert_direct_call_proof(document, retained, callee.id);
    }
    let dispatch = document
        .entities
        .iter()
        .find(|entity| entity.display_name == "dispatch")
        .expect("unknown-call owner is retained");
    let unknown = document
        .occurrences
        .iter()
        .find(|occurrence| {
            occurrence.role == OccurrenceRole::CallSite && occurrence.enclosing == Some(dispatch.id)
        })
        .expect("unknown call syntax is retained");
    rust_bindings::assert_unproven_call(document, unknown);
}

#[test]
fn reviewed_csharp_php_and_c_calls_resolve_only_through_static_rules() {
    for (language, paths, sources, caller_name) in [
        (
            SemanticProjectLanguage::CSharp,
            ["src/Other.cs", "src/Worker.cs"],
            [
                "class Other {}\n",
                "class Worker { int Target(int value) { return value; } int Run() { return Target(1); } }\n",
            ],
            "Run",
        ),
        (
            SemanticProjectLanguage::Php,
            ["src/Other.php", "src/Worker.php"],
            [
                "<?php class Other {}\n",
                "<?php class Worker { function target($value) { return $value; } function run() { return $this->target(1); } }\n",
            ],
            "run",
        ),
        (
            SemanticProjectLanguage::C,
            ["src/other.c", "src/worker.c"],
            [
                "static int target(int value) { return value + 1; }\n",
                "int target(int value) { return value; }\nint run(void) { return target(1); }\n",
            ],
            "run",
        ),
    ] {
        let fixture = ProjectFixture::new(paths, sources, language);
        let output = analyze_with_real_parser(&fixture);
        let caller = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.display_name == caller_name)
            .expect("reviewed caller is materialized");
        assert!(
            output.document().occurrences.iter().any(|occurrence| {
                occurrence.role == OccurrenceRole::CallSite
                    && occurrence.enclosing == Some(caller.id)
                    && matches!(occurrence.target, OccurrenceTarget::Resolved { .. })
            }),
            "{} call did not resolve through its reviewed rule",
            language.as_str()
        );
    }
}

fn assert_real_parser_symbol_identity(
    fixture: &ProjectFixture,
    language: &str,
    expected: &[(EntityKind, &str)],
) {
    let limits = real_parser_limits();
    let provider = Arc::new(real_parser());
    let parser: Arc<dyn ParseProvider> = provider.clone();
    let producer = producer_identity();
    let binary_digest = content_hash(b"real-parser-binary");
    let project_analyzer = SemanticProjectAnalyzer::new(
        fixture.language,
        parser,
        producer.clone(),
        binary_digest,
        fixture.build_context,
    )
    .expect("project analyzer constructs");
    let project_output = execute_project_analysis(
        &project_analyzer,
        &fixture.request(&limits, AnalysisTier::TierB),
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("project analysis commits");
    let structural_analyzer = TreeSitterAnalyzer::new(
        provider,
        producer,
        LanguageId::new(language).expect("language is valid"),
        language,
        binary_digest,
    )
    .expect("structural analyzer constructs");
    let mut structural_entities = Vec::new();
    let mut structural_claims = Vec::new();
    for (snapshot, source) in fixture.snapshots.iter().zip(&fixture.sources) {
        let request = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(snapshot, source).expect("snapshot binds"),
            LanguageId::new(language).expect("language is valid"),
            EncodingId::utf8(),
            Vec::new(),
            AnalysisTier::TierD,
            fixture.build_context,
            &limits,
        )
        .expect("analysis request is valid")
        .with_generated_status(false);
        let output = execute_analysis(
            &structural_analyzer,
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .expect("structural analysis commits");
        structural_entities.extend(output.document().entities.iter().cloned());
        structural_claims.extend(
            output
                .document()
                .extensions
                .iter()
                .filter_map(|envelope| decode_symbol_identity_claim_envelope(envelope).ok()),
        );
    }

    for (kind, name) in expected {
        let project_id = project_output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == *kind && entity.display_name == *name)
            .unwrap_or_else(|| panic!("project analysis emits {kind:?} {name}"))
            .id;
        let structural_id = structural_entities
            .iter()
            .find(|entity| entity.kind == *kind && entity.display_name == *name)
            .unwrap_or_else(|| panic!("structural analysis emits {kind:?} {name}"))
            .id;
        let project_claim = project_output
            .document()
            .extensions
            .iter()
            .filter_map(|envelope| decode_symbol_identity_claim_envelope(envelope).ok())
            .find(|claim| claim.symbol == project_id);
        let structural_claim = structural_claims
            .iter()
            .find(|claim| claim.symbol == structural_id);
        assert_eq!(
            project_id, structural_id,
            "{kind:?} {name}; project={project_claim:?}; structural={structural_claim:?}"
        );
    }
}

fn analyze_with_real_parser(
    fixture: &ProjectFixture,
) -> rootlight_adapter_sdk::ProjectAnalysisOutput {
    analyze_with_real_parser_limits(fixture, &real_parser_limits())
}

fn analyze_with_real_parser_limits(
    fixture: &ProjectFixture,
    limits: &AnalysisLimits,
) -> rootlight_adapter_sdk::ProjectAnalysisOutput {
    analyze_with_real_parser_manifest(fixture, limits, b"{\"target\":\"fixture\"}")
}

fn analyze_with_real_parser_manifest(
    fixture: &ProjectFixture,
    limits: &AnalysisLimits,
    manifest: &[u8],
) -> rootlight_adapter_sdk::ProjectAnalysisOutput {
    let parser: Arc<dyn ParseProvider> = Arc::new(real_parser());
    let analyzer = SemanticProjectAnalyzer::new(
        fixture.language,
        parser,
        producer_identity(),
        content_hash(b"real-parser-binary"),
        fixture.build_context,
    )
    .expect("project analyzer constructs");
    execute_project_analysis(
        &analyzer,
        &fixture.request_with_manifest(limits, AnalysisTier::TierB, manifest),
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("project analysis commits")
}

#[test]
fn complete_generated_origin_map_is_materialized_with_complete_coverage() {
    let fixture = ProjectFixture::new(
        ["src/generator.rs", "src/api.generated.rs"],
        [
            "pub fn generate() {}\n",
            "// Code generated by fixture-gen. DO NOT EDIT.\n// source: src/generator.rs\npub fn api() {}\n",
        ],
        SemanticProjectLanguage::Rust,
    );
    let limits = limits();
    let request =
        fixture.request_with_generated_mapping(&limits, Some(fixture.snapshots[1].content().len()));
    let analyzer = analyzer(SemanticProjectLanguage::Rust, fixture.build_context);

    let output = execute_project_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("generated origin analysis commits");

    assert_eq!(
        output.report().work().coverage().status(),
        CoverageStatus::Complete
    );
    assert_eq!(output.document().source_mappings.len(), 1);
    assert_eq!(
        output.document().source_mappings[0].kind,
        SourceMappingKind::GeneratedToOrigin
    );
    let mapping = &output.document().source_mappings[0];
    let provenance = output
        .document()
        .provenance
        .iter()
        .find(|record| record.id == mapping.provenance)
        .expect("mapping provenance is present");
    let expected_rule = request.inputs()[1].origins()[0].provenance_rule();
    assert_eq!(provenance.producer_kind, ProducerKind::Derivation);
    assert_eq!(
        provenance.binary_digest,
        content_hash(b"fixture-parser-binary")
    );
    assert_eq!(provenance.rule.as_deref(), Some(expected_rule.as_str()));
    assert_eq!(
        provenance.evidence_sources,
        [mapping.from.clone(), mapping.to.clone()]
    );
    assert_eq!(mapping.evidence.source.as_ref(), Some(&mapping.from));
    assert_eq!(
        mapping.evidence.derivation,
        [FactRef::File(mapping.to.span().file())]
    );
    let coverage = output
        .document()
        .coverage_records
        .iter()
        .find(|record| {
            record.scope == rootlight_ir::CoverageScope::File(fixture.snapshots[1].file())
                && record.domain == FactDomain::SourceMappings
        })
        .expect("generated mapping coverage is present");
    assert_eq!(coverage.status, CoverageStatus::Complete);
    assert_eq!(
        (coverage.discovered, coverage.indexed, coverage.skipped),
        (1, 1, 0)
    );
}

#[test]
fn uncovered_generated_bytes_keep_source_mapping_coverage_unknown() {
    let fixture = ProjectFixture::new(
        ["src/generator.rs", "src/api.generated.rs"],
        [
            "pub fn generate() {}\n",
            "// Code generated by fixture-gen. DO NOT EDIT.\n// source: src/generator.rs\npub fn api() {}\n",
        ],
        SemanticProjectLanguage::Rust,
    );
    let limits = limits();
    let generated_length = fixture.snapshots[1].content().len();
    let analyzer = analyzer(SemanticProjectLanguage::Rust, fixture.build_context);

    for mapped_end in [None, Some(generated_length - 1)] {
        let request = fixture.request_with_generated_mapping(&limits, mapped_end);
        let output = execute_project_analysis(
            &analyzer,
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .expect("incomplete generated origin analysis remains usable");
        let coverage = output
            .document()
            .coverage_records
            .iter()
            .find(|record| {
                record.scope == rootlight_ir::CoverageScope::File(fixture.snapshots[1].file())
                    && record.domain == FactDomain::SourceMappings
            })
            .expect("generated mapping coverage is present");

        assert_eq!(
            output.report().work().coverage().status(),
            CoverageStatus::Unknown
        );
        assert_eq!(coverage.status, CoverageStatus::Unknown);
        assert_eq!(coverage.skipped, 1);
    }
}

#[test]
fn ambiguity_is_preserved_and_output_is_canonical() {
    let fixture = ProjectFixture::new(
        ["src/dep.ts", "src/main.ts"],
        [
            "export function ping() {}\nexport function ping(value: number) {}\n",
            "import { ping } from \"./dep\";\nexport function run() { ping(); }\n",
        ],
        SemanticProjectLanguage::TypeScript,
    );
    let limits = limits();
    let request = fixture.request(&limits, AnalysisTier::TierB);
    let analyzer = analyzer(SemanticProjectLanguage::TypeScript, fixture.build_context);

    let first = execute_project_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("ambiguous project commits");
    let second = execute_project_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("repeat project commits");

    let candidates = first
        .document()
        .occurrences
        .iter()
        .find_map(|occurrence| match &occurrence.target {
            OccurrenceTarget::Candidates {
                symbols,
                total_count,
                completeness,
            } if occurrence.role == OccurrenceRole::CallSite => {
                Some((symbols, total_count, completeness))
            }
            _ => None,
        })
        .expect("ambiguous call retains candidates");
    assert_eq!(candidates.0.len(), 2);
    assert_eq!(*candidates.1, 2);
    assert_eq!(*candidates.2, CoverageStatus::Complete);
    assert_eq!(first.document(), second.document());
}

#[test]
fn malformed_source_commits_partial_diagnostics() {
    let fixture = ProjectFixture::new(
        ["dep.py", "main.py"],
        [
            "def ping():\n    pass\n",
            "from dep import ping\ndef run(:\n    ping()\n# BROKEN\n",
        ],
        SemanticProjectLanguage::Python,
    );
    let limits = limits();
    let request = fixture.request(&limits, AnalysisTier::TierB);
    let analyzer = analyzer(SemanticProjectLanguage::Python, fixture.build_context);

    let output = execute_project_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("recoverable malformed input commits partial facts");

    assert_eq!(
        output.report().work().coverage().status(),
        CoverageStatus::Bounded
    );
    assert!(!output.document().diagnostics.is_empty());
    assert!(
        output
            .document()
            .skipped_regions
            .iter()
            .any(|region| { region.reason == rootlight_ir::SkippedRegionReason::ParseError })
    );
    assert!(
        output
            .document()
            .occurrences
            .iter()
            .any(|occurrence| occurrence.role == OccurrenceRole::CallSite)
    );
}

#[test]
fn large_project_fact_sets_retain_all_calls_when_negotiated_limits_fit() {
    let repeated_calls = format!(
        "{}def ping():\n    pass\ndef ping():\n    pass\n",
        "ping()\n".repeat(6_000)
    );
    let fixture = ProjectFixture::new(
        ["dep.py", "main.py"],
        [repeated_calls.as_str(), "ping()\n"],
        SemanticProjectLanguage::Python,
    );
    let limits = limits();
    let request = fixture.request(&limits, AnalysisTier::TierB);
    let analyzer = analyzer(SemanticProjectLanguage::Python, fixture.build_context);

    let output = execute_project_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("oversized project facts commit bounded output");

    assert_eq!(
        output.report().work().coverage().tier(),
        AnalysisTier::TierB
    );
    assert_eq!(
        output.report().work().coverage().status(),
        CoverageStatus::Bounded
    );
    assert!(!output.document().diagnostics.iter().any(|diagnostic| {
        diagnostic.code == "project-syntax-fact-limit"
            && diagnostic.coverage_effect == CoverageStatus::Bounded
    }));
    assert_eq!(
        output
            .document()
            .entities
            .iter()
            .filter(|entity| entity.display_name == "ping")
            .count(),
        1,
        "late declarations remain available to exact symbol lookup"
    );
    assert_eq!(
        output
            .document()
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::CallSite)
            .count(),
        6_001
    );
}

#[test]
fn singleton_retains_large_declaration_identity_set_and_bounds_candidate_fanout() {
    let mut source = String::new();
    for index in 0..300 {
        source.push_str(&format!(
            "function ping(argument_{index}: number): number {{ return {index}; }}\n"
        ));
    }
    source.push_str("ping()\n");
    source.push_str(&"run()\n".repeat(300));
    let fixture = ProjectFixture::new(
        ["src/large.ts"],
        [source.as_str()],
        SemanticProjectLanguage::TypeScript,
    );
    let mut ir_limits = IrLimits::default();
    ir_limits.max_nested_items_per_record = 8;
    let limits = limits_with_ir_limits(ir_limits);
    let request = fixture.request(&limits, AnalysisTier::TierB);
    let analyzer = analyzer(SemanticProjectLanguage::TypeScript, fixture.build_context);

    let output = execute_project_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("large singleton declaration identity set commits bounded output");

    assert_eq!(
        output.report().work().coverage().status(),
        CoverageStatus::Bounded
    );
    assert!(!output.document().diagnostics.iter().any(|diagnostic| {
        diagnostic.code == "project-syntax-fact-limit"
            && diagnostic.coverage_effect == CoverageStatus::Bounded
    }));
    let ping_symbols = output
        .document()
        .entities
        .iter()
        .filter(|entity| entity.display_name == "ping")
        .map(|entity| entity.id)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        ping_symbols.len(),
        300,
        "the optional syntax budget cannot discard declaration identities"
    );
    let signatures = output
        .document()
        .extensions
        .iter()
        .filter_map(|envelope| decode_symbol_identity_claim_envelope(envelope).ok())
        .filter(|claim| ping_symbols.contains(&claim.symbol))
        .map(|claim| claim.signature_discriminator)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        signatures.len(),
        300,
        "each retained declaration keeps its unique signature discriminator"
    );
    let call_sites = output
        .document()
        .occurrences
        .iter()
        .filter(|occurrence| occurrence.role == OccurrenceRole::CallSite)
        .collect::<Vec<_>>();
    assert_eq!(call_sites.len(), 301, "all calls fit the negotiated budget");
    let candidate_occurrence = call_sites
        .iter()
        .copied()
        .find(|occurrence| {
            matches!(
                &occurrence.target,
                OccurrenceTarget::Candidates {
                    total_count: 300,
                    completeness: CoverageStatus::Bounded,
                    ..
                }
            )
        })
        .expect("the retained ping call reports bounded candidates");
    let OccurrenceTarget::Candidates {
        symbols,
        total_count,
        completeness,
    } = &candidate_occurrence.target
    else {
        unreachable!("candidate occurrence was selected above");
    };
    assert_eq!(symbols.len(), 8);
    assert_eq!(*total_count, 300);
    assert_eq!(*completeness, CoverageStatus::Bounded);
    assert!(symbols.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(
        output
            .document()
            .relations
            .iter()
            .filter(|relation| {
                relation.subject
                    == rootlight_ir::RelationEndpoint::Occurrence(candidate_occurrence.id)
                    && relation.predicate == RelationPredicate::DispatchCandidate
            })
            .count(),
        symbols.len(),
        "only the bounded canonical candidate sample produces relations"
    );
}

#[test]
fn bounded_project_analysis_preserves_structural_declaration_kinds() {
    let repeated_calls = "target();\n".repeat(400);
    let java = format!(
        "package example.deep;\nclass Worker {{\n  int field = 1;\n  Worker() {{}}\n  int target() {{ return field; }}\n  int run() {{ int local = 0;\n{repeated_calls}  return local;\n  }}\n}}\n"
    );
    let typescript = format!(
        "class Worker {{\n  field = 1;\n  target() {{ return this.field; }}\n  run() {{ let local = 0;\n{repeated_calls}    return local;\n  }}\n}}\nconst helper = () => 1;\n"
    );
    let mut javascript = format!(
        "class Worker {{\n  field = 1;\n  target() {{ return this.field; }}\n  run() {{ let local = 0;\n{repeated_calls}    return local;\n  }}\n}}\nconst helper = () => 1;\nfunction scopedData() {{\n  const [data, setData] = getData();\n  useEffect(() => {{\n    if (data) {{ const data = load(); setData(data); }}\n  }});\n}}\nfunction firstHooks() {{ api({{ onError() {{}}, onReady() {{}} }}); }}\nfunction secondHooks() {{ api({{ onError() {{}}, onReady() {{}} }}); }}\n"
    );
    javascript.push_str(
        r#"
function renderStream() {
  const {pipe} = renderToPipeableStream(Root, {
    onShellReady() {
      const injector = new Transform({
        transform(chunk, encoding, callback) {
          callback(chunk, encoding);
        },
      });
      pipe(injector);
    },
    onError(error) {
      report(error);
    },
  });
}
function iterableValues() {
  const iterable = {
    async *[Symbol.asyncIterator]() {
      for (let i = 0; i < 30; i++) {
        yield i;
      }
    },
  };
  return iterable;
}
"#,
    );

    let fixtures = [
        ProjectFixture::new(
            ["src/Helper.java", "src/Worker.java"],
            [
                "package example.deep;\nclass Helper { int value = 1; }\n",
                java.as_str(),
            ],
            SemanticProjectLanguage::Java,
        ),
        ProjectFixture::new(
            ["src/helper.ts", "src/worker.ts"],
            ["export const support = 1;\n", typescript.as_str()],
            SemanticProjectLanguage::TypeScript,
        ),
        ProjectFixture::new(
            ["src/helper.js", "src/worker.js"],
            ["export const support = 1;\n", javascript.as_str()],
            SemanticProjectLanguage::JavaScript,
        ),
    ];
    for fixture in &fixtures {
        let declarations = assert_bounded_project_preserves_structural_declarations(fixture);
        if fixture.language == SemanticProjectLanguage::JavaScript {
            for expected in [
                (EntityKind::Method, "onShellReady"),
                (EntityKind::Method, "onError"),
                (EntityKind::Variable, "i"),
            ] {
                assert!(
                    declarations.contains(&(expected.0, expected.1.to_owned())),
                    "the JavaScript regression must exercise {expected:?}"
                );
            }
        }
    }
}

fn assert_bounded_project_preserves_structural_declarations(
    fixture: &ProjectFixture,
) -> BTreeSet<(EntityKind, String)> {
    let project_output = analyze_with_real_parser(fixture);
    assert!(
        !project_output
            .document()
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "project-syntax-fact-limit"),
        "{} fixture fits negotiated syntax admission",
        fixture.language.as_str()
    );

    let limits = real_parser_limits();
    let provider = Arc::new(real_parser());
    let analyzer = TreeSitterAnalyzer::new(
        provider,
        producer_identity(),
        LanguageId::new(fixture.language.as_str()).expect("language is valid"),
        fixture.language.as_str(),
        content_hash(b"real-parser-binary"),
    )
    .expect("structural analyzer constructs");
    let mut structural_entities = Vec::new();
    for (snapshot, source) in fixture.snapshots.iter().zip(&fixture.sources) {
        let request = AnalysisRequest::new_with_parse_context(
            GenerationBoundSnapshot::new(snapshot, source).expect("snapshot binds"),
            LanguageId::new(fixture.language.as_str()).expect("language is valid"),
            EncodingId::utf8(),
            Vec::new(),
            AnalysisTier::TierD,
            fixture.build_context,
            &limits,
        )
        .expect("analysis request is valid")
        .with_generated_status(false);
        let output = execute_analysis(
            &analyzer,
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .expect("structural analysis commits");
        structural_entities.extend(output.document().entities.iter().cloned());
    }

    let declarations = |entities: &[rootlight_ir::EntityRecord]| {
        entities
            .iter()
            .filter(|entity| {
                entity.kind != EntityKind::ExternalSymbol
                    && !entity.flags.contains(&EntityFlag::Synthetic)
            })
            .filter_map(|entity| {
                entity.evidence.source.as_ref().map(|source| {
                    (
                        (source.span(), entity.kind, entity.canonical_name.clone()),
                        entity.id,
                    )
                })
            })
            .collect::<BTreeMap<_, _>>()
    };
    let structural = declarations(&structural_entities);
    let project = declarations(&project_output.document().entities);
    for (key, structural_id) in &structural {
        assert_eq!(
            project.get(key),
            Some(structural_id),
            "{} project declaration does not preserve the structural key and identity: {key:?}",
            fixture.language.as_str(),
        );
    }
    structural
        .into_keys()
        .map(|(_source, kind, name)| (kind, name))
        .collect()
}

#[test]
fn bounded_ecmascript_imports_and_nested_bindings_keep_structural_identity() {
    let mut source = String::from(
        "import {provide} from './provider'; const [top] = values; export function run([argument]) { { const {local} = argument; } { const {local} = argument; } use(value => { const {nested} = value; return nested; }, value => { const {nested} = value; return nested; }); return provide(argument); }\n",
    );
    for _ in 0..500 {
        source.push_str("run(values);\n");
    }
    for (language, consumer, provider) in [
        (
            SemanticProjectLanguage::JavaScript,
            "src/consumer.js",
            "src/provider.js",
        ),
        (
            SemanticProjectLanguage::TypeScript,
            "src/consumer.ts",
            "src/provider.ts",
        ),
    ] {
        let fixture = ProjectFixture::new(
            [consumer, provider],
            [
                source.as_str(),
                "export function provide(value) { return value; }\n",
            ],
            language,
        );
        let declarations = assert_bounded_project_preserves_structural_declarations(&fixture);
        for expected in [
            (EntityKind::Import, "provide"),
            (EntityKind::Variable, "top"),
            (EntityKind::Variable, "local"),
            (EntityKind::Variable, "nested"),
            (EntityKind::Parameter, "argument"),
            (EntityKind::Parameter, "value"),
        ] {
            assert!(
                declarations.contains(&(expected.0, expected.1.to_owned())),
                "{expected:?}"
            );
        }
    }
}

#[test]
fn excessive_parser_diagnostics_commit_a_bounded_summary() {
    let fixture = ProjectFixture::new(
        ["dep.py", "main.py"],
        ["BROKEN\nBROKEN\n", "BROKEN\nBROKEN\n"],
        SemanticProjectLanguage::Python,
    );
    let mut ir_limits = IrLimits::default();
    ir_limits.max_diagnostics = 3;
    let limits = limits_with_ir_limits(ir_limits);
    let request = fixture.request(&limits, AnalysisTier::TierB);
    let analyzer = analyzer(SemanticProjectLanguage::Python, fixture.build_context);

    let output = execute_project_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect("excessive parser diagnostics commit bounded output");

    assert_eq!(
        output.report().work().coverage().status(),
        CoverageStatus::Bounded
    );
    assert_eq!(output.document().diagnostics.len(), 3);
    assert!(output.document().diagnostics.iter().any(|diagnostic| {
        diagnostic.code == "project-parser-diagnostics-truncated"
            && diagnostic.coverage_effect == CoverageStatus::Bounded
    }));
}

#[test]
fn build_context_cancellation_and_output_quota_fail_closed() {
    let fixture = ProjectFixture::new(
        ["src/dep.rs", "src/main.rs"],
        [
            "pub fn ping() {}\n",
            "use crate::dep::ping;\npub fn run() { ping(); }\n",
        ],
        SemanticProjectLanguage::Rust,
    );
    let limits = limits();
    let request = fixture.request(&limits, AnalysisTier::TierB);
    let wrong_context = BuildContextIdentity::new(content_hash(b"wrong-context"));
    let wrong_analyzer = analyzer(SemanticProjectLanguage::Rust, wrong_context);
    let error = execute_project_analysis(
        &wrong_analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect_err("context substitution fails");
    assert!(matches!(error, AdapterError::ProviderFailed { .. }));

    let analyzer = analyzer(SemanticProjectLanguage::Rust, fixture.build_context);
    let cancelled = deadline();
    cancelled.cancel(CancellationReason::ClientRequest);
    let error = execute_project_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &cancelled,
    )
    .expect_err("pre-cancelled project does not commit");
    assert_eq!(
        error,
        AdapterError::Cancelled {
            reason: CancellationReason::ClientRequest,
        }
    );

    let tight_limits = limits_with_output_bytes(1);
    let tight_request = fixture.request(&tight_limits, AnalysisTier::TierB);
    let error = execute_project_analysis(
        &analyzer,
        &tight_request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .expect_err("output quota prevents partial commit");
    assert!(matches!(error, AdapterError::Sink(_)));
}

#[derive(Clone)]
struct FixtureParser {
    capabilities: ParseCapabilities,
}

impl FixtureParser {
    fn new() -> Self {
        let languages = ["rust", "typescript", "javascript", "python", "go"]
            .into_iter()
            .map(|language| LanguageId::new(language).expect("language fixture is valid"))
            .collect();
        Self {
            capabilities: ParseCapabilities::new(
                languages,
                vec![EncodingId::utf8()],
                64 * 1024,
                64 * 1024,
                16 * 1024,
                256,
                false,
                true,
                true,
                1,
                MemoryEnforcement::Unavailable,
            )
            .expect("fixture capabilities are valid"),
        }
    }
}

impl ParseProvider for FixtureParser {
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
        let source =
            std::str::from_utf8(request.source().bytes()).expect("fixture sources are valid UTF-8");
        let file = request.source().source_ref().span().file();
        let mut facts = fixture_facts(source, file, request.language().as_str());
        let malformed = source.contains("BROKEN");
        let mut diagnostics = Vec::new();
        if malformed {
            let full = request.source().source_ref().clone();
            facts.push(SyntaxFact::new(
                next_local_id(&facts),
                Some(1),
                SyntaxFactKind::ErrorRecovery,
                full.span(),
                1,
                SyntaxKindLabel::new("fixture.error").expect("label is valid"),
            ));
            for index in 0..source.matches("BROKEN").count() {
                diagnostics.push(AdapterDiagnostic::new(
                    DiagnosticCode::new(&format!("fixture-parse-error-{index}"))
                        .expect("code is valid"),
                    DiagnosticSeverity::Error,
                    Some(full.clone()),
                    CoverageStatus::Bounded,
                ));
            }
        }
        facts.sort_by_key(|fact| (fact.span(), fact.local_id()));
        for chunk in facts.chunks(256) {
            sink.push(rootlight_adapter_sdk::SyntaxFactBatch::new(
                sink.next_sequence(),
                chunk.to_vec(),
                std::mem::take(&mut diagnostics),
            ))?;
        }
        let usage = sink.staged_usage();
        let coverage = CoverageReport::new(
            AnalysisTier::TierD,
            if malformed {
                CoverageStatus::Bounded
            } else {
                CoverageStatus::Complete
            },
            source.len(),
            if malformed { 0 } else { source.len() },
            usize::from(malformed),
            Vec::new(),
        )?;
        WorkReport::new(
            coverage,
            ResourceUsage::new(
                source.len(),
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

fn fixture_facts(source: &str, file: rootlight_ids::FileId, language: &str) -> Vec<SyntaxFact> {
    let full = span(file, 0, source.len());
    let mut facts = vec![SyntaxFact::new(
        1,
        None,
        SyntaxFactKind::Root,
        full,
        0,
        SyntaxKindLabel::new("fixture.root").expect("label is valid"),
    )];
    let mut local_id = 2_u64;
    if let Some((start, line)) = source
        .lines()
        .scan(0_usize, |offset, line| {
            let start = *offset;
            *offset += line.len() + 1;
            Some((start, line))
        })
        .find(|(_, line)| {
            let trimmed = line.trim_start();
            trimmed.starts_with("use ")
                || trimmed.starts_with("import ")
                || trimmed.starts_with("from ")
        })
    {
        facts.push(SyntaxFact::new(
            local_id,
            Some(1),
            SyntaxFactKind::Import,
            span(file, start, start + line.len()),
            1,
            SyntaxKindLabel::new("fixture.import").expect("label is valid"),
        ));
        local_id += 1;
    }

    for name in ["ping", "Ping", "run", "Run"] {
        for (offset, _) in source.match_indices(name) {
            let line_start = source
                .get(..offset)
                .and_then(|prefix| prefix.rfind('\n').map(|index| index + 1))
                .unwrap_or(0);
            let line_end = source
                .get(offset..)
                .and_then(|tail| tail.find('\n').map(|index| offset + index))
                .unwrap_or(source.len());
            let line = source.get(line_start..line_end).unwrap_or_default();
            let before = source.get(line_start..offset).unwrap_or_default();
            let declaration = ["fn ", "function ", "def ", "func ", "class "]
                .iter()
                .any(|keyword| before.trim_start().ends_with(keyword));
            if declaration {
                let declaration_id = local_id;
                let declaration_kind = if before.trim_start().ends_with("class ") {
                    format!("{language}.class.declaration")
                } else {
                    format!("{language}.function.declaration")
                };
                facts.push(SyntaxFact::new(
                    declaration_id,
                    Some(1),
                    SyntaxFactKind::Declaration,
                    span(file, line_start, line_end),
                    1,
                    SyntaxKindLabel::new(&declaration_kind).expect("label is valid"),
                ));
                local_id += 1;
                if matches!(language, "javascript" | "typescript")
                    && line.trim_start().starts_with("export ")
                {
                    facts.push(SyntaxFact::new(
                        local_id,
                        Some(declaration_id),
                        SyntaxFactKind::Signature,
                        span(file, line_start, line_end),
                        2,
                        SyntaxKindLabel::new(&format!(
                            "{language}.export_named_declaration.signature"
                        ))
                        .expect("label is valid"),
                    ));
                    local_id += 1;
                }
                facts.push(SyntaxFact::new(
                    local_id,
                    Some(declaration_id),
                    SyntaxFactKind::Occurrence,
                    span(file, offset, offset + name.len()),
                    2,
                    SyntaxKindLabel::new(&format!("{language}.definition"))
                        .expect("label is valid"),
                ));
                local_id += 1;
                if let Some(open) = line.find('(')
                    && let Some(close) = line.get(open..).and_then(|tail| tail.find(')'))
                {
                    facts.push(SyntaxFact::new(
                        local_id,
                        Some(declaration_id),
                        SyntaxFactKind::Signature,
                        span(file, line_start + open, line_start + open + close + 1),
                        2,
                        SyntaxKindLabel::new("fixture.signature").expect("label is valid"),
                    ));
                    local_id += 1;
                }
                facts.push(SyntaxFact::new(
                    local_id,
                    Some(declaration_id),
                    SyntaxFactKind::Scope,
                    span(file, line_start, line_end),
                    2,
                    SyntaxKindLabel::new("fixture.scope").expect("label is valid"),
                ));
                local_id += 1;
            } else if source
                .get(offset + name.len()..)
                .is_some_and(|tail| tail.trim_start().starts_with('('))
            {
                let call_start = qualified_call_start(before, line_start);
                facts.push(SyntaxFact::new(
                    local_id,
                    Some(1),
                    SyntaxFactKind::Occurrence,
                    span(file, call_start, offset + name.len()),
                    1,
                    SyntaxKindLabel::new(&format!("{language}.call")).expect("label is valid"),
                ));
                local_id += 1;
            }
        }
    }
    facts
}

fn qualified_call_start(before: &str, line_start: usize) -> usize {
    let bytes = before.as_bytes();
    let mut start = bytes.len();
    while start > 0
        && (bytes[start - 1].is_ascii_alphanumeric()
            || matches!(bytes[start - 1], b'_' | b'$' | b'.' | b':'))
    {
        start -= 1;
    }
    line_start.saturating_add(start)
}

fn next_local_id(facts: &[SyntaxFact]) -> u64 {
    facts
        .iter()
        .map(SyntaxFact::local_id)
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

fn span(file: rootlight_ids::FileId, start: usize, end: usize) -> SourceSpan {
    SourceSpan::new(
        file,
        u64::try_from(start).expect("fixture offset fits"),
        u64::try_from(end).expect("fixture offset fits"),
    )
    .expect("fixture span is ordered")
}

struct LanguageCase {
    language: SemanticProjectLanguage,
    paths: [&'static str; 2],
    sources: [&'static str; 2],
}

fn language_cases() -> [LanguageCase; 5] {
    [
        LanguageCase {
            language: SemanticProjectLanguage::Rust,
            paths: ["src/dep.rs", "src/main.rs"],
            sources: [
                "pub fn ping() {}\n",
                "use crate::dep::ping;\npub fn run() { ping(); }\n",
            ],
        },
        LanguageCase {
            language: SemanticProjectLanguage::TypeScript,
            paths: ["src/dep.ts", "src/main.ts"],
            sources: [
                "export function ping() {}\n",
                "import { ping } from \"./dep\";\nexport function run() { ping(); }\n",
            ],
        },
        LanguageCase {
            language: SemanticProjectLanguage::JavaScript,
            paths: ["src/dep.js", "src/main.js"],
            sources: [
                "export function ping() {}\n",
                "import { ping } from \"./dep\";\nexport function run() { ping(); }\n",
            ],
        },
        LanguageCase {
            language: SemanticProjectLanguage::Python,
            paths: ["dep.py", "main.py"],
            sources: [
                "def ping():\n    pass\n",
                "from dep import ping\ndef run():\n    ping()\n",
            ],
        },
        LanguageCase {
            language: SemanticProjectLanguage::Go,
            paths: ["dep/dep.go", "main/main.go"],
            sources: [
                "package dep\nfunc Ping() {}\n",
                "package main\nimport \"example/dep\"\nfunc Run() { dep.Ping() }\n",
            ],
        },
    ]
}

struct ProjectFixture {
    _temporary: TempDir,
    snapshots: Vec<SourceSnapshot>,
    sources: Vec<SourceRef>,
    language: SemanticProjectLanguage,
    build_context: BuildContextIdentity,
}

impl ProjectFixture {
    fn new<const N: usize>(
        paths: [&str; N],
        sources: [&str; N],
        language: SemanticProjectLanguage,
    ) -> Self {
        Self::new_owned(
            paths.into_iter().map(str::to_owned).collect(),
            sources.into_iter().map(str::to_owned).collect(),
            language,
        )
    }

    fn new_owned(
        paths: Vec<String>,
        sources: Vec<String>,
        language: SemanticProjectLanguage,
    ) -> Self {
        Self::new_owned_with_repository(paths, sources, language, repository_id())
    }

    fn new_owned_with_repository(
        paths: Vec<String>,
        sources: Vec<String>,
        language: SemanticProjectLanguage,
        repository_id: RepositoryId,
    ) -> Self {
        assert_eq!(paths.len(), sources.len());
        let current = std::env::current_dir().expect("current directory is available");
        let temporary = tempdir_in(current).expect("temporary directory is available");
        for (path, source) in paths.iter().zip(&sources) {
            let full = temporary.path().join(path);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("fixture directory is created");
            }
            fs::write(full, source).expect("fixture source is written");
        }
        let repository =
            RepositoryRoot::open(repository_id, temporary.path()).expect("fixture root opens");
        let generation = generation_id();
        let snapshots = paths
            .iter()
            .map(|path| RelativePath::parse(Path::new(path)).expect("path is valid"))
            .map(|path| {
                repository
                    .snapshot(&path, 64 * 1024)
                    .expect("snapshot succeeds")
            })
            .collect::<Vec<_>>();
        let sources = snapshots
            .iter()
            .map(|snapshot| {
                SourceRef::new(
                    repository_id,
                    generation,
                    span(snapshot.file(), 0, snapshot.content().len()),
                    snapshot.content_hash(),
                    None,
                )
            })
            .collect();
        Self {
            _temporary: temporary,
            snapshots,
            sources,
            language,
            build_context: BuildContextIdentity::new(content_hash(b"fixture-build-context")),
        }
    }

    fn request<'a>(
        &'a self,
        limits: &'a AnalysisLimits,
        tier: AnalysisTier,
    ) -> ProjectAnalysisRequest<'a> {
        self.request_with_manifest(limits, tier, b"{\"target\":\"fixture\"}")
    }

    fn request_with_manifest<'a>(
        &'a self,
        limits: &'a AnalysisLimits,
        tier: AnalysisTier,
        manifest: &'a [u8],
    ) -> ProjectAnalysisRequest<'a> {
        let mut inputs: Vec<_> = self
            .snapshots
            .iter()
            .zip(&self.sources)
            .map(|(snapshot, source)| {
                ProjectSourceInput::new(
                    GenerationBoundSnapshot::new(snapshot, source).expect("snapshot binds"),
                    LanguageId::new(self.language.as_str()).expect("language is valid"),
                    EncodingId::utf8(),
                    false,
                    Vec::new(),
                )
            })
            .collect();
        inputs.sort_by(|left, right| {
            left.source()
                .path()
                .identity_bytes()
                .cmp(right.source().path().identity_bytes())
        });
        ProjectAnalysisRequest::new(
            AnalysisUnitId::new("fixture.project").expect("unit is valid"),
            BuildTargetId::new("//fixture:project").expect("target is valid"),
            self.build_context,
            content_hash(manifest),
            manifest,
            inputs,
            tier,
            limits,
        )
        .expect("project request is valid")
    }

    fn request_with_generated_mapping<'a>(
        &'a self,
        limits: &'a AnalysisLimits,
        generated_end: Option<usize>,
    ) -> ProjectAnalysisRequest<'a> {
        let manifest = b"{\"target\":\"fixture\"}";
        let generated_mapping = generated_end.map(|generated_end| {
            GeneratedOriginMapping::new(
                span(self.snapshots[1].file(), 0, generated_end),
                self.snapshots[0].path().clone(),
                self.sources[0].span(),
                TransformationId::new("fixture-gen").expect("transformation is valid"),
                Some(content_hash(b"fixture-generator")),
            )
        });
        let inputs = self
            .snapshots
            .iter()
            .zip(&self.sources)
            .enumerate()
            .map(|(index, (snapshot, source))| {
                ProjectSourceInput::new(
                    GenerationBoundSnapshot::new(snapshot, source).expect("snapshot binds"),
                    LanguageId::new(self.language.as_str()).expect("language is valid"),
                    EncodingId::utf8(),
                    index == 1,
                    if index == 1 {
                        generated_mapping.clone().into_iter().collect()
                    } else {
                        Vec::new()
                    },
                )
            })
            .collect();
        ProjectAnalysisRequest::new(
            AnalysisUnitId::new("fixture.generated-project").expect("unit is valid"),
            BuildTargetId::new("//fixture:generated-project").expect("target is valid"),
            self.build_context,
            content_hash(manifest),
            manifest,
            inputs,
            AnalysisTier::TierB,
            limits,
        )
        .expect("generated project request is valid")
    }
}

fn analyzer(
    language: SemanticProjectLanguage,
    build_context: BuildContextIdentity,
) -> SemanticProjectAnalyzer {
    SemanticProjectAnalyzer::new(
        language,
        Arc::new(FixtureParser::new()),
        ProducerIdentity::new(
            "rootlight-project-fixture",
            "1.0.0",
            content_hash(language.as_str().as_bytes()),
        )
        .expect("producer identity is valid"),
        content_hash(b"fixture-parser-binary"),
        build_context,
    )
    .expect("fixture analyzer constructs")
}

fn real_parser() -> TreeSitterProvider {
    let settings = ParserSettings::new(4096).expect("parser settings are valid");
    let config = RuntimeConfig::new(
        64 * 1024,
        64 * 1024,
        4096,
        256,
        256,
        1,
        16 * 1024 * 1024,
        settings,
    )
    .expect("runtime configuration is valid");
    TreeSitterProvider::new(config).expect("audited provider initializes")
}

fn producer_identity() -> ProducerIdentity {
    ProducerIdentity::new(
        "rootlight-project-identity-test",
        "1.0.0",
        content_hash(b"project-identity-test-config"),
    )
    .expect("producer identity is valid")
}

fn real_parser_limits() -> AnalysisLimits {
    real_parser_limits_with_project_files(16)
}

fn real_parser_limits_with_project_files(max_files: usize) -> AnalysisLimits {
    real_parser_limits_with_project_files_and_ir(max_files, IrLimits::default())
}

fn real_parser_limits_with_project_files_and_ir(
    max_files: usize,
    ir_limits: IrLimits,
) -> AnalysisLimits {
    let batch =
        BatchThresholds::new(256, 4 * 1024 * 1024, 128, 128 * 1024).expect("batch is valid");
    let stream = StreamLimits::new(
        256,
        16 * 1024,
        4 * 1024 * 1024,
        1024,
        1024 * 1024,
        4 * 1024 * 1024,
        batch,
    )
    .expect("stream is valid");
    AnalysisLimits::new(
        64 * 1024,
        64 * 1024,
        4096,
        256,
        16 * 1024 * 1024,
        stream.clone(),
        stream,
        ir_limits,
    )
    .expect("analysis limits are valid")
    .with_project_limits(
        ProjectAnalysisLimits::new(max_files, 512 * 1024, 64 * 1024, 128, 128 * 1024, 256, 256)
            .expect("project limits are valid"),
    )
}

fn limits() -> AnalysisLimits {
    limits_with_output_bytes(4 * 1024 * 1024)
}

fn limits_with_output_bytes(max_output_bytes: usize) -> AnalysisLimits {
    limits_with_output_bytes_and_ir_limits(max_output_bytes, IrLimits::default())
}

fn limits_with_ir_limits(ir_limits: IrLimits) -> AnalysisLimits {
    limits_with_output_bytes_and_ir_limits(4 * 1024 * 1024, ir_limits)
}

fn limits_with_output_bytes_and_ir_limits(
    max_output_bytes: usize,
    ir_limits: IrLimits,
) -> AnalysisLimits {
    let batch =
        BatchThresholds::new(256, max_output_bytes, 128, 128 * 1024).expect("batch is valid");
    let stream = StreamLimits::new(
        256,
        16 * 1024,
        max_output_bytes,
        1024,
        1024 * 1024,
        4 * 1024 * 1024,
        batch,
    )
    .expect("stream is valid");
    AnalysisLimits::new(
        64 * 1024,
        64 * 1024,
        16 * 1024,
        256,
        16 * 1024 * 1024,
        stream.clone(),
        stream,
        ir_limits,
    )
    .expect("analysis limits are valid")
    .with_project_limits(
        ProjectAnalysisLimits::new(16, 512 * 1024, 64 * 1024, 128, 128 * 1024, 256, 256)
            .expect("project limits are valid"),
    )
}

fn repository_id() -> RepositoryId {
    "repo1_3hhm6hhk3shhmievg6ra3yjlhp2wuv5v"
        .parse()
        .expect("repository identity parses")
}

fn generation_id() -> GenerationId {
    "gen1_is6sduoy6mt3wwxnzuibgq6rb6zs2jtal4aj2by"
        .parse()
        .expect("generation identity parses")
}

fn deadline() -> Cancellation {
    Cancellation::with_deadline(
        Instant::now()
            .checked_add(Duration::from_secs(30))
            .expect("deadline derives"),
    )
}

#[test]
fn python_body_only_edits_preserve_actual_native_and_project_formal_identity() {
    let mut before_after = Vec::new();
    for source in [
        "def owned(value: int):\n    return value\n",
        "def owned(value: int):\n    return 2 * value\n",
    ] {
        let fixture =
            ProjectFixture::new(["written.py"], [source], SemanticProjectLanguage::Python);
        assert_real_parser_symbol_identity(
            &fixture,
            "python",
            &[
                (EntityKind::Function, "owned"),
                (EntityKind::Parameter, "value"),
            ],
        );
        let output = analyze_with_real_parser(&fixture);
        let mut identity: Vec<_> = output
            .document()
            .entities
            .iter()
            .filter(|entity| matches!(entity.kind, EntityKind::Function | EntityKind::Parameter))
            .map(|entity| (entity.kind, entity.canonical_name.clone(), entity.id))
            .collect();
        identity.sort_unstable_by(|left, right| left.1.cmp(&right.1));
        assert_eq!(identity.len(), 2);
        before_after.push(identity);
    }
    assert_eq!(before_after[0], before_after[1]);
}

#[test]
fn native_python_function_limitation_reaches_project_exact_source_and_relation_coverage() {
    let text = "def owned(value: int):\n    return value\n";
    let fixture = ProjectFixture::new(["written.py"], [text], SemanticProjectLanguage::Python);
    let limits = real_parser_limits();
    let provider = Arc::new(real_parser());
    let analyzer = TreeSitterAnalyzer::new(
        provider,
        producer_identity(),
        LanguageId::new("python").unwrap(),
        "python",
        content_hash(b"real-parser-binary"),
    )
    .unwrap();
    let request = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
        LanguageId::new("python").unwrap(),
        EncodingId::utf8(),
        Vec::new(),
        AnalysisTier::TierD,
        fixture.build_context,
        &limits,
    )
    .unwrap()
    .with_generated_status(false);
    let native = execute_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let reason = "python-function-binding-proof-is-limited-to-the-ordinary-formal-read-subset";
    let native_gaps: Vec<_> = native
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.domain == FactDomain::Relations && gap.detail == reason)
        .collect();
    assert_eq!(
        native_gaps.len(),
        1,
        "native context is the real source-backed prerequisite"
    );
    let project = analyze_with_real_parser(&fixture);
    let gaps: Vec<_> = project
        .document()
        .skipped_regions
        .iter()
        .filter(|gap| gap.domain == FactDomain::Relations && gap.detail == reason)
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "project analysis must preserve the native function limitation"
    );
    assert_eq!(gaps[0].source, native_gaps[0].source);
    assert_eq!(gaps[0].reason, native_gaps[0].reason);
    assert_eq!(gaps[0].source.repository(), fixture.sources[0].repository());
    assert_eq!(gaps[0].source.generation(), fixture.sources[0].generation());
    assert_eq!(gaps[0].source.content_hash(), content_hash(text.as_bytes()));
    assert_eq!(gaps[0].source.span().start_byte(), 0);
    assert_eq!(
        gaps[0].source.span().end_byte(),
        text.trim_end_matches('\n').len() as u64
    );
    let coverage: Vec<_> = project
        .document()
        .coverage_records
        .iter()
        .filter(|record| {
            record.domain == FactDomain::Relations
                && record.scope
                    == rootlight_ir::CoverageScope::File(fixture.sources[0].span().file())
        })
        .collect();
    assert_eq!(coverage.len(), 1);
    assert_ne!(coverage[0].status, CoverageStatus::Complete);
    assert!(coverage[0].skipped > 0);
}

#[test]
fn python_function_context_gap_does_not_relabel_other_native_languages() {
    let fixture = ProjectFixture::new(
        ["written.js"],
        ["function owned(value) { return value; }\n"],
        SemanticProjectLanguage::JavaScript,
    );
    let project = analyze_with_real_parser(&fixture);
    assert!(
        project
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "owned")
    );
    assert!(
        !project
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail
                == "python-function-binding-proof-is-limited-to-the-ordinary-formal-read-subset")
    );
}

#[test]
fn python_written_module_callable_reads_keep_their_executable_owner() {
    let source = concat!(
        "def transform(item):\n",
        "    if item > 0:\n",
        "        return transform(item - 1)\n",
        "    return item\n",
        "first = transform(1)\n",
        "selected_callable = transform\n",
        "values = [value for value in transform(2)]\n",
        "def consumer(item):\n",
        "    selected = transform(item)\n",
        "    indexed = {value for value in transform(item + 1)}\n",
        "    observe(transform)\n",
        "    return selected\n",
        "    def nested(item):\n",
        "        return transform(item + 2)\n",
        "class Handler:\n",
        "    transform = obtain_callback()\n",
        "    def execute(self, item):\n",
        "        return transform(item + 3)\n",
        "def shadow(transform):\n",
        "    return transform(3)\n",
    );
    check_python_module_callable_reads(source);
    let decorated = source.replace("def consumer", "@identity\ndef consumer");
    let generic_module = format!(
        "class Box[T]:\n    pass\ndef identity(implementation):\n    return implementation\n{decorated}"
    );
    check_python_module_callable_reads(&generic_module);
}

fn check_python_module_callable_reads(source: &str) {
    let project = ProjectFixture::new(
        ["consumer.py", "other.py"],
        [source, "def transform(item):\n    return item * 2\n"],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&project);
    let doc = output.document();
    let file = project.sources[0].span().file();
    let target_at = |start: usize, role| {
        let written = span(file, start, start + "transform".len());
        doc.occurrences
            .iter()
            .find(|site| site.source.span() == written && site.role == role)
            .unwrap()
    };
    let OccurrenceTarget::Resolved {
        symbol: module_callable,
    } = target_at(
        source.find("def transform(item)").unwrap() + 4,
        OccurrenceRole::Definition,
    )
    .target
    else {
        panic!("written module function lacks an identity")
    };
    let OccurrenceTarget::Resolved { symbol: shadow } = target_at(
        source.find("shadow(transform)").unwrap() + "shadow(".len(),
        OccurrenceRole::Definition,
    )
    .target
    else {
        panic!("written parameter lacks an identity")
    };
    let module = doc
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Module
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|at| at.span().file() == file)
        })
        .unwrap()
        .id;
    let owner = |name| {
        doc.entities
            .iter()
            .find(|entity| {
                matches!(entity.kind, EntityKind::Function | EntityKind::Method)
                    && entity.display_name == name
            })
            .unwrap()
            .id
    };
    for (marker, left, expected_owner, expected_target) in [
        (
            "return transform(item - 1)",
            "return ",
            module_callable,
            module_callable,
        ),
        ("first = transform", "first = ", module, module_callable),
        (
            "selected_callable = transform",
            "selected_callable = ",
            module,
            module_callable,
        ),
        (
            "for value in transform(2)",
            "for value in ",
            module,
            module_callable,
        ),
        (
            "selected = transform",
            "selected = ",
            owner("consumer"),
            module_callable,
        ),
        (
            "for value in transform(item + 1)",
            "for value in ",
            owner("consumer"),
            module_callable,
        ),
        (
            "observe(transform)",
            "observe(",
            owner("consumer"),
            module_callable,
        ),
        (
            "return transform(item + 2)",
            "return ",
            owner("nested"),
            module_callable,
        ),
        (
            "return transform(item + 3)",
            "return ",
            owner("execute"),
            module_callable,
        ),
        ("return transform(3)", "return ", owner("shadow"), shadow),
    ] {
        let start = source.find(marker).unwrap() + left.len();
        let byte_span = span(file, start, start + "transform".len());
        for (role, predicate) in [
            (OccurrenceRole::Reference, RelationPredicate::RefersTo),
            (OccurrenceRole::Read, RelationPredicate::Reads),
        ] {
            let sites: Vec<_> = doc
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source.span() == byte_span)
                .collect();
            let [use_site] = sites.as_slice() else {
                panic!("expected exactly one {role:?} at {marker}")
            };
            assert_eq!(
                use_site.enclosing,
                Some(expected_owner),
                "{marker} {role:?} ({})",
                use_site.syntax_kind,
            );
            assert_eq!(
                use_site.target,
                OccurrenceTarget::Resolved {
                    symbol: expected_target
                },
                "{marker} {role:?}"
            );
            let subject = if role == OccurrenceRole::Read {
                rootlight_ir::RelationEndpoint::Entity(expected_owner)
            } else {
                rootlight_ir::RelationEndpoint::Occurrence(use_site.id)
            };
            let mut matching = doc.relations.iter().filter(|edge| {
                edge.predicate == predicate
                    && edge.subject == subject
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(expected_target)
                    && edge.evidence.source.as_ref() == Some(&use_site.source)
            });
            let edge = matching
                .next()
                .expect("written effect has its own relation");
            assert!(matching.next().is_none());
            assert_eq!(
                edge.id,
                rootlight_ir::derive_relation_record_id(edge).unwrap()
            );
        }
        if source.as_bytes()[start + "transform".len()] != b'(' {
            assert!(!doc.occurrences.iter().any(|site| {
                site.source.span() == byte_span && site.role == OccurrenceRole::CallSite
            }));
            continue;
        }
        let call = target_at(start, OccurrenceRole::CallSite);
        assert_eq!(call.enclosing, Some(expected_owner), "{marker} CallSite");
        if expected_target == module_callable {
            assert_eq!(
                call.target,
                OccurrenceTarget::Resolved {
                    symbol: module_callable
                },
                "{marker} binds to the module function in this file"
            );
            let calls = doc.relations.iter().filter(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(call.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(module_callable)
                    && edge.evidence.source.as_ref() == Some(&call.source)
            });
            assert_eq!(calls.count(), 1, "{marker} has one authored Calls edge");
        } else {
            assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
        }
    }
}

#[test]
fn python_exception_effects_keep_the_handler_owner_and_written_alias() {
    let source = concat!(
        "try:\n    request()\nexcept LookupError as result:\n    reply(result)\n",
        "reply(result)\n",
        "def reader():\n",
        "    try:\n        request()\n",
        "    except LookupError as detail:\n        warning(detail)\n",
        "    except ValueError as detail:\n        return fallback(detail)\n",
    );
    let project = ProjectFixture::new(
        ["reader.py", "other.py"],
        [
            source,
            "def result():\n    pass\n\ndef detail():\n    pass\n",
        ],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&project);
    let doc = output.document();
    let file = project.sources[0].span().file();
    for (name, declaration, written, reads, owner_kind) in [
        (
            "result",
            "as result",
            &["as result"][..],
            &["reply(result"][..],
            EntityKind::Module,
        ),
        (
            "detail",
            "as detail",
            &["LookupError as detail", "ValueError as detail"][..],
            &["warning(detail", "fallback(detail"][..],
            EntityKind::Function,
        ),
    ] {
        let authored = |hint: &str| {
            let from = source.find(hint).unwrap() + hint.len() - name.len();
            span(file, from, from + name.len())
        };
        let matching = |written, roles: &[OccurrenceRole]| {
            doc.occurrences
                .iter()
                .filter(|site| site.source.span() == written && roles.contains(&site.role))
                .collect::<Vec<_>>()
        };
        let binding = matching(authored(declaration), &[OccurrenceRole::Definition]);
        let [definition] = binding.as_slice() else {
            panic!("expected written binding for {name}")
        };
        let OccurrenceTarget::Resolved { symbol: target } = definition.target else {
            panic!("expected resolved definition for {name}")
        };
        let owner = doc
            .entities
            .iter()
            .find(|entity| {
                entity.kind == owner_kind
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|at| at.span().file() == file)
            })
            .unwrap()
            .id;
        assert!(doc.entities.iter().any(|entity| {
            entity.id == target
                && entity.container == Some(rootlight_ir::ContainerRef::Entity(owner))
        }));
        for marker in written {
            let sites = matching(
                authored(marker),
                &[
                    OccurrenceRole::Reference,
                    OccurrenceRole::Read,
                    OccurrenceRole::Write,
                ],
            );
            let [write] = sites.as_slice() else {
                panic!("expected unique Write for {marker}")
            };
            assert_eq!(write.role, OccurrenceRole::Write);
            assert_eq!(write.target, OccurrenceTarget::Resolved { symbol: target });
            assert_eq!(write.enclosing, Some(owner));
        }
        for marker in reads {
            for (role, predicate) in [
                (OccurrenceRole::Read, RelationPredicate::Reads),
                (OccurrenceRole::Reference, RelationPredicate::RefersTo),
            ] {
                let hits = matching(authored(marker), &[role]);
                let [site] = hits.as_slice() else {
                    panic!("expected {role:?} for {marker}")
                };
                assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
                assert_eq!(site.enclosing, Some(owner));
                let subject = if role == OccurrenceRole::Read {
                    rootlight_ir::RelationEndpoint::Entity(owner)
                } else {
                    rootlight_ir::RelationEndpoint::Occurrence(site.id)
                };
                assert_eq!(
                    doc.relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == predicate
                                && edge.subject == subject
                                && edge.object == rootlight_ir::RelationEndpoint::Entity(target)
                                && edge.evidence.source.as_ref() == Some(&site.source)
                        })
                        .count(),
                    1
                );
            }
        }
        if owner_kind == EntityKind::Module {
            let outside = source.rfind("reply(result").unwrap() + "reply(".len();
            let sites = matching(
                span(file, outside, outside + name.len()),
                &[OccurrenceRole::Read],
            );
            let [read] = sites.as_slice() else {
                panic!("expected authored post-handler Read")
            };
            assert!(matches!(read.target, OccurrenceTarget::Unresolved { .. }));
        }
    }
}

#[test]
fn python_receiver_field_call_does_not_adopt_unrelated_named_functions() {
    let source = concat!(
        "class Bag:\n",
        "    def __init__(box, callback):\n",
        "        box.select = callback or (lambda item: item)\n",
        "    def count(box):\n",
        "        return 1\n",
        "    def choose(bag, value):\n",
        "        return bag.select(value) + bag.count()\n",
        "    def use_foreign(bag, other, value):\n",
        "        return other.select(value)\n",
        "class Hooked:\n",
        "    def __init__(self, value):\n",
        "        self.select = value\n",
        "    def __setattr__(self, name, value):\n",
        "        object.__setattr__(self, name, value)\n",
        "    def choose(self, value):\n",
        "        return self.select(value)\n",
    );
    let project = ProjectFixture::new(
        ["bag.py", "other.py"],
        [source, "def select(value):\n    return value * 2\n"],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&project);
    let doc = output.document();
    let file = project.sources[0].span().file();
    let call = |written: &str, callee: &str| {
        let start = source.find(written).unwrap();
        let geometry = span(file, start, start + callee.len());
        doc.occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::CallSite && site.source.span() == geometry)
            .collect::<Vec<_>>()
    };
    let written = call("bag.select(value)", "bag.select");
    let [site] = written.as_slice() else {
        panic!("expected written field invocation")
    };
    assert_eq!(site.syntax_kind, "python.local_call_unavailable.call");
    assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    let owner = doc
        .entities
        .iter()
        .find(|entity| entity.canonical_name == "choose" && entity.qualified_name.contains("Bag"))
        .unwrap()
        .id;
    assert_eq!(site.enclosing, Some(owner));
    assert!(!doc.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::Calls
            && edge.evidence.source.as_ref() == Some(&site.source)
    }));
    for (written, callee) in [
        ("bag.count()", "bag.count"),
        ("other.select(value)", "other.select"),
        ("self.select(value)", "self.select"),
    ] {
        let rows = call(written, callee);
        let [unclaimed] = rows.as_slice() else {
            panic!("expected authored invocation of {callee}")
        };
        assert_ne!(unclaimed.syntax_kind, "python.local_call_unavailable.call");
    }
}

#[test]
fn python_written_receiver_field_effects_use_the_class_slot() {
    let source = concat!(
        "class Counter:\n",
        "    def __init__(slot, count):\n",
        "        slot.score: int = count\n",
        "    def update(current, amount):\n",
        "        current.score += amount\n",
        "        return current.score\n",
        "    def snapshots(holder, items):\n",
        "        return [holder.score for item in items]\n",
        "    def foreign(holder, other):\n",
        "        return other.score\n",
    );
    let project = ProjectFixture::new(
        ["counter.py", "collision.py"],
        [source, "def score():\n    return 0\n"],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&project);
    let doc = output.document();
    let file = project.sources[0].span().file();
    let class = doc
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Counter")
        .expect("written class");
    let field = doc
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "score")
        .expect("written field");
    assert_eq!(
        field.container,
        Some(rootlight_ir::ContainerRef::Entity(class.id))
    );
    let field_site = source.find("slot.score:").unwrap() + "slot.".len();
    let found = |start, width: usize, role| {
        let geometry = span(file, start, start + width);
        doc.occurrences
            .iter()
            .filter(|site| site.role == role && site.source.span() == geometry)
            .collect::<Vec<_>>()
    };
    let definition = found(field_site, 5, OccurrenceRole::Definition);
    let [definition] = definition.as_slice() else {
        panic!("expected written field definition")
    };
    assert_eq!(
        definition.target,
        OccurrenceTarget::Resolved { symbol: field.id }
    );

    for (written, prefix, owner_name, roles) in [
        (
            "slot.score:",
            "slot.",
            "__init__",
            &[OccurrenceRole::Write][..],
        ),
        (
            "current.score +=",
            "current.",
            "update",
            &[
                OccurrenceRole::Write,
                OccurrenceRole::Read,
                OccurrenceRole::Reference,
            ][..],
        ),
        (
            "return current.score",
            "return current.",
            "update",
            &[OccurrenceRole::Read, OccurrenceRole::Reference][..],
        ),
        (
            "[holder.score for",
            "[holder.",
            "<listcomp>",
            &[OccurrenceRole::Read, OccurrenceRole::Reference][..],
        ),
    ] {
        let start = source.find(written).unwrap() + prefix.len();
        let owner = doc
            .entities
            .iter()
            .find(|entity| entity.canonical_name == owner_name)
            .expect("written evaluation owner");
        for (role, predicate) in [
            (OccurrenceRole::Read, RelationPredicate::Reads),
            (OccurrenceRole::Reference, RelationPredicate::RefersTo),
            (OccurrenceRole::Write, RelationPredicate::Writes),
        ] {
            let sites = found(start, 5, role);
            if roles.contains(&role) {
                let [site] = sites.as_slice() else {
                    let alternatives = doc
                        .occurrences
                        .iter()
                        .filter(|site| site.source.span() == span(file, start, start + 5))
                        .map(|site| (site.role, site.syntax_kind.as_str()))
                        .collect::<Vec<_>>();
                    panic!("expected one {role:?} at {written}, got {alternatives:?}")
                };
                assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: field.id });
                assert_eq!(site.enclosing, Some(owner.id));
                assert_eq!(
                    doc.relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == predicate
                                && edge.evidence.source.as_ref() == Some(&site.source)
                                && edge.object == RelationEndpoint::Entity(field.id)
                        })
                        .count(),
                    1,
                    "exact {predicate:?} evidence at {written}"
                );
            } else {
                assert!(sites.is_empty(), "unexpected {role:?} at {written}");
            }
        }
    }
    let foreign = source.find("other.score").unwrap() + "other.".len();
    let reads = found(foreign, 5, OccurrenceRole::Read);
    let [read] = reads.as_slice() else {
        panic!("expected foreign attribute read")
    };
    assert_ne!(read.target, OccurrenceTarget::Resolved { symbol: field.id });
}

#[test]
fn python_literal_slot_project_binding_survives_competing_symbols() {
    let source = concat!(
        "class Board:\n",
        "    __slots__ = \"score\"\n",
        "    def read(board):\n",
        "        return board.score\n",
        "    def update(board, value):\n",
        "        board.score = value\n",
        "def unrelated(other):\n",
        "    return other.score\n",
    );
    let project = ProjectFixture::new(
        ["board.py", "collision.py"],
        [source, "def score():\n    return 0\n"],
        SemanticProjectLanguage::Python,
    );
    let result = analyze_with_real_parser(&project);
    let doc = result.document();
    let file = project.sources[0].span().file();
    let field = doc
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Field && entity.canonical_name == "score")
        .expect("one explicit slot");
    let class = doc
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Board")
        .expect("written class");
    assert_eq!(
        field.container,
        Some(rootlight_ir::ContainerRef::Entity(class.id))
    );
    let declaration = source.find("\"score\"").unwrap() + 1;
    let site_at = |start, role| {
        let geometry = span(file, start, start + 5);
        doc.occurrences
            .iter()
            .filter(|site| site.role == role && site.source.span() == geometry)
            .collect::<Vec<_>>()
    };
    let definitions = site_at(declaration, OccurrenceRole::Definition);
    let [definition] = definitions.as_slice() else {
        panic!("expected an exact slot definition");
    };
    assert_eq!(
        definition.target,
        OccurrenceTarget::Resolved { symbol: field.id }
    );
    assert!(site_at(declaration, OccurrenceRole::Write).is_empty());
    for (written, prefix, method, role, predicate) in [
        (
            "return board.score",
            "return board.",
            "read",
            OccurrenceRole::Read,
            RelationPredicate::Reads,
        ),
        (
            "return board.score",
            "return board.",
            "read",
            OccurrenceRole::Reference,
            RelationPredicate::RefersTo,
        ),
        (
            "board.score = value",
            "board.",
            "update",
            OccurrenceRole::Write,
            RelationPredicate::Writes,
        ),
    ] {
        let start = source.find(written).unwrap() + prefix.len();
        let owner = doc
            .entities
            .iter()
            .find(|entity| {
                entity.canonical_name == method
                    && entity.container == Some(rootlight_ir::ContainerRef::Entity(class.id))
            })
            .expect("written method owner");
        let sites = site_at(start, role);
        let [site] = sites.as_slice() else {
            panic!("expected one {role:?} at {written}");
        };
        assert_eq!(site.enclosing, Some(owner.id));
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: field.id });
        assert_eq!(
            doc.relations
                .iter()
                .filter(|edge| {
                    edge.predicate == predicate
                        && edge.evidence.source.as_ref() == Some(&site.source)
                        && edge.object == RelationEndpoint::Entity(field.id)
                })
                .count(),
            1
        );
    }
    let foreign = source.find("other.score").unwrap() + "other.".len();
    for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
        let sites = site_at(foreign, role);
        let [site] = sites.as_slice() else {
            panic!("expected one written {role:?} at the foreign receiver");
        };
        assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
    }
}

#[test]
fn python_project_builtin_calls_ignore_instance_fields() {
    let source = concat!(
        "class Bag:\n",
        "    __slots__ = \"set\"\n",
        "    def __init__(self):\n",
        "        self.set = set()\n",
        "def make_items():\n",
        "    return set()\n",
    );
    let project = ProjectFixture::new(["bag.py"], [source], SemanticProjectLanguage::Python);
    let result = analyze_with_real_parser(&project);
    let doc = result.document();
    assert!(
        doc.entities
            .iter()
            .any(|entity| { entity.kind == EntityKind::Field && entity.canonical_name == "set" })
    );
    let file = project.sources[0].span().file();
    for (written, prefix) in [
        ("self.set = set()", "self.set = "),
        ("return set()", "return "),
    ] {
        let start = source.find(written).unwrap() + prefix.len();
        let geometry = span(file, start, start + 3);
        let calls = doc
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::CallSite && site.source.span() == geometry)
            .collect::<Vec<_>>();
        let [call] = calls.as_slice() else {
            panic!("expected one written call to the builtin");
        };
        assert!(matches!(call.target, OccurrenceTarget::Unresolved { .. }));
    }
}

#[test]
fn python_project_keeps_doctest_bindings_in_the_written_transcript() {
    let source = concat!(
        "def describe():\n",
        "    \"\"\"\n",
        "    >>> def measure():\n",
        "    ...     return 5\n",
        "    >>> amount = measure()\n",
        "    >>> amount\n",
        "    5\n",
        "    \"\"\"\n",
        "def inspect():\n",
        "    return measure()\n",
    );
    let project = ProjectFixture::new(["example.py"], [source], SemanticProjectLanguage::Python);
    let result = analyze_with_real_parser(&project);
    let doc = result.document();
    let namespace = doc
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Namespace && entity.canonical_name == "<doctest>")
        .expect("the prompts share a source-owned namespace");
    let file = project.sources[0].span().file();
    let occurrence = |written, prefix: &str, width, role| {
        let start = source.find(written).unwrap() + prefix.len();
        let geometry = span(file, start, start + width);
        let mut sites = doc
            .occurrences
            .iter()
            .filter(|site| site.source.span() == geometry && site.role == role);
        let site = sites.next().unwrap();
        assert!(
            sites.next().is_none(),
            "{role:?} at {geometry:?} must have one result"
        );
        site
    };
    for (name, kind, definition, prefix, uses) in [
        (
            "measure",
            EntityKind::Function,
            ">>> def measure",
            ">>> def ",
            vec![(
                ">>> amount = measure",
                ">>> amount = ",
                OccurrenceRole::CallSite,
                RelationPredicate::Calls,
            )],
        ),
        (
            "amount",
            EntityKind::Variable,
            ">>> amount =",
            ">>> ",
            vec![
                (
                    ">>> amount =",
                    ">>> ",
                    OccurrenceRole::Write,
                    RelationPredicate::Writes,
                ),
                (
                    ">>> amount\n",
                    ">>> ",
                    OccurrenceRole::Read,
                    RelationPredicate::Reads,
                ),
                (
                    ">>> amount\n",
                    ">>> ",
                    OccurrenceRole::Reference,
                    RelationPredicate::RefersTo,
                ),
            ],
        ),
    ] {
        let entity = doc
            .entities
            .iter()
            .find(|entity| entity.kind == kind && entity.canonical_name == name)
            .unwrap();
        assert_eq!(
            entity.container,
            Some(rootlight_ir::ContainerRef::Entity(namespace.id))
        );
        assert_eq!(
            occurrence(definition, prefix, name.len(), OccurrenceRole::Definition).target,
            OccurrenceTarget::Resolved { symbol: entity.id },
        );
        for (written, prefix, role, predicate) in uses {
            let site = occurrence(written, prefix, name.len(), role);
            assert_eq!(site.enclosing, Some(namespace.id));
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol: entity.id }
            );
            let subject = if role == OccurrenceRole::Read {
                RelationEndpoint::Entity(namespace.id)
            } else {
                RelationEndpoint::Occurrence(site.id)
            };
            assert!(doc.relations.iter().any(|edge| {
                edge.subject == subject
                    && edge.predicate == predicate
                    && edge.object == RelationEndpoint::Entity(entity.id)
                    && edge.evidence.source.as_ref() == Some(&site.source)
            }));
        }
    }
    let outside = occurrence(
        "return measure()",
        "return ",
        "measure".len(),
        OccurrenceRole::CallSite,
    );
    assert!(matches!(
        outside.target,
        OccurrenceTarget::Unresolved { .. }
    ));
}

#[test]
fn python_repeated_doctest_assignments_share_one_authored_slot() {
    let source = concat!(
        "value = 42\n",
        "def illustrate():\n",
        "    \"\"\"\n",
        "    >>> value = 2\n",
        "    >>> value = value + 1\n",
        "    >>> value\n",
        "    3\n",
        "    >>> unstable = 2\n",
        "    >>> if condition:\n",
        "    ...     unstable = 4\n",
        "    >>> unstable\n",
        "    \"\"\"\n",
        "def separately():\n",
        "    \"\"\"\n",
        "    >>> value = 4\n",
        "    >>> value\n",
        "    4\n",
        "    \"\"\"\n",
    );
    let project = ProjectFixture::new(["example.py"], [source], SemanticProjectLanguage::Python);
    let output = analyze_with_real_parser(&project);
    let document = output.document();
    let file = project.sources[0].span().file();
    let at = |pattern, prefix: &str, name: &str| {
        let start = source.find(pattern).unwrap() + prefix.len();
        let geometry = span(file, start, start + name.len());
        document
            .occurrences
            .iter()
            .filter(move |site| site.source.span() == geometry)
    };
    let first = at(">>> value = 2", ">>> ", "value").collect::<Vec<_>>();
    assert_eq!(first.len(), 2, "one definition and first write");
    let written = first
        .iter()
        .find(|site| site.role == OccurrenceRole::Definition)
        .unwrap();
    let OccurrenceTarget::Resolved { symbol } = written.target else {
        panic!("initial written definition should resolve");
    };
    let binding = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    let Some(rootlight_ir::ContainerRef::Entity(owner)) = binding.container else {
        panic!("the written slot belongs to its transcript");
    };
    assert!(
        document
            .entities
            .iter()
            .any(|entity| entity.id == owner && entity.kind == EntityKind::Namespace)
    );
    for (pattern, prefix, roles) in [
        (">>> value = 2", ">>> ", &[OccurrenceRole::Write][..]),
        (">>> value = value", ">>> ", &[OccurrenceRole::Write][..]),
        (
            ">>> value = value",
            ">>> value = ",
            &[OccurrenceRole::Read, OccurrenceRole::Reference][..],
        ),
        (
            ">>> value\n    3",
            ">>> ",
            &[OccurrenceRole::Read, OccurrenceRole::Reference][..],
        ),
    ] {
        let mut occurrences = at(pattern, prefix, "value")
            .filter(|site| pattern != ">>> value = 2" || site.role != OccurrenceRole::Definition)
            .collect::<Vec<_>>();
        assert_eq!(occurrences.len(), roles.len(), "{pattern} after {prefix}");
        for role in roles {
            let index = occurrences
                .iter()
                .position(|site| site.role == *role)
                .unwrap();
            let site = occurrences.swap_remove(index);
            assert_eq!(site.enclosing, Some(owner));
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol });
            let (subject, predicate) = match role {
                OccurrenceRole::Write => (
                    RelationEndpoint::Occurrence(site.id),
                    RelationPredicate::Writes,
                ),
                OccurrenceRole::Read => (RelationEndpoint::Entity(owner), RelationPredicate::Reads),
                OccurrenceRole::Reference => (
                    RelationEndpoint::Occurrence(site.id),
                    RelationPredicate::RefersTo,
                ),
                _ => unreachable!(),
            };
            assert_eq!(
                document
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.subject == subject
                            && edge.predicate == predicate
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&site.source)
                    })
                    .count(),
                1
            );
        }
    }
    assert!(
        at(">>> unstable\n", ">>> ", "unstable")
            .all(|site| { matches!(site.target, OccurrenceTarget::Unresolved { .. }) })
    );
    let separate = at(">>> value\n    4", ">>> ", "value")
        .find(|site| site.role == OccurrenceRole::Read)
        .unwrap();
    assert_ne!(separate.enclosing, Some(owner));
    assert!(
        matches!(separate.target, OccurrenceTarget::Resolved { symbol: other } if other != symbol)
    );
}

#[test]
fn python_annotation_import_reads_keep_the_enclosing_project_owner() {
    let source = concat!(
        "def wrap():\n",
        "    from collections import deque as Queue\n",
        "    def transform(items: Queue) -> Queue:\n",
        "        return items\n",
        "    return transform\n",
    );
    let fixture = ProjectFixture::new(
        ["written.py", "other.py"],
        [source, "class Queue:\n    pass\n"],
        SemanticProjectLanguage::Python,
    );
    let analysis = analyze_with_real_parser(&fixture);
    let doc = analysis.document();
    let file = fixture.sources[0].span().file();
    let hits = |from, role| {
        doc.occurrences
            .iter()
            .filter(|site| site.role == role && site.source.span() == span(file, from, from + 5))
            .collect::<Vec<_>>()
    };
    let written = hits(
        source.find("as Queue").unwrap() + "as ".len(),
        OccurrenceRole::Definition,
    );
    let [definition] = written.as_slice() else {
        panic!("expected written local import alias")
    };
    let OccurrenceTarget::Resolved { symbol: target } = definition.target else {
        panic!("written local import alias has no symbol")
    };
    let owner = doc
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "wrap")
        .unwrap()
        .id;
    for prefix in [": ", "-> "] {
        let written = format!("{prefix}Queue");
        let from = source.find(&written).unwrap() + prefix.len();
        for (role, predicate) in [
            (OccurrenceRole::Read, RelationPredicate::Reads),
            (OccurrenceRole::Reference, RelationPredicate::RefersTo),
        ] {
            let expected = hits(from, role);
            let [site] = expected.as_slice() else {
                panic!("expected unique annotation {role:?}")
            };
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
            assert_eq!(site.enclosing, Some(owner));
            let subject = if role == OccurrenceRole::Read {
                rootlight_ir::RelationEndpoint::Entity(owner)
            } else {
                rootlight_ir::RelationEndpoint::Occurrence(site.id)
            };
            assert_eq!(
                doc.relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == predicate
                            && edge.subject == subject
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(target)
                            && edge.evidence.source.as_ref() == Some(&site.source)
                    })
                    .count(),
                1
            );
        }
    }
}

#[test]
fn python_function_import_bindings_do_not_adopt_other_project_callables() {
    let source = concat!(
        "def setup():\n",
        "    from external import factory as select\n",
        "    def execute():\n",
        "        return select('item')\n",
        "    return execute\n",
    );
    let project = ProjectFixture::new(
        ["runner.py", "other.py"],
        [source, "def select(value):\n    return value\n"],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&project);
    let doc = output.document();
    let file = project.sources[0].span().file();
    let binder = source.find("as select").unwrap() + "as ".len();
    let call = source.find("select('item')").unwrap();
    let locations = |start, role| {
        doc.occurrences
            .iter()
            .filter(|site| {
                site.role == role && site.source.span() == span(file, start, start + "select".len())
            })
            .collect::<Vec<_>>()
    };
    let written = locations(binder, OccurrenceRole::Definition);
    let [definition] = written.as_slice() else {
        panic!("expected unique written import slot")
    };
    let OccurrenceTarget::Resolved { symbol: target } = definition.target else {
        panic!("written import slot has no lexical symbol")
    };
    let symbol = |name| {
        doc.entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == name)
            .unwrap()
            .id
    };
    let setup = symbol("setup");
    let execute = symbol("execute");
    assert!(doc.entities.iter().any(|entity| {
        entity.id == target
            && entity.kind == EntityKind::Variable
            && entity.container == Some(rootlight_ir::ContainerRef::Entity(setup))
    }));
    let imports = locations(binder, OccurrenceRole::ImportUse);
    let [imported] = imports.as_slice() else {
        panic!("expected unchanged import-provider occurrence")
    };
    assert_eq!(imported.enclosing, Some(setup));
    assert!(matches!(
        imported.target,
        OccurrenceTarget::Unresolved { .. }
    ));
    for (role, predicate) in [
        (OccurrenceRole::Reference, RelationPredicate::RefersTo),
        (OccurrenceRole::Read, RelationPredicate::Reads),
    ] {
        let hits = locations(call, role);
        let [site] = hits.as_slice() else {
            panic!("expected unique lexical {role:?}")
        };
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
        assert_eq!(site.enclosing, Some(execute));
        let subject = if role == OccurrenceRole::Read {
            rootlight_ir::RelationEndpoint::Entity(execute)
        } else {
            rootlight_ir::RelationEndpoint::Occurrence(site.id)
        };
        assert_eq!(
            doc.relations
                .iter()
                .filter(|edge| {
                    edge.predicate == predicate
                        && edge.subject == subject
                        && edge.object == rootlight_ir::RelationEndpoint::Entity(target)
                        && edge.evidence.source.as_ref() == Some(&site.source)
                })
                .count(),
            1
        );
    }
    let calls = locations(call, OccurrenceRole::CallSite);
    let [call_site] = calls.as_slice() else {
        panic!("expected exact external invocation position")
    };
    assert_eq!(call_site.enclosing, Some(execute));
    assert!(matches!(
        call_site.target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(!doc.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::Calls
            && edge.evidence.source.as_ref() == Some(&call_site.source)
    }));
}

#[test]
fn python_captured_callables_keep_lexical_reads_and_distinguish_wrapper_dispatch() {
    let source = concat!(
        "def make():\n",
        "    def choose(value):\n        return value\n",
        "    @wrap\n",
        "    def cached(value):\n        return value\n",
        "    def run(value):\n",
        "        selected = choose(value)\n",
        "        return cached(selected)\n",
        "    return run\n",
    );
    check_python_captured_callable_dispatch(source, false);
    let read_only = source.replace(
        "    return run",
        "    def inspect():\n        nonlocal choose\n        return choose\n    return run",
    );
    check_python_captured_callable_dispatch(&read_only, false);
    let rebound = source.replace(
        "    return run",
        "    def replace(callback):\n        nonlocal choose\n        choose = callback\n    replace(external)\n    return run",
    );
    let rebound = format!("def external(value):\n    return value * 3\n\n{rebound}");
    check_python_captured_callable_dispatch(&rebound, true);
}

fn check_python_captured_callable_dispatch(source: &str, choice_rebound: bool) {
    let fixture = ProjectFixture::new(
        ["current.py", "other.py"],
        [
            source,
            "def choose(value):\n    return value * 2\n\ndef cached(value):\n    return value\n",
        ],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let doc = output.document();
    let file = fixture.sources[0].span().file();
    let owner = doc
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Function && entity.canonical_name == "run")
        .unwrap()
        .id;
    for (name, at, wrapped) in [
        ("choose", "choose(value)\n", choice_rebound),
        ("cached", "cached(selected)", true),
    ] {
        let start = source.find(&format!("def {name}")).unwrap() + 4;
        let authored = span(file, start, start + name.len());
        let OccurrenceTarget::Resolved { symbol: target } = doc
            .occurrences
            .iter()
            .find(|site| site.role == OccurrenceRole::Definition && site.source.span() == authored)
            .expect("written callable declaration")
            .target
        else {
            panic!("written callable has no symbol")
        };
        let written = source.rfind(at).unwrap();
        let call_span = span(file, written, written + name.len());
        for role in [
            OccurrenceRole::Reference,
            OccurrenceRole::Read,
            OccurrenceRole::CallSite,
        ] {
            let selected: Vec<_> = doc
                .occurrences
                .iter()
                .filter(|site| site.role == role && site.source.span() == call_span)
                .collect();
            let [site] = selected.as_slice() else {
                panic!("expected unique {role:?} for {name}")
            };
            assert_eq!(site.enclosing, Some(owner));
            if role == OccurrenceRole::CallSite && wrapped {
                assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
                assert!(!doc.relations.iter().any(|edge| {
                    edge.predicate == RelationPredicate::Calls
                        && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(site.id)
                }));
            } else {
                assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: target });
            }
        }
    }
}

#[test]
fn python_written_module_variables_bind_operand_reads_without_qualifying_invocation() {
    let source = "value = 1\nvalue()\n";
    let fixture = ProjectFixture::new(["written.py"], [source], SemanticProjectLanguage::Python);
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let variable = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "value")
        .unwrap();
    let start = u64::try_from(source.rfind("value").unwrap()).unwrap();
    for role in [
        OccurrenceRole::Reference,
        OccurrenceRole::Read,
        OccurrenceRole::CallSite,
    ] {
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == role
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 5
            })
            .collect();
        let [site] = sites.as_slice() else {
            panic!("expected exactly one {role:?} at the written callee");
        };
        if role == OccurrenceRole::CallSite {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        } else {
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved {
                    symbol: variable.id
                }
            );
        }
    }
    assert!(
        !document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Calls
                && edge.object == rootlight_ir::RelationEndpoint::Entity(variable.id))
    );
    assert_eq!(
        document.files[0].content_hash,
        content_hash(source.as_bytes())
    );
    for domain in [
        FactDomain::Entities,
        FactDomain::Occurrences,
        FactDomain::Relations,
    ] {
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == domain
                    && gap.detail.starts_with("python-written-assignment-")
                    && gap.detail.ends_with("unavailable"))
        );
    }
}

#[test]
fn python_project_reassigned_module_name_is_an_explicit_gap_instead_of_per_write_entities() {
    let source = "value = 1\nvalue = 2\n";
    let fixture = ProjectFixture::new(["written.py"], [source], SemanticProjectLanguage::Python);
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    assert!(
        !document
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "value")
    );
    for domain in [
        FactDomain::Entities,
        FactDomain::Occurrences,
        FactDomain::Relations,
    ] {
        assert!(document.skipped_regions.iter().any(|gap| gap.domain == domain
            && gap.detail == "python-written-module-assignment-name-uniqueness-syntax-or-complete-native-proof-unavailable"));
    }
}

#[test]
fn go_function_value_arguments_keep_the_enclosing_consumer_and_reference() {
    for (target, owner) in [
        ("GenerateHandler", "RegisterRoutes"),
        ("endpoint", "register"),
    ] {
        let source = format!(
            "package sample\nfunc {target}(){{}};func {owner}(){{ receiver.Accept({target}) }}\n"
        );
        let fixture = ProjectFixture::new(
            ["server/handlers.go"],
            [source.as_str()],
            SemanticProjectLanguage::Go,
        );
        let output = analyze_with_real_parser(&fixture);
        let target = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.display_name == target)
            .unwrap();
        let owner = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.display_name == owner)
            .unwrap();
        let sites: Vec<_> = output
            .document()
            .occurrences
            .iter()
            .filter(|site| site.syntax_kind == "go.function_value.reference")
            .collect();
        assert_eq!(sites.len(), 1);
        let site = sites[0];
        assert_eq!(site.role, OccurrenceRole::Reference);
        assert_eq!(site.enclosing, Some(owner.id));
        assert_eq!(
            site.target,
            OccurrenceTarget::Resolved { symbol: target.id }
        );
        assert!(
            output
                .document()
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == rootlight_ir::RelationEndpoint::Occurrence(site.id)
                    && edge.object == rootlight_ir::RelationEndpoint::Entity(target.id))
        );
        assert!(
            !output
                .document()
                .occurrences
                .iter()
                .any(|other| other.enclosing == Some(owner.id)
                    && other.role == OccurrenceRole::CallSite
                    && other.target == OccurrenceTarget::Resolved { symbol: target.id })
        );
    }
}

#[path = "project_semantic_adapters/go_package_bindings.rs"]
mod go_package_bindings;

#[test]
fn unproved_ecmascript_invocations_never_become_project_function_calls() {
    let source = "export function target() { return 0 }\nfunction caller() { new target(); (target)(); holder[key](); target!(); import('./other'); }\n";
    for language in [
        SemanticProjectLanguage::JavaScript,
        SemanticProjectLanguage::TypeScript,
    ] {
        let fixture = ProjectFixture::new(["src/main.ts"], [source], language);
        let output = analyze_with_real_parser(&fixture);
        let forbidden: Vec<_> = [
            "target();",
            "(target)();",
            "holder[key]();",
            "target!();",
            "import('./other')",
        ]
        .iter()
        .map(|marker| u64::try_from(source.find(marker).unwrap()).unwrap())
        .collect();
        assert!(
            !output.document().relations.iter().any(|edge| {
                matches!(
                    edge.predicate,
                    RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                ) && edge
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| forbidden.contains(&source.span().start_byte()))
            }),
            "{language:?}: {:?}",
            output.document().relations
        );
        let start = u64::try_from(source.find("target();").unwrap()).unwrap();
        assert!(
            output.document().occurrences.iter().any(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + 6
            }),
            "the independent constructor-name Reference remains available"
        );
    }
}

#[test]
fn javascript_static_object_fields_remain_native_without_project_name_fallback() {
    let source = "const value = 1, key = 2, shorthand = 3, peer = {};\nexport const object = { token: value, 'quoted-key': value, 4: value, nested: { inner: value }, [key]: value, shorthand, ...peer, render(argument) { return argument } };\nexport const bare = token;\n";
    let fixture = ProjectFixture::new(
        ["src/object-fields.js"],
        [source],
        SemanticProjectLanguage::JavaScript,
    );
    let project = analyze_with_real_parser(&fixture);
    let parser = Arc::new(real_parser());
    let frontend = TreeSitterAnalyzer::new(
        parser,
        producer_identity(),
        LanguageId::new("javascript").unwrap(),
        "javascript",
        content_hash(b"real-parser-binary"),
    )
    .unwrap();
    let budget = real_parser_limits();
    let request = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
        LanguageId::new("javascript").unwrap(),
        EncodingId::utf8(),
        Vec::new(),
        AnalysisTier::TierD,
        fixture.build_context,
        &budget,
    )
    .unwrap()
    .with_generated_status(false);
    let native = execute_analysis(
        &frontend,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    assert_eq!(
        native
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field)
            .count(),
        6
    );
    assert!(
        !project
            .document()
            .entities
            .iter()
            .any(|entity| entity.kind == EntityKind::Field
                || entity.canonical_name == "<object-literal>")
    );
    for (marker, skip, name) in [
        ("[key]", 1, "key"),
        ("shorthand,", 0, "shorthand"),
        ("...peer", 3, "peer"),
    ] {
        let start = u64::try_from(source.find(marker).unwrap() + skip).unwrap();
        let variable = project
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == name)
            .unwrap();
        let reference = project
            .document()
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source.span().start_byte() == start
                    && site.source.span().end_byte() == start + u64::try_from(name.len()).unwrap()
            })
            .unwrap();
        assert_eq!(
            reference.target,
            OccurrenceTarget::Resolved {
                symbol: variable.id
            }
        );
    }
    let bare_start = u64::try_from(source.rfind("token;").unwrap()).unwrap();
    let bare = project
        .document()
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Reference && site.source.span().start_byte() == bare_start
        })
        .unwrap();
    assert!(matches!(bare.target, OccurrenceTarget::Unresolved { .. }));
    let name_start = u64::try_from(source.find("token: value").unwrap()).unwrap();
    assert!(
        !project
            .document()
            .occurrences
            .iter()
            .any(|site| site.source.span().start_byte() == name_start
                && site.source.span().end_byte() == name_start + 5)
    );
    for member in ["[key]: value", "...peer"] {
        let start = u64::try_from(source.find(member).unwrap()).unwrap();
        let end = start + u64::try_from(member.trim_end_matches(',').len()).unwrap();
        assert!(
            native
                .document()
                .skipped_regions
                .iter()
                .any(
                    |gap| gap.detail == "javascript-object-member-structure-unavailable"
                        && gap.source.span().start_byte() == start
                        && gap.source.span().end_byte() == end
                )
        );
    }
    let native_method = native
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "render")
        .unwrap();
    let project_method = project
        .document()
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "render")
        .unwrap();
    assert_eq!(native_method.id, project_method.id);
    assert_eq!(native_method.container, project_method.container);
    for document in [native.document(), project.document()] {
        assert!(
            document.entities.iter().any(
                |entity| entity.kind == EntityKind::Method && entity.canonical_name == "render"
            )
        );
        assert!(!document.extensions.iter().any(
            |extension| extension.namespace == rootlight_ir::TYPESCRIPT_OBJECT_SPREAD_NAMESPACE
        ));
    }
}

#[test]
fn source_type_literal_method_signatures_are_owned_by_the_native_bundle() {
    let source = concat!(
        "interface Carrier {\n",
        "  compile(template: string): { render<T>(element: T): Value; ",
        "render(alternate: string): Value };\n",
        "  direct(peer: Value): Value;\n",
        "}\n",
        "type Independent = { legacy(independent: Value): Value };\n",
        "declare const registry: { capacity: Value; addMatchers(matchers: Value): void };\n",
        "interface Static { util: { enabled: boolean; warn(message: Value): void }; }\n",
        "type Value = string;\n",
    );
    let fixture = ProjectFixture::new(
        ["src/type-literal-methods.ts"],
        [source],
        SemanticProjectLanguage::TypeScript,
    );
    let project = analyze_with_real_parser(&fixture);
    let frontend = TreeSitterAnalyzer::new(
        Arc::new(real_parser()),
        producer_identity(),
        LanguageId::new("typescript").unwrap(),
        "typescript",
        content_hash(b"real-parser-binary"),
    )
    .unwrap();
    let budget = real_parser_limits();
    let request = AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshots[0], &fixture.sources[0]).unwrap(),
        LanguageId::new("typescript").unwrap(),
        EncodingId::utf8(),
        Vec::new(),
        AnalysisTier::TierD,
        fixture.build_context,
        &budget,
    )
    .unwrap()
    .with_generated_status(false);
    let native = execute_analysis(
        &frontend,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let project = project.document();
    let native = native.document();
    for name in [
        "render",
        "element",
        "alternate",
        "T",
        "addMatchers",
        "matchers",
        "warn",
        "message",
    ] {
        assert!(
            !project
                .entities
                .iter()
                .any(|entity| entity.canonical_name == name),
            "project duplicate {name}"
        );
    }
    for (kind, name) in [
        (EntityKind::Method, "compile"),
        (EntityKind::Method, "direct"),
        (EntityKind::Method, "legacy"),
        (EntityKind::Parameter, "peer"),
        (EntityKind::Parameter, "independent"),
        (EntityKind::Variable, "registry"),
        (EntityKind::Field, "capacity"),
        (EntityKind::Field, "util"),
        (EntityKind::Field, "enabled"),
    ] {
        assert_eq!(
            project
                .entities
                .iter()
                .filter(|entity| entity.kind == kind && entity.canonical_name == name)
                .count(),
            1,
            "project peer {name}"
        );
    }
    let named = project
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::TypeAlias && entity.canonical_name == "Independent"
        })
        .unwrap();
    let legacy = project
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "legacy")
        .unwrap();
    assert_eq!(legacy.tier, rootlight_ir::AnalysisTier::TierB);
    assert_eq!(
        legacy.container,
        Some(rootlight_ir::ContainerRef::Entity(named.id))
    );
    let overloads = native
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "render")
        .collect::<Vec<_>>();
    let [first, second] = overloads.as_slice() else {
        panic!("two written native overloads: {overloads:?}")
    };
    assert_ne!(first.id, second.id);
    assert_eq!(first.container, second.container);
    let Some(rootlight_ir::ContainerRef::Entity(shape)) = first.container else {
        panic!("source literal owner")
    };
    assert!(
        native
            .entities
            .iter()
            .any(|entity| entity.id == shape && entity.canonical_name == "<type-literal>")
    );
    for marker in [
        "render<T>(element: T): Value",
        "render(alternate: string): Value",
        "direct(peer: Value): Value",
    ] {
        let name =
            u64::try_from(source.find(marker).unwrap() + marker.rfind("Value").unwrap()).unwrap();
        let count = |document: &rootlight_ir::NormalizedIrDocument| {
            document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::TypeUse
                        && site.source.span().start_byte() == name
                        && site.source.span().end_byte() == name + 5
                })
                .count()
        };
        assert_eq!(count(native), 1, "native TypeUse {marker}");
        assert_eq!(
            count(project),
            usize::from(marker.starts_with("direct")),
            "project TypeUse {marker}"
        );
    }
}

#[test]
fn direct_quoted_interface_fields_preserve_their_project_declarations() {
    const LABEL: &str = "typescript.interface_property.string.definition";
    let source = concat!(
        "// café 😀\r\n",
        "interface Aria { readonly 'aria-label'?: string; \"plain\": number; ",
        r"'es\u0063aped-name': boolean; ",
        "value: 'type-decoy'; }\r\n",
        "interface Vector { \"aria-label\": number; ['computed-decoy']: string; }\r\n",
        "type Alias = { 'alias-decoy': boolean };\r\n",
        "const value = 'value-decoy';\r\n",
        "unknownReceiver.plain;\r\n",
    );
    for path in ["src/interfaces.ts", "src/interfaces.tsx"] {
        let fixture = ProjectFixture::new([path], [source], SemanticProjectLanguage::TypeScript);
        let output = analyze_with_real_parser(&fixture);
        let document = output.document();
        let file = fixture.sources[0].span().file();
        let span_for = |text: &str| {
            let start = u64::try_from(source.find(text).unwrap()).unwrap();
            SourceSpan::new(file, start, start + u64::try_from(text.len()).unwrap()).unwrap()
        };
        let mut symbols = BTreeSet::new();
        for (written, canonical, owner, declaration) in [
            (
                "'aria-label'",
                "aria-label",
                "Aria",
                "readonly 'aria-label'?: string",
            ),
            ("\"plain\"", "plain", "Aria", "\"plain\": number"),
            (
                r"'es\u0063aped-name'",
                "escaped-name",
                "Aria",
                r"'es\u0063aped-name': boolean",
            ),
            (
                "\"aria-label\"",
                "aria-label",
                "Vector",
                "\"aria-label\": number",
            ),
        ] {
            let owner = document
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Interface && entity.canonical_name == owner
                })
                .unwrap();
            let fields: Vec<_> = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Field
                        && entity.canonical_name == canonical
                        && entity.container == Some(rootlight_ir::ContainerRef::Entity(owner.id))
                })
                .collect();
            let [field] = fields.as_slice() else {
                panic!("one exact project Field for {written}");
            };
            assert!(symbols.insert(field.id));
            assert_eq!(field.display_name, written);
            let full = field.evidence.source.as_ref().unwrap();
            assert_eq!(full.span(), span_for(declaration));
            assert_eq!(full.content_hash(), content_hash(source.as_bytes()));
            let definitions: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.source.span() == span_for(written)
                        && site.role == OccurrenceRole::Definition
                })
                .collect();
            let [definition] = definitions.as_slice() else {
                panic!("one exact project Definition for {written}");
            };
            assert_eq!(definition.syntax_kind, LABEL);
            assert_eq!(
                definition.target,
                OccurrenceTarget::Resolved { symbol: field.id }
            );
            assert_eq!(definition.enclosing, Some(owner.id));
            assert_eq!(definition.evidence.source.as_ref(), Some(full));
            assert_eq!(definition.source.content_hash(), full.content_hash());
            assert_eq!(
                definition.syntactic_text_hash,
                content_hash(written.as_bytes())
            );
            assert_eq!(
                document
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.predicate == RelationPredicate::Contains
                            && edge.object == rootlight_ir::RelationEndpoint::Entity(field.id)
                            && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner.id)
                            && edge.evidence.source.as_ref() == Some(full)
                    })
                    .count(),
                1
            );
            assert!(!document.entities.iter().any(|entity| {
                entity.kind == EntityKind::Field && entity.canonical_name == written
            }));
        }
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| site.syntax_kind == LABEL)
                .count(),
            4
        );
        for decoy in [
            "'type-decoy'",
            "'computed-decoy'",
            "'alias-decoy'",
            "'value-decoy'",
        ] {
            assert!(!document.occurrences.iter().any(|site| {
                site.source.span() == span_for(decoy) && site.syntax_kind == LABEL
            }));
        }
        let unknown_property = u64::try_from(source.rfind("plain").unwrap()).unwrap();
        assert!(!document.occurrences.iter().any(|site| {
            site.source.span().start_byte() == unknown_property
                && match &site.target {
                    OccurrenceTarget::Resolved { symbol } => symbols.contains(symbol),
                    OccurrenceTarget::Candidates {
                        symbols: candidates,
                        ..
                    } => candidates.iter().any(|symbol| symbols.contains(symbol)),
                    OccurrenceTarget::Unresolved { .. } => false,
                }
        }));
    }
}

#[test]
fn lexical_value_reads_keep_shadow_boundaries_and_dynamic_members() {
    let source = "function outer(box, index) { let local = box; consume(local[index].shade, index); { let index = 1; consume(index); } return local; }";
    let fixture = ProjectFixture::new(
        ["src/reads.ts"],
        [source],
        SemanticProjectLanguage::TypeScript,
    );
    let result = analyze_with_real_parser(&fixture);
    let doc = result.document();
    let mut bindings = Vec::new();
    for (context, name) in [
        ("local[index]", "local"),
        ("local[index]", "index"),
        ("shade, index", "index"),
        ("consume(index)", "index"),
        ("return local", "local"),
    ] {
        let start =
            u64::try_from(source.find(context).unwrap() + context.find(name).unwrap()).unwrap();
        let sites = doc
            .occurrences
            .iter()
            .filter(|o| o.source.span().start_byte() == start)
            .collect::<Vec<_>>();
        let read = sites
            .iter()
            .find(|o| o.role == OccurrenceRole::Read)
            .unwrap();
        let reference = sites
            .iter()
            .find(|o| o.role == OccurrenceRole::Reference)
            .unwrap();
        assert_eq!(read.target, reference.target);
        let OccurrenceTarget::Resolved { symbol } = read.target else {
            panic!("{context}");
        };
        assert!(doc.relations.iter().any(|edge| edge.subject
            == rootlight_ir::RelationEndpoint::Occurrence(read.id)
            && edge.predicate == RelationPredicate::Reads
            && edge.object == rootlight_ir::RelationEndpoint::Entity(symbol)));
        bindings.push(symbol);
    }
    assert_eq!(bindings[0], bindings[4]);
    assert_eq!(bindings[1], bindings[2]);
    assert_ne!(bindings[1], bindings[3]);
    assert!(
        !doc.occurrences
            .iter()
            .any(|o| o.role == OccurrenceRole::Read
                && o.source.span().start_byte()
                    == u64::try_from(source.find("shade").unwrap()).unwrap())
    );
    rootlight_ir::validate_ir_document(
        doc,
        real_parser_limits().ir(),
        &ExtensionSupport::default(),
    )
    .unwrap();
}

#[test]
fn repeated_function_vars_keep_all_written_effect_targets() {
    use rootlight_ir::RelationEndpoint;

    let source = "function scan(flag) { if (flag) { var cursor = 1; } else { var cursor = 0; } { let cursor = 8; observe(cursor); } cursor++; return cursor; } function other() { var cursor = 5; return cursor; }";
    for (path, language) in [
        ("src/repeated.js", SemanticProjectLanguage::JavaScript),
        ("src/repeated.ts", SemanticProjectLanguage::TypeScript),
    ] {
        let fixture = ProjectFixture::new([path], [source], language);
        let result = analyze_with_real_parser(&fixture);
        let resolved = rootlight_resolve::ResolutionEngine::default()
            .apply_document(
                result.document().clone(),
                rootlight_resolve::ResolverFactContext::new(content_hash(source.as_bytes())),
                &Cancellation::new(),
            )
            .unwrap();
        let document = &resolved;
        let end =
            |prefix: &str| u64::try_from(source.find(prefix).unwrap() + prefix.len()).unwrap();
        let at = |start, role| {
            let mut sites = document
                .occurrences
                .iter()
                .filter(|row| row.role == role && row.source.span().start_byte() == start);
            let row = sites.next().unwrap();
            assert!(sites.next().is_none());
            row
        };
        let var = |start| {
            let OccurrenceTarget::Resolved { symbol } =
                at(start, OccurrenceRole::Definition).target
            else {
                panic!("expected a written declaration at {start}");
            };
            symbol
        };
        let declarations = BTreeSet::from([var(end("{ var ")), var(end("else { var "))]);
        assert_eq!(declarations.len(), 2);
        let wanted = OccurrenceTarget::Candidates {
            symbols: declarations.iter().copied().collect(),
            total_count: 2,
            completeness: CoverageStatus::Complete,
        };
        for (start, role, predicate) in [
            (
                end("observe(cursor); } "),
                OccurrenceRole::Read,
                RelationPredicate::Reads,
            ),
            (
                end("observe(cursor); } "),
                OccurrenceRole::Write,
                RelationPredicate::Writes,
            ),
            (
                end("cursor++; return "),
                OccurrenceRole::Read,
                RelationPredicate::Reads,
            ),
        ] {
            assert_eq!(at(start, OccurrenceRole::Reference).target, wanted);
            let effect = at(start, role);
            assert_eq!(effect.source.span().end_byte(), start + 6);
            assert_eq!(effect.target, wanted);
            let operation = effect.evidence.source.as_ref().unwrap();
            let bytes = &source.as_bytes()[usize::try_from(operation.span().start_byte()).unwrap()
                ..usize::try_from(operation.span().end_byte()).unwrap()];
            assert!(matches!(bytes, b"cursor++" | b"return cursor;"));
            let targets = document
                .relations
                .iter()
                .filter_map(|edge| {
                    if edge.subject == RelationEndpoint::Occurrence(effect.id)
                        && edge.predicate == predicate
                    {
                        assert_eq!(edge.evidence.source.as_ref(), Some(operation));
                        let RelationEndpoint::Entity(symbol) = edge.object else {
                            panic!("expected an entity target");
                        };
                        Some(symbol)
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>();
            assert_eq!(targets.len(), 2);
            assert_eq!(targets.into_iter().collect::<BTreeSet<_>>(), declarations);
        }
        for (start, declaration) in [
            (end("observe("), end("{ let ")),
            (
                end("{ var cursor = 5; return "),
                end("function other() { var "),
            ),
        ] {
            assert_eq!(
                at(start, OccurrenceRole::Read).target,
                OccurrenceTarget::Resolved {
                    symbol: var(declaration)
                }
            );
        }
        rootlight_ir::validate_ir_document(
            document,
            real_parser_limits().ir(),
            &ExtensionSupport::default(),
        )
        .unwrap();
    }
}

#[test]
fn generic_arguments_use_their_own_callback_variable() {
    let source = "test(() => { const Item = widget({ setup() {} }); check<View>(Item); }); test(() => { const Item = widget({}); check<View>(Item); });";
    let fixture = ProjectFixture::new(
        ["src/check.tsx"],
        [source],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let doc = output.document();
    let mut targets = Vec::new();
    for ((decl, _), (use_at, _)) in source
        .match_indices("Item =")
        .zip(source.match_indices("(Item)"))
    {
        let expected = doc
            .occurrences
            .iter()
            .find(|o| {
                o.role == OccurrenceRole::Definition
                    && o.source.span().start_byte() == u64::try_from(decl).unwrap()
            })
            .unwrap();
        let OccurrenceTarget::Resolved { symbol } = expected.target else {
            panic!("variable definition");
        };
        for role in [OccurrenceRole::Reference, OccurrenceRole::Read] {
            let found: Vec<_> = doc
                .occurrences
                .iter()
                .filter(|o| {
                    o.role == role
                        && o.source.span().start_byte() == u64::try_from(use_at + 1).unwrap()
                })
                .collect();
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].target, expected.target);
        }
        targets.push(symbol);
    }
    assert_eq!(targets.len(), 2);
    assert_ne!(targets[0], targets[1]);
}

#[test]
fn with_object_prevents_project_binding_of_identifier_effects() {
    let source =
        "function scan(value, bag) { with (bag) { consume(value); value++; } consume(value); }";
    let fixture = ProjectFixture::new(
        ["src/check.js"],
        [source],
        SemanticProjectLanguage::JavaScript,
    );
    let result = analyze_with_real_parser(&fixture);
    let doc = result.document();
    let inner = source.find("consume(value)").unwrap() + "consume(".len();
    let update = source.find("value++").unwrap();
    let outer = source.rfind("consume(value)").unwrap() + "consume(".len();
    let at = |start: usize, role| {
        doc.occurrences
            .iter()
            .filter(move |o| {
                o.role == role && o.source.span().start_byte() == u64::try_from(start).unwrap()
            })
            .count()
    };
    assert_eq!(at(inner, OccurrenceRole::Read), 0);
    assert_eq!(at(update, OccurrenceRole::Read), 0);
    assert_eq!(at(update, OccurrenceRole::Write), 0);
    assert_eq!(at(outer, OccurrenceRole::Read), 1);
}

#[test]
fn identifier_effects_join_only_the_matching_visible_lexical_binding() {
    let source = concat!(
        "export let local = 0; function run() { ",
        "local = 1; local += 2; local &&= 3; ++local; local--; } ",
        "function sibling(local) { local ||= 4; return local; }",
    );
    for language in [
        SemanticProjectLanguage::TypeScript,
        SemanticProjectLanguage::JavaScript,
    ] {
        let suffix = if language == SemanticProjectLanguage::TypeScript {
            "ts"
        } else {
            "js"
        };
        let path = format!("src/effects.{suffix}");
        let fixture = ProjectFixture::new([path.as_str()], [source], language);
        let output = analyze_with_real_parser(&fixture);
        assert!(
            !output
                .document()
                .occurrences
                .iter()
                .any(|site| site.syntax_kind.contains(".unproved_identifier_"))
        );
        let mut targets = Vec::new();
        for (marker, skip) in [
            ("local = 1", 0usize),
            ("local += 2", 0),
            ("local &&= 3", 0),
            ("++local", 2),
            ("local--", 0),
            ("local ||= 4", 0),
        ] {
            let start = u64::try_from(source.find(marker).unwrap() + skip).unwrap();
            let references = output
                .document()
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == start + 5
                })
                .collect::<Vec<_>>();
            assert_eq!(references.len(), 1, "{marker}");
            let OccurrenceTarget::Resolved { symbol } = references[0].target else {
                panic!("the ordinary written name keeps its independent project binding");
            };
            let expected = if marker == "local = 1" {
                vec![OccurrenceRole::Write]
            } else {
                vec![OccurrenceRole::Read, OccurrenceRole::Write]
            };
            for role in expected {
                let effect = output
                    .document()
                    .occurrences
                    .iter()
                    .find(|site| site.role == role && site.source == references[0].source)
                    .unwrap_or_else(|| panic!("{marker}: {role:?}"));
                assert_eq!(effect.target, references[0].target);
                assert_eq!(
                    effect.evidence.derivation,
                    vec![rootlight_ir::FactRef::Fact(references[0].id)]
                );
            }
            targets.push(symbol);
        }
        assert!(targets[..5].iter().all(|target| *target == targets[0]));
        assert_ne!(
            targets[5], targets[0],
            "the sibling formal keeps its own scope"
        );
        assert_eq!(
            output
                .document()
                .entities
                .iter()
                .filter(|entity| entity.canonical_name == "local"
                    && matches!(entity.kind, EntityKind::Variable | EntityKind::Parameter))
                .count(),
            2
        );
        rootlight_ir::validate_ir_document(
            output.document(),
            real_parser_limits().ir(),
            &ExtensionSupport::default(),
        )
        .unwrap();
    }
}

#[test]
fn javascript_bound_constructor_keeps_its_project_declaration_identity() {
    let source = "(function(){var Vessel=function(n){this.value=n;};return new Vessel(1);})()";
    let fixture = ProjectFixture::new(
        ["src/constructor.js"],
        [source],
        SemanticProjectLanguage::JavaScript,
    );
    assert_real_parser_symbol_identity(
        &fixture,
        "javascript",
        &[
            (EntityKind::Variable, "Vessel"),
            (EntityKind::Function, "<anonymous>"),
        ],
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let start = u64::try_from(source.find("function(n)").unwrap()).unwrap();
    let written = document
        .entities
        .iter()
        .find(|entity| {
            entity.canonical_name == "<anonymous>"
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().start_byte() == start)
        })
        .unwrap();
    assert!(document.occurrences.iter().any(|site| {
        site.role == OccurrenceRole::Definition
            && site.source.span().start_byte() == start
            && site.source.span().end_byte() == start + 8
            && site.target == (OccurrenceTarget::Resolved { symbol: written.id })
    }));
    assert!(!document.occurrences.iter().any(|site| {
        site.role == OccurrenceRole::CallSite
            && site.syntax_kind == "javascript.bound_function_constructor.call"
    }));
}

#[test]
fn jsx_components_and_callable_values_bind_to_their_written_lexical_declarations() {
    let source = "enum Mode { Live } class Panel {} function paint() {} function view(Widget, UI) { const element = <Widget flag><UI.Card /></Widget>; const flags = <widget Widget={Widget}/>; return [paint, Panel, Mode, element, flags]; }";
    let fixture = ProjectFixture::new(
        ["src/view.tsx"],
        [source],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let at = |context: &str, field: &str| {
        u64::try_from(source.find(context).unwrap() + context.find(field).unwrap()).unwrap()
    };
    for (decl, usage, field) in [
        ("enum Mode", "Panel, Mode", "Mode"),
        ("class Panel", "paint, Panel", "Panel"),
        ("function paint", "[paint", "paint"),
        ("view(Widget", "<Widget flag", "Widget"),
        ("Widget, UI", "UI.Card", "UI"),
        ("view(Widget", "{Widget}", "Widget"),
    ] {
        let expected = document
            .occurrences
            .iter()
            .find(|o| {
                o.role == OccurrenceRole::Definition
                    && o.source.span().start_byte() == at(decl, field)
            })
            .unwrap();
        assert!(matches!(expected.target, OccurrenceTarget::Resolved { .. }));
        for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
            let uses: Vec<_> = document
                .occurrences
                .iter()
                .filter(|o| {
                    o.role == role
                        && o.source.span().start_byte() == at(usage, field)
                        && o.source.span().end_byte() == at(usage, field) + field.len() as u64
                })
                .collect();
            assert_eq!(uses.len(), 1, "{usage} {role:?}");
            assert_eq!(uses[0].target, expected.target, "{usage} {role:?}");
        }
    }
    for (usage, field) in [
        ("</Widget>", "Widget"),
        ("<widget", "widget"),
        ("Widget={", "Widget"),
    ] {
        assert!(
            !document.occurrences.iter().any(|o| matches!(
                o.role,
                OccurrenceRole::Read | OccurrenceRole::Reference
            ) && o.source.span().start_byte()
                == at(usage, field)),
            "{usage}"
        );
    }
}
