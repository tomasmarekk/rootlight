//! Declaration identity retains written overload headers and static method roles.
//! Formal signatures and runtime call certainty keep their existing boundaries.

use super::*;
use rootlight_adapter_sdk::{ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse};
use rootlight_ir::{ContainerRef, EntityRecord, FactRef, LexicalEvidenceKind};

const REF: &[u8] = include_bytes!(
    "../fixtures/typescript_function_type_return_properties/src/v3/reactivity/ref.ts"
);
const VUE: &[u8] =
    include_bytes!("../fixtures/typescript_nested_class_properties/types/test/vue-test.ts");

fn case(path: &'static str) -> LanguageCase {
    LanguageCase {
        path,
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
}

fn frame(path: &'static str, bytes: &[u8]) -> (Fixture, ParseOutput, AnalysisOutput) {
    let fixture = Fixture::new(case(path), bytes);
    let provider = Arc::new(
        TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap()).unwrap(),
    );
    let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let input = request(&fixture.snapshot, &fixture.source, case(path), &budget);
    let parsed = execute_parse(
        provider.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let output = analyze(
        &analyzer(&provider, case(path)),
        &input,
        &ExtensionSupport::default(),
    );
    assert_eq!(
        parsed.report().coverage().status(),
        CoverageStatus::Complete
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(fixture.snapshot.content(), bytes);
    assert_eq!(
        output.document().files[0].evidence.source.as_ref(),
        Some(&fixture.source)
    );
    (fixture, parsed, output)
}

#[test]
fn direct_module_constructor_uses_the_exact_written_class_and_call_site() {
    let bytes =
        b"export class Capsule {}\nconst local = new Capsule();\nconst other = new External();\n";
    let (_, _, output) = frame("src/direct-constructors.ts", bytes);
    let document = output.document();
    let class = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Capsule")
        .unwrap();
    let site = |name: &str| {
        let hits = document
            .occurrences
            .iter()
            .filter(|row| {
                row.role == OccurrenceRole::CallSite && text(bytes, row.source.span()) == name
            })
            .collect::<Vec<_>>();
        let [hit] = hits.as_slice() else {
            panic!("one written constructor site for {name}: {hits:?}");
        };
        *hit
    };
    let local = site("Capsule");
    assert_eq!(
        local.syntax_kind,
        "typescript.direct_module_constructor.call"
    );
    assert_eq!(
        local.target,
        OccurrenceTarget::Resolved { symbol: class.id }
    );
    assert_eq!(
        document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Calls
                    && edge.subject == RelationEndpoint::Occurrence(local.id)
                    && edge.object == RelationEndpoint::Entity(class.id)
                    && edge.evidence.source.as_ref() == Some(&local.source)
            })
            .count(),
        1
    );
    let external = site("External");
    assert_eq!(external.syntax_kind, "typescript.unproved_constructor.call");
    assert!(matches!(
        external.target,
        OccurrenceTarget::Unresolved { .. }
    ));
    assert!(!document.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::Calls
            && edge.subject == RelationEndpoint::Occurrence(external.id)
    }));
}

fn contains(outer: SourceSpan, inner: SourceSpan) -> bool {
    outer.file() == inner.file()
        && outer.start_byte() <= inner.start_byte()
        && inner.end_byte() <= outer.end_byte()
}

fn text(bytes: &[u8], span: SourceSpan) -> &str {
    std::str::from_utf8(
        &bytes[usize::try_from(span.start_byte()).unwrap()
            ..usize::try_from(span.end_byte()).unwrap()],
    )
    .unwrap()
}

fn parents(parsed: &ParseOutput, fact: &SyntaxFact) -> Vec<u64> {
    let mut result = Vec::new();
    let mut parent = fact.parent();
    while let Some(id) = parent {
        assert!(!result.contains(&id), "native ancestry is finite");
        result.push(id);
        parent = parsed
            .facts()
            .iter()
            .find(|fact| fact.local_id() == id)
            .unwrap()
            .parent();
    }
    result
}

struct Carrier<'a> {
    declaration: &'a SyntaxFact,
    name: &'a SyntaxFact,
    formals: &'a SyntaxFact,
    scope: &'a SyntaxFact,
}

fn carrier<'a>(parsed: &'a ParseOutput, bytes: &[u8], name_start: usize) -> Carrier<'a> {
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && fact.syntax_kind().as_str().ends_with(".definition")
                && fact.span().start_byte() == u64::try_from(name_start).unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        names.len(),
        1,
        "one raw own NAME Definition at {name_start}"
    );
    let name = names[0];
    let declaration = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.local_id() == name.parent().unwrap() && fact.kind() == SyntaxFactKind::Declaration
        })
        .unwrap();
    assert!(matches!(
        declaration.syntax_kind().as_str(),
        "typescript.function.declaration"
            | "typescript.function_signature.declaration"
            | "typescript.method.declaration"
    ));
    assert!(contains(declaration.span(), name.span()));
    let scopes = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Scope
                && fact.span() == declaration.span()
                && declaration.parent() == Some(fact.local_id())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        scopes.len(),
        1,
        "the callable owns its exact FULL native Scope"
    );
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
    assert_eq!(
        formals.parent(),
        Some(declaration.local_id()),
        "own formal-list certificate"
    );
    assert!(text(bytes, formals.span()).starts_with('('));
    assert!(text(bytes, formals.span()).ends_with(')'));
    let ancestors = parents(parsed, declaration);
    assert!(
        ancestors.iter().any(|id| parsed
            .facts()
            .iter()
            .any(|fact| { fact.local_id() == *id && fact.kind() == SyntaxFactKind::Module })),
        "every callable has an actual native Module ancestor"
    );
    Carrier {
        declaration,
        name,
        formals,
        scope: scopes[0],
    }
}

fn binding<'a>(
    fixture: &Fixture,
    output: &'a AnalysisOutput,
    name: &SyntaxFact,
    full: SourceSpan,
    kind: EntityKind,
) -> &'a EntityRecord {
    let sites = output
        .document()
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && site.source.span() == name.span())
        .collect::<Vec<_>>();
    assert_eq!(
        sites.len(),
        1,
        "one source-owned {kind:?} at {:?}",
        name.span()
    );
    let site = sites[0];
    assert_eq!(site.source.content_hash(), fixture.source.content_hash());
    assert_eq!(site.evidence.source.as_ref().unwrap().span(), full);
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        panic!("own NAME Definition resolves")
    };
    let entity = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(entity.kind, kind);
    assert_eq!(entity.evidence.source.as_ref().unwrap().span(), full);
    assert_eq!(
        entity.canonical_name,
        text(fixture.snapshot.content(), name.span())
    );
    let Some(ContainerRef::Entity(parent)) = entity.container else {
        panic!("actual semantic parent")
    };
    assert_eq!(site.enclosing, Some(parent));
    assert_eq!(
        output
            .document()
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == RelationEndpoint::Entity(parent)
                    && edge.object == RelationEndpoint::Entity(symbol)
                    && edge
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span() == full)
            })
            .count(),
        1
    );
    entity
}

fn callable<'a>(
    fixture: &Fixture,
    output: &'a AnalysisOutput,
    carrier: &Carrier<'_>,
) -> &'a EntityRecord {
    let kind = if carrier.declaration.syntax_kind().as_str() == "typescript.method.declaration" {
        EntityKind::Method
    } else {
        EntityKind::Function
    };
    let entity = binding(
        fixture,
        output,
        carrier.name,
        carrier.declaration.span(),
        kind,
    );
    let signatures = output
        .document()
        .extensions
        .iter()
        .filter(|envelope| envelope.namespace == rootlight_ir::LEXICAL_EXTENSION_NAMESPACE)
        .filter_map(|envelope| {
            let lexical = rootlight_ir::decode_lexical_evidence_envelope(envelope).unwrap();
            (lexical.kind() == LexicalEvidenceKind::Signature
                && lexical.subject() == FactRef::Entity(entity.id))
            .then(|| {
                assert!(!lexical.is_truncated());
                assert_eq!(
                    envelope.evidence.source.as_ref().unwrap().span(),
                    carrier.formals.span()
                );
                lexical.text().to_owned()
            })
        })
        .collect::<Vec<_>>();
    assert_eq!(
        signatures,
        [text(fixture.snapshot.content(), carrier.formals.span())]
    );
    entity
}

fn direct_binders(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    carrier: &Carrier<'_>,
    owner: SymbolId,
) -> Vec<SymbolId> {
    let mut ids = Vec::new();
    for declaration in parsed.facts().iter().filter(|fact| {
        fact.kind() == SyntaxFactKind::Declaration
            && contains(carrier.declaration.span(), fact.span())
            && matches!(
                fact.syntax_kind().as_str(),
                "typescript.type_parameter.declaration" | "typescript.parameter.declaration"
            )
    }) {
        let ancestors = parents(parsed, declaration);
        if !ancestors.contains(&carrier.scope.local_id()) {
            continue;
        }
        let names = parsed
            .facts()
            .iter()
            .filter(|fact| {
                fact.kind() == SyntaxFactKind::Occurrence
                    && fact.parent() == Some(declaration.local_id())
                    && fact.syntax_kind().as_str().ends_with(".definition")
            })
            .collect::<Vec<_>>();
        if names.len() != 1 {
            continue;
        }
        let kind = if declaration.syntax_kind().as_str() == "typescript.type_parameter.declaration"
        {
            EntityKind::TypeParameter
        } else {
            EntityKind::Parameter
        };
        let entity = binding(fixture, output, names[0], declaration.span(), kind);
        assert_eq!(entity.container, Some(ContainerRef::Entity(owner)));
        ids.push(entity.id);
    }
    ids
}

#[test]
fn whole_original_overloads_and_static_methods_keep_written_declarations() {
    assert_eq!(REF.len(), 7242);
    assert_eq!(
        content_hash(REF).to_string(),
        "b3_senv7uzbe7tkhk7xwhgtydlaczlnvitw62n27ndlx6pq4mm45qukgfwjia"
    );
    let (fixture, parsed, output) = frame("src/v3/reactivity/ref.ts", REF);
    let names = [1022, 1071, 1454, 1510];
    let carriers = names.map(|start| carrier(&parsed, REF, start));
    let mut all = BTreeSet::new();
    for proof in &carriers {
        let function = callable(&fixture, &output, proof);
        assert!(all.insert(function.id));
        let binders = direct_binders(&fixture, &parsed, &output, proof, function.id);
        assert_eq!(
            binders.len(),
            2,
            "each overload owns its written T and value"
        );
        for binder in binders {
            assert!(all.insert(binder));
        }
    }
    assert_eq!(all.len(), 12);

    assert_eq!(VUE.len(), 5871);
    assert_eq!(
        content_hash(VUE).to_string(),
        "b3_i3syaht5nctbgjrxydcg2gmh2wszm2ltgn727cgmfhrtwo3jygj7jafwlu"
    );
    let (fixture, parsed, output) = frame("types/test/vue-test.ts", VUE);
    let names = [748, 1908, 1950, 2419, 2583];
    let carriers = names.map(|start| carrier(&parsed, VUE, start));
    let methods = carriers
        .iter()
        .map(|proof| callable(&fixture, &output, proof))
        .collect::<Vec<_>>();
    assert_eq!(
        methods
            .iter()
            .map(|entity| entity.id)
            .collect::<BTreeSet<_>>()
            .len(),
        5
    );
    assert_eq!(
        methods[0].container, methods[1].container,
        "static and instance share their actual Class"
    );
    assert_ne!(methods[0].id, methods[1].id);
    for method in &methods[2..] {
        assert_eq!(method.container, Some(ContainerRef::Entity(methods[1].id)));
    }
    let parameter_names = [929, 942, 1067, 2454, 2590];
    for start in parameter_names {
        let name = parsed
            .facts()
            .iter()
            .find(|fact| {
                fact.kind() == SyntaxFactKind::Occurrence
                    && fact.syntax_kind().as_str() == "typescript.identifier.definition"
                    && fact.span().start_byte() == start
            })
            .unwrap();
        let entity = binding(&fixture, &output, name, name.span(), EntityKind::Parameter);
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

const HEADERS: &[&str] = &[
    "function choose<T extends { a: number }>(value: T): T;",
    "function choose<T extends { b: number }>(value: T): T;",
    "function choose<T>(value: T): 'a b';",
    "function choose<T>(value: T): 'ab';",
    "function choose<T = string>(value: T): T;",
    "function choose<T = number>(value: T): T;",
    "async function awaited<T>(input: T): Promise<T>;",
];

fn synthetic(reverse: bool, trivia: bool) -> String {
    let mut headers = HEADERS.to_vec();
    if reverse {
        headers.reverse();
    }
    let text = format!(
        "{}\nfunction choose(value: unknown) {{ return value; }}\nclass Pair {{\n same(value: number) {{ return value; }}\n static same(value: number) {{ return value; }}\n static() {{ return 1; }}\n static static() {{ return 2; }}\n}}\nfunction healthy() {{ return 1; }}\nchoose(1); healthy();\n",
        headers.join("\n")
    );
    if trivia {
        text.replace("<T", "</* header */ T")
            .replace("value: T", "value /* formal */ : T")
            .replace("return value;", "/* body */ return value + 1;")
    } else {
        text
    }
}

fn identities(path: &'static str, source: &str) -> BTreeSet<SymbolId> {
    let (fixture, parsed, output) = frame(path, source.as_bytes());
    let carriers = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.kind() == SyntaxFactKind::Occurrence
                && matches!(
                    fact.syntax_kind().as_str(),
                    "typescript.identifier.definition"
                        | "typescript.property_identifier.definition"
                )
                && parsed.facts().iter().any(|owner| {
                    Some(owner.local_id()) == fact.parent()
                        && matches!(
                            owner.syntax_kind().as_str(),
                            "typescript.function_signature.declaration"
                                | "typescript.method.declaration"
                        )
                })
        })
        .map(|name| {
            carrier(
                &parsed,
                source.as_bytes(),
                usize::try_from(name.span().start_byte()).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(carriers.len(), 11);
    let ids = carriers
        .iter()
        .map(|proof| callable(&fixture, &output, proof).id)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        ids.len(),
        11,
        "generic constraints, defaults, literal spaces and static roles distinguish declarations"
    );
    let call = source.rfind("choose(1)").unwrap();
    let sites = output
        .document()
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && site.source.span().start_byte() == u64::try_from(call).unwrap()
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
            .all(|site| !matches!(site.target, OccurrenceTarget::Resolved { .. })),
        "overload identity does not prove exact runtime dispatch"
    );
    assert!(!output.document().relations.iter().any(|edge| edge.predicate == RelationPredicate::Calls
        && matches!(edge.object, RelationEndpoint::Entity(id) if output.document().entities.iter().any(|entity| entity.id == id && entity.canonical_name == "choose"))));
    ids
}

#[test]
fn declaration_headers_and_static_roles_survive_trivia_body_edits_and_reordering() {
    for path in ["src/identities.ts", "src/identities.tsx"] {
        let before = synthetic(false, false);
        let reordered = synthetic(true, false);
        let edited = synthetic(true, true);
        let expected = identities(path, &before);
        assert_eq!(identities(path, &reordered), expected);
        assert_eq!(identities(path, &edited), expected);
    }
}

#[test]
fn identical_declarations_preserve_native_collision_refusal() {
    let source = "function repeated<T>(value: T): T;\nfunction repeated<T>(value: T): T;\nfunction sameParts<T>(value: T): Promise<T>;\nasync function sameParts<T>(value: T): Promise<T>;\nclass Pair { same(value: number) {} same(value: number) {} }\nfunction healthy() {}\nrepeated(1); healthy();\n";
    let (_, parsed, output) = frame("src/duplicates.ts", source.as_bytes());
    assert_eq!(
        parsed
            .facts()
            .iter()
            .filter(|fact| fact.kind() == SyntaxFactKind::Declaration
                && fact.syntax_kind().as_str() == "typescript.function_signature.declaration")
            .count(),
        4
    );
    assert!(!output.document().entities.iter().any(|entity| matches!(
        entity.canonical_name.as_str(),
        "repeated" | "sameParts" | "same"
    )));
    assert_eq!(
        output
            .document()
            .entities
            .iter()
            .filter(
                |entity| entity.kind == EntityKind::Function && entity.canonical_name == "healthy"
            )
            .count(),
        1
    );
    assert!(
        output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.detail == "stable-scope-identity-unavailable")
    );
}

#[test]
fn quoted_script_ambient_module_owns_its_direct_function_signature() {
    let bytes = b"declare module 'de-indent' {\r\n  export default function deindent(input: string): string\r\n}\r\n\r\ndeclare function outside(): void;\r\n";
    let (fixture, parsed, output) = frame("src/types/ambient.d.ts", bytes);
    let module_fact = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.syntax_kind().as_str() == "typescript.ambient_external_module.declaration"
        })
        .unwrap();
    assert_eq!(module_fact.kind(), SyntaxFactKind::Declaration);
    assert_eq!(module_fact.span().start_byte(), 0);
    assert_eq!(module_fact.span().end_byte(), 90);
    let name_fact = parsed
        .facts()
        .iter()
        .find(|fact| {
            fact.syntax_kind().as_str() == "typescript.ambient_external_module_name.definition"
        })
        .unwrap();
    assert_eq!(name_fact.parent(), Some(module_fact.local_id()));
    assert_eq!(name_fact.span().start_byte(), 15);
    assert_eq!(name_fact.span().end_byte(), 26);
    assert_eq!(text(bytes, name_fact.span()), "'de-indent'");
    let function_carrier = carrier(&parsed, bytes, 56);
    assert!(parents(&parsed, function_carrier.declaration).contains(&module_fact.local_id()));
    let function = callable(&fixture, &output, &function_carrier);
    let document = output.document();
    let module = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module && entity.canonical_name == "de-indent")
        .unwrap();
    assert_eq!(
        module.evidence.source.as_ref().unwrap().span(),
        module_fact.span()
    );
    assert_eq!(function.kind, EntityKind::Function);
    assert_eq!(function.container, Some(ContainerRef::Entity(module.id)));
    assert_eq!(
        function
            .evidence
            .source
            .as_ref()
            .unwrap()
            .span()
            .start_byte(),
        47
    );
    assert_eq!(
        function.evidence.source.as_ref().unwrap().span().end_byte(),
        87
    );
    assert!(document.occurrences.iter().any(|site| {
        site.role == OccurrenceRole::Definition
            && site.source.span() == name_fact.span()
            && site.target == OccurrenceTarget::Resolved { symbol: module.id }
    }));
    assert!(document.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::Contains
            && edge.subject == RelationEndpoint::Entity(module.id)
            && edge.object == RelationEndpoint::Entity(function.id)
    }));
    let outside = document
        .entities
        .iter()
        .find(|entity| entity.canonical_name == "outside")
        .unwrap();
    assert!(matches!(outside.container, Some(ContainerRef::Entity(owner)) if owner != module.id));
}

#[test]
fn quoted_module_capture_distinguishes_script_names_and_relative_augmentations() {
    let bytes = br#"
declare module "@scope/pack\u0061ge/subpath" { export function child(): void; }
declare module "*.vue" { export function wildcard(): void; }
declare module "./relative" { export function relative(): void; }
declare module "/rooted" { export function rooted(): void; }
declare namespace Outer { module "nested" { export function nested(): void; } }
"#;
    let (_, parsed, output) = frame("src/types/script.d.ts", bytes);
    let names = parsed
        .facts()
        .iter()
        .filter(|fact| {
            fact.syntax_kind().as_str() == "typescript.ambient_external_module_name.definition"
        })
        .map(|fact| text(bytes, fact.span()))
        .collect::<Vec<_>>();
    assert_eq!(names, [r#""@scope/pack\u0061ge/subpath""#]);
    assert!(output.document().entities.iter().any(|entity| {
        entity.kind == EntityKind::Module && entity.canonical_name == "@scope/package/subpath"
    }));

    for marker in [
        "export {};",
        "import type { Shape } from './shapes';",
        "const meta = import.meta;",
    ] {
        let source = format!(
            "{marker}\ndeclare module './relative' {{ export function local(): void; }}\ndeclare module 'bare' {{ export function foreign(): void; }}\n"
        );
        let (_, parsed, output) = frame("src/types/external.d.ts", source.as_bytes());
        let names = parsed
            .facts()
            .iter()
            .filter(|fact| {
                matches!(
                    fact.syntax_kind().as_str(),
                    "typescript.ambient_external_module_name.definition"
                        | "typescript.module_augmentation_name.definition"
                )
            })
            .map(|fact| {
                (
                    fact.syntax_kind().as_str(),
                    text(source.as_bytes(), fact.span()),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [(
                "typescript.module_augmentation_name.definition",
                "'./relative'"
            )]
        );
        assert!(output.document().entities.iter().any(|entity| {
            entity.kind == EntityKind::Namespace && entity.canonical_name == "./relative"
        }));
    }
}

#[test]
fn quoted_ambient_shell_uses_the_physical_declaration_file_mode() {
    let source = "declare module 'fixture' {\n  import { Shape } from 'dependency';\n  export { value } from 'dependency';\n  export function direct(input: Shape): Shape;\n}\n";
    let bytes = source.as_bytes();
    let function_start = source.find("direct(").unwrap();
    for (path, expected) in [
        ("ambient.d.ts", true),
        ("ambient.d.mts", true),
        ("ambient.d.cts", true),
        ("ambient.ts", false),
        ("ambient.tsx", false),
        ("ambient.mts", false),
        ("ambient.cts", false),
    ] {
        let (fixture, parsed, output) = frame(path, bytes);
        let modules = output
            .document()
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Module && entity.canonical_name == "fixture"
            })
            .collect::<Vec<_>>();
        assert_eq!(modules.len(), if expected { 1 } else { 0 }, "{path}");
        let carriers = parsed
            .facts()
            .iter()
            .filter(|fact| {
                matches!(
                    fact.syntax_kind().as_str(),
                    "typescript.ambient_external_module.declaration"
                        | "typescript.ambient_external_module_name.definition"
                )
            })
            .count();
        assert_eq!(carriers, if expected { 2 } else { 0 }, "{path}");
        if let [module] = modules.as_slice() {
            let function = carrier(&parsed, bytes, function_start);
            let function = callable(&fixture, &output, &function);
            assert_eq!(
                function.container,
                Some(ContainerRef::Entity(module.id)),
                "{path}"
            );
        }
    }
}
