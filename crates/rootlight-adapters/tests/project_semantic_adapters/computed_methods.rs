//! Computed object methods own their executable bodies without evaluating keys.
//! Project facts must retain the native source identities and keep key evaluation
//! outside the method's Parameter scope.

use super::*;
use rootlight_ids::SymbolId;
use rootlight_ir::{ContainerRef, EntityRecord, NormalizedIrDocument, RelationEndpoint};

const DEFINITION: &str = "typescript.computed_source_method.definition";
const SOURCE: &str = "export const Symbol={iterator:1};\nexport const iterable={\n[Symbol.iterator](Symbol){const iterator={next(value){return value}};return Symbol},\n[Symbol.iterator](){const iterator={next(value){return value}};return iterator}\n};\n";

fn native(fixture: &ProjectFixture) -> rootlight_adapter_sdk::AnalysisOutput {
    let parser = Arc::new(real_parser());
    let analyzer = TreeSitterAnalyzer::new(
        parser,
        producer_identity(),
        LanguageId::new("typescript").unwrap(),
        "typescript",
        content_hash(b"real-parser-binary"),
    )
    .unwrap();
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
    execute_analysis(
        &analyzer,
        &request,
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap()
}

fn own_definition<'a>(
    document: &'a NormalizedIrDocument,
    entity: &EntityRecord,
) -> &'a rootlight_ir::OccurrenceRecord {
    let matches = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target == (OccurrenceTarget::Resolved { symbol: entity.id })
        })
        .collect::<Vec<_>>();
    assert_eq!(
        matches.len(),
        1,
        "one exact own Definition for {}",
        entity.display_name
    );
    matches[0]
}

fn computed(document: &NormalizedIrDocument) -> Vec<&EntityRecord> {
    let mut methods = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Method && entity.canonical_name == "<computed-method>"
        })
        .collect::<Vec<_>>();
    methods.sort_by_key(|method| method.evidence.source.as_ref().unwrap().span());
    methods
}

fn owned_by(document: &NormalizedIrDocument, child: &EntityRecord, parent: SymbolId) {
    assert_eq!(child.container, Some(ContainerRef::Entity(parent)));
    assert!(
        document
            .relations
            .iter()
            .any(|r| r.predicate == RelationPredicate::Contains
                && r.subject == RelationEndpoint::Entity(parent)
                && r.object == RelationEndpoint::Entity(child.id)
                && r.evidence.source == child.evidence.source)
    );
}

#[test]
fn typescript_computed_object_methods_match_native_ids_and_own_nested_bodies() {
    for path in ["src/methods.ts", "src/methods.tsx"] {
        let fixture = ProjectFixture::new([path], [SOURCE], SemanticProjectLanguage::TypeScript);
        let project = analyze_with_real_parser(&fixture);
        let native = native(&fixture);
        let document = project.document();
        let methods = computed(document);
        assert_eq!(methods.len(), 2);
        assert_ne!(methods[0].id, methods[1].id);
        let iterable = document
            .entities
            .iter()
            .find(|e| e.kind == EntityKind::Variable && e.canonical_name == "iterable")
            .unwrap();
        for method in methods {
            assert!(method.flags.contains(&EntityFlag::Synthetic));
            assert_eq!(method.display_name, "[Symbol.iterator]");
            owned_by(document, method, iterable.id);
            let full = method.evidence.source.as_ref().unwrap();
            let written = &SOURCE[usize::try_from(full.span().start_byte()).unwrap()
                ..usize::try_from(full.span().end_byte()).unwrap()];
            assert!(written.starts_with("[Symbol.iterator]("));
            assert!(written.ends_with('}'));
            let definition = own_definition(document, method);
            assert_eq!(definition.syntax_kind, DEFINITION);
            assert_eq!(definition.enclosing, Some(iterable.id));
            assert_eq!(definition.evidence.source.as_ref(), Some(full));
            assert_eq!(
                definition.source.span().end_byte() - definition.source.span().start_byte(),
                17
            );
            let signatures = document
                .extensions
                .iter()
                .filter_map(|envelope| {
                    rootlight_ir::decode_lexical_evidence_envelope(envelope)
                        .ok()
                        .filter(|evidence| {
                            evidence.kind() == rootlight_ir::LexicalEvidenceKind::Signature
                                && evidence.subject() == FactRef::Entity(method.id)
                        })
                        .map(|_| envelope.evidence.source.as_ref().unwrap())
                })
                .collect::<Vec<_>>();
            assert_eq!(signatures.len(), 1);
            let span = signatures[0].span();
            let parameters = &SOURCE[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()];
            assert!(matches!(parameters, "(Symbol)" | "()"));
            let native_method = computed(native.document())
                .into_iter()
                .find(|other| other.evidence.source == method.evidence.source)
                .unwrap();
            assert_eq!(native_method.id, method.id);
            let iterator = document
                .entities
                .iter()
                .find(|e| {
                    e.kind == EntityKind::Variable
                        && e.canonical_name == "iterator"
                        && e.container == Some(ContainerRef::Entity(method.id))
                })
                .unwrap();
            let next = document
                .entities
                .iter()
                .find(|e| {
                    e.kind == EntityKind::Method
                        && e.canonical_name == "next"
                        && e.container == Some(ContainerRef::Entity(iterator.id))
                })
                .unwrap();
            owned_by(document, iterator, method.id);
            owned_by(document, next, iterator.id);
            let native_next = native
                .document()
                .entities
                .iter()
                .find(|e| {
                    e.evidence.source.as_ref().map(SourceRef::span)
                        == Some(next.evidence.source.as_ref().unwrap().span())
                        && e.kind == EntityKind::Method
                })
                .unwrap();
            assert_eq!(next.id, native_next.id);
            assert!(
                document
                    .entities
                    .iter()
                    .any(|e| e.kind == EntityKind::Parameter
                        && e.canonical_name == "value"
                        && e.container == Some(ContainerRef::Entity(next.id)))
            );
        }
    }
}

#[test]
fn typescript_computed_method_identity_survives_shared_optional_pressure() {
    let source = format!(
        "{}it('iterable', done => {{const iterable={{[Symbol.iterator](){{const iterator={{next(){{return {{done:true}}}}}};return iterator}}}};consume(iterable)}});",
        "noise();\n".repeat(320),
    );
    let fixture = ProjectFixture::new(
        ["src/iterable.ts"],
        [source.as_str()],
        SemanticProjectLanguage::TypeScript,
    );
    let structural = native(&fixture);
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    assert!(
        !document
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == PROJECT_SYNTAX_FACT_LIMIT_DIAGNOSTIC)
    );
    assert_eq!(
        document
            .occurrences
            .iter()
            .filter(|site| site.role == OccurrenceRole::CallSite
                && site.syntactic_text_hash == content_hash(b"noise"))
            .count(),
        320,
        "all optional noise sites fit the negotiated budget"
    );
    let methods = computed(document);
    assert_eq!(
        methods.len(),
        1,
        "computed ownership survives complete negotiated syntax retention"
    );
    let method = methods[0];
    let native_method = computed(structural.document());
    assert_eq!(native_method.len(), 1);
    assert_eq!(
        method.id, native_method[0].id,
        "computed method must inherit the retained container without reusing its lexical scope"
    );
    let iterable = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "iterable")
        .expect("the enclosing iterable remains declared");
    let iterator = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "iterator")
        .expect("nested iterator remains declared");
    let next = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "next")
        .expect("nested next method remains declared");
    owned_by(document, iterator, method.id);
    owned_by(document, next, iterator.id);
    owned_by(document, method, iterable.id);
    owned_by(structural.document(), native_method[0], iterable.id);
    owned_by(structural.document(), iterator, method.id);
    owned_by(structural.document(), next, iterator.id);
    for entity in [iterable, method, iterator, next] {
        let native = structural
            .document()
            .entities
            .iter()
            .find(|candidate| {
                candidate.kind == entity.kind && candidate.evidence.source == entity.evidence.source
            })
            .expect("the exact native declaration exists");
        assert_eq!(entity.id, native.id);
        assert_eq!(
            own_definition(document, entity).source,
            own_definition(structural.document(), native).source
        );
    }
}

#[test]
fn typescript_computed_method_keys_do_not_see_their_body_parameters() {
    let fixture = ProjectFixture::new(
        ["src/keys.ts"],
        [SOURCE],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let outer = document
        .entities
        .iter()
        .find(|e| e.kind == EntityKind::Variable && e.canonical_name == "Symbol")
        .unwrap();
    let parameter = document
        .entities
        .iter()
        .find(|e| e.kind == EntityKind::Parameter && e.canonical_name == "Symbol")
        .unwrap();
    for (start, _) in SOURCE.match_indices("[Symbol.iterator]") {
        let key = span(fixture.snapshots[0].file(), start + 1, start + 7);
        let uses = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source.span() == key
                    && site.syntax_kind == "typescript.identifier.reference"
            })
            .collect::<Vec<_>>();
        assert_eq!(uses.len(), 1);
        assert_eq!(
            uses[0].target,
            OccurrenceTarget::Resolved { symbol: outer.id }
        );
        let Some(ContainerRef::Entity(method)) = parameter.container else {
            panic!("Parameter has its actual Method owner")
        };
        assert_ne!(uses[0].enclosing, Some(method));
    }
    let start = SOURCE.find("return Symbol").unwrap() + "return ".len();
    let reference = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Reference
                && site.source.span() == span(fixture.snapshots[0].file(), start, start + 6)
        })
        .unwrap();
    assert_eq!(
        reference.target,
        OccurrenceTarget::Resolved {
            symbol: parameter.id
        }
    );
    assert!(!document.occurrences.iter().any(|site| site.role != OccurrenceRole::Definition
        && matches!(site.target, OccurrenceTarget::Resolved { symbol } if computed(document).iter().any(|method| method.id == symbol))));
}

#[test]
fn typescript_computed_method_source_order_preserves_repeated_keys_across_body_edits() {
    let variants = [
        SOURCE.to_owned(),
        SOURCE.replace("return value", "/* body */ return value"),
    ];
    let mut identities = Vec::new();
    for source in variants {
        let fixture = ProjectFixture::new(
            ["src/stable.ts"],
            [source.as_str()],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        identities.push(
            computed(output.document())
                .into_iter()
                .map(|m| m.id)
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(identities[0].len(), 2);
    assert_eq!(identities[0], identities[1]);
    let source =
        "export const object={ [1+2](){return 1}, ['name'](){return 2}, [pick()](){return 3} };";
    let fixture = ProjectFixture::new(
        ["src/expressions.ts"],
        [source],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let methods = computed(output.document());
    assert_eq!(methods.len(), 3);
    assert_eq!(
        methods.iter().map(|m| m.id).collect::<BTreeSet<_>>().len(),
        3
    );
    for method in methods {
        assert_eq!(
            own_definition(output.document(), method).syntax_kind,
            DEFINITION
        );
    }
}

#[test]
fn typescript_computed_method_missing_body_certificate_does_not_donate_descendants() {
    let source = "export const outer={ [key](parameter){const inner={next(){return parameter}};return inner} }; export function healthy(value){return value}";
    let fixture = ProjectFixture::new(
        ["src/refused.ts"],
        [source],
        SemanticProjectLanguage::TypeScript,
    );
    let limits = real_parser_limits();
    let real = real_parser();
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
        &real,
        &request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let mut facts = parsed.facts().to_vec();
    let original = facts.len();
    facts.retain(|fact| fact.syntax_kind().as_str() != "typescript.computed_method_body.signature");
    assert_eq!(facts.len() + 1, original);
    let parser: Arc<dyn ParseProvider> = Arc::new(
        rootlight_adapter_sdk::testkit::MockParseProvider::new(
            real.capabilities().clone(),
            facts,
            parsed.diagnostics().to_vec(),
            parsed.report().coverage().clone(),
        )
        .with_syntax_nodes(parsed.report().resources().syntax_nodes()),
    );
    let analyzer = SemanticProjectAnalyzer::new(
        fixture.language,
        parser,
        producer_identity(),
        content_hash(b"missing-computed-method-body"),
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
    assert!(computed(output.document()).is_empty());
    assert!(
        !output
            .document()
            .entities
            .iter()
            .any(|e| matches!(e.canonical_name.as_str(), "parameter" | "inner" | "next"))
    );
    assert!(
        output
            .document()
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Function && e.canonical_name == "healthy")
    );
    assert!(
        output
            .document()
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Parameter && e.canonical_name == "value")
    );
    assert!(output.document().skipped_regions.iter().any(
        |g| g.domain == FactDomain::Entities && g.detail == "stable-scope-identity-unavailable"
    ));
}
