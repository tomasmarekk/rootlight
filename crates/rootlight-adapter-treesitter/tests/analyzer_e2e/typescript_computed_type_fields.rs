//! Written computed type members retain source identity without evaluating their keys.

use super::*;
use rootlight_adapter_sdk::{
    ParseOutput, SyntaxFact, SyntaxFactKind, SyntaxKindLabel, execute_parse,
    testkit::MockParseProvider,
};
use rootlight_ir::{ContainerRef, EntityRecord, OccurrenceRecord};

const DECLARATION: &str = "typescript.computed_source_field.declaration";
const DEFINITION: &str = "typescript.computed_source_field.definition";
const OWNER: &str = "typescript.computed_type_owner.signature";
const BODY: &str = "typescript.computed_type_body.signature";
const KEY_GAP: &str = "typescript-computed-key-identity-unavailable";
const LOCAL_KEY: &str = "typescript.computed_unique_symbol_key.reference";
const REACTIVE: &[u8] =
    include_bytes!("../fixtures/typescript_computed_type_fields/src/v3/reactivity/reactive.ts");
const REF: &[u8] = include_bytes!(
    "../fixtures/typescript_function_type_return_properties/src/v3/reactivity/ref.ts"
);
type ByteRange = (usize, usize);

#[derive(Clone)]
struct Written<'a> {
    name: &'a str,
    name_range: ByteRange,
    inner_range: ByteRange,
    full: ByteRange,
    body: ByteRange,
    owner_kind: EntityKind,
    owner_name: &'a str,
    owner_name_range: ByteRange,
    owner_full: ByteRange,
}

fn range(text: &str, fragment: &str) -> ByteRange {
    let start = text.find(fragment).unwrap();
    assert!(text[start + fragment.len()..].find(fragment).is_none());
    (start, start + fragment.len())
}

fn written<'a>(
    text: &'a str,
    property: &str,
    body: &str,
    owner_kind: EntityKind,
    owner_name: &'a str,
    owner_text: &str,
) -> Written<'a> {
    let full = range(text, property);
    let start = full.0 + property.find('[').unwrap();
    let end = start + text[start..].find(']').unwrap() + 1;
    let key = text[start + 1..end - 1].trim();
    let inner_start = start + 1 + text[start + 1..end - 1].find(key).unwrap();
    let owner_full = range(text, owner_text);
    let owner_name_range = if owner_kind == EntityKind::Struct {
        owner_full
    } else {
        let offset = owner_text.find(owner_name).unwrap();
        (
            owner_full.0 + offset,
            owner_full.0 + offset + owner_name.len(),
        )
    };
    Written {
        name: &text[start..end],
        name_range: (start, end),
        inner_range: (inner_start, inner_start + key.len()),
        full,
        body: range(text, body),
        owner_kind,
        owner_name,
        owner_name_range,
        owner_full,
    }
}

fn case(path: &'static str) -> LanguageCase {
    LanguageCase {
        path,
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
}

fn request<'a>(
    fixture: &'a Fixture,
    selected: LanguageCase,
    encoding: EncodingId,
    budget: &'a AnalysisLimits,
) -> AnalysisRequest<'a> {
    AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(selected),
        encoding,
        Vec::new(),
        AnalysisTier::TierD,
        build_context(),
        budget,
    )
    .unwrap()
    .with_generated_status(false)
}

fn frame(fixture: &Fixture, selected: LanguageCase) -> (ParseOutput, AnalysisOutput) {
    let native = Arc::new(
        TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap()).unwrap(),
    );
    let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
    let input = request(fixture, selected, EncodingId::utf8(), &budget);
    let parsed = execute_parse(
        native.as_ref(),
        &input.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let output = analyze(
        &analyzer(&native, selected),
        &input,
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    (parsed, output)
}

fn source(fixture: &Fixture, selected: ByteRange) -> SourceRef {
    SourceRef::new(
        fixture.source.repository(),
        fixture.source.generation(),
        SourceSpan::new(
            fixture.source.span().file(),
            u64::try_from(selected.0).unwrap(),
            u64::try_from(selected.1).unwrap(),
        )
        .unwrap(),
        fixture.source.content_hash(),
        None,
    )
}

fn raw<'a>(parsed: &'a ParseOutput, label: &str, selected: &SourceRef) -> &'a SyntaxFact {
    let found = parsed
        .facts()
        .iter()
        .filter(|fact| fact.syntax_kind().as_str() == label && fact.span() == selected.span())
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "one raw {label} at {:?}", selected.span());
    found[0]
}

fn definition<'a>(
    output: &'a AnalysisOutput,
    name: &SourceRef,
    full: &SourceRef,
) -> (&'a OccurrenceRecord, &'a EntityRecord) {
    let sites = output
        .document()
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Definition && &site.source == name)
        .collect::<Vec<_>>();
    assert_eq!(sites.len(), 1, "one own Definition at {:?}", name.span());
    let site = sites[0];
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        panic!("the written Definition resolves to its own entity")
    };
    let entity = output
        .document()
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(site.evidence.source.as_ref(), Some(full));
    assert_eq!(entity.evidence.source.as_ref(), Some(full));
    assert_eq!(
        site.id,
        rootlight_ir::derive_occurrence_record_id(site).unwrap()
    );
    (site, entity)
}

fn assert_written(
    fixture: &Fixture,
    parsed: &ParseOutput,
    output: &AnalysisOutput,
    expected: &Written<'_>,
    require_key_reference: bool,
    local_key: bool,
) -> (SymbolId, SymbolId) {
    let full = source(fixture, expected.full);
    let name = source(fixture, expected.name_range);
    let declaration = raw(parsed, DECLARATION, &full);
    let native_name = raw(parsed, DEFINITION, &name);
    assert_eq!(declaration.kind(), SyntaxFactKind::Declaration);
    assert_eq!(native_name.kind(), SyntaxFactKind::Occurrence);
    assert_eq!(native_name.parent(), Some(declaration.local_id()));
    let body = source(fixture, expected.body);
    let owner_full = source(fixture, expected.owner_full);
    let metadata = if expected.owner_kind == EntityKind::Struct {
        raw(parsed, "typescript.pattern_type_shape.signature", &body)
    } else {
        let metadata = raw(parsed, BODY, &body);
        let owner = raw(parsed, OWNER, &owner_full);
        assert_eq!(metadata.parent(), Some(owner.local_id()));
        let actual = parsed
            .facts()
            .iter()
            .find(|fact| Some(fact.local_id()) == owner.parent())
            .unwrap();
        assert_eq!(actual.kind(), SyntaxFactKind::Declaration);
        assert_eq!(actual.span(), owner_full.span());
        metadata
    };
    assert_eq!(declaration.parent(), Some(metadata.local_id()));
    let (owner_definition, owner) = definition(
        output,
        &source(fixture, expected.owner_name_range),
        &owner_full,
    );
    assert_eq!(owner.kind, expected.owner_kind);
    assert_eq!(owner.canonical_name, expected.owner_name);
    if expected.owner_kind == EntityKind::Struct {
        assert_eq!(owner.flags, [EntityFlag::Synthetic]);
        assert_eq!(
            owner.container,
            Some(ContainerRef::File(fixture.source.span().file()))
        );
        assert_eq!(
            owner_definition.syntax_kind,
            "typescript.pattern_type_shape.definition"
        );
        assert_eq!(owner_definition.enclosing, None);
    } else {
        assert_eq!(
            owner_definition.enclosing,
            owner.container.and_then(|parent| match parent {
                ContainerRef::Entity(symbol) => Some(symbol),
                ContainerRef::Repository(_) | ContainerRef::File(_) => None,
            })
        );
    }
    let (site, field) = definition(output, &name, &full);
    assert_eq!(site.syntax_kind, DEFINITION);
    assert_eq!(
        site.syntactic_text_hash,
        content_hash(expected.name.as_bytes())
    );
    assert_eq!(field.kind, EntityKind::Field);
    assert_eq!(field.flags, [EntityFlag::Synthetic]);
    assert_eq!(field.canonical_name, "<computed-property>");
    assert_eq!(field.display_name, expected.name);
    assert_eq!(field.container, Some(ContainerRef::Entity(owner.id)));
    assert_eq!(site.enclosing, Some(owner.id));
    let edges = output
        .document()
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.object == RelationEndpoint::Entity(field.id)
        })
        .collect::<Vec<_>>();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].subject, RelationEndpoint::Entity(owner.id));
    assert_eq!(edges[0].evidence.source.as_ref(), Some(&full));
    assert_eq!(
        edges[0].id,
        rootlight_ir::derive_relation_record_id(edges[0]).unwrap()
    );
    let claims = output
        .document()
        .extensions
        .iter()
        .filter_map(|envelope| rootlight_ir::decode_symbol_identity_claim_envelope(envelope).ok())
        .filter(|claim| claim.symbol == field.id)
        .collect::<Vec<_>>();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].derived_symbol(), field.id);
    assert_eq!(claims[0].container, field.container);
    assert!(
        claims[0].signature_discriminator.is_empty(),
        "source ordinals are not callable headers"
    );
    let provenance = output
        .document()
        .provenance
        .iter()
        .find(|record| record.id == field.provenance)
        .unwrap();
    assert_eq!(provenance.producer_kind, ProducerKind::Parser);
    assert_eq!(provenance.tier, AnalysisTier::TierD);
    assert_eq!(site.provenance, field.provenance);
    assert_eq!(
        provenance.input_sources,
        std::slice::from_ref(&fixture.source)
    );
    assert_eq!(
        output
            .document()
            .skipped_regions
            .iter()
            .filter(|gap| {
                gap.detail == KEY_GAP && gap.domain == FactDomain::Relations && gap.source == full
            })
            .count(),
        usize::from(!local_key),
        "only certified local unique-symbol keys discharge the key gap"
    );
    let proofs = output
        .document()
        .extensions
        .iter()
        .filter_map(|envelope| {
            rootlight_ir::decode_typescript_computed_key_binding_envelope(envelope).ok()
        })
        .filter(|proof| proof.field == field.id)
        .collect::<Vec<_>>();
    assert_eq!(proofs.len(), usize::from(local_key));
    if let Some(proof) = proofs.first() {
        let inner = source(fixture, expected.inner_range);
        assert_eq!(proof.bracketed_name, name.span());
        assert_eq!(proof.key_use, inner.span());
        let declaration = source(
            fixture,
            (
                usize::try_from(proof.declaration.start_byte()).unwrap(),
                usize::try_from(proof.declaration.end_byte()).unwrap(),
            ),
        );
        let declaration_name = source(
            fixture,
            (
                usize::try_from(proof.declaration_name.start_byte()).unwrap(),
                usize::try_from(proof.declaration_name.end_byte()).unwrap(),
            ),
        );
        let (_, target) = definition(output, &declaration_name, &declaration);
        assert_eq!(target.kind, EntityKind::Variable);
        assert_eq!(proof.target, target.id);
        let references = output
            .document()
            .occurrences
            .iter()
            .filter(|reference| {
                reference.source == inner && reference.role == OccurrenceRole::Reference
            })
            .collect::<Vec<_>>();
        assert_eq!(references.len(), 1);
        let reference = references[0];
        assert_eq!(reference.syntax_kind, LOCAL_KEY);
        assert_eq!(
            reference.target,
            OccurrenceTarget::Resolved { symbol: target.id }
        );
        assert_eq!(
            output
                .document()
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::RefersTo
                        && edge.subject == RelationEndpoint::Occurrence(reference.id)
                        && edge.object == RelationEndpoint::Entity(target.id)
                })
                .count(),
            1
        );
    }
    if require_key_reference {
        let inner = source(fixture, expected.inner_range);
        assert!(
            parsed
                .facts()
                .iter()
                .any(|fact| fact.kind() == SyntaxFactKind::Occurrence
                    && fact.syntax_kind().as_str()
                        == if local_key {
                            LOCAL_KEY
                        } else {
                            "typescript.computed_source_key.reference"
                        }
                    && fact.span() == inner.span())
        );
        assert!(
            output
                .document()
                .occurrences
                .iter()
                .any(|occurrence| occurrence.role == OccurrenceRole::Reference
                    && occurrence.source == inner)
        );
    }
    assert!(
        !output.document().occurrences.iter().any(|occurrence| {
            occurrence.role != OccurrenceRole::Definition
                && match &occurrence.target {
                    OccurrenceTarget::Resolved { symbol } => *symbol == field.id,
                    OccurrenceTarget::Candidates { symbols, .. } => symbols.contains(&field.id),
                    OccurrenceTarget::Unresolved { .. } => false,
                }
        }),
        "a written placeholder never becomes a bare binding or candidate"
    );
    (owner.id, field.id)
}

#[test]
fn whole_original_computed_type_fields_keep_five_source_owned_declarations() {
    let mut all = BTreeSet::new();
    for (path, bytes) in [
        ("src/v3/reactivity/reactive.ts", REACTIVE),
        ("src/v3/reactivity/ref.ts", REF),
    ] {
        let text = std::str::from_utf8(bytes).unwrap();
        let selected = case(path);
        let fixture = Fixture::new(selected, bytes);
        let (parsed, output) = frame(&fixture, selected);
        let expected = if path.ends_with("/reactive.ts") {
            let start = text.find("function markRaw").unwrap();
            let end = start + text[start..].find("\r\n}\r\n").unwrap() + 3;
            vec![
                written(
                    text,
                    "[ShallowReactiveMarker]?: true",
                    "{ [ShallowReactiveMarker]?: true }",
                    EntityKind::TypeAlias,
                    "ShallowReactive",
                    "type ShallowReactive<T> = T & { [ShallowReactiveMarker]?: true }",
                ),
                written(
                    text,
                    "[RawSymbol]?: true",
                    "{ [RawSymbol]?: true }",
                    EntityKind::Function,
                    "markRaw",
                    &text[start..end],
                ),
            ]
        } else {
            vec![
                written(
                    text,
                    "[ShallowRefMarker]?: true",
                    "{ [ShallowRefMarker]?: true }",
                    EntityKind::TypeAlias,
                    "ShallowRef",
                    "type ShallowRef<T = any> = Ref<T> & { [ShallowRefMarker]?: true }",
                ),
                written(
                    text,
                    "[RawSymbol]?: true",
                    "{ [RawSymbol]?: true }",
                    EntityKind::Struct,
                    "<type-pattern>",
                    "{ [RawSymbol]?: true }",
                ),
                written(
                    text,
                    "[ShallowReactiveMarker]?: never",
                    "{ [ShallowReactiveMarker]?: never }",
                    EntityKind::Struct,
                    "<type-pattern>",
                    "{ [ShallowReactiveMarker]?: never }",
                ),
            ]
        };
        for site in &expected {
            let local_key = if path.ends_with("/reactive.ts") {
                site.name == "[ShallowReactiveMarker]"
            } else {
                site.name != "[ShallowReactiveMarker]"
            };
            let (_, field) = assert_written(&fixture, &parsed, &output, site, true, local_key);
            assert!(all.insert(field));
        }
    }
    assert_eq!(
        all.len(),
        5,
        "five written sites remain distinct without key equality claims"
    );
}

#[test]
fn imported_computed_keys_are_reserved_without_native_name_binding() {
    let text = "import type { RemoteKey as LocalKey } from './peer';\ntype Written = { [LocalKey]?: true };\n";
    let selected = case("src/imported-key.ts");
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, output) = frame(&fixture, selected);
    let expected = written(
        text,
        "[LocalKey]?: true",
        "{ [LocalKey]?: true }",
        EntityKind::TypeAlias,
        "Written",
        "type Written = { [LocalKey]?: true };",
    );
    assert_written(&fixture, &parsed, &output, &expected, true, false);
    let key_source = source(&fixture, expected.inner_range);
    let key = output
        .document()
        .occurrences
        .iter()
        .find(|row| row.role == OccurrenceRole::Reference && row.source == key_source)
        .unwrap();
    assert_eq!(key.syntax_kind, "typescript.computed_source_key.reference");
    assert!(matches!(key.target, OccurrenceTarget::Unresolved { .. }));
    assert!(!output.document().relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::RefersTo
            && edge.subject == RelationEndpoint::Occurrence(key.id)
    }));
}

#[test]
fn computed_interface_fields_keep_the_named_owner_and_written_name() {
    let body =
        "{ [Token]: true; readonly [Flags.Skip]?: boolean; [Symbol.iterator]: () => unknown }";
    let owner = format!("interface Source extends Parent {body}");
    let text = format!(
        "declare const Token: unique symbol;\n{owner}\ninterface Unproved {{ [createKey()]: string }}\n"
    );
    for path in ["src/interface-fields.ts", "src/interface-fields.tsx"] {
        let selected = case(path);
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = frame(&fixture, selected);
        let mut fields = BTreeSet::new();
        for declaration in [
            "[Token]: true",
            "readonly [Flags.Skip]?: boolean",
            "[Symbol.iterator]: () => unknown",
        ] {
            let expected = written(
                &text,
                declaration,
                body,
                EntityKind::Interface,
                "Source",
                &owner,
            );
            let (_, field) = assert_written(&fixture, &parsed, &output, &expected, false, false);
            assert!(fields.insert(field));
        }
        let refused = source(&fixture, range(&text, "[createKey()]"));
        assert!(
            !output
                .document()
                .occurrences
                .iter()
                .any(|site| { site.role == OccurrenceRole::Definition && site.source == refused })
        );
    }
}

#[test]
fn local_computed_keys_require_raw_unique_symbol_binding_and_complete_proof() {
    struct Refusal {
        declarations: &'static str,
        suffix: &'static str,
        external: bool,
    }
    for refused in [
        Refusal {
            declarations: "declare const LocalKey: unique symbol;",
            suffix: "function shadow(LocalKey: number) {}",
            external: true,
        },
        Refusal {
            declarations: "declare const LocalKey: unique symbol; declare const LocalKey: unique symbol;",
            suffix: "",
            external: true,
        },
        Refusal {
            declarations: "declare const LocalKey: unique symbol;",
            suffix: "LocalKey = other;",
            external: true,
        },
        Refusal {
            declarations: "declare const LocalKey: number;",
            suffix: "",
            external: true,
        },
        Refusal {
            declarations: "const LocalKey: unique symbol = Symbol();",
            suffix: "",
            external: true,
        },
        Refusal {
            declarations: "declare const LocalKey: unique symbol;",
            suffix: "",
            external: false,
        },
    ] {
        let text = format!(
            "{}\n{}\ntype Written = {{ [LocalKey]: boolean }};\n{}\ntype Healthy = {{ retained: string }};\n",
            if refused.external { "export {};" } else { "" },
            refused.declarations,
            refused.suffix
        );
        let selected = case("src/refused-local-key.ts");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = frame(&fixture, selected);
        assert!(
            !parsed
                .facts()
                .iter()
                .any(|fact| fact.syntax_kind().as_str() == LOCAL_KEY),
            "{} {}",
            refused.declarations,
            refused.suffix
        );
        let expected = written(
            &text,
            "[LocalKey]: boolean",
            "{ [LocalKey]: boolean }",
            EntityKind::TypeAlias,
            "Written",
            "type Written = { [LocalKey]: boolean };",
        );
        assert_written(&fixture, &parsed, &output, &expected, true, false);
        assert!(
            output
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Field
                    && entity.canonical_name == "retained")
        );
    }
    let text = "export declare const LocalKey: unique symbol;\ntype Written = { [LocalKey]: boolean };\ntype Healthy = { retained: string };\n";
    for path in ["src/local-key.ts", "src/local-key.tsx"] {
        let selected = case(path);
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = frame(&fixture, selected);
        let expected = written(
            text,
            "[LocalKey]: boolean",
            "{ [LocalKey]: boolean }",
            EntityKind::TypeAlias,
            "Written",
            "type Written = { [LocalKey]: boolean };",
        );
        let baseline = assert_written(&fixture, &parsed, &output, &expected, true, true);
        for label in [
            "typescript.unique_symbol_const.signature",
            "typescript.unique_symbol_type.signature",
            "typescript.computed_unique_symbol_target.signature",
        ] {
            let removed = parsed
                .facts()
                .iter()
                .find(|fact| fact.syntax_kind().as_str() == label)
                .unwrap();
            let mut facts = parsed
                .facts()
                .iter()
                .filter(|fact| fact.local_id() != removed.local_id())
                .cloned()
                .collect::<Vec<_>>();
            for child in facts
                .iter_mut()
                .filter(|fact| fact.parent() == Some(removed.local_id()))
            {
                *child = SyntaxFact::new(
                    child.local_id(),
                    removed.parent(),
                    child.kind(),
                    child.span(),
                    child.depth(),
                    child.syntax_kind().clone(),
                );
            }
            let provider =
                TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap())
                    .unwrap();
            let mock = MockParseProvider::new(
                provider.capabilities().clone(),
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
            );
            let frontend = TreeSitterAnalyzer::new(
                Arc::new(mock),
                producer_identity(),
                language(selected),
                selected.frontend,
                content_hash(BINARY_SEED),
            )
            .unwrap();
            let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
            let refused = analyze(
                &frontend,
                &request(&fixture, selected, EncodingId::utf8(), &budget),
                &ExtensionSupport::default(),
            );
            assert_eq!(
                refused
                    .document()
                    .entities
                    .iter()
                    .find(|entity| entity.id == baseline.1)
                    .unwrap()
                    .canonical_name,
                "<computed-property>"
            );
            assert!(
                refused.document().extensions.iter().all(|envelope| {
                    rootlight_ir::decode_typescript_computed_key_binding_envelope(envelope).is_err()
                }),
                "missing {label}"
            );
            assert!(
                refused
                    .document()
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.detail == KEY_GAP
                        && gap.source == source(&fixture, expected.full)),
                "missing {label}"
            );
            assert!(
                refused
                    .document()
                    .entities
                    .iter()
                    .any(|entity| entity.kind == EntityKind::Field
                        && entity.canonical_name == "retained"),
                "missing {label}: healthy field survives"
            );
        }
    }
}

#[test]
fn computed_type_fields_keep_ordinals_and_refuse_unproved_source_owners() {
    let left = "type Left = Base & { [One]?: string; readonly [Two]: number };";
    let right = "type Right = Base & { [One]: boolean };";
    let text = format!(
        "declare const One: unique symbol; declare const Two: unique symbol;\n{left}\n{right}\ntype Healthy = {{ retained: boolean }};\n"
    );
    for path in ["src/computed.ts", "src/computed.tsx"] {
        let selected = case(path);
        let fixture = Fixture::new(selected, text.as_bytes());
        let (parsed, output) = frame(&fixture, selected);
        let expected = [
            written(
                &text,
                "[One]?: string",
                "{ [One]?: string; readonly [Two]: number }",
                EntityKind::TypeAlias,
                "Left",
                left,
            ),
            written(
                &text,
                "readonly [Two]: number",
                "{ [One]?: string; readonly [Two]: number }",
                EntityKind::TypeAlias,
                "Left",
                left,
            ),
            written(
                &text,
                "[One]: boolean",
                "{ [One]: boolean }",
                EntityKind::TypeAlias,
                "Right",
                right,
            ),
        ];
        let ids = expected
            .iter()
            .map(|site| assert_written(&fixture, &parsed, &output, site, true, false).1)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            ids.len(),
            3,
            "shared placeholder spelling never collapses authored sites"
        );
        let edited = format!(
            "// Δ🙂 source prefix\n{}",
            text.replace("readonly [Two]: number", "readonly [Two]: boolean")
        );
        let changed = fixture.rewrite(edited.as_bytes());
        let (parsed, output) = frame(&changed, selected);
        let changed_left = "type Left = Base & { [One]?: string; readonly [Two]: boolean };";
        let changed_sites = [
            written(
                &edited,
                "[One]?: string",
                "{ [One]?: string; readonly [Two]: boolean }",
                EntityKind::TypeAlias,
                "Left",
                changed_left,
            ),
            written(
                &edited,
                "readonly [Two]: boolean",
                "{ [One]?: string; readonly [Two]: boolean }",
                EntityKind::TypeAlias,
                "Left",
                changed_left,
            ),
            written(
                &edited,
                "[One]: boolean",
                "{ [One]: boolean }",
                EntityKind::TypeAlias,
                "Right",
                right,
            ),
        ];
        assert_eq!(
            changed_sites
                .iter()
                .map(|site| assert_written(&changed, &parsed, &output, site, true, false).1)
                .collect::<BTreeSet<_>>(),
            ids
        );
    }
    for wrong in [
        "type Wrong = { [One + Two]: string };",
        "type Wrong = { [namespace.One]: string };",
        "type Wrong = { ['literal']: string };",
        "type Wrong = { [One](): void };",
        r"type Wrong = { [O\u006ee]: string };",
        "type Wrong = ({ [One]: string });",
        "type Wrong = { [One]: };",
        "const wrong = { [One]: 'value' };",
    ] {
        let selected = case("src/refused-computed.ts");
        let text = format!("{wrong}\ntype Healthy = {{ retained: boolean }};\n");
        let fixture = Fixture::new(selected, text.as_bytes());
        let (_, output) = frame(&fixture, selected);
        let object_ids =
            super::typescript_object_fields::assert_source_object_bundles(output.document());
        assert!(
            !output
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Field
                    && entity.canonical_name == "<computed-property>"
                    && !object_ids.contains(&entity.id)),
            "{wrong}"
        );
        if wrong.starts_with("const wrong = ") {
            assert_eq!(
                object_ids.len(),
                2,
                "one certified object and computed Field"
            );
            assert!(
                !output.document().occurrences.iter().any(|site| {
                    site.syntax_kind == "typescript.computed_source_field.definition"
                })
            );
        } else {
            assert!(object_ids.is_empty());
        }
        assert!(
            output
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Field
                    && entity.canonical_name == "retained"),
            "healthy named fields survive {wrong}"
        );
    }
    let selected = case("src/failed-computed-owner.ts");
    let text = "function outer() { type Wrong = Base & { [One]: string }; }\ntype Healthy = { retained: boolean };\n";
    let fixture = Fixture::new(selected, text.as_bytes());
    let (parsed, _) = frame(&fixture, selected);
    let expected = written(
        text,
        "[One]: string",
        "{ [One]: string }",
        EntityKind::TypeAlias,
        "Wrong",
        "type Wrong = Base & { [One]: string };",
    );
    let metadata = raw(&parsed, OWNER, &source(&fixture, expected.owner_full));
    let alias = parsed
        .facts()
        .iter()
        .find(|fact| Some(fact.local_id()) == metadata.parent())
        .unwrap();
    let outer = parsed
        .facts()
        .iter()
        .find(|fact| fact.syntax_kind().as_str() == "typescript.function.declaration")
        .unwrap();
    for mode in [
        "missing-native-owner-declaration",
        "missing-owner-signature",
        "wrong-owner-kind",
        "cross-owner-proof",
    ] {
        let mut facts = parsed.facts().to_vec();
        match mode {
            "missing-native-owner-declaration" | "missing-owner-signature" => {
                let removed = if mode == "missing-native-owner-declaration" {
                    alias
                } else {
                    metadata
                };
                facts.retain(|fact| fact.local_id() != removed.local_id());
                for child in facts
                    .iter_mut()
                    .filter(|fact| fact.parent() == Some(removed.local_id()))
                {
                    *child = SyntaxFact::new(
                        child.local_id(),
                        removed.parent(),
                        child.kind(),
                        child.span(),
                        child.depth(),
                        child.syntax_kind().clone(),
                    );
                }
            }
            "wrong-owner-kind" => {
                let fact = facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == alias.local_id())
                    .unwrap();
                *fact = SyntaxFact::new(
                    fact.local_id(),
                    fact.parent(),
                    fact.kind(),
                    fact.span(),
                    fact.depth(),
                    SyntaxKindLabel::new("typescript.interface.declaration").unwrap(),
                );
            }
            "cross-owner-proof" => {
                let fact = facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == metadata.local_id())
                    .unwrap();
                *fact = SyntaxFact::new(
                    fact.local_id(),
                    Some(outer.local_id()),
                    fact.kind(),
                    fact.span(),
                    fact.depth(),
                    fact.syntax_kind().clone(),
                );
            }
            _ => unreachable!(),
        }
        let by_id: BTreeMap<_, _> = facts.iter().map(|fact| (fact.local_id(), fact)).collect();
        for fact in &facts {
            if let Some(parent) = fact.parent() {
                let parent = by_id
                    .get(&parent)
                    .expect("fault injection retains a valid parent forest");
                assert!(
                    parent.depth() < fact.depth(),
                    "{mode}: parent depth remains strict"
                );
                assert!(
                    parent.span().start_byte() <= fact.span().start_byte()
                        && parent.span().end_byte() >= fact.span().end_byte(),
                    "{mode}: parent contains child"
                );
            }
        }
        let native =
            TreeSitterProvider::new(product_profile::parser_config(MAX_SOURCE_BYTES).unwrap())
                .unwrap();
        let mock = MockParseProvider::new(
            native.capabilities().clone(),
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
        );
        let frontend = TreeSitterAnalyzer::new(
            Arc::new(mock),
            producer_identity(),
            language(selected),
            selected.frontend,
            content_hash(BINARY_SEED),
        )
        .unwrap();
        let budget = product_profile::analysis_limits(MAX_SOURCE_BYTES).unwrap();
        let refused = analyze(
            &frontend,
            &request(&fixture, selected, EncodingId::utf8(), &budget),
            &ExtensionSupport::default(),
        );
        assert!(
            !refused
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Field
                    && entity.canonical_name == "<computed-property>"),
            "{mode}"
        );
        assert!(
            refused
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Field
                    && entity.canonical_name == "retained"),
            "healthy neighbor survives {mode}"
        );
    }
}

struct EncodingCase {
    label: &'static str,
    little: Option<bool>,
    bom: bool,
}

fn encoded(text: &str, encoding: &EncodingCase) -> Vec<u8> {
    if let Some(little) = encoding.little {
        let mut raw = if little {
            vec![0xff, 0xfe]
        } else {
            vec![0xfe, 0xff]
        };
        for unit in text.encode_utf16() {
            raw.extend_from_slice(&if little {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            });
        }
        raw
    } else {
        let mut raw = if encoding.bom {
            vec![0xef, 0xbb, 0xbf]
        } else {
            Vec::new()
        };
        raw.extend_from_slice(text.as_bytes());
        raw
    }
}

fn mapped(text: &str, range: ByteRange, encoding: &EncodingCase) -> ByteRange {
    if encoding.little.is_some() {
        (
            2 + text[..range.0].encode_utf16().count() * 2,
            2 + text[..range.1].encode_utf16().count() * 2,
        )
    } else {
        let bom = if encoding.bom { 3 } else { 0 };
        (bom + range.0, bom + range.1)
    }
}

#[test]
fn computed_type_fields_preserve_physical_sources_at_required_floor_and_replay() {
    let alias = "type Written = Base & { readonly [λ]?: string };";
    let text = format!("// Δ🙂\nexport {{}};\ndeclare const λ: unique symbol;\n{alias}\n");
    for encoding in [
        EncodingCase {
            label: "utf-8",
            little: None,
            bom: false,
        },
        EncodingCase {
            label: "utf-8",
            little: None,
            bom: true,
        },
        EncodingCase {
            label: "utf-16le",
            little: Some(true),
            bom: true,
        },
        EncodingCase {
            label: "utf-16be",
            little: Some(false),
            bom: true,
        },
    ] {
        let selected = case("src/encoded-computed.ts");
        let raw = encoded(&text, &encoding);
        let fixture = Fixture::new(selected, &raw);
        let native = Arc::new(provider());
        let frontend = analyzer(&native, selected);
        let budget = limits();
        let encoding_id = EncodingId::new(encoding.label).unwrap();
        let wide_input = request(&fixture, selected, encoding_id.clone(), &budget);
        let (wide, wide_artifact) = frontend
            .analyze_and_capture(
                &wide_input,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        let required = wide_artifact
            .required_syntax_fact_count(&deadline())
            .unwrap();
        let preflight = native
            .required_syntax_fact_count(&wide_input.to_parse_request(), &deadline())
            .unwrap();
        assert_eq!(
            preflight, required,
            "source preflight includes every retained computed-key proof companion"
        );
        assert!(required > 1);
        let exact = limits_with_syntax_records(required);
        let input = request(&fixture, selected, encoding_id.clone(), &exact);
        let (fresh, artifact) = frontend
            .analyze_and_capture(
                &input,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        let parsed = execute_parse(
            native.as_ref(),
            &input.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let mut expected = written(
            &text,
            "readonly [λ]?: string",
            "{ readonly [λ]?: string }",
            EntityKind::TypeAlias,
            "Written",
            alias,
        );
        expected.name_range = mapped(&text, expected.name_range, &encoding);
        expected.inner_range = mapped(&text, expected.inner_range, &encoding);
        expected.full = mapped(&text, expected.full, &encoding);
        expected.body = mapped(&text, expected.body, &encoding);
        expected.owner_name_range = mapped(&text, expected.owner_name_range, &encoding);
        expected.owner_full = mapped(&text, expected.owner_full, &encoding);
        let ids = assert_written(&fixture, &parsed, &fresh, &expected, true, true);
        assert_eq!(
            assert_written(&fixture, &parsed, &wide, &expected, true, true),
            ids,
            "required admission preserves the same written Field and certified key"
        );
        assert_eq!(
            artifact.required_syntax_fact_count(&deadline()).unwrap(),
            required
        );
        let next = fixture.next_generation();
        let next_input = request(&next, selected, encoding_id.clone(), &exact);
        let replay = frontend
            .analyze_from_artifact(
                &next_input,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        let next_parsed = execute_parse(
            native.as_ref(),
            &next_input.to_parse_request(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        assert_eq!(
            assert_written(&next, &next_parsed, &replay, &expected, true, true),
            ids
        );
        assert!(
            replay
                .document()
                .occurrences
                .iter()
                .all(|site| site.source.generation() == next.source.generation())
        );
        let short = limits_with_syntax_records(required - 1);
        assert!(
            matches!(frontend.analyze_and_capture(&request(&fixture, selected, encoding_id, &short), ExtensionSupport::default(), MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback, &deadline()),
            Err(AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::RequiredSyntaxFacts, observed, limit })) if observed == required && limit == required - 1)
        );
        let cancelled = Cancellation::new();
        assert!(cancelled.cancel(CancellationReason::ClientRequest));
        assert!(matches!(
            frontend.analyze_from_artifact(
                &input,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &cancelled
            ),
            Err(AdapterError::Cancelled { .. })
        ));
        assert_eq!(native.stats().checked_out_parsers, 0);
    }
}
