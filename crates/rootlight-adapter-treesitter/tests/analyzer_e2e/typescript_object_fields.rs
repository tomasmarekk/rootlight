//! Expression-object fields retain exact written ownership and primitive names.
//! Synthetic source shapes cannot capture value evaluation or shift old methods.

use super::*;
use rootlight_adapter_sdk::{
    ParseOutput, SyntaxFact, SyntaxFactKind, execute_parse, testkit::MockParseProvider,
};
use rootlight_ir::{ContainerRef, EntityRecord, NormalizedIrDocument};

const SHAPE: &str = "typescript.source_object_shape.signature";
const FIELD: &str = "typescript.source_object_field.declaration";
const SOURCE: &str = "const lexical = 1;\nconst object = { first: lexical, 'quoted-key': lexical, 12: lexical, nested: { inner: lexical }, first: lexical };\n";

fn case(path: &'static str) -> LanguageCase {
    LanguageCase {
        path,
        generated: false,
        ..*CASES.iter().find(|case| case.name == "typescript").unwrap()
    }
}

fn input<'a>(
    fixture: &'a Fixture,
    current: LanguageCase,
    encoding: &str,
    budget: &'a AnalysisLimits,
) -> AnalysisRequest<'a> {
    AnalysisRequest::new_with_parse_context(
        GenerationBoundSnapshot::new(&fixture.snapshot, &fixture.source).unwrap(),
        language(current),
        EncodingId::new(encoding).unwrap(),
        Vec::new(),
        AnalysisTier::TierD,
        build_context(),
        budget,
    )
    .unwrap()
    .with_generated_status(false)
}

fn frame(
    bytes: &[u8],
    encoding: &str,
    path: &'static str,
) -> (Fixture, ParseOutput, AnalysisOutput) {
    let current = case(path);
    let native = Arc::new(provider());
    let fixture = Fixture::new(current, bytes);
    let budget = limits();
    let request = input(&fixture, current, encoding, &budget);
    let parsed = execute_parse(
        native.as_ref(),
        &request.to_parse_request(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap();
    let output = analyze(
        &analyzer(&native, current),
        &request,
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(output.document().files[0].content_hash, content_hash(bytes));
    (fixture, parsed, output)
}

fn at(
    fixture: &Fixture,
    text: &str,
    start: usize,
    end: usize,
    encoding: &str,
    bom: usize,
) -> SourceSpan {
    let physical = |offset: usize| {
        u64::try_from(if encoding.starts_with("utf-16") {
            bom + text[..offset].encode_utf16().count() * 2
        } else {
            bom + offset
        })
        .unwrap()
    };
    SourceSpan::new(fixture.source.span().file(), physical(start), physical(end)).unwrap()
}

fn source(fixture: &Fixture, text: &str, start: usize, end: usize) -> SourceSpan {
    at(fixture, text, start, end, "utf-8", 0)
}

fn own_definition<'a>(
    document: &'a NormalizedIrDocument,
    entity: &EntityRecord,
) -> &'a rootlight_ir::OccurrenceRecord {
    let definitions = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.target == (OccurrenceTarget::Resolved { symbol: entity.id })
        })
        .collect::<Vec<_>>();
    assert_eq!(
        definitions.len(),
        1,
        "one own Definition for {}",
        entity.display_name
    );
    assert_eq!(definitions[0].evidence.source, entity.evidence.source);
    definitions[0]
}

fn field<'a>(
    document: &'a NormalizedIrDocument,
    full: SourceSpan,
    name: SourceSpan,
    canonical: &str,
) -> &'a EntityRecord {
    let fields = document
        .entities
        .iter()
        .filter(|entity| {
            entity.kind == EntityKind::Field
                && entity.evidence.source.as_ref().map(SourceRef::span) == Some(full)
        })
        .collect::<Vec<_>>();
    assert_eq!(fields.len(), 1, "one written Field at {full:?}");
    let field = fields[0];
    assert_eq!(field.canonical_name, canonical);
    assert_eq!(field.language, "typescript");
    let definition = own_definition(document, field);
    let literal_eligible =
        definition.syntax_kind == "typescript.source_object_computed_literal_field.definition";
    let computed = definition.syntax_kind == "typescript.source_object_computed_field.definition"
        || (literal_eligible && field.flags.contains(&EntityFlag::Synthetic));
    assert_eq!(field.flags.contains(&EntityFlag::Synthetic), computed);
    if computed {
        assert_eq!(field.flags, [EntityFlag::Synthetic]);
        assert_eq!(field.canonical_name, "<computed-property>");
        let runtime = document
            .extensions
            .iter()
            .filter(|envelope| {
                envelope.namespace == rootlight_ir::TYPESCRIPT_OBJECT_KEY_EXPRESSION_NAMESPACE
            })
            .filter_map(|envelope| {
                rootlight_ir::decode_typescript_object_key_expression_envelope(envelope).ok()
            })
            .find_map(|key| match key.value {
                rootlight_ir::TypeScriptObjectKeyValue::RuntimeDependentParameterMember {
                    parameter,
                    receiver,
                    ..
                } if key.field == field.id => Some((parameter, receiver)),
                _ => None,
            });
        let has_gap = document.skipped_regions.iter().any(|gap| {
            gap.domain == FactDomain::Relations
                && gap.detail == "typescript-computed-key-identity-unavailable"
                && gap.source.span() == full
                && gap.evidence.source == field.evidence.source
        });
        if let Some((parameter, receiver)) = runtime {
            let parameter = document
                .entities
                .iter()
                .find(|entity| entity.id == parameter)
                .unwrap();
            assert_eq!(parameter.kind, EntityKind::Parameter);
            let Some(ContainerRef::Entity(function)) = parameter.container else {
                panic!("runtime receiver Parameter has a Function")
            };
            let references = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference && site.source.span() == receiver
                })
                .collect::<Vec<_>>();
            assert_eq!(references.len(), 1);
            assert_eq!(
                references[0].target,
                OccurrenceTarget::Resolved {
                    symbol: parameter.id
                }
            );
            assert_eq!(references[0].enclosing, Some(function));
            assert!(document.relations.iter().any(|edge| edge.predicate
                == RelationPredicate::RefersTo
                && edge.subject == RelationEndpoint::Occurrence(references[0].id)
                && edge.object == RelationEndpoint::Entity(parameter.id)
                && edge.evidence.source.as_ref() == Some(&references[0].source)));
            assert!(!has_gap);
        } else {
            assert!(has_gap);
        }
    } else if literal_eligible {
        assert!(field.flags.is_empty());
        assert!(!document.skipped_regions.iter().any(|gap| {
            gap.domain == FactDomain::Relations
                && gap.detail == "typescript-computed-key-identity-unavailable"
                && gap.source.span() == full
        }));
    }
    assert_eq!(definition.source.span(), name);
    assert_eq!(
        definition.source.content_hash(),
        document.files[0].content_hash
    );
    let Some(ContainerRef::Entity(owner)) = field.container else {
        panic!("field has its object owner")
    };
    let shape = document
        .entities
        .iter()
        .find(|entity| entity.id == owner)
        .unwrap();
    assert_eq!(shape.kind, EntityKind::Struct);
    assert_eq!(shape.canonical_name, "<object-literal>");
    assert_eq!(shape.flags, [EntityFlag::Synthetic]);
    assert_eq!(shape.container, Some(ContainerRef::File(full.file())));
    assert_eq!(definition.enclosing, Some(owner));
    let shape_definition = own_definition(document, shape);
    assert_eq!(
        shape_definition.syntax_kind,
        "typescript.source_object_shape.definition"
    );
    assert_eq!(
        shape_definition.source,
        shape.evidence.source.clone().unwrap()
    );
    let containment = document
        .relations
        .iter()
        .filter(|edge| {
            edge.predicate == RelationPredicate::Contains
                && edge.subject == RelationEndpoint::Entity(owner)
                && edge.object == RelationEndpoint::Entity(field.id)
        })
        .collect::<Vec<_>>();
    assert_eq!(containment.len(), 1);
    assert_eq!(containment[0].evidence.source, field.evidence.source);
    let value_reads = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::Reference && site.source.span() == name)
        .collect::<Vec<_>>();
    if definition.syntax_kind == "typescript.source_object_shorthand_field.definition" {
        assert_eq!(full, name);
        assert_eq!(
            value_reads.len(),
            1,
            "shorthand keeps its independent value read"
        );
        assert_eq!(
            value_reads[0].syntax_kind,
            "typescript.identifier.reference"
        );
        assert_ne!(value_reads[0].enclosing, Some(owner));
        assert_ne!(value_reads[0].enclosing, Some(field.id));
    } else {
        assert!(name.end_byte() < full.end_byte());
        assert!(
            value_reads.is_empty(),
            "ordinary pair keys are not value reads"
        );
    }
    field
}

/// Validate expression-object bundles before older type-only tests exclude them.
/// Returned identities cover only certified source shapes and their direct Fields.
pub(super) fn assert_source_object_bundles(document: &NormalizedIrDocument) -> BTreeSet<SymbolId> {
    let mut identities = BTreeSet::new();
    for shape in document
        .entities
        .iter()
        .filter(|entity| entity.canonical_name == "<object-literal>")
    {
        assert_eq!(shape.kind, EntityKind::Struct);
        assert_eq!(shape.language, "typescript");
        assert_eq!(shape.flags, [EntityFlag::Synthetic]);
        let full = shape.evidence.source.as_ref().unwrap();
        assert_eq!(
            shape.container,
            Some(ContainerRef::File(full.span().file()))
        );
        let definition = own_definition(document, shape);
        assert_eq!(definition.source, *full);
        assert_eq!(
            definition.syntax_kind,
            "typescript.source_object_shape.definition"
        );
        assert_eq!(definition.enclosing, None);
        let contains = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Contains
                    && edge.subject == RelationEndpoint::File(full.span().file())
                    && edge.object == RelationEndpoint::Entity(shape.id)
                    && edge.evidence.source.as_ref() == Some(full)
            })
            .count();
        assert_eq!(contains, 1);
        assert!(identities.insert(shape.id));
    }
    let shapes = identities.clone();
    for member in &document.entities {
        let Some(ContainerRef::Entity(owner)) = member.container else {
            continue;
        };
        if !shapes.contains(&owner) {
            continue;
        }
        assert_eq!(member.kind, EntityKind::Field);
        let full = member.evidence.source.as_ref().unwrap().span();
        let definition = own_definition(document, member);
        assert!(matches!(
            definition.syntax_kind.as_str(),
            "typescript.source_object_field.property_identifier.definition"
                | "typescript.source_object_field.string.definition"
                | "typescript.source_object_field.number.definition"
                | "typescript.source_object_shorthand_field.definition"
                | "typescript.source_object_computed_field.definition"
                | "typescript.source_object_computed_literal_field.definition"
        ));
        let written = field(
            document,
            full,
            definition.source.span(),
            &member.canonical_name,
        );
        assert_eq!(written.id, member.id);
        let outer = document
            .entities
            .iter()
            .find(|entity| entity.id == owner)
            .unwrap()
            .evidence
            .source
            .as_ref()
            .unwrap()
            .span();
        assert_eq!(full.file(), outer.file());
        assert!(outer.start_byte() < full.start_byte());
        assert!(full.end_byte() < outer.end_byte());
        assert!(identities.insert(member.id));
    }
    identities
}

#[test]
fn static_pairs_have_exact_shape_field_and_definition_ownership_in_ts_and_tsx() {
    for path in ["src/object-fields.ts", "src/object-fields.tsx"] {
        let (fixture, parsed, output) = frame(SOURCE.as_bytes(), "utf-8", path);
        let document = output.document();
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|e| e.kind == EntityKind::Field)
                .count(),
            6
        );
        assert_eq!(
            document
                .entities
                .iter()
                .filter(|e| e.canonical_name == "<object-literal>")
                .count(),
            2
        );
        let expected = [
            ("first: lexical", "first", "first"),
            ("'quoted-key': lexical", "'quoted-key'", "quoted-key"),
            ("12: lexical", "12", "12"),
            ("nested: { inner: lexical }", "nested", "nested"),
            ("inner: lexical", "inner", "inner"),
        ];
        for (pair, spelling, canonical) in expected {
            let start = SOURCE.find(pair).unwrap();
            let full = source(&fixture, SOURCE, start, start + pair.len());
            let name = source(&fixture, SOURCE, start, start + spelling.len());
            let written = field(document, full, name, canonical);
            assert_eq!(written.display_name, spelling);
            let declaration = parsed
                .facts()
                .iter()
                .find(|fact| fact.syntax_kind().as_str() == FIELD && fact.span() == full)
                .unwrap();
            assert_eq!(declaration.kind(), SyntaxFactKind::Declaration);
            let shape = parsed
                .facts()
                .iter()
                .find(|fact| Some(fact.local_id()) == declaration.parent())
                .unwrap();
            assert_eq!(shape.syntax_kind().as_str(), SHAPE);
            assert_eq!(shape.kind(), SyntaxFactKind::Signature);
            assert_eq!(shape.depth() + 1, declaration.depth());
            let native_scope = parsed
                .facts()
                .iter()
                .find(|fact| Some(fact.local_id()) == shape.parent())
                .unwrap();
            assert_eq!(
                native_scope.syntax_kind().as_str(),
                "typescript.object.scope"
            );
            assert_eq!(native_scope.span(), shape.span());
            let definition = parsed
                .facts()
                .iter()
                .find(|fact| {
                    fact.parent() == Some(declaration.local_id())
                        && fact.kind() == SyntaxFactKind::Occurrence
                        && fact.span() == name
                })
                .unwrap();
            assert_eq!(definition.depth(), declaration.depth() + 1);
        }
        let reads = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.syntactic_text_hash == content_hash(b"lexical")
            })
            .collect::<Vec<_>>();
        assert_eq!(reads.len(), 5);
        let structure = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Field || entity.canonical_name == "<object-literal>"
            })
            .map(|entity| entity.id)
            .collect::<BTreeSet<_>>();
        assert!(reads.iter().all(|site| {
            site.enclosing
                .is_none_or(|owner| !structure.contains(&owner))
        }));
        assert!(
            !document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::Calls)
        );
    }
}

#[test]
fn primitive_and_shorthand_names_preserve_computed_and_spread_evaluation() {
    let text = r"const lexical = 1, shorthand = 2, peer = {}; const object = { plain: lexical, 'quoted\u002dkey': lexical, 0x10: lexical, '': lexical, '\0': lexical, \u0065scaped: lexical, ['computed']: lexical, [makeKey()]: lexical, shorthand, ...peer };";
    let (fixture, _, output) = frame(text.as_bytes(), "utf-8", "src/names.ts");
    let document = output.document();
    for (pair, name, canonical) in [
        ("plain: lexical", "plain", "plain"),
        (
            r"'quoted\u002dkey': lexical",
            r"'quoted\u002dkey'",
            "quoted-key",
        ),
        ("0x10: lexical", "0x10", "0x10"),
    ] {
        let start = text.find(pair).unwrap();
        let written = field(
            document,
            source(&fixture, text, start, start + pair.len()),
            source(&fixture, text, start, start + name.len()),
            canonical,
        );
        assert_eq!(written.display_name, name);
    }
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|e| e.kind == EntityKind::Field)
            .count(),
        6
    );
    let start = text.rfind("shorthand,").unwrap();
    let name = source(&fixture, text, start, start + "shorthand".len());
    field(document, name, name, "shorthand");
    for (pair, name, canonical) in [
        ("['computed']: lexical", "['computed']", "computed"),
        ("[makeKey()]: lexical", "[makeKey()]", "<computed-property>"),
    ] {
        let start = text.find(pair).unwrap();
        let written = field(
            document,
            source(&fixture, text, start, start + pair.len()),
            source(&fixture, text, start, start + name.len()),
            canonical,
        );
        assert_eq!(written.display_name, name);
    }
    for member in ["'': lexical", r"'\0': lexical", r"\u0065scaped: lexical"] {
        let start = if member == "shorthand," {
            text.rfind(member).unwrap()
        } else {
            text.find(member).unwrap()
        };
        let end = start + member.trim_end_matches(',').len();
        assert!(
            document
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == FactDomain::Entities
                    && gap.detail == "typescript-object-member-structure-unavailable"
                    && gap.source.span() == source(&fixture, text, start, end)),
            "{member}"
        );
    }
    let spread_start = text.find("...peer").unwrap();
    let spread_full = source(&fixture, text, spread_start, spread_start + "...peer".len());
    let spreads = document
        .extensions
        .iter()
        .filter(|envelope| {
            envelope.namespace == rootlight_ir::TYPESCRIPT_OBJECT_SPREAD_NAMESPACE
                && envelope.evidence.source.as_ref().map(SourceRef::span) == Some(spread_full)
        })
        .map(|envelope| rootlight_ir::decode_typescript_object_spread_envelope(envelope).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(spreads.len(), 1);
    assert_eq!(
        spreads[0].operand,
        source(
            &fixture,
            text,
            spread_start + 3,
            spread_start + "...peer".len()
        )
    );
    assert_eq!(
        spreads[0].properties,
        rootlight_ir::TypeScriptObjectSpreadProperties::Unexpanded
    );
    assert!(!document.skipped_regions.iter().any(|gap| gap.detail
        == "typescript-object-member-structure-unavailable"
        && gap.source.span() == spread_full));
    let calls = document
        .occurrences
        .iter()
        .filter(|site| site.role == OccurrenceRole::CallSite)
        .collect::<Vec<_>>();
    assert_eq!(calls.len(), 1, "computed-key evaluation keeps its own call");
    assert!(!document.relations.iter().any(|edge| edge.predicate == RelationPredicate::Calls
        && matches!(edge.object, RelationEndpoint::Entity(id) if document.entities.iter().any(|e| e.id == id && e.kind == EntityKind::Field))));
}

#[test]
fn reserved_pair_slots_preserve_duplicates_and_preexisting_method_identities() {
    let mut epochs = Vec::new();
    for source_text in [
        "consume({ '': 0, same: 1, same: 2 }); consume({ same: 3 });",
        "// prefix\nconsume({ seed: 0, same: 1, same: 2 }); consume({ same: 3 /* value */ });",
    ] {
        let (_, _, output) = frame(source_text.as_bytes(), "utf-8", "src/stable.ts");
        let mut fields = output
            .document()
            .entities
            .iter()
            .filter(|e| e.kind == EntityKind::Field && e.canonical_name == "same")
            .collect::<Vec<_>>();
        fields.sort_by_key(|field| field.evidence.source.as_ref().unwrap().span());
        assert_eq!(fields.len(), 3);
        assert_eq!(
            fields
                .iter()
                .map(|field| field.id)
                .collect::<BTreeSet<_>>()
                .len(),
            3
        );
        epochs.push(fields.iter().map(|field| field.id).collect::<Vec<_>>());
    }
    assert_eq!(
        epochs[0], epochs[1],
        "a refused earlier pair still reserves its ordinal"
    );
    let mut methods = Vec::new();
    for text in [
        "consume({ render(value) { return value } });",
        "consume({ added: 1 }); consume({ render(value) { return value } });",
    ] {
        let (_, _, output) = frame(text.as_bytes(), "utf-8", "src/old-method.ts");
        let method = output
            .document()
            .entities
            .iter()
            .find(|e| e.kind == EntityKind::Method && e.canonical_name == "render")
            .unwrap();
        let parameter = output
            .document()
            .entities
            .iter()
            .find(|e| e.kind == EntityKind::Parameter && e.canonical_name == "value")
            .unwrap();
        methods.push((
            method.id,
            method.container,
            parameter.id,
            parameter.container,
        ));
    }
    assert_eq!(
        methods[0], methods[1],
        "new property-only objects cannot renumber old Method scopes"
    );
}

#[test]
fn unicode_bom_and_utf16_keep_physical_name_pair_and_shape_sources() {
    let text = "// λ😀\r\nconst object = { δ: 1, '😀': 2 };\r\n";
    for (encoding, bom, bytes) in [
        (
            "utf-8",
            3,
            [b"\xef\xbb\xbf".as_slice(), text.as_bytes()].concat(),
        ),
        (
            "utf-16le",
            2,
            [
                vec![0xff, 0xfe],
                text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            ]
            .concat(),
        ),
        (
            "utf-16be",
            2,
            [
                vec![0xfe, 0xff],
                text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
            ]
            .concat(),
        ),
    ] {
        let (fixture, _, output) = frame(&bytes, encoding, "src/physical.ts");
        for (pair, token, canonical) in [("δ: 1", "δ", "δ"), ("'😀': 2", "'😀'", "😀")] {
            let start = text.find(pair).unwrap();
            let written = field(
                output.document(),
                at(&fixture, text, start, start + pair.len(), encoding, bom),
                at(&fixture, text, start, start + token.len(), encoding, bom),
                canonical,
            );
            assert_eq!(
                written.evidence.source.as_ref().unwrap().content_hash(),
                content_hash(&bytes)
            );
        }
    }
}

#[test]
fn missing_or_wrong_native_parent_metadata_cannot_donate_fields_to_another_object() {
    let text = "consume({ peer: 2, nested: { target: 1 } });";
    let (fixture, parsed, _) = frame(text.as_bytes(), "utf-8", "src/faults.ts");
    let start = text.find("target: 1").unwrap();
    let full = source(&fixture, text, start, start + "target: 1".len());
    let target = parsed
        .facts()
        .iter()
        .find(|fact| fact.syntax_kind().as_str() == FIELD && fact.span() == full)
        .unwrap();
    let owner = target.parent().unwrap();
    let peer = parsed
        .facts()
        .iter()
        .find(|fact| fact.syntax_kind().as_str() == SHAPE && fact.local_id() != owner)
        .unwrap();
    for fault in ["wrong-shape-kind", "wrong-shape", "duplicate-name"] {
        let mut facts = parsed.facts().to_vec();
        match fault {
            "wrong-shape-kind" => {
                let shape = facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == owner)
                    .unwrap();
                *shape = SyntaxFact::new(
                    shape.local_id(),
                    shape.parent(),
                    SyntaxFactKind::Comment,
                    shape.span(),
                    shape.depth(),
                    shape.syntax_kind().clone(),
                );
            }
            "wrong-shape" => {
                *facts
                    .iter_mut()
                    .find(|fact| fact.local_id() == target.local_id())
                    .unwrap() = SyntaxFact::new(
                    target.local_id(),
                    Some(peer.local_id()),
                    target.kind(),
                    target.span(),
                    target.depth(),
                    target.syntax_kind().clone(),
                );
            }
            "duplicate-name" => {
                let name = facts
                    .iter()
                    .find(|fact| {
                        fact.parent() == Some(target.local_id())
                            && fact.kind() == SyntaxFactKind::Occurrence
                    })
                    .unwrap();
                let duplicate = SyntaxFact::new(
                    facts.iter().map(SyntaxFact::local_id).max().unwrap() + 1,
                    name.parent(),
                    name.kind(),
                    name.span(),
                    name.depth(),
                    name.syntax_kind().clone(),
                );
                facts.push(duplicate);
            }
            _ => unreachable!(),
        }
        for fact in &facts {
            if let Some(parent) = fact.parent() {
                let parent = facts
                    .iter()
                    .find(|candidate| candidate.local_id() == parent)
                    .unwrap();
                assert!(
                    parent.depth() < fact.depth()
                        && parent.span().file() == fact.span().file()
                        && parent.span().start_byte() <= fact.span().start_byte()
                        && fact.span().end_byte() <= parent.span().end_byte(),
                    "{fault}: the adversarial source certificate retains a valid raw parent graph"
                );
            }
        }
        let native = provider();
        let replay = MockParseProvider::new(
            native.capabilities().clone(),
            facts,
            parsed.diagnostics().to_vec(),
            parsed.report().coverage().clone(),
        )
        .with_syntax_nodes(parsed.report().resources().syntax_nodes() + 1);
        let frontend = TreeSitterAnalyzer::new(
            Arc::new(replay),
            producer_identity(),
            language(case("src/faults.ts")),
            case("src/faults.ts").frontend,
            content_hash(BINARY_SEED),
        )
        .unwrap();
        let budget = limits();
        let output = analyze(
            &frontend,
            &input(&fixture, case("src/faults.ts"), "utf-8", &budget),
            &ExtensionSupport::default(),
        );
        validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
        assert!(
            !output
                .document()
                .entities
                .iter()
                .any(|e| e.kind == EntityKind::Field && e.canonical_name == "target"),
            "{fault}"
        );
        assert!(
            output
                .document()
                .entities
                .iter()
                .any(|e| e.kind == EntityKind::Field && e.canonical_name == "peer"),
            "{fault}: unrelated object remains intact"
        );
        let expected_gap = if fault == "wrong-shape-kind" {
            parsed
                .facts()
                .iter()
                .find(|fact| fact.local_id() == owner)
                .unwrap()
                .span()
        } else {
            full
        };
        assert!(
            output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == FactDomain::Entities && gap.source.span() == expected_gap),
            "{fault}"
        );
    }
    let mut dangling = parsed.facts().to_vec();
    dangling.retain(|fact| fact.local_id() != owner);
    let native = provider();
    let replay = MockParseProvider::new(
        native.capabilities().clone(),
        dangling,
        parsed.diagnostics().to_vec(),
        parsed.report().coverage().clone(),
    )
    .with_syntax_nodes(parsed.report().resources().syntax_nodes());
    let frontend = TreeSitterAnalyzer::new(
        Arc::new(replay),
        producer_identity(),
        language(case("src/faults.ts")),
        case("src/faults.ts").frontend,
        content_hash(BINARY_SEED),
    )
    .unwrap();
    let budget = limits();
    let error = execute_analysis(
        &frontend,
        &input(&fixture, case("src/faults.ts"), "utf-8", &budget),
        ExtensionSupport::default(),
        MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
        &deadline(),
    )
    .unwrap_err();
    assert!(
        matches!(error, AdapterError::ProviderFailed { code } if code.as_str() == "treesitter-lowering-parent"),
        "a dangling raw parent must remain a hard parse-graph refusal"
    );
}

#[test]
fn exact_required_fact_floor_and_artifact_replay_retain_all_written_fields() {
    let native = Arc::new(provider());
    let current = case("src/floor.ts");
    let fixture = Fixture::new(current, SOURCE.as_bytes());
    let frontend = analyzer(&native, current);
    let wide = limits();
    let required = native
        .required_syntax_fact_count(
            &input(&fixture, current, "utf-8", &wide).to_parse_request(),
            &deadline(),
        )
        .unwrap();
    let exact = limits_with_syntax_records(required);
    let request = input(&fixture, current, "utf-8", &exact);
    let (output, artifact) = frontend
        .analyze_and_capture(
            &request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(artifact.syntax_fact_count(), required);
    assert_eq!(
        output
            .document()
            .entities
            .iter()
            .filter(|e| e.kind == EntityKind::Field)
            .count(),
        6
    );
    let replay = frontend
        .analyze_from_artifact(
            &request,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(output.document(), replay.document());
    let short = limits_with_syntax_records(required - 1);
    assert!(
        matches!(frontend.prepare_artifact(&input(&fixture, current, "utf-8", &short), &deadline()), Err(AdapterError::Sink(SinkError::StreamLimit { resource: ResourceKind::RequiredSyntaxFacts, observed, limit })) if observed == required && limit == required - 1)
    );
}
