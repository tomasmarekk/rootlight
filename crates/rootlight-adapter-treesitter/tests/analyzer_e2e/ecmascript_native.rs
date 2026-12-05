//! Source-backed ECMAScript binding and lexical ownership contracts.
//! Both language identities use native binding fields; defaults, property keys
//! and assignment patterns must not invent declarations.

use super::*;

#[test]
fn ecmascript_pattern_bindings_replay_with_exact_generation_evidence() {
    let source = "const {名: alias = fallback, shorthand = defaultValue, nested: [, [element = initial], ...tail]} = source;\r\nfor (let index = 0; index < limit; index++) { let [value] = items; }\r\ntry { run(); } catch ([caught]) { consume(caught); }\r\n";
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "javascript" | "typescript"))
    {
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, source.as_bytes());
        let budget = limits();
        let initial = request(&fixture.snapshot, &fixture.source, case, &budget);
        let demand = provider
            .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
            .unwrap();
        let bounded = limits_with_syntax_records(demand);
        let initial = request(&fixture.snapshot, &fixture.source, case, &bounded);
        let (first, artifact) = analyzer
            .analyze_and_capture(
                &initial,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(
            artifact.required_syntax_fact_count(&deadline()).unwrap(),
            demand
        );
        assert!(
            first
                .document()
                .skipped_regions
                .iter()
                .all(|gap| gap.domain != FactDomain::Entities),
            "{:#?}",
            first.document().skipped_regions
        );
        let insufficient = limits_with_syntax_records(demand.checked_sub(1).unwrap());
        let insufficient = request(&fixture.snapshot, &fixture.source, case, &insufficient);
        let error = analyzer
            .analyze_and_capture(
                &insufficient,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap_err();
        assert!(
            matches!(
                error,
                AdapterError::Sink(rootlight_adapter_sdk::SinkError::StreamLimit {
                    resource: rootlight_adapter_sdk::ResourceKind::RequiredSyntaxFacts,
                    observed, limit,
                }) if observed == demand && limit == demand - 1
            ),
            "{error:?}"
        );
        let names: BTreeSet<_> = first
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Variable)
            .map(|entity| entity.canonical_name.as_str())
            .collect();
        assert_eq!(
            names,
            BTreeSet::from([
                "alias",
                "shorthand",
                "element",
                "tail",
                "index",
                "value",
                "caught"
            ]),
            "{}: {:#?}",
            case.name,
            first.document().skipped_regions
        );
        let next = fixture.next_generation();
        let next_request = request(&next.snapshot, &next.source, case, &bounded);
        let fresh = analyze(&analyzer, &next_request, &ExtensionSupport::default());
        let replay = analyzer
            .analyze_from_artifact(
                &next_request,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(fresh.document(), replay.document());
        assert_eq!(fresh.report(), replay.report());
        let identities = |document: &rootlight_ir::NormalizedIrDocument| {
            document
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Variable)
                .map(|entity| entity.id)
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(identities(first.document()), identities(replay.document()));
        for occurrence in &replay.document().occurrences {
            assert_eq!(occurrence.source.generation(), next.source.generation());
            assert_eq!(
                occurrence.source.content_hash(),
                content_hash(source.as_bytes())
            );
        }
    }
}

#[test]
fn ecmascript_variable_patterns_preserve_only_declared_bindings() {
    let source = "const {a, key: renamed = initializer, nested: [element], [lookup()]: computed, ...objectRest} = input; let [head, ...arrayRest] = values; for (const {item} of items) { consume(item); } for (let index in records) { consume(index); } for (assigned of items) consume(assigned); ({outside} = input); try { run(); } catch ({message: reason, ...details}) { consume(reason); } try { run(); } catch (error) { consume(error); } var simple = 0;";
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "javascript" | "typescript"))
    {
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, source.as_bytes());
        let result = analyze(
            &analyzer,
            &request(&fixture.snapshot, &fixture.source, case, &limits()),
            &ExtensionSupport::default(),
        );
        let document = result.document();
        assert!(
            document
                .skipped_regions
                .iter()
                .all(|gap| gap.domain != FactDomain::Entities),
            "{:#?}",
            document.skipped_regions
        );
        let variables: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Variable)
            .collect();
        let names: BTreeSet<_> = variables
            .iter()
            .map(|entity| entity.canonical_name.as_str())
            .collect();
        assert_eq!(
            names,
            BTreeSet::from([
                "a",
                "renamed",
                "element",
                "computed",
                "objectRest",
                "head",
                "arrayRest",
                "item",
                "index",
                "reason",
                "details",
                "error",
                "simple"
            ]),
            "{}: {:#?}",
            case.name,
            document.skipped_regions
        );
        assert_eq!(variables.len(), 13);
        assert!(
            !document
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Parameter)
        );
        for variable in variables {
            let definition = document
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.role == OccurrenceRole::Definition
                        && occurrence.target
                            == OccurrenceTarget::Resolved {
                                symbol: variable.id,
                            }
                })
                .unwrap();
            let span = definition.source.span();
            let text = &source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()];
            assert_eq!(text, variable.canonical_name);
            assert_eq!(
                definition.syntactic_text_hash,
                content_hash(text.as_bytes())
            );
        }
    }
}

#[test]
fn ecmascript_block_loop_and_catch_bindings_have_distinct_stable_owners() {
    let source = "{ const value = first; consume(value); } { const value = second; consume(value); } for (const value of items) consume(value); for (const value of items) consume(value); try { run(); } catch (value) { consume(value); } try { run(); } catch (value) { consume(value); }";
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "javascript" | "typescript"))
    {
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let mut identities = Vec::new();
        for source in [
            source.to_owned(),
            source.replace("consume(value)", "consume( value )"),
            format!("{{ const unrelated = 0; }} {source}"),
        ] {
            let fixture = Fixture::new(case, source.as_bytes());
            let result = analyze(
                &analyzer,
                &request(&fixture.snapshot, &fixture.source, case, &limits()),
                &ExtensionSupport::default(),
            );
            let variables: BTreeSet<_> = result
                .document()
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Variable && entity.canonical_name == "value"
                })
                .map(|entity| entity.id)
                .collect();
            assert_eq!(
                variables.len(),
                6,
                "{}: {:#?}",
                case.name,
                result.document().skipped_regions
            );
            identities.push(variables);
        }
        assert_eq!(identities[0], identities[1]);
        assert_eq!(identities[0], identities[2]);
    }
}

#[test]
fn ecmascript_parameter_patterns_keep_only_written_binding_names() {
    let source = "function read({a, key: renamed = initializer, nested: [element], [lookup()]: computed, ...objectRest}, [head, ...arrayRest], plain = defaultValue, ...args) { const [localOnly] = values; return plain; } const {outside} = values;";
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "javascript" | "typescript"))
    {
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, source.as_bytes());
        let result = analyze(
            &analyzer,
            &request(&fixture.snapshot, &fixture.source, case, &limits()),
            &ExtensionSupport::default(),
        );
        let document = result.document();
        let parameters: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Parameter)
            .collect();
        let names: BTreeSet<_> = parameters
            .iter()
            .map(|entity| entity.canonical_name.as_str())
            .collect();
        assert_eq!(
            names,
            BTreeSet::from([
                "a",
                "renamed",
                "element",
                "computed",
                "objectRest",
                "head",
                "arrayRest",
                "plain",
                "args"
            ]),
            "{}: {:#?}",
            case.name,
            document.skipped_regions
        );
        assert_eq!(parameters.len(), 9);
        for parameter in parameters {
            assert_eq!(parameter.language, case.name);
            let definition = document
                .occurrences
                .iter()
                .find(|occurrence| {
                    occurrence.role == OccurrenceRole::Definition
                        && occurrence.target
                            == OccurrenceTarget::Resolved {
                                symbol: parameter.id,
                            }
                })
                .unwrap();
            let span = definition.source.span();
            let text = &source[usize::try_from(span.start_byte()).unwrap()
                ..usize::try_from(span.end_byte()).unwrap()];
            assert_eq!(text, parameter.canonical_name);
            assert_eq!(
                definition.syntactic_text_hash,
                content_hash(text.as_bytes())
            );
        }
    }
}

#[test]
fn typescript_callable_parameters_replay_with_exact_generation_evidence() {
    let source = "function read(value: string, optional?: number, ...rest: string[]) { return value; } class Store { constructor(public field: string) {} method([entry]: string[]) { return entry; } } const callback = (arrow: string) => arrow; type Callback = (typed: string) => string; function* generate(yielded: number) { yield yielded; } const nested = function named(inner: number) { return inner; }; const generator = function* stream(step: number) { yield step; };";
    let case = *CASES.iter().find(|case| case.name == "typescript").unwrap();
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, case);
    let fixture = Fixture::new(case, source.as_bytes());
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, case, &budget);
    let demand = provider
        .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
        .unwrap();
    let bounded = limits_with_syntax_records(demand);
    let initial = request(&fixture.snapshot, &fixture.source, case, &bounded);
    let (first, artifact) = analyzer
        .analyze_and_capture(
            &initial,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(
        demand,
        artifact.required_syntax_fact_count(&deadline()).unwrap()
    );
    let expected = BTreeSet::from([
        "value", "optional", "rest", "field", "entry", "arrow", "typed", "yielded", "inner", "step",
    ]);
    let names: BTreeSet<_> = first
        .document()
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Parameter)
        .map(|entity| entity.canonical_name.as_str())
        .collect();
    assert_eq!(names, expected, "{:#?}", first.document().skipped_regions);
    for name in ["generate", "named", "stream"] {
        assert!(
            first
                .document()
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Function && entity.canonical_name == name),
            "{name}"
        );
    }
    let next = fixture.next_generation();
    let next_request = request(&next.snapshot, &next.source, case, &bounded);
    let fresh = analyze(&analyzer, &next_request, &ExtensionSupport::default());
    let replay = analyzer
        .analyze_from_artifact(
            &next_request,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(fresh.document(), replay.document());
    assert_eq!(fresh.report(), replay.report());
    let ids = |document: &rootlight_ir::NormalizedIrDocument| {
        document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Parameter)
            .map(|entity| entity.id)
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(ids(first.document()), ids(replay.document()));
    for occurrence in &replay.document().occurrences {
        assert_eq!(occurrence.source.generation(), next.source.generation());
        assert_eq!(
            occurrence.source.content_hash(),
            content_hash(source.as_bytes())
        );
    }
    let edited = source.replace("return value;", "return  value;");
    let edited_fixture = Fixture::new(case, edited.as_bytes());
    let edited = analyze(
        &analyzer,
        &request(
            &edited_fixture.snapshot,
            &edited_fixture.source,
            case,
            &budget,
        ),
        &ExtensionSupport::default(),
    );
    assert_eq!(ids(first.document()), ids(edited.document()));
}

#[test]
fn ecmascript_sibling_callback_parameters_remain_distinct_and_body_stable() {
    let source = "use(value => value, value => value);";
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "javascript" | "typescript"))
    {
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let mut identities = Vec::new();
        for source in [
            source.to_owned(),
            source.replace("=> value", "=>  value + 1"),
        ] {
            let fixture = Fixture::new(case, source.as_bytes());
            let result = analyze(
                &analyzer,
                &request(&fixture.snapshot, &fixture.source, case, &limits()),
                &ExtensionSupport::default(),
            );
            let parameters: BTreeSet<_> = result
                .document()
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Parameter)
                .map(|entity| entity.id)
                .collect();
            assert_eq!(
                parameters.len(),
                2,
                "{}: {:#?}",
                case.name,
                result.document().skipped_regions
            );
            identities.push(parameters);
        }
        assert_eq!(identities[0], identities[1]);
    }
}

fn assert_unproved_invocation(
    document: &rootlight_ir::NormalizedIrDocument,
    source: &str,
    marker: &str,
    callee: &str,
    syntax: &str,
    constructor: bool,
) {
    let start = source.find(marker).unwrap();
    let end = start + callee.len();
    assert_eq!(source.get(start..end), Some(callee));
    let sites: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::CallSite
                && site.source.span().start_byte() == u64::try_from(start).unwrap()
                && site.source.span().end_byte() == u64::try_from(end).unwrap()
        })
        .collect();
    assert_eq!(sites.len(), 1, "complete callee {marker}: {sites:?}");
    let site = sites[0];
    let text_hash = content_hash(callee.as_bytes());
    assert_eq!(site.syntax_kind, syntax);
    assert_eq!(site.target, OccurrenceTarget::Unresolved { text_hash });
    assert_eq!(site.syntactic_text_hash, text_hash);
    assert_eq!(site.source.content_hash(), content_hash(source.as_bytes()));
    assert_eq!(site.evidence.source.as_ref(), Some(&site.source));
    assert!(site.evidence.derivation.is_empty());
    assert!(document.skipped_regions.iter().any(|gap| {
        gap.domain == FactDomain::Relations
            && gap.source.span() == site.source.span()
            && gap.detail
                == if constructor {
                    "ecmascript-constructor-binding-and-dispatch-unavailable"
                } else {
                    "ecmascript-invocation-binding-and-dispatch-unavailable"
                }
    }));
    assert!(!document.relations.iter().any(|edge| {
        matches!(
            edge.predicate,
            RelationPredicate::Calls | RelationPredicate::DispatchCandidate
        ) && edge.evidence.source.as_ref() == Some(&site.source)
    }));
}

#[test]
fn ecmascript_unproved_invocations_preserve_full_callees_and_replay() {
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "javascript" | "typescript"))
    {
        let mut source = String::from(
            "export function target() { return target }\n\
             class Base {} class Child extends Base { constructor() { super(); } }\n\
             function caller(unknownCtor) { new unknownCtor(); new target(); new holder.Target(); holder[key](); \
             (target)(); target()(); import('./other'); }\n",
        );
        if case.name == "typescript" {
            source.push_str("function asserted() { target!(); }\n");
        }
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, source.as_bytes());
        let budget = limits();
        let initial = request(&fixture.snapshot, &fixture.source, case, &budget);
        let (first, artifact) = analyzer
            .analyze_and_capture(
                &initial,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        let constructor = format!("{}.unproved_constructor.call", case.name);
        let dynamic = format!("{}.unproved_invocation.call", case.name);
        let check_document = |document: &rootlight_ir::NormalizedIrDocument| {
            validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
            for (marker, callee, syntax, is_constructor) in [
                (
                    "unknownCtor(); new",
                    "unknownCtor",
                    constructor.as_str(),
                    true,
                ),
                (
                    "holder.Target();",
                    "holder.Target",
                    constructor.as_str(),
                    true,
                ),
                ("holder[key]();", "holder[key]", dynamic.as_str(), false),
                ("(target)();", "(target)", dynamic.as_str(), false),
                ("target()();", "target()", dynamic.as_str(), false),
                ("import('./other')", "import", dynamic.as_str(), false),
                ("super();", "super", dynamic.as_str(), false),
            ] {
                assert_unproved_invocation(
                    document,
                    &source,
                    marker,
                    callee,
                    syntax,
                    is_constructor,
                );
            }
            if case.name == "typescript" {
                let start = u64::try_from(source.find("target(); new").unwrap()).unwrap();
                let target = document
                    .entities
                    .iter()
                    .find(|entity| {
                        entity.kind == EntityKind::Function && entity.canonical_name == "target"
                    })
                    .unwrap();
                let sites = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::CallSite
                            && site.source.span().start_byte() == start
                            && site.source.span().end_byte() == start + 6
                    })
                    .collect::<Vec<_>>();
                let [site] = sites.as_slice() else {
                    panic!("expected the written constructor {sites:?}")
                };
                assert_eq!(
                    site.syntax_kind,
                    "typescript.direct_module_function_constructor.call"
                );
                assert_eq!(
                    site.target,
                    OccurrenceTarget::Resolved { symbol: target.id }
                );
                assert!(
                    document
                        .relations
                        .iter()
                        .any(|edge| edge.predicate == RelationPredicate::Calls
                            && edge.subject == RelationEndpoint::Occurrence(site.id)
                            && edge.object == RelationEndpoint::Entity(target.id))
                );
                assert_unproved_invocation(
                    document,
                    &source,
                    "target!();",
                    "target!",
                    &dynamic,
                    false,
                );
            } else {
                assert_unproved_invocation(
                    document,
                    &source,
                    "target(); new",
                    "target",
                    &constructor,
                    true,
                );
            }
            let constructor_start = u64::try_from(source.find("target(); new").unwrap()).unwrap();
            assert!(
                document.occurrences.iter().any(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.source.span().start_byte() == constructor_start
                        && site.source.span().end_byte() == constructor_start + 6
                }),
                "the constructor's separate identifier Reference must survive"
            );
            let nested_start = u64::try_from(source.find("target()();").unwrap()).unwrap();
            let inner_sites: Vec<_> = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::CallSite
                        && site.source.span().start_byte() == nested_start
                        && site.source.span().end_byte() == nested_start + 6
                })
                .collect();
            assert_eq!(
                inner_sites.len(),
                1,
                "the inner ordinary call must survive beside its full outer callee"
            );
            let inner = inner_sites[0];
            assert_eq!(
                inner.syntax_kind,
                if case.name == "typescript" {
                    "typescript.direct_module_call.call"
                } else {
                    "javascript.call.call"
                }
            );
            assert_eq!(inner.syntactic_text_hash, content_hash(b"target"));
            assert_eq!(inner.source.content_hash(), content_hash(source.as_bytes()));
        };
        check_document(first.document());
        let next = fixture.next_generation();
        let next_request = request(&next.snapshot, &next.source, case, &budget);
        let fresh = analyze(&analyzer, &next_request, &ExtensionSupport::default());
        let replay = analyzer
            .analyze_from_artifact(
                &next_request,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(fresh.document(), replay.document());
        assert_eq!(fresh.report(), replay.report());
        for output in [&fresh, &replay] {
            check_document(output.document());
            assert!(
                output
                    .document()
                    .occurrences
                    .iter()
                    .all(|site| { site.source.generation() == next.source.generation() })
            );
        }
    }
}

const JAVASCRIPT_STATIC_OBJECT_SOURCE: &str = "const value = 1, key = 0, shorthand = 2, peer = {};\nexport const object = { token: value, 'quoted-key': value, 4: value, nested: { inner: value }, token: value, [key]: value, shorthand, ...peer, render(argument) { return argument } };\nconst bare = token;\n";

fn check_javascript_static_object_fields(
    document: &rootlight_ir::NormalizedIrDocument,
    source: &str,
) {
    validate_ir_document(document, limits().ir(), &ExtensionSupport::default()).unwrap();
    let mut identities = BTreeSet::new();
    for (member, position, spelling, name) in [
        ("token: value", 0, "token", "token"),
        ("'quoted-key': value", 0, "'quoted-key'", "quoted-key"),
        ("4: value", 0, "4", "4"),
        ("nested: { inner: value }", 0, "nested", "nested"),
        ("inner: value", 0, "inner", "inner"),
        ("token: value", 1, "token", "token"),
        ("shorthand,", 0, "shorthand", "shorthand"),
    ] {
        let start = u64::try_from(source.match_indices(member).nth(position).unwrap().0).unwrap();
        let end = start + u64::try_from(member.trim_end_matches(',').len()).unwrap();
        let fields: Vec<_> = document
            .entities
            .iter()
            .filter(|entity| {
                entity.kind == EntityKind::Field
                    && entity.evidence.source.as_ref().is_some_and(|reference| {
                        reference.span().start_byte() == start && reference.span().end_byte() == end
                    })
            })
            .collect();
        assert_eq!(fields.len(), 1, "one complete pair {member}");
        let field = fields[0];
        assert!(identities.insert(field.id));
        assert_eq!(field.language, "javascript");
        assert_eq!(field.canonical_name, name);
        assert!(field.flags.is_empty());
        let definitions: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol: field.id })
            })
            .collect();
        assert_eq!(definitions.len(), 1);
        let definition = definitions[0];
        assert_eq!(definition.source.span().start_byte(), start);
        assert_eq!(
            definition.source.span().end_byte(),
            start + u64::try_from(spelling.len()).unwrap()
        );
        assert_eq!(
            definition.syntactic_text_hash,
            content_hash(spelling.as_bytes())
        );
        assert_eq!(
            definition.source.content_hash(),
            content_hash(source.as_bytes())
        );
        let Some(rootlight_ir::ContainerRef::Entity(owner)) = field.container else {
            panic!("the written pair has an exact source owner")
        };
        assert_eq!(definition.enclosing, Some(owner));
        let shape = document
            .entities
            .iter()
            .find(|entity| entity.id == owner)
            .unwrap();
        assert_eq!(shape.kind, EntityKind::Struct);
        assert_eq!(shape.language, "javascript");
        assert_eq!(shape.canonical_name, "<object-literal>");
        assert_eq!(shape.flags, [rootlight_ir::EntityFlag::Synthetic]);
        assert_eq!(
            shape.container,
            Some(rootlight_ir::ContainerRef::File(definition.file))
        );
        let extent = shape.evidence.source.as_ref().unwrap().span();
        let (owner_start, owner_end) = if name == "inner" {
            let start = source.find("{ inner: value }").unwrap();
            (start, start + "{ inner: value }".len())
        } else {
            (
                source.find("{ token: value").unwrap(),
                source.find("};\nconst bare").unwrap() + 1,
            )
        };
        assert_eq!(extent.start_byte(), u64::try_from(owner_start).unwrap());
        assert_eq!(extent.end_byte(), u64::try_from(owner_end).unwrap());
        let shape_definitions: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Definition
                    && site.target == (OccurrenceTarget::Resolved { symbol: owner })
            })
            .collect();
        assert_eq!(shape_definitions.len(), 1);
        assert_eq!(
            shape_definitions[0].syntax_kind,
            "javascript.source_object_shape.definition"
        );
        assert_eq!(
            Some(&shape_definitions[0].source),
            shape.evidence.source.as_ref()
        );
        assert_eq!(
            document
                .relations
                .iter()
                .filter(|edge| {
                    edge.predicate == RelationPredicate::Contains
                        && edge.subject == RelationEndpoint::Entity(owner)
                        && edge.object == RelationEndpoint::Entity(field.id)
                        && edge.evidence.source == field.evidence.source
                })
                .count(),
            1
        );
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Reference
                    && site.source.span() == definition.source.span())
                .count(),
            usize::from(name == "shorthand"),
            "only shorthand keys share their span with a value read"
        );
        if name == "shorthand" {
            assert_eq!(
                definition.syntax_kind,
                "javascript.source_object_shorthand_field.definition"
            );
            assert_eq!(Some(&definition.source), field.evidence.source.as_ref());
        }
    }
    assert_eq!(
        document
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Field)
            .count(),
        7
    );
    for (position, _) in source.match_indices(": value") {
        let start = u64::try_from(position + 2).unwrap();
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte() == start + 5
                })
                .count(),
            1,
            "the independent static member value read survives"
        );
    }
    for member in ["[key]: value", "...peer"] {
        let start = u64::try_from(source.find(member).unwrap()).unwrap();
        let length = member.trim_end_matches(',').len();
        let end = start + u64::try_from(length).unwrap();
        assert!(!document.entities.iter().any(|entity| {
            entity.kind == EntityKind::Field
                && entity.evidence.source.as_ref().is_some_and(|reference| {
                    reference.span().start_byte() == start && reference.span().end_byte() == end
                })
        }));
        assert!(document.skipped_regions.iter().any(|gap| {
            gap.domain == FactDomain::Entities
                && gap.detail == "javascript-object-member-structure-unavailable"
                && gap.source.span().start_byte() == start
                && gap.source.span().end_byte() == end
        }));
    }
    for (marker, skip, name) in [
        ("[key]", 1, "key"),
        ("shorthand,", 0, "shorthand"),
        ("...peer", 3, "peer"),
    ] {
        let start = u64::try_from(source.find(marker).unwrap() + skip).unwrap();
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::Reference
                        && site.source.span().start_byte() == start
                        && site.source.span().end_byte()
                            == start + u64::try_from(name.len()).unwrap()
                })
                .count(),
            1,
            "independent value read {name}"
        );
    }
    assert!(
        !document.extensions.iter().any(
            |extension| extension.namespace == rootlight_ir::TYPESCRIPT_OBJECT_SPREAD_NAMESPACE
        )
    );
}

#[test]
fn javascript_static_object_fields_keep_full_ownership_and_replay() {
    let case = *CASES.iter().find(|case| case.name == "javascript").unwrap();
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, case);
    let source = JAVASCRIPT_STATIC_OBJECT_SOURCE;
    let fixture = Fixture::new(case, source.as_bytes());
    let budget = limits();
    let initial = request(&fixture.snapshot, &fixture.source, case, &budget);
    let (first, artifact) = analyzer
        .analyze_and_capture(
            &initial,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    check_javascript_static_object_fields(first.document(), source);
    let next = fixture.next_generation();
    let next_request = request(&next.snapshot, &next.source, case, &budget);
    let fresh = analyze(&analyzer, &next_request, &ExtensionSupport::default());
    let replay = analyzer
        .analyze_from_artifact(
            &next_request,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(fresh.document(), replay.document());
    assert_eq!(fresh.report(), replay.report());
    for output in [&fresh, &replay] {
        check_javascript_static_object_fields(output.document(), source);
        assert!(
            output
                .document()
                .occurrences
                .iter()
                .all(|site| site.source.generation() == next.source.generation())
        );
    }
}

#[test]
fn javascript_static_objects_do_not_renumber_existing_methods() {
    let case = *CASES.iter().find(|case| case.name == "javascript").unwrap();
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, case);
    let mut identities = Vec::new();
    for source in [
        "consume({ render(value) { return value } });",
        "consume({ added: 1 }); consume({ render(value) { return value } });",
    ] {
        let fixture = Fixture::new(case, source.as_bytes());
        let output = analyze(
            &analyzer,
            &request(&fixture.snapshot, &fixture.source, case, &limits()),
            &ExtensionSupport::default(),
        );
        let method = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Method && entity.canonical_name == "render")
            .unwrap();
        let parameter = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Parameter && entity.canonical_name == "value")
            .unwrap();
        identities.push((
            method.id,
            method.container,
            parameter.id,
            parameter.container,
        ));
    }
    assert_eq!(identities[0], identities[1]);
}

#[test]
fn javascript_static_object_fields_keep_exact_required_floor_and_replay() {
    let case = *CASES.iter().find(|case| case.name == "javascript").unwrap();
    let provider = Arc::new(provider());
    let frontend = analyzer(&provider, case);
    let source = JAVASCRIPT_STATIC_OBJECT_SOURCE;
    let fixture = Fixture::new(case, source.as_bytes());
    let wide = limits();
    let wide_request = request(&fixture.snapshot, &fixture.source, case, &wide);
    let wide_output = analyze(&frontend, &wide_request, &ExtensionSupport::default());
    check_javascript_static_object_fields(wide_output.document(), source);

    // Optional value reads may be trimmed at the identity floor; the complete
    // source-owned certificate graph must remain equal to the wide-budget result.
    let certificates = |document: &rootlight_ir::NormalizedIrDocument| {
        let mut selected = document.clone();
        selected.entities.retain(|entity| {
            entity.kind == EntityKind::Field || entity.canonical_name == "<object-literal>"
        });
        let symbols = selected
            .entities
            .iter()
            .map(|entity| entity.id)
            .collect::<BTreeSet<_>>();
        selected.occurrences.retain(|site| {
            site.role == OccurrenceRole::Definition
                && matches!(site.target, OccurrenceTarget::Resolved { symbol } if symbols.contains(&symbol))
        });
        selected.relations.retain(|edge| {
            edge.predicate == RelationPredicate::Contains
                && matches!(edge.object, RelationEndpoint::Entity(symbol) if symbols.contains(&symbol))
        });
        selected.extensions.retain(|envelope| {
            envelope.namespace == rootlight_ir::SYMBOL_IDENTITY_CLAIM_NAMESPACE
                && matches!(envelope.evidence.derivation.as_slice(), [rootlight_ir::FactRef::Entity(symbol)] if symbols.contains(symbol))
        });
        selected
            .skipped_regions
            .retain(|gap| gap.detail == "javascript-object-member-structure-unavailable");
        assert_eq!(selected.entities.len(), 10);
        assert_eq!(selected.occurrences.len(), 10);
        assert_eq!(selected.relations.len(), 10);
        assert_eq!(selected.extensions.len(), 10);
        assert_eq!(selected.skipped_regions.len(), 2);
        selected.entities.sort_by_key(|record| record.id);
        selected.occurrences.sort_by_key(|record| record.id);
        selected.relations.sort_by_key(|record| record.id);
        selected.extensions.sort_by_key(|record| record.id);
        selected.skipped_regions.sort_by_key(|record| record.id);
        (
            selected.entities,
            selected.occurrences,
            selected.relations,
            selected.extensions,
            selected.skipped_regions,
        )
    };
    let required = provider
        .required_syntax_fact_count(&wide_request.to_parse_request(), &deadline())
        .unwrap();
    let exact = limits_with_syntax_records(required);
    let exact_request = request(&fixture.snapshot, &fixture.source, case, &exact);
    let (first, artifact) = frontend
        .analyze_and_capture(
            &exact_request,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(artifact.syntax_fact_count(), required);
    assert_eq!(
        artifact.required_syntax_fact_count(&deadline()).unwrap(),
        required
    );
    validate_ir_document(first.document(), exact.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(
        certificates(first.document()),
        certificates(wide_output.document())
    );

    let next = fixture.next_generation();
    let next_wide = analyze(
        &frontend,
        &request(&next.snapshot, &next.source, case, &wide),
        &ExtensionSupport::default(),
    );
    let next_request = request(&next.snapshot, &next.source, case, &exact);
    let fresh = analyze(&frontend, &next_request, &ExtensionSupport::default());
    let replay = frontend
        .analyze_from_artifact(
            &next_request,
            &artifact,
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
    assert_eq!(fresh.document(), replay.document());
    assert_eq!(fresh.report(), replay.report());
    for output in [&fresh, &replay] {
        validate_ir_document(output.document(), exact.ir(), &ExtensionSupport::default()).unwrap();
        assert_eq!(
            certificates(output.document()),
            certificates(next_wide.document())
        );
        assert!(
            output
                .document()
                .occurrences
                .iter()
                .all(|site| { site.source.generation() == next.source.generation() })
        );
    }

    let short = limits_with_syntax_records(required.checked_sub(1).unwrap());
    let error = frontend
        .prepare_artifact(
            &request(&fixture.snapshot, &fixture.source, case, &short),
            &deadline(),
        )
        .unwrap_err();
    assert!(matches!(error, AdapterError::Sink(SinkError::StreamLimit {
        resource: ResourceKind::RequiredSyntaxFacts, observed, limit,
    }) if observed == required && limit == required - 1));
}

const IDENTIFIER_EFFECT_SOURCE: &str = "function run(value, peer) {\nvalue = peer;\nvalue += peer;\nvalue -= peer;\nvalue *= peer;\nvalue /= peer;\nvalue %= peer;\nvalue **= peer;\nvalue <<= peer;\nvalue >>= peer;\nvalue >>>= peer;\nvalue &= peer;\nvalue ^= peer;\nvalue |= peer;\nvalue &&= peer;\nvalue ||= peer;\nvalue ??= peer;\n++value;\nvalue++;\n--value;\nvalue--;\n}\n";

fn identifier_effect_sites(
    document: &rootlight_ir::NormalizedIrDocument,
) -> Vec<&rootlight_ir::OccurrenceRecord> {
    document
        .occurrences
        .iter()
        .filter(|site| {
            site.syntax_kind
                .starts_with("javascript.unproved_identifier_")
                || site
                    .syntax_kind
                    .starts_with("typescript.unproved_identifier_")
        })
        .collect()
}

fn check_identifier_effects(
    document: &rootlight_ir::NormalizedIrDocument,
    source: &str,
    language: &str,
) {
    let sites = identifier_effect_sites(document);
    assert_eq!(sites.len(), 39);
    for (operation, operator, skip, reads) in [
        ("value = peer", "assign", 0usize, false),
        ("value += peer", "add", 0usize, true),
        ("value -= peer", "subtract", 0usize, true),
        ("value *= peer", "multiply", 0usize, true),
        ("value /= peer", "divide", 0usize, true),
        ("value %= peer", "remainder", 0usize, true),
        ("value **= peer", "exponent", 0usize, true),
        ("value <<= peer", "shift_left", 0usize, true),
        ("value >>= peer", "shift_right", 0usize, true),
        ("value >>>= peer", "shift_unsigned", 0usize, true),
        ("value &= peer", "bit_and", 0usize, true),
        ("value ^= peer", "bit_xor", 0usize, true),
        ("value |= peer", "bit_or", 0usize, true),
        ("value &&= peer", "logical_and", 0usize, true),
        ("value ||= peer", "logical_or", 0usize, true),
        ("value ??= peer", "nullish", 0usize, true),
        ("++value", "prefix_increment", 2usize, true),
        ("value++", "postfix_increment", 0usize, true),
        ("--value", "prefix_decrement", 2usize, true),
        ("value--", "postfix_decrement", 0usize, true),
    ] {
        let full_start = u64::try_from(source.find(operation).unwrap()).unwrap();
        let start = full_start + u64::try_from(skip).unwrap();
        for (action, role) in [
            ("write", OccurrenceRole::Write),
            ("read", OccurrenceRole::Read),
        ] {
            let label = format!("{language}.unproved_identifier_{operator}_{action}.reference");
            let matched = sites
                .iter()
                .filter(|site| site.syntax_kind == label)
                .collect::<Vec<_>>();
            if action == "read" && !reads {
                assert!(matched.is_empty());
                continue;
            }
            assert_eq!(matched.len(), 1, "{label}");
            let site = matched[0];
            assert_eq!(site.role, role);
            assert_eq!(site.source.span().start_byte(), start);
            assert_eq!(site.source.span().end_byte(), start + 5);
            assert_eq!(site.syntactic_text_hash, content_hash(b"value"));
            assert!(
                matches!(site.target, OccurrenceTarget::Unresolved { text_hash } if text_hash == content_hash(b"value"))
            );
            assert!(site.evidence.derivation.is_empty());
            let full = site.evidence.source.as_ref().unwrap();
            assert_eq!(full.span().start_byte(), full_start);
            assert_eq!(
                full.span().end_byte(),
                full_start + u64::try_from(operation.len()).unwrap()
            );
            assert_eq!(full.repository(), site.repository);
            assert_eq!(full.generation(), site.generation);
            assert_eq!(full.content_hash(), site.source.content_hash());
            let gaps = document
                .skipped_regions
                .iter()
                .filter(|gap| {
                    gap.domain == FactDomain::Relations
                        && gap.reason == rootlight_ir::SkippedRegionReason::UnsupportedConstruct
                        && gap.detail
                            == "ecmascript-identifier-effect-binding-and-legality-unavailable"
                        && gap.source == site.source
                        && gap.provenance == site.provenance
                        && gap.evidence == site.evidence
                })
                .collect::<Vec<_>>();
            assert_eq!(gaps.len(), 1, "{label}");
            assert!(
                document
                    .occurrences
                    .iter()
                    .any(|reference| reference.role == OccurrenceRole::Reference
                        && reference.source == site.source),
                "the independent general Reference survives {label}"
            );
            assert!(!document.relations.iter().any(|relation| relation.subject
                == rootlight_ir::RelationEndpoint::Occurrence(site.id)
                && matches!(
                    relation.predicate,
                    RelationPredicate::Reads
                        | RelationPredicate::Writes
                        | RelationPredicate::RefersTo
                )));
        }
    }
    assert_eq!(
        document
            .skipped_regions
            .iter()
            .filter(
                |gap| gap.detail == "ecmascript-identifier-effect-binding-and-legality-unavailable"
            )
            .count(),
        20,
        "same-operation Read and Write share source uncertainty without cross-role dependencies"
    );
}

#[test]
fn dotted_member_assignment_emits_only_the_outer_write_and_keeps_references() {
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "typescript" | "javascript"))
    {
        for prefix in ["// name geometry\n", "// λ😀 name geometry\n"] {
            let text = format!(
                "{prefix}export let slot = 0;\n\
                 export function reset(state, next) {{\n\
                 state.nested.slot = next;\n\
                 (make())['nested'].slot = next;\n\
                 (state.nested)['slot'] = next;\n\
                 state.nested.slot &&= next;\n\
                 (state?.nested).slot = next;\n\
                 return state.nested.slot;\n\
                 }}\n\
                 export class Box {{\n\
                 nested = {{ slot: 0 }};\n\
                 resetThis(next) {{\n\
                 this.nested.slot = next;\n\
                 return this.nested.slot;\n\
                 }}\n\
                 }}\n"
            );
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, case);
            let fixture = Fixture::new(case, text.as_bytes());
            let budget = limits();
            let wide_request = request(&fixture.snapshot, &fixture.source, case, &budget);
            let wide = analyze(&analyzer, &wide_request, &ExtensionSupport::default());
            let document = wide.document();
            let range = |reference: &rootlight_ir::SourceRef| {
                reference.span().start_byte()..reference.span().end_byte()
            };
            let expected_span = |start: usize, end: usize| {
                u64::try_from(start).unwrap()..u64::try_from(end).unwrap()
            };
            let writes = document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Write)
                .collect::<Vec<_>>();
            assert_eq!(writes.len(), 2);
            let proofs = [("state", "reset"), ("this", "resetThis")].map(|(receiver, owner)| {
                let assignment = format!("{receiver}.nested.slot = next");
                let start = text.find(&assignment).unwrap();
                let write_start = start + assignment.find("slot").unwrap();
                let write_span = expected_span(write_start, write_start + "slot".len());
                let write = *writes
                    .iter()
                    .find(|site| range(&site.source) == write_span)
                    .unwrap();
                assert_eq!(
                    write.syntax_kind,
                    format!("{}.unproved_member_assign_write.reference", case.name)
                );
                assert_eq!(
                    range(write.evidence.source.as_ref().unwrap()),
                    expected_span(start, start + assignment.len())
                );
                assert!(matches!(
                    write.target,
                    OccurrenceTarget::Unresolved { text_hash }
                        if text_hash == write.syntactic_text_hash
                ));
                assert!(write.evidence.derivation.is_empty());
                let enclosing = document
                    .entities
                    .iter()
                    .find(|entity| Some(entity.id) == write.enclosing)
                    .unwrap();
                assert_eq!(enclosing.canonical_name, owner);
                for name in [receiver, "nested", "slot", "next"] {
                    if name == "this" {
                        continue;
                    }
                    let token_start = start + assignment.find(name).unwrap();
                    assert_eq!(
                        document
                            .occurrences
                            .iter()
                            .filter(|site| {
                                site.role == OccurrenceRole::Reference
                                    && range(&site.source)
                                        == expected_span(token_start, token_start + name.len())
                            })
                            .count(),
                        1,
                        "{receiver} {name}"
                    );
                }
                let read = format!("return {receiver}.nested.slot;");
                let read_start = text.find(&read).unwrap() + read.find("slot").unwrap();
                assert!(document.occurrences.iter().any(|site| {
                    site.role == OccurrenceRole::Reference
                        && range(&site.source)
                            == expected_span(read_start, read_start + "slot".len())
                }));
                let gap = document
                    .skipped_regions
                    .iter()
                    .find(|gap| {
                        gap.source == write.source
                            && gap.detail
                                == "ecmascript-member-effect-binding-and-legality-unavailable"
                    })
                    .unwrap();
                assert_eq!(gap.evidence, write.evidence);
                assert!(!document.relations.iter().any(|relation| {
                    relation.subject == RelationEndpoint::Occurrence(write.id)
                        && matches!(
                            relation.predicate,
                            RelationPredicate::Writes
                                | RelationPredicate::Reads
                                | RelationPredicate::RefersTo
                        )
                }));
                (write, gap)
            });
            let required = provider
                .required_syntax_fact_count(&wide_request.to_parse_request(), &deadline())
                .unwrap();
            let exact = limits_with_syntax_records(required);
            let exact_request = request(&fixture.snapshot, &fixture.source, case, &exact);
            let (bounded, artifact) = analyzer
                .analyze_and_capture(
                    &exact_request,
                    ExtensionSupport::default(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
            assert_eq!(artifact.syntax_fact_count(), required);
            assert_eq!(
                artifact.required_syntax_fact_count(&deadline()).unwrap(),
                required
            );
            for (write, gap) in proofs {
                assert!(bounded.document().occurrences.contains(write));
                assert!(bounded.document().skipped_regions.contains(gap));
            }
            rootlight_ir::validate_ir_document(document, budget.ir(), &ExtensionSupport::default())
                .unwrap();
        }
    }
}

#[test]
fn ecmascript_identifier_effects_keep_all_operators_and_independent_references() {
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "typescript" | "javascript"))
    {
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, IDENTIFIER_EFFECT_SOURCE.as_bytes());
        let budget = limits();
        let initial = request(&fixture.snapshot, &fixture.source, case, &budget);
        let output = analyze(&analyzer, &initial, &ExtensionSupport::default());
        rootlight_ir::validate_ir_document(
            output.document(),
            budget.ir(),
            &ExtensionSupport::default(),
        )
        .unwrap();
        check_identifier_effects(output.document(), IDENTIFIER_EFFECT_SOURCE, case.name);
    }
}

#[test]
fn ecmascript_identifier_effects_keep_required_floor_and_successor_replay() {
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "typescript" | "javascript"))
    {
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, IDENTIFIER_EFFECT_SOURCE.as_bytes());
        let budget = limits();
        let initial = request(&fixture.snapshot, &fixture.source, case, &budget);
        let wide = analyze(&analyzer, &initial, &ExtensionSupport::default());
        let certificates = |document: &rootlight_ir::NormalizedIrDocument| {
            let mut effects = identifier_effect_sites(document)
                .into_iter()
                .cloned()
                .collect::<Vec<_>>();
            let mut gaps = document
                .skipped_regions
                .iter()
                .filter(|gap| {
                    gap.detail == "ecmascript-identifier-effect-binding-and-legality-unavailable"
                })
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(effects.len(), 39);
            assert_eq!(gaps.len(), 20);
            effects.sort_by_key(|record| record.id);
            gaps.sort_by_key(|record| record.id);
            (effects, gaps)
        };
        let required = provider
            .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
            .unwrap();
        let exact = limits_with_syntax_records(required);
        let initial = request(&fixture.snapshot, &fixture.source, case, &exact);
        let (first, artifact) = analyzer
            .analyze_and_capture(
                &initial,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(artifact.syntax_fact_count(), required);
        assert_eq!(
            artifact.required_syntax_fact_count(&deadline()).unwrap(),
            required
        );
        assert_eq!(
            certificates(first.document()),
            certificates(wide.document())
        );
        let next = fixture.next_generation();
        let next_wide = analyze(
            &analyzer,
            &request(&next.snapshot, &next.source, case, &budget),
            &ExtensionSupport::default(),
        );
        let next_request = request(&next.snapshot, &next.source, case, &exact);
        let fresh = analyze(&analyzer, &next_request, &ExtensionSupport::default());
        let replay = analyzer
            .analyze_from_artifact(
                &next_request,
                &artifact,
                ExtensionSupport::default(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
        assert_eq!(fresh.document(), replay.document());
        assert_eq!(fresh.report(), replay.report());
        assert_eq!(
            certificates(replay.document()),
            certificates(next_wide.document())
        );
        for site in identifier_effect_sites(replay.document()) {
            assert_eq!(site.source.generation(), next.source.generation());
            assert_eq!(
                site.evidence.source.as_ref().unwrap().generation(),
                site.generation
            );
            assert!(
                replay
                    .document()
                    .skipped_regions
                    .iter()
                    .any(|gap| gap.source == site.source
                        && gap.evidence == site.evidence
                        && gap.detail
                            == "ecmascript-identifier-effect-binding-and-legality-unavailable")
            );
        }
        for output in [&fresh, &replay] {
            rootlight_ir::validate_ir_document(
                output.document(),
                exact.ir(),
                &ExtensionSupport::default(),
            )
            .unwrap();
        }
        let insufficient = limits_with_syntax_records(required.checked_sub(1).unwrap());
        let insufficient = request(&fixture.snapshot, &fixture.source, case, &insufficient);
        let error = analyzer
            .prepare_artifact(&insufficient, &deadline())
            .unwrap_err();
        assert!(
            matches!(error,
                AdapterError::Sink(rootlight_adapter_sdk::SinkError::StreamLimit {
                    resource: rootlight_adapter_sdk::ResourceKind::RequiredSyntaxFacts, observed, limit,
                }) if observed == required && limit == required - 1
            ),
            "{error:?}"
        );
    }
}

#[test]
fn ecmascript_identifier_effects_exclude_indirect_targets_and_claim_no_legality() {
    let source = concat!(
        "import { external } from './peer'; const locked = 0; ",
        "locked = 1; external++; ",
        "function run(value, object, key, peer) { ",
        "object.value = peer; object[key] += peer; ++object.value; object[key]--; ",
        "(value) = peer; (value)++; ({ value } = peer); [value] = peer; }",
        "function defaults(value = 1) { return value; }",
        "let [slot = 1] = peer; undefined = peer; undefined++;",
    );
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "typescript" | "javascript"))
    {
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let source = if case.name == "typescript" {
            format!("{source} function receiver(this: Receiver) {{ return this; }}")
        } else {
            source.to_owned()
        };
        let fixture = Fixture::new(case, source.as_bytes());
        let budget = limits();
        let initial = request(&fixture.snapshot, &fixture.source, case, &budget);
        let output = analyze(&analyzer, &initial, &ExtensionSupport::default());
        let sites = identifier_effect_sites(output.document());
        assert_eq!(sites.len(), 6);
        for site in sites {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            let name = &source[usize::try_from(site.source.span().start_byte()).unwrap()
                ..usize::try_from(site.source.span().end_byte()).unwrap()];
            assert!(matches!(name, "locked" | "external" | "undefined"));
            assert!(site.evidence.derivation.is_empty());
        }
        rootlight_ir::validate_ir_document(
            output.document(),
            budget.ir(),
            &ExtensionSupport::default(),
        )
        .unwrap();
    }
}

#[test]
fn ecmascript_identifier_effects_keep_nested_and_commented_operation_evidence() {
    let source = "function run(value, peer) { value = peer += 1; ++ /* between */ value; let 名 = 0; 名 += peer; }";
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "typescript" | "javascript"))
    {
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, source.as_bytes());
        let budget = limits();
        let initial = request(&fixture.snapshot, &fixture.source, case, &budget);
        let output = analyze(&analyzer, &initial, &ExtensionSupport::default());
        assert_eq!(identifier_effect_sites(output.document()).len(), 7);
        for (operation, name, skip, count) in [
            ("value = peer += 1", "value", 0usize, 1usize),
            ("peer += 1", "peer", 0, 2),
            ("++ /* between */ value", "value", 17, 2),
            ("名 += peer", "名", 0, 2),
        ] {
            let full_start = u64::try_from(source.find(operation).unwrap()).unwrap();
            let name_start = full_start + u64::try_from(skip).unwrap();
            let matched = identifier_effect_sites(output.document())
                .into_iter()
                .filter(|site| site.source.span().start_byte() == name_start)
                .collect::<Vec<_>>();
            assert_eq!(matched.len(), count, "{operation}");
            for site in matched {
                assert_eq!(
                    site.source.span().end_byte(),
                    name_start + u64::try_from(name.len()).unwrap()
                );
                assert_eq!(site.syntactic_text_hash, content_hash(name.as_bytes()));
                let full = site.evidence.source.as_ref().unwrap();
                assert_eq!(full.span().start_byte(), full_start);
                assert_eq!(
                    full.span().end_byte(),
                    full_start + u64::try_from(operation.len()).unwrap()
                );
            }
        }
        rootlight_ir::validate_ir_document(
            output.document(),
            budget.ir(),
            &ExtensionSupport::default(),
        )
        .unwrap();
    }
}

#[test]
fn ecmascript_member_calls_keep_complete_callee_and_receiver_classification() {
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "javascript" | "typescript"))
    {
        let source = b"export function bare() {} export function create() {} class Factory { static create() {} } export function run(receiver) { receiver.create(); Factory.create(); bare(); }";
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, source);
        let budget = limits();
        let output = execute_analysis(
            &analyzer,
            &request(&fixture.snapshot, &fixture.source, case, &budget),
            ExtensionSupport::default(),
            MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
            &deadline(),
        )
        .unwrap();
        let document = output.document();
        for callee in ["receiver.create", "Factory.create"] {
            let start = std::str::from_utf8(source).unwrap().find(callee).unwrap();
            let sites = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.role == OccurrenceRole::CallSite
                        && site.source.span().start_byte() == u64::try_from(start).unwrap()
                        && site.source.span().end_byte()
                            == u64::try_from(start + callee.len()).unwrap()
                })
                .collect::<Vec<_>>();
            let [site] = sites.as_slice() else {
                panic!("one complete member callee: {callee}")
            };
            assert_eq!(site.syntax_kind, format!("{}.member_call.call", case.name));
            assert_eq!(site.syntactic_text_hash, content_hash(callee.as_bytes()));
            assert_eq!(site.source.content_hash(), fixture.source.content_hash());
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            assert!(!document.relations.iter().any(|edge| {
                matches!(
                    edge.predicate,
                    RelationPredicate::Calls | RelationPredicate::DispatchCandidate
                ) && edge.evidence.source.as_ref() == Some(&site.source)
            }));
        }
        let bare = document
            .occurrences
            .iter()
            .find(|site| {
                site.role == OccurrenceRole::CallSite
                    && site.source.span().start_byte()
                        == u64::try_from(
                            std::str::from_utf8(source)
                                .unwrap()
                                .rfind("bare()")
                                .unwrap(),
                        )
                        .unwrap()
            })
            .unwrap();
        assert!(!bare.syntax_kind.contains("member_call"));
    }
}

#[test]
fn direct_values_record_reads_at_the_consumed_name() {
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "typescript" | "javascript"))
    {
        let mut source = String::from(
            "function inspect(items, idx, root, flag) { consume(items[idx].shade, root.arg, idx); new Holder(root.build); if (root.ok) return root.done; while (flag) { throw idx; } return root.mid.leaf[root.key]; } function mutate(x) { x.assigned = 1; x.changed++; x.invoked(); }",
        );
        if case.name == "typescript" {
            source.push_str(
                " type Alias = typeof root.ghost; interface Shape { [root.keyType]: number }",
            );
        }
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, source.as_bytes());
        let budget = limits();
        let input = request(&fixture.snapshot, &fixture.source, case, &budget);
        let result = analyze(&analyzer, &input, &ExtensionSupport::default());
        let document = result.document();
        let reads = document
            .occurrences
            .iter()
            .filter(|o| o.syntax_kind.contains(".value_load_"))
            .collect::<Vec<_>>();
        for (context, leaf, witness, kind) in [
            ("items[idx]", "items", "items[idx]", "identifier"),
            ("items[idx]", "idx", "items[idx]", "identifier"),
            (
                "[idx].shade",
                "shade",
                "(items[idx].shade, root.arg, idx)",
                "member",
            ),
            (
                "root.arg",
                "arg",
                "(items[idx].shade, root.arg, idx)",
                "member",
            ),
            (
                ", idx);",
                "idx",
                "(items[idx].shade, root.arg, idx)",
                "identifier",
            ),
            ("root.build", "build", "(root.build)", "member"),
            ("root.ok", "ok", "(root.ok)", "member"),
            ("return root.done", "done", "return root.done;", "member"),
            ("while (flag)", "flag", "(flag)", "identifier"),
            ("throw idx", "idx", "throw idx;", "identifier"),
            ("root.mid.leaf", "mid", "root.mid.leaf", "member"),
            (
                "mid.leaf[root.key]",
                "leaf",
                "root.mid.leaf[root.key]",
                "member",
            ),
            ("[root.key]", "key", "root.mid.leaf[root.key]", "member"),
        ] {
            let start = source.find(context).unwrap() + context.find(leaf).unwrap();
            let start = u64::try_from(start).unwrap();
            let end = start + u64::try_from(leaf.len()).unwrap();
            let found = reads
                .iter()
                .filter(|s| {
                    s.source.span().start_byte() == start && s.source.span().end_byte() == end
                })
                .collect::<Vec<_>>();
            assert_eq!(found.len(), 1, "{context} -> {leaf}");
            let site = found[0];
            assert_eq!(site.role, OccurrenceRole::Read);
            assert_eq!(
                site.syntax_kind,
                format!("{}.value_load_{kind}.reference", case.name)
            );
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            let span = site.evidence.source.as_ref().unwrap().span();
            assert_eq!(
                &source[usize::try_from(span.start_byte()).unwrap()
                    ..usize::try_from(span.end_byte()).unwrap()],
                witness
            );
        }
        for (leaf, read, write) in [
            ("assigned", false, true),
            ("changed", true, true),
            ("invoked", true, false),
            ("ghost", false, false),
            ("keyType", false, false),
        ] {
            let Some(start) = source.find(leaf) else {
                continue;
            };
            let has = |role| {
                document.occurrences.iter().any(|s| {
                    s.role == role && s.source.span().start_byte() == u64::try_from(start).unwrap()
                })
            };
            assert_eq!(
                (has(OccurrenceRole::Read), has(OccurrenceRole::Write)),
                (read, write),
                "{leaf}"
            );
        }
        validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
    }
}

#[test]
fn evaluated_operands_distinguish_elements_wrappers_and_iteration_targets() {
    let case = *CASES.iter().find(|case| case.name == "typescript").unwrap();
    let source = "function f(data: any, key: any, seed: any) { let saved = (data[key] as any); const view = {seed}; const list = [...data]; for (key in data) { use(saved.tag ? seed : data[key]); } use(view.seed); return Object.keys(list); } type Tokens = typeof data.erased;";
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, case);
    let fixture = Fixture::new(case, source.as_bytes());
    let budget = limits();
    let input = request(&fixture.snapshot, &fixture.source, case, &budget);
    let result = analyze(&analyzer, &input, &ExtensionSupport::default());
    let doc = result.document();
    for (context, name, role) in [
        ("(data[key] as any)", "data[key]", OccurrenceRole::Read),
        ("{seed}", "seed", OccurrenceRole::Read),
        ("...data", "data", OccurrenceRole::Read),
        ("key in data", "key", OccurrenceRole::Write),
        ("key in data", "data", OccurrenceRole::Read),
        ("saved.tag", "tag", OccurrenceRole::Read),
        ("tag ? seed", "seed", OccurrenceRole::Read),
        (": data[key]", "data[key]", OccurrenceRole::Read),
        ("Object.keys(list)", "keys", OccurrenceRole::Read),
    ] {
        let start = source.find(context).unwrap() + context.find(name).unwrap();
        let sites = doc
            .occurrences
            .iter()
            .filter(|o| {
                o.role == role
                    && o.source.span().start_byte() == u64::try_from(start).unwrap()
                    && o.source.span().end_byte() == u64::try_from(start + name.len()).unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 1, "{context} -> {name}");
    }
    let erased = u64::try_from(source.find("erased").unwrap()).unwrap();
    assert!(
        !doc.occurrences
            .iter()
            .any(|o| o.source.span().start_byte() == erased && o.role == OccurrenceRole::Read)
    );
}

// Both update effects describe written access, independently of binding or legality.
// The same source witness must survive required-only capture without touching receivers.
#[test]
fn dotted_member_updates_emit_dual_effects_with_one_full_operation_gap() {
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "typescript" | "javascript"))
    {
        for prefix in ["// geometry\n", "// λ😀 geometry\n"] {
            let text = format!(
                "{prefix}function run(state, value) {{\n\
                ++/*lead*/state.nested.count;\n\
                state.nested.count++;\n\
                --state.nested.count;\n\
                state.nested.count/*tail*/--;\n\
                make()['nested'].count++;\n\
                (state.nested)['count']++;\n\
                (state.nested).count++;\n\
                state?.nested.count++;\n\
                make().count++;\n\
                ++(state.nested.count);\n\
                state.nested.count &&= 1;\n\
                state.nested.count = 1;\n\
                value++;\n\
                }}\n\
                class Base {{ count = 0; }}\n\
                class Box extends Base {{\n\
                runThis() {{ this.count++; }}\n\
                runSuper() {{ ++super.count; }}\n\
                }}\n"
            );
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, case);
            let fixture = Fixture::new(case, text.as_bytes());
            let budget = limits();
            let wide_request = request(&fixture.snapshot, &fixture.source, case, &budget);
            let wide = analyze(&analyzer, &wide_request, &ExtensionSupport::default());
            let document = wide.document();
            let effects = document
                .occurrences
                .iter()
                .filter(|site| {
                    site.syntax_kind
                        .starts_with(&format!("{}.unproved_member_", case.name))
                        && site.syntax_kind
                            != format!("{}.unproved_member_assign_write.reference", case.name)
                })
                .collect::<Vec<_>>();
            assert_eq!(effects.len(), 12);
            let proofs = [
                ("++/*lead*/state.nested.count", "prefix_increment", "run"),
                ("state.nested.count++", "postfix_increment", "run"),
                ("--state.nested.count", "prefix_decrement", "run"),
                ("state.nested.count/*tail*/--", "postfix_decrement", "run"),
                ("this.count++", "postfix_increment", "runThis"),
                ("++super.count", "prefix_increment", "runSuper"),
            ].map(|(operation, operator, owner)| {
                let start = text.find(operation).unwrap();
                let terminal = start + operation.find("count").unwrap();
                let pair = effects.iter().copied().filter(|site| {
                    site.source.span().start_byte() == u64::try_from(terminal).unwrap()
                        && site.source.span().end_byte() == u64::try_from(terminal + 5).unwrap()
                }).collect::<Vec<_>>();
                assert_eq!(pair.len(), 2, "{operation}");
                for (action, role) in [("write", OccurrenceRole::Write), ("read", OccurrenceRole::Read)] {
                    let site = pair.iter().copied().find(|site| site.role == role).unwrap();
                    assert_eq!(site.syntax_kind, format!("{}.unproved_member_{operator}_{action}.reference", case.name));
                    assert_eq!(site.confidence, rootlight_ir::Confidence::new(900).unwrap());
                    assert_eq!(site.syntactic_text_hash, content_hash(b"count"));
                    assert!(matches!(site.target, OccurrenceTarget::Unresolved { text_hash } if text_hash == content_hash(b"count")));
                    assert!(site.evidence.derivation.is_empty());
                    let full = site.evidence.source.as_ref().unwrap();
                    assert_eq!(full.span().start_byte(), u64::try_from(start).unwrap());
                    assert_eq!(full.span().end_byte(), u64::try_from(start + operation.len()).unwrap());
                    assert_eq!(full.content_hash(), site.source.content_hash());
                    assert_eq!(full.repository(), site.repository);
                    assert_eq!(full.generation(), site.generation);
                    let enclosing = document.entities.iter().find(|entity| Some(entity.id) == site.enclosing).unwrap();
                    assert_eq!(enclosing.canonical_name, owner);
                    let producer = document.provenance.iter().find(|producer| producer.id == site.provenance).unwrap();
                    assert_eq!(producer.producer_kind, rootlight_ir::ProducerKind::Parser);
                    assert_eq!(producer.tier, rootlight_ir::AnalysisTier::TierD);
                    assert_eq!(document.occurrences.iter().filter(|reference| {
                        reference.role == OccurrenceRole::Reference && reference.source == site.source
                    }).count(), 1);
                    assert!(!document.relations.iter().any(|relation| {
                        relation.subject == RelationEndpoint::Occurrence(site.id)
                            || relation.object == RelationEndpoint::Occurrence(site.id)
                    }));
                    let gaps = document.skipped_regions.iter().filter(|gap| {
                        gap.source == site.source && gap.provenance == site.provenance
                            && gap.evidence == site.evidence
                            && gap.detail == "ecmascript-member-effect-binding-and-legality-unavailable"
                    }).collect::<Vec<_>>();
                    assert_eq!(gaps.len(), 1);
                    assert_eq!(gaps[0].domain, FactDomain::Relations);
                    assert_eq!(gaps[0].reason, rootlight_ir::SkippedRegionReason::UnsupportedConstruct);
                }
                assert_eq!(pair[0].source, pair[1].source);
                assert_eq!(pair[0].evidence, pair[1].evidence);
                assert_eq!(pair[0].provenance, pair[1].provenance);
                pair.into_iter().cloned().collect::<Vec<_>>()
            });
            for unsupported in [
                "make()['nested'].count++",
                "(state.nested)['count']++",
                "(state.nested).count++",
                "state?.nested.count++",
                "make().count++",
                "++(state.nested.count)",
                "state.nested.count &&= 1",
            ] {
                let start = u64::try_from(text.find(unsupported).unwrap()).unwrap();
                let end = start + u64::try_from(unsupported.len()).unwrap();
                assert!(
                    !document.occurrences.iter().any(|site| matches!(
                        site.role,
                        OccurrenceRole::Read | OccurrenceRole::Write
                    ) && !site
                        .syntax_kind
                        .contains(".value_load_")
                        && start <= site.source.span().start_byte()
                        && site.source.span().end_byte() <= end),
                    "{unsupported}"
                );
            }
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| site.syntax_kind
                        == format!("{}.unproved_member_assign_write.reference", case.name))
                    .count(),
                1
            );
            assert_eq!(identifier_effect_sites(document).len(), 2);
            assert_eq!(
                document
                    .skipped_regions
                    .iter()
                    .filter(|gap| gap.detail
                        == "ecmascript-member-effect-binding-and-legality-unavailable")
                    .count(),
                7
            );
            let required = provider
                .required_syntax_fact_count(&wide_request.to_parse_request(), &deadline())
                .unwrap();
            let exact = limits_with_syntax_records(required);
            let exact_request = request(&fixture.snapshot, &fixture.source, case, &exact);
            let (bounded, artifact) = analyzer
                .analyze_and_capture(
                    &exact_request,
                    ExtensionSupport::default(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
            assert_eq!(artifact.syntax_fact_count(), required);
            for site in proofs.into_iter().flatten() {
                assert!(bounded.document().occurrences.contains(&site));
            }
            rootlight_ir::validate_ir_document(document, budget.ir(), &ExtensionSupport::default())
                .unwrap();
        }
    }
}

// Eager compound effects retain source access even when runtime target binding
// and assignment legality are unavailable; short-circuit forms stay excluded.
#[test]
fn dotted_member_compounds_emit_dual_effects_with_one_full_operation_gap() {
    let operators = [
        ("+=", "add"),
        ("-=", "subtract"),
        ("*=", "multiply"),
        ("/=", "divide"),
        ("%=", "remainder"),
        ("**=", "exponent"),
        ("<<=", "shift_left"),
        (">>=", "shift_right"),
        (">>>=", "shift_unsigned"),
        ("&=", "bit_and"),
        ("^=", "bit_xor"),
        ("|=", "bit_or"),
    ];
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "typescript" | "javascript"))
    {
        for prefix in ["// geometry\n", "// λ😀 geometry\n"] {
            let mut text = format!("{prefix}function run(state, next, key, local) {{\n");
            let mut proofs = Vec::new();
            for (token, label) in operators {
                let operation = format!("state.deep.value /* op */ {token} next");
                proofs.push((operation.clone(), label, "run"));
                text.push_str(&operation);
                text.push_str(";\n");
            }
            let excluded = [
                "state.deep.value &&= next",
                "state.deep.value ||= next",
                "state.deep.value ??= next",
                "make()['deep'].value += next",
                "(state.deep)[key] += next",
                "(state.deep).value += next",
                "(state.deep.value) += next",
                "state?.deep.value += next",
                "make().value += next",
            ];
            for operation in excluded {
                text.push_str(operation);
                text.push_str(";\n");
            }
            text.push_str("state.deep.value = next; state.deep.value++; local += next;\n}\n");
            text.push_str("class Base { buffer = ''; }\nclass Box extends Base {\n");
            text.push_str("runThis(text) { this.buffer += text; }\nrunSuper(text) { super.buffer -= text; }\n}\n");
            proofs.push(("this.buffer += text".to_owned(), "add", "runThis"));
            proofs.push(("super.buffer -= text".to_owned(), "subtract", "runSuper"));
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, case);
            let fixture = Fixture::new(case, text.as_bytes());
            let budget = limits();
            let wide_request = request(&fixture.snapshot, &fixture.source, case, &budget);
            let wide = analyze(&analyzer, &wide_request, &ExtensionSupport::default());
            let document = wide.document();
            let compound_label = |label: &str| {
                operators.iter().any(|(_, operator)| {
                    ["write", "read"].iter().any(|action| {
                        label
                            == format!(
                                "{}.unproved_member_{operator}_{action}.reference",
                                case.name
                            )
                    })
                })
            };
            let effects = document
                .occurrences
                .iter()
                .filter(|site| compound_label(&site.syntax_kind))
                .collect::<Vec<_>>();
            assert_eq!(effects.len(), 28);
            let mut expected = Vec::new();
            for (operation, operator, owner) in proofs {
                let start = text.find(&operation).unwrap();
                let terminal_text = if owner == "run" { "value" } else { "buffer" };
                let terminal = start + operation.find(terminal_text).unwrap();
                let pair = effects
                    .iter()
                    .copied()
                    .filter(|site| {
                        site.source.span().start_byte() == u64::try_from(terminal).unwrap()
                            && site.source.span().end_byte()
                                == u64::try_from(terminal + terminal_text.len()).unwrap()
                    })
                    .collect::<Vec<_>>();
                assert_eq!(pair.len(), 2, "{operation}");
                for (action, role) in [
                    ("write", OccurrenceRole::Write),
                    ("read", OccurrenceRole::Read),
                ] {
                    let site = pair.iter().copied().find(|site| site.role == role).unwrap();
                    assert_eq!(
                        site.syntax_kind,
                        format!(
                            "{}.unproved_member_{operator}_{action}.reference",
                            case.name
                        )
                    );
                    assert_eq!(site.confidence, rootlight_ir::Confidence::new(900).unwrap());
                    assert_eq!(
                        site.syntactic_text_hash,
                        content_hash(terminal_text.as_bytes())
                    );
                    assert!(
                        matches!(site.target, OccurrenceTarget::Unresolved { text_hash } if text_hash == site.syntactic_text_hash)
                    );
                    assert!(site.evidence.derivation.is_empty());
                    let full = site.evidence.source.as_ref().unwrap();
                    assert_eq!(full.span().start_byte(), u64::try_from(start).unwrap());
                    assert_eq!(
                        full.span().end_byte(),
                        u64::try_from(start + operation.len()).unwrap()
                    );
                    assert_eq!(full.span().file(), site.file);
                    assert_eq!(site.source.span().file(), site.file);
                    assert_eq!(full.content_hash(), site.source.content_hash());
                    assert_eq!(full.repository(), site.repository);
                    assert_eq!(full.generation(), site.generation);
                    let enclosing = document
                        .entities
                        .iter()
                        .find(|entity| Some(entity.id) == site.enclosing)
                        .unwrap();
                    assert_eq!(enclosing.canonical_name, owner);
                    let producer = document
                        .provenance
                        .iter()
                        .find(|producer| producer.id == site.provenance)
                        .unwrap();
                    assert_eq!(producer.producer_kind, rootlight_ir::ProducerKind::Parser);
                    assert_eq!(producer.tier, rootlight_ir::AnalysisTier::TierD);
                    assert_eq!(
                        document
                            .occurrences
                            .iter()
                            .filter(|reference| reference.role == OccurrenceRole::Reference
                                && reference.source == site.source)
                            .count(),
                        1
                    );
                    assert!(!document.relations.iter().any(|relation| relation.subject
                        == RelationEndpoint::Occurrence(site.id)
                        || relation.object == RelationEndpoint::Occurrence(site.id)));
                    let gaps = document
                        .skipped_regions
                        .iter()
                        .filter(|gap| {
                            gap.source == site.source
                                && gap.provenance == site.provenance
                                && gap.evidence == site.evidence
                                && gap.detail
                                    == "ecmascript-member-effect-binding-and-legality-unavailable"
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(gaps.len(), 1);
                    assert_eq!(gaps[0].domain, FactDomain::Relations);
                    assert_eq!(
                        gaps[0].reason,
                        rootlight_ir::SkippedRegionReason::UnsupportedConstruct
                    );
                    expected.push((*site).clone());
                }
                assert_eq!(pair[0].source, pair[1].source);
                assert_eq!(pair[0].evidence, pair[1].evidence);
                assert_eq!(pair[0].provenance, pair[1].provenance);
                let ordinary_names: &[&str] = if owner == "run" {
                    &["state", "deep", "value", "next"]
                } else {
                    &["buffer", "text"]
                };
                for name in ordinary_names {
                    let token_start = start + operation.find(name).unwrap();
                    assert_eq!(
                        document
                            .occurrences
                            .iter()
                            .filter(|reference| {
                                reference.role == OccurrenceRole::Reference
                                    && reference.source.span().start_byte()
                                        == u64::try_from(token_start).unwrap()
                                    && reference.source.span().end_byte()
                                        == u64::try_from(token_start + name.len()).unwrap()
                            })
                            .count(),
                        1,
                        "{operation}: {name}"
                    );
                }
            }
            for unsupported in excluded {
                let start = u64::try_from(text.find(unsupported).unwrap()).unwrap();
                let end = start + u64::try_from(unsupported.len()).unwrap();
                assert!(
                    !document.occurrences.iter().any(|site| matches!(
                        site.role,
                        OccurrenceRole::Read | OccurrenceRole::Write
                    ) && !site
                        .syntax_kind
                        .contains(".value_load_")
                        && start <= site.source.span().start_byte()
                        && site.source.span().end_byte() <= end),
                    "{unsupported}"
                );
            }
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| matches!(
                        site.role,
                        OccurrenceRole::Read | OccurrenceRole::Write
                    ) && site
                        .syntax_kind
                        .starts_with(&format!("{}.unproved_member_", case.name)))
                    .count(),
                31
            );
            assert_eq!(identifier_effect_sites(document).len(), 2);
            assert_eq!(
                document
                    .skipped_regions
                    .iter()
                    .filter(|gap| gap.detail
                        == "ecmascript-member-effect-binding-and-legality-unavailable")
                    .count(),
                16
            );
            let required = provider
                .required_syntax_fact_count(&wide_request.to_parse_request(), &deadline())
                .unwrap();
            let exact = limits_with_syntax_records(required);
            let exact_request = request(&fixture.snapshot, &fixture.source, case, &exact);
            let (bounded, artifact) = analyzer
                .analyze_and_capture(
                    &exact_request,
                    ExtensionSupport::default(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
            assert_eq!(artifact.syntax_fact_count(), required);
            for site in expected {
                assert!(bounded.document().occurrences.contains(&site));
            }
            rootlight_ir::validate_ir_document(document, budget.ir(), &ExtensionSupport::default())
                .unwrap();
        }
    }
}

// A bracket terminal anchors the written access. Its key remains a separate lexical Reference.
#[test]
fn computed_member_effects_preserve_written_anchor_and_key_reference() {
    let text = "// λ😀 byte geometry\n\
        function run(root, key, δ, rhs, backup) {\n\
        root[key] = rhs;\n\
        root[0].count = rhs;\n\
        root.deep[key] ^= rhs;\n\
        root[0].count += rhs;\n\
        ++root[δ];\n\
        root[key].count--;\n\
        make(root).slot = rhs;\n\
        make(root)[key] = rhs;\n\
        make?.(root)[key] = rhs;\n\
        make(root)?.slot = rhs;\n\
        (root.cache || (root.cache = {})).slot = rhs;\n\
        (root.data = backup)[key] = rhs;\n\
        (root.cache || backup)[key] += rhs;\n\
        ++(root.cache || backup).slot;\n\
        (root)[key] = rhs;\n\
        (root[key])++;\n\
        make()[key] += rhs;\n\
        root?.deep[key]++;\n\
        root[key] &&= rhs;\n\
        }\n";
    let write = [OccurrenceRole::Write];
    let read_write = [OccurrenceRole::Read, OccurrenceRole::Write];
    let cases = [
        ("root[key] = rhs", "root[key]", Some("key"), &write[..]),
        ("root[0].count = rhs", "count", None, &write[..]),
        (
            "root.deep[key] ^= rhs",
            "root.deep[key]",
            Some("key"),
            &read_write[..],
        ),
        ("root[0].count += rhs", "count", None, &read_write[..]),
        ("++root[δ]", "root[δ]", Some("δ"), &read_write[..]),
        ("root[key].count--", "count", Some("key"), &read_write[..]),
        (
            "(root.cache || (root.cache = {})).slot = rhs",
            "slot",
            None,
            &write[..],
        ),
        ("root.cache = {}", "cache", None, &write[..]),
        (
            "(root.data = backup)[key] = rhs",
            "(root.data = backup)[key]",
            Some("key"),
            &write[..],
        ),
        ("root.data = backup", "data", None, &write[..]),
        ("make(root).slot = rhs", "slot", None, &write[..]),
        (
            "make(root)[key] = rhs",
            "make(root)[key]",
            Some("key"),
            &write[..],
        ),
    ];
    let range =
        |source: &rootlight_ir::SourceRef| source.span().start_byte()..source.span().end_byte();
    let written = |start: usize, part: &str| {
        u64::try_from(start).unwrap()..u64::try_from(start + part.len()).unwrap()
    };

    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "typescript" | "javascript"))
    {
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, text.as_bytes());
        let budget = limits();
        let request = request(&fixture.snapshot, &fixture.source, case, &budget);
        let outcome = analyze(&analyzer, &request, &ExtensionSupport::default());
        let document = outcome.document();
        let effects = document
            .occurrences
            .iter()
            .filter(|site| {
                matches!(site.role, OccurrenceRole::Read | OccurrenceRole::Write)
                    && !site.syntax_kind.contains(".value_load_")
            })
            .collect::<Vec<_>>();
        let gaps = document
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "ecmascript-member-effect-binding-and-legality-unavailable")
            .collect::<Vec<_>>();

        for (operation, anchor, key, roles) in cases {
            let start = text.find(operation).unwrap();
            let whole = written(start, operation);
            let anchor_range = written(start + operation.find(anchor).unwrap(), anchor);
            if !anchor.contains('[') {
                assert_eq!(
                    document
                        .occurrences
                        .iter()
                        .filter(|site| site.role == OccurrenceRole::Reference
                            && range(&site.source) == anchor_range)
                        .count(),
                    1,
                    "dotted terminal Reference in {operation}"
                );
            }
            let at_anchor = effects
                .iter()
                .copied()
                .filter(|site| range(&site.source) == anchor_range)
                .collect::<Vec<_>>();
            assert_eq!(at_anchor.len(), roles.len(), "{}: {operation}", case.name);
            let [gap] = gaps
                .iter()
                .copied()
                .filter(|gap| range(&gap.source) == anchor_range)
                .collect::<Vec<_>>()[..]
            else {
                panic!("expected one effect gap for {operation}");
            };
            assert_eq!(gap.domain, FactDomain::Relations);
            assert_eq!(
                gap.reason,
                rootlight_ir::SkippedRegionReason::UnsupportedConstruct
            );
            for &role in roles {
                let [site] = at_anchor
                    .iter()
                    .copied()
                    .filter(|site| site.role == role)
                    .collect::<Vec<_>>()[..]
                else {
                    panic!("expected one {role:?} for {operation}");
                };
                assert!(
                    matches!(site.target, OccurrenceTarget::Unresolved { text_hash }
                    if text_hash == site.syntactic_text_hash)
                );
                if !anchor.contains('[') {
                    assert!(
                        site.syntax_kind
                            .starts_with(&format!("{}.unproved_member_", case.name))
                    );
                }
                if operation.starts_with("make(root)") {
                    let category = if anchor.contains('[') {
                        "member_subscript"
                    } else {
                        "member"
                    };
                    assert_eq!(
                        site.syntax_kind,
                        format!("{}.unproved_{category}_assign_write.reference", case.name)
                    );
                    assert_eq!(site.confidence, rootlight_ir::Confidence::new(900).unwrap());
                    assert_eq!(site.syntactic_text_hash, content_hash(anchor.as_bytes()));
                }
                let full = site.evidence.source.as_ref().unwrap();
                assert_eq!(range(full), whole);
                assert_eq!(full.span().file(), site.file);
                assert_eq!(full.content_hash(), site.source.content_hash());
                assert!(site.evidence.derivation.is_empty());
                assert_eq!(gap.source, site.source);
                assert_eq!(gap.evidence, site.evidence);
                assert_eq!(gap.provenance, site.provenance);
                let owner = document
                    .entities
                    .iter()
                    .find(|owner| Some(owner.id) == site.enclosing)
                    .unwrap();
                assert_eq!(owner.canonical_name, "run");
                let producer = document
                    .provenance
                    .iter()
                    .find(|producer| producer.id == site.provenance)
                    .unwrap();
                assert_eq!(producer.producer_kind, rootlight_ir::ProducerKind::Parser);
                assert_eq!(producer.tier, rootlight_ir::AnalysisTier::TierD);
                assert!(
                    !document
                        .relations
                        .iter()
                        .any(|edge| edge.subject == RelationEndpoint::Occurrence(site.id)
                            || edge.object == RelationEndpoint::Occurrence(site.id))
                );
            }
            if let Some(key) = key {
                let key_range = written(start + operation.find(key).unwrap(), key);
                assert_ne!(anchor_range, key_range);
                assert_eq!(
                    document
                        .occurrences
                        .iter()
                        .filter(|site| site.role == OccurrenceRole::Reference
                            && range(&site.source) == key_range)
                        .count(),
                    1,
                    "key Reference in {operation}"
                );
            }
        }

        for operation in ["make(root).slot = rhs", "make(root)[key] = rhs"] {
            let start = text.find(operation).unwrap();
            let callee = written(start, "make");
            for role in [OccurrenceRole::Reference, OccurrenceRole::CallSite] {
                let matching = document
                    .occurrences
                    .iter()
                    .filter(|site| site.role == role && range(&site.source) == callee)
                    .collect::<Vec<_>>();
                let [site] = matching.as_slice() else {
                    panic!("one independent {role:?} for the call receiver in {operation}")
                };
                assert_eq!(site.syntactic_text_hash, content_hash(b"make"));
                assert_eq!(site.source.content_hash(), content_hash(text.as_bytes()));
                assert!(
                    matches!(site.target, OccurrenceTarget::Unresolved { text_hash }
                    if text_hash == site.syntactic_text_hash)
                );
            }
            assert!(!effects.iter().any(|site| range(&site.source) == callee));
            let argument = written(start + operation.find("root").unwrap(), "root");
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Reference
                        && range(&site.source) == argument)
                    .count(),
                1,
                "independent argument Reference in {operation}"
            );
            assert!(!effects.iter().any(|site| range(&site.source) == argument));
        }

        for operation in [
            "make?.(root)[key] = rhs",
            "make(root)?.slot = rhs",
            "(root)[key] = rhs",
            "(root[key])++",
            "make()[key] += rhs",
            "root?.deep[key]++",
            "root[key] &&= rhs",
            "(root.cache || backup)[key] += rhs",
            "++(root.cache || backup).slot",
        ] {
            let whole = written(text.find(operation).unwrap(), operation);
            assert!(
                !effects.iter().any(|site| {
                    let effect = range(&site.source);
                    whole.start <= effect.start && effect.end <= whole.end
                }),
                "unsupported {operation}"
            );
        }
        assert_eq!(
            effects.len(),
            cases
                .iter()
                .map(|(_, _, _, roles)| roles.len())
                .sum::<usize>()
        );
        assert_eq!(gaps.len(), cases.len());
    }
}

// Erased assertions preserve written effects without admitting runtime receiver selection.
#[test]
fn typescript_transparent_assertion_receivers_preserve_written_effects() {
    let text = r#"// λ😀 byte geometry
function update(root: any, key: number, rhs: number, backup: any) {
  (root as any).slot = rhs;
  (root as any).slot++;
  (root.values as number[])[key] = rhs;
  root.cache!.slot = rhs;
  root.values![key!] = rhs;
  (root.cache + backup)[key] = rhs;
}
"#;
    let case = CASES
        .iter()
        .copied()
        .find(|case| case.name == "typescript")
        .unwrap();
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, case);
    let fixture = Fixture::new(case, text.as_bytes());
    let budget = limits();
    let request = request(&fixture.snapshot, &fixture.source, case, &budget);
    let outcome = analyze(&analyzer, &request, &ExtensionSupport::default());
    let document = outcome.document();
    let effects = document
        .occurrences
        .iter()
        .filter(|site| {
            matches!(site.role, OccurrenceRole::Read | OccurrenceRole::Write)
                && !site.syntax_kind.contains(".value_load_")
        })
        .collect::<Vec<_>>();
    let gaps = document
        .skipped_regions
        .iter()
        .filter(|gap| gap.detail == "ecmascript-member-effect-binding-and-legality-unavailable")
        .collect::<Vec<_>>();
    let write = [(OccurrenceRole::Write, "write")];
    let read_write = [
        (OccurrenceRole::Read, "read"),
        (OccurrenceRole::Write, "write"),
    ];
    let cases = [
        (
            "(root as any).slot = rhs",
            "slot",
            "member_assign",
            &write[..],
        ),
        (
            "(root as any).slot++",
            "slot",
            "member_postfix_increment",
            &read_write[..],
        ),
        (
            "(root.values as number[])[key] = rhs",
            "(root.values as number[])[key]",
            "member_subscript_assign",
            &write[..],
        ),
        (
            "root.cache!.slot = rhs",
            "slot",
            "member_assign",
            &write[..],
        ),
        (
            "root.values![key!] = rhs",
            "root.values![key!]",
            "member_subscript_assign",
            &write[..],
        ),
    ];
    let range =
        |source: &rootlight_ir::SourceRef| source.span().start_byte()..source.span().end_byte();
    let written = |start: usize, spelling: &str| {
        u64::try_from(start).unwrap()..u64::try_from(start + spelling.len()).unwrap()
    };
    for (operation, anchor, label, roles) in cases {
        let start = text.find(operation).unwrap();
        let whole = written(start, operation);
        let anchor_range = written(start + operation.find(anchor).unwrap(), anchor);
        let at_anchor = effects
            .iter()
            .copied()
            .filter(|site| range(&site.source) == anchor_range)
            .collect::<Vec<_>>();
        assert_eq!(at_anchor.len(), roles.len(), "{operation}");
        let matching_gaps = gaps
            .iter()
            .copied()
            .filter(|gap| range(&gap.source) == anchor_range)
            .collect::<Vec<_>>();
        assert_eq!(matching_gaps.len(), 1, "{operation}");
        let gap = matching_gaps[0];
        assert_eq!(gap.domain, FactDomain::Relations);
        assert_eq!(
            gap.reason,
            rootlight_ir::SkippedRegionReason::UnsupportedConstruct
        );
        for &(role, action) in roles {
            let matching = at_anchor
                .iter()
                .copied()
                .filter(|site| site.role == role)
                .collect::<Vec<_>>();
            assert_eq!(matching.len(), 1, "{operation}: {role:?}");
            let site = matching[0];
            assert_eq!(
                site.syntax_kind,
                format!("typescript.unproved_{label}_{action}.reference")
            );
            assert_eq!(site.confidence, rootlight_ir::Confidence::new(900).unwrap());
            assert_eq!(site.syntactic_text_hash, content_hash(anchor.as_bytes()));
            assert!(
                matches!(site.target, OccurrenceTarget::Unresolved { text_hash }
                if text_hash == site.syntactic_text_hash)
            );
            assert!(site.evidence.derivation.is_empty());
            let full = site.evidence.source.as_ref().unwrap();
            assert_eq!(range(full), whole);
            assert_eq!(full.span().file(), site.file);
            assert_eq!(site.source.span().file(), site.file);
            assert_eq!(full.content_hash(), content_hash(text.as_bytes()));
            assert_eq!(full.content_hash(), site.source.content_hash());
            assert_eq!(full.repository(), site.repository);
            assert_eq!(full.generation(), site.generation);
            assert_eq!(gap.source, site.source);
            assert_eq!(gap.evidence, site.evidence);
            assert_eq!(gap.provenance, site.provenance);
            let owner = document
                .entities
                .iter()
                .find(|entity| Some(entity.id) == site.enclosing)
                .unwrap();
            assert_eq!(owner.canonical_name, "update");
            let producer = document
                .provenance
                .iter()
                .find(|producer| producer.id == site.provenance)
                .unwrap();
            assert_eq!(producer.producer_kind, rootlight_ir::ProducerKind::Parser);
            assert_eq!(producer.tier, rootlight_ir::AnalysisTier::TierD);
            assert!(!document.relations.iter().any(|edge| {
                edge.subject == RelationEndpoint::Occurrence(site.id)
                    || edge.object == RelationEndpoint::Occurrence(site.id)
            }));
        }
        for other in at_anchor.iter().skip(1) {
            assert_eq!(at_anchor[0].source, other.source);
            assert_eq!(at_anchor[0].evidence, other.evidence);
            assert_eq!(at_anchor[0].provenance, other.provenance);
            assert_eq!(at_anchor[0].enclosing, other.enclosing);
        }
        if label != "member_subscript_assign" {
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Reference
                        && range(&site.source) == anchor_range)
                    .count(),
                1,
                "ordinary dotted Reference in {operation}"
            );
        }
    }
    let computed = "(root.values as number[])[key] = rhs";
    let key_start = text.find(computed).unwrap() + computed.find("key").unwrap();
    let key_range = written(key_start, "key");
    assert_eq!(
        document
            .occurrences
            .iter()
            .filter(
                |site| site.role == OccurrenceRole::Reference && range(&site.source) == key_range
            )
            .count(),
        1,
        "ordinary computed key Reference"
    );
    assert!(!effects.iter().any(|site| range(&site.source) == key_range));
    for (operation, token, label) in [
        ("root.cache!.slot = rhs", "cache", "member_name"),
        ("root.values![key!] = rhs", "values", "member_name"),
        ("root.values![key!] = rhs", "key", "identifier"),
    ] {
        let start = text.find(operation).unwrap() + operation.find(token).unwrap();
        let reference_range = written(start, token);
        let matching = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference && range(&site.source) == reference_range
            })
            .collect::<Vec<_>>();
        let [reference] = matching.as_slice() else {
            panic!("ordinary receiver/key Reference in {operation}")
        };
        assert_eq!(
            reference.syntax_kind,
            format!("typescript.{label}.reference")
        );
        assert_eq!(
            reference.syntactic_text_hash,
            content_hash(token.as_bytes())
        );
        assert!(
            !effects
                .iter()
                .any(|site| range(&site.source) == reference_range)
        );
    }
    let dynamic = "(root.cache + backup)[key] = rhs";
    let dynamic_range = written(text.find(dynamic).unwrap(), dynamic);
    assert!(!effects.iter().any(|site| {
        let effect = range(&site.source);
        dynamic_range.start <= effect.start && effect.end <= dynamic_range.end
    }));
    assert_eq!(effects.len(), 6);
    assert_eq!(gaps.len(), 5);
}

#[test]
fn javascript_does_not_erase_typescript_non_null_receivers() {
    let text =
        "function update(root, key, rhs) { root.cache!.slot = rhs; root.values![key] = rhs; }";
    let case = CASES
        .iter()
        .copied()
        .find(|case| case.name == "javascript")
        .unwrap();
    let provider = Arc::new(provider());
    let analyzer = analyzer(&provider, case);
    let fixture = Fixture::new(case, text.as_bytes());
    let budget = limits();
    let request = request(&fixture.snapshot, &fixture.source, case, &budget);
    let outcome = analyze(&analyzer, &request, &ExtensionSupport::default());
    let document = outcome.document();
    assert!(!document.occurrences.iter().any(|site| {
        matches!(site.role, OccurrenceRole::Read | OccurrenceRole::Write)
            && site.syntax_kind.starts_with("javascript.unproved_member_")
    }));
    assert!(
        !document.skipped_regions.iter().any(|gap| {
            gap.detail == "ecmascript-member-effect-binding-and-legality-unavailable"
        })
    );
}

// A potential deletion has no property-value Read; binding, legality and success stay unknown.
#[test]
fn member_deletions_preserve_written_write_without_value_read() {
    let text = r#"// λ😀 byte geometry
function removeField(root, key) {
  delete root.value;
  delete root[key];
  delete (root.value);
  delete make().value;
  delete make()[key];
  delete root?.value;
  delete root?.[key];
  delete root;
}
class Base {}
class Derived extends Base {
  directSuper(key) {
    delete super.value;
    delete super[key];
  }
}
"#;
    let proofs = [
        ("delete root.value", "value", "member_delete"),
        ("delete root[key]", "root[key]", "member_subscript_delete"),
    ];
    let unsupported = [
        "delete (root.value)",
        "delete make().value",
        "delete make()[key]",
        "delete root?.value",
        "delete root?.[key]",
        "delete root;",
        "delete super.value",
        "delete super[key]",
    ];
    for case in CASES
        .iter()
        .copied()
        .filter(|case| matches!(case.name, "javascript" | "typescript"))
    {
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, text.as_bytes());
        let budget = limits();
        let request = request(&fixture.snapshot, &fixture.source, case, &budget);
        let outcome = analyze(&analyzer, &request, &ExtensionSupport::default());
        let document = outcome.document();
        let effects = document
            .occurrences
            .iter()
            .filter(|site| {
                matches!(site.role, OccurrenceRole::Read | OccurrenceRole::Write)
                    && !site.syntax_kind.contains(".value_load_")
            })
            .collect::<Vec<_>>();
        let gaps = document
            .skipped_regions
            .iter()
            .filter(|gap| gap.detail == "ecmascript-member-effect-binding-and-legality-unavailable")
            .collect::<Vec<_>>();
        let range =
            |source: &rootlight_ir::SourceRef| source.span().start_byte()..source.span().end_byte();
        let written = |start: usize, spelling: &str| {
            u64::try_from(start).unwrap()..u64::try_from(start + spelling.len()).unwrap()
        };
        for (operation, anchor, label) in proofs {
            let start = text.find(operation).unwrap();
            let whole = written(start, operation);
            let anchor_range = written(start + operation.find(anchor).unwrap(), anchor);
            let matching = effects
                .iter()
                .copied()
                .filter(|site| range(&site.source) == anchor_range)
                .collect::<Vec<_>>();
            assert_eq!(matching.len(), 1, "{}: {operation}", case.name);
            let site = matching[0];
            assert_eq!(site.role, OccurrenceRole::Write);
            assert_eq!(
                site.syntax_kind,
                format!("{}.unproved_{label}_write.reference", case.name)
            );
            assert_eq!(site.confidence, rootlight_ir::Confidence::new(900).unwrap());
            assert_eq!(site.syntactic_text_hash, content_hash(anchor.as_bytes()));
            assert!(
                matches!(site.target, OccurrenceTarget::Unresolved { text_hash }
                if text_hash == site.syntactic_text_hash)
            );
            assert!(site.evidence.derivation.is_empty());
            let full = site.evidence.source.as_ref().unwrap();
            assert_eq!(range(full), whole);
            assert_eq!(full.span().file(), site.file);
            assert_eq!(site.source.span().file(), site.file);
            assert_eq!(full.content_hash(), content_hash(text.as_bytes()));
            assert_eq!(full.content_hash(), site.source.content_hash());
            assert_eq!(full.repository(), site.repository);
            assert_eq!(full.generation(), site.generation);
            let matching_gaps = gaps
                .iter()
                .copied()
                .filter(|gap| gap.source == site.source)
                .collect::<Vec<_>>();
            assert_eq!(matching_gaps.len(), 1, "{operation}");
            let gap = matching_gaps[0];
            assert_eq!(gap.domain, FactDomain::Relations);
            assert_eq!(
                gap.reason,
                rootlight_ir::SkippedRegionReason::UnsupportedConstruct
            );
            assert_eq!(gap.evidence, site.evidence);
            assert_eq!(gap.provenance, site.provenance);
            let owner = document
                .entities
                .iter()
                .find(|entity| Some(entity.id) == site.enclosing)
                .unwrap();
            assert_eq!(owner.canonical_name, "removeField");
            let producer = document
                .provenance
                .iter()
                .find(|producer| producer.id == site.provenance)
                .unwrap();
            assert_eq!(producer.producer_kind, rootlight_ir::ProducerKind::Parser);
            assert_eq!(producer.tier, rootlight_ir::AnalysisTier::TierD);
            assert!(!document.relations.iter().any(|edge| {
                edge.subject == RelationEndpoint::Occurrence(site.id)
                    || edge.object == RelationEndpoint::Occurrence(site.id)
            }));
        }
        let dotted = "delete root.value";
        let value_start = text.find(dotted).unwrap() + dotted.find("value").unwrap();
        let key_start = text.find("delete root[key]").unwrap() + "delete root[".len();
        for reference_range in [written(value_start, "value"), written(key_start, "key")] {
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Reference
                        && range(&site.source) == reference_range)
                    .count(),
                1,
                "{}: ordinary dotted/key Reference",
                case.name
            );
        }
        for operation in unsupported {
            let whole = written(text.find(operation).unwrap(), operation);
            assert!(
                !effects.iter().any(|site| {
                    let effect = range(&site.source);
                    whole.start <= effect.start && effect.end <= whole.end
                }),
                "{}: unsupported {operation}",
                case.name
            );
        }
        assert_eq!(effects.len(), 2);
        assert!(
            effects
                .iter()
                .all(|site| site.role == OccurrenceRole::Write)
        );
        assert_eq!(gaps.len(), 2);
    }
}

#[test]
fn typescript_index_signature_names_do_not_become_value_references() {
    let typescript = CASES
        .iter()
        .copied()
        .find(|case| case.name == "typescript")
        .unwrap();
    for case in [
        typescript,
        LanguageCase {
            path: "src/index-signatures.tsx",
            frontend: "tree-sitter-typescript-tsx-0.23.2",
            ..typescript
        },
    ] {
        for (prefix, newline) in [("", "\n"), ("// λ😀 binder geometry\r\n", "\r\n")] {
            let text = format!(
                "{prefix}{}",
                r#"type Index = string;
interface Result { label: string }
let key = 'outside';
type Table = { [key: Index]: Result };
interface Named {
  key: Result;
  [entry: Index]: Result;
}
let typed: { [index: Index]: Result };
type Mapped<T> = { [Entry in keyof T]: T[Entry] };
const selected = key;
key = 'next';
"#
                .replace('\n', newline)
            );
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, case);
            let fixture = Fixture::new(case, text.as_bytes());
            let budget = limits();
            let outcome = analyze(
                &analyzer,
                &request(&fixture.snapshot, &fixture.source, case, &budget),
                &ExtensionSupport::default(),
            );
            let document = outcome.document();
            let range = |source: &rootlight_ir::SourceRef| {
                source.span().start_byte()..source.span().end_byte()
            };
            let at = |marker: &str, token: &str| {
                let start = text.find(marker).unwrap() + marker.find(token).unwrap();
                u64::try_from(start).unwrap()..u64::try_from(start + token.len()).unwrap()
            };
            for (marker, token) in [
                ("[key: Index]", "key"),
                ("[entry: Index]", "entry"),
                ("[index: Index]", "index"),
            ] {
                let binder = at(marker, token);
                assert!(
                    !document
                        .occurrences
                        .iter()
                        .any(|site| site.role == OccurrenceRole::Reference
                            && range(&site.source) == binder),
                    "{}: signature binder {marker} is not a value use",
                    case.path
                );
                assert!(
                    !document.relations.iter().any(|edge| edge.predicate
                        == RelationPredicate::RefersTo
                        && edge
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| range(source) == binder)),
                    "{}: signature binder {marker} cannot refer to an outside value",
                    case.path
                );
            }
            for (marker, token) in [
                ("[key: Index]", "Index"),
                ("[entry: Index]", "Index"),
                ("[index: Index]", "Index"),
                ("[key: Index]: Result", "Result"),
                ("[entry: Index]: Result", "Result"),
                ("[index: Index]: Result", "Result"),
                ("keyof T", "T"),
                ("T[Entry]", "T"),
                ("T[Entry]", "Entry"),
            ] {
                let selected = at(marker, token);
                let sites = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::TypeUse && range(&site.source) == selected
                    })
                    .collect::<Vec<_>>();
                let [site] = sites.as_slice() else {
                    panic!("{}: retained TypeUse {marker}/{token}", case.path)
                };
                assert_eq!(site.syntactic_text_hash, content_hash(token.as_bytes()));
                assert_eq!(site.source.content_hash(), content_hash(text.as_bytes()));
            }
            for marker in ["selected = key", "key = 'next'"] {
                let selected = at(marker, "key");
                assert_eq!(
                    document
                        .occurrences
                        .iter()
                        .filter(|site| site.role == OccurrenceRole::Reference
                            && range(&site.source) == selected)
                        .count(),
                    1,
                    "{}: actual outside value use {marker}",
                    case.path
                );
            }
            let assigned = at("key = 'next'", "key");
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| site.role == OccurrenceRole::Write
                        && range(&site.source) == assigned)
                    .count(),
                1,
                "the actual identifier assignment remains observable"
            );
            for (marker, token, kind) in [
                ("let key", "key", EntityKind::Variable),
                ("key: Result;", "key", EntityKind::Field),
                ("Entry in keyof", "Entry", EntityKind::TypeParameter),
            ] {
                let selected = at(marker, token);
                let definitions = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && range(&site.source) == selected
                    })
                    .collect::<Vec<_>>();
                let [definition] = definitions.as_slice() else {
                    panic!("{}: retained Definition {marker}", case.path)
                };
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!("written Definition target")
                };
                assert!(
                    document
                        .entities
                        .iter()
                        .any(|entity| entity.id == symbol && entity.kind == kind)
                );
                assert_eq!(
                    definition.source.content_hash(),
                    content_hash(text.as_bytes())
                );
            }
            rootlight_ir::validate_ir_document(document, budget.ir(), &ExtensionSupport::default())
                .unwrap();
        }
    }
}

#[test]
fn typescript_umd_global_export_names_define_owned_exports_without_value_references() {
    let typescript = *CASES.iter().find(|case| case.name == "typescript").unwrap();
    let provider = Arc::new(provider());
    for (local, alias, value) in [
        ("LocalKit", "PublicKit", ""),
        ("SharedKit", "SharedKit", "declare class SharedKit {}\r\n"),
    ] {
        let case = LanguageCase {
            path: "src/umd.d.ts",
            ..typescript
        };
        let assignment = format!("export = {local}");
        let written = format!("export as namespace {alias}");
        let source = format!(
            "// λ🧭\r\ndeclare namespace {local} {{ const ready: boolean }}\r\n{value}{assignment}\r\n{written}\r\n"
        );
        let fixture = Fixture::new(case, source.as_bytes());
        let analyzer = analyzer(&provider, case);
        let outcome = analyze(
            &analyzer,
            &request(&fixture.snapshot, &fixture.source, case, &limits()),
            &ExtensionSupport::default(),
        );
        let document = outcome.document();
        let span = |marker: &str, name: &str| {
            let start = source.find(marker).unwrap() + marker.find(name).unwrap();
            SourceSpan::new(
                fixture.snapshot.file(),
                u64::try_from(start).unwrap(),
                u64::try_from(start + name.len()).unwrap(),
            )
            .unwrap()
        };
        let name_span = span(&written, alias);
        let aliases = document
            .occurrences
            .iter()
            .filter(|row| row.source.span() == name_span)
            .collect::<Vec<_>>();
        let [definition] = aliases.as_slice() else {
            panic!("expected one exact global-export name fact: {aliases:?}");
        };
        assert_eq!(definition.role, OccurrenceRole::Definition);
        assert_eq!(
            definition.syntax_kind,
            "typescript.umd_namespace_export_name.definition"
        );
        assert_eq!(
            definition.syntactic_text_hash,
            content_hash(alias.as_bytes())
        );
        assert_eq!(
            definition.source.content_hash(),
            content_hash(source.as_bytes())
        );
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("global-export Definition must target its own entity");
        };
        let entity = document
            .entities
            .iter()
            .find(|row| row.id == symbol)
            .unwrap();
        let module = document
            .entities
            .iter()
            .find(|row| {
                row.kind == EntityKind::Module
                    && row
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| source.span().file() == fixture.snapshot.file())
            })
            .unwrap();
        assert_eq!(
            (entity.kind, entity.canonical_name.as_str()),
            (EntityKind::Export, alias)
        );
        assert_eq!(
            entity.container,
            Some(rootlight_ir::ContainerRef::Entity(module.id))
        );
        assert_eq!(
            entity.evidence.source.as_ref().unwrap().span(),
            span(&written, &written)
        );
        assert!(!document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::RefersTo
                && edge
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span() == name_span)
        }));
        assert_eq!(
            document
                .occurrences
                .iter()
                .filter(|row| {
                    row.role == OccurrenceRole::Reference
                        && row.source.span() == span(&assignment, local)
                })
                .count(),
            1,
            "the separate export assignment keeps its genuine name use"
        );
        if local == alias {
            for kind in [EntityKind::Class, EntityKind::Namespace] {
                assert_eq!(
                    document
                        .entities
                        .iter()
                        .filter(|row| { row.kind == kind && row.canonical_name == alias })
                        .count(),
                    1,
                    "each written {kind:?} keeps its distinct source entity"
                );
            }
        }
    }

    let source =
        "const fallback = 1;\nexport default fallback;\nexport * as Facade from './other';\n";
    let case = LanguageCase {
        path: "src/other-exports.ts",
        ..typescript
    };
    let fixture = Fixture::new(case, source.as_bytes());
    let analyzer = analyzer(&provider, case);
    let outcome = analyze(
        &analyzer,
        &request(&fixture.snapshot, &fixture.source, case, &limits()),
        &ExtensionSupport::default(),
    );
    for (written, name) in [
        ("export default fallback", "fallback"),
        ("export * as Facade", "Facade"),
    ] {
        let start =
            u64::try_from(source.find(written).unwrap() + written.find(name).unwrap()).unwrap();
        let end = start + u64::try_from(name.len()).unwrap();
        assert_eq!(
            outcome
                .document()
                .occurrences
                .iter()
                .filter(|row| {
                    row.role == OccurrenceRole::Reference
                        && row.source.span().start_byte() == start
                        && row.source.span().end_byte() == end
                })
                .count(),
            1,
            "the other export grammar keeps its existing Reference"
        );
    }
}

// Native namespace regression for both TypeScript grammars.
// It checks written identities and ownership without compiler merge resolution.

#[test]
fn typescript_namespace_names_define_source_owned_entities() {
    let typescript = *CASES.iter().find(|case| case.name == "typescript").unwrap();
    for case in [
        typescript,
        LanguageCase {
            path: "src/namespaces.tsx",
            frontend: "tree-sitter-typescript-tsx-0.23.2",
            ..typescript
        },
    ] {
        for (prefix, newline) in [("", "\n"), ("// λ😀 namespace geometry\r\n", "\r\n")] {
            let text = format!(
                "{prefix}{}",
                r#"// Namespace names introduce identities rather than ordinary value uses.
// Global augmentation markers and class merging remain separate controls.
export {};
namespace Local { export const localValue = 1; }
declare namespace Ambient { const ambientValue: number; }
declare global { namespace GlobalView { interface Element {} } }
declare global { const globalNumber: number; }
class Merged {}
namespace Merged { export const version = 1; }
const selected = Local.localValue;
const combined = Merged.version;
declare module "external-packet" { export const remoteValue: number; }
"#
                .replace('\n', newline)
            );
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, case);
            let fixture = Fixture::new(case, text.as_bytes());
            let budget = limits();
            let outcome = analyze(
                &analyzer,
                &request(&fixture.snapshot, &fixture.source, case, &budget),
                &ExtensionSupport::default(),
            );
            let document = outcome.document();
            let range = |source: &SourceRef| source.span().start_byte()..source.span().end_byte();
            let at = |marker: &str, token: &str| {
                let start = text.find(marker).unwrap() + marker.find(token).unwrap();
                u64::try_from(start).unwrap()..u64::try_from(start + token.len()).unwrap()
            };
            let definition_at = |marker: &str, name: &str, kind| {
                let selected = at(marker, name);
                let definitions = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && range(&site.source) == selected
                    })
                    .collect::<Vec<_>>();
                let [definition] = definitions.as_slice() else {
                    panic!(
                        "{}: exactly one written {kind:?} Definition {marker}: {definitions:?}",
                        case.path
                    )
                };
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!(
                        "{}: written Definition must target its own entity",
                        case.path
                    )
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
                assert_eq!(definition.source.generation(), fixture.source.generation());
                entity
            };
            let mut namespaces = BTreeSet::new();
            for (written, name, child_marker, child_name, child_kind) in [
                (
                    "namespace Local { export const localValue = 1; }",
                    "Local",
                    "const localValue",
                    "localValue",
                    EntityKind::Variable,
                ),
                (
                    "namespace Ambient { const ambientValue: number; }",
                    "Ambient",
                    "const ambientValue",
                    "ambientValue",
                    EntityKind::Variable,
                ),
                (
                    "namespace GlobalView { interface Element {} }",
                    "GlobalView",
                    "interface Element",
                    "Element",
                    EntityKind::Interface,
                ),
                (
                    "namespace Merged { export const version = 1; }",
                    "Merged",
                    "const version",
                    "version",
                    EntityKind::Variable,
                ),
            ] {
                let namespace = definition_at(written, name, EntityKind::Namespace);
                assert!(namespaces.insert(namespace.id));
                let full_start = u64::try_from(text.find(written).unwrap()).unwrap();
                assert_eq!(
                    range(namespace.evidence.source.as_ref().unwrap()),
                    full_start..full_start + u64::try_from(written.len()).unwrap()
                );
                let anchor = at(written, name);
                assert!(
                    !document
                        .occurrences
                        .iter()
                        .any(|site| site.role == OccurrenceRole::Reference
                            && range(&site.source) == anchor),
                    "{}: namespace declaration is not a value use: {written}",
                    case.path
                );
                assert!(
                    !document.relations.iter().any(|edge| edge.predicate
                        == RelationPredicate::RefersTo
                        && edge
                            .evidence
                            .source
                            .as_ref()
                            .is_some_and(|source| range(source) == anchor)),
                    "{}: namespace declaration cannot create a value RefersTo edge",
                    case.path
                );
                let child = definition_at(child_marker, child_name, child_kind);
                let mut container = child.container;
                let mut visited = BTreeSet::new();
                let mut owned = false;
                while let Some(rootlight_ir::ContainerRef::Entity(owner)) = container {
                    assert!(visited.insert(owner), "namespace ownership must be acyclic");
                    if owner == namespace.id {
                        owned = true;
                        break;
                    }
                    container = document
                        .entities
                        .iter()
                        .find(|entity| entity.id == owner)
                        .unwrap()
                        .container;
                }
                assert!(
                    owned,
                    "{}: {child_name} must belong to its written namespace {name}",
                    case.path
                );
            }
            assert_eq!(namespaces.len(), 4);
            let class = definition_at("class Merged", "Merged", EntityKind::Class);
            assert!(
                !namespaces.contains(&class.id),
                "class and namespace have separate source identities"
            );
            for (marker, token) in [
                ("Local.localValue", "Local"),
                ("Local.localValue", "localValue"),
                ("Merged.version", "Merged"),
                ("Merged.version", "version"),
            ] {
                let anchor = at(marker, token);
                let sites = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Reference && range(&site.source) == anchor
                    })
                    .collect::<Vec<_>>();
                let [site] = sites.as_slice() else {
                    panic!(
                        "{}: one real qualified-use Reference {marker}/{token}",
                        case.path
                    )
                };
                assert_eq!(site.syntactic_text_hash, content_hash(token.as_bytes()));
                assert_eq!(site.source.content_hash(), content_hash(text.as_bytes()));
            }
            let globals = text.match_indices("declare global").collect::<Vec<_>>();
            assert_eq!(globals.len(), 2);
            for (start, _) in globals {
                let start = u64::try_from(start + "declare ".len()).unwrap();
                let anchor = start..start + 6;
                assert!(
                    !document.occurrences.iter().any(|site| matches!(
                        site.role,
                        OccurrenceRole::Definition | OccurrenceRole::Reference
                    ) && range(&site.source) == anchor),
                    "the global augmentation marker is not a declared or referenced value"
                );
            }
            assert!(
                !document
                    .entities
                    .iter()
                    .any(|entity| entity.kind == EntityKind::Namespace
                        && matches!(entity.canonical_name.as_str(), "global" | "external-packet"))
            );
            let quoted = at("module \"external-packet\"", "\"external-packet\"");
            assert!(
                !document.occurrences.iter().any(|site| {
                    site.role == OccurrenceRole::Definition
                        && range(&site.source) == quoted
                        && matches!(site.target, OccurrenceTarget::Resolved { symbol }
                        if document.entities.iter().any(|entity|
                            entity.id == symbol && entity.kind == EntityKind::Namespace))
                }),
                "a quoted external module is not an identifier-named namespace"
            );
            validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
        }
    }
}

// Native callback-type parameter ownership regression for both TS grammars.
// Runtime arrow ownership remains covered by typescript_scope_identity controls.

#[test]
fn typescript_function_type_parameters_keep_their_exact_source_scope() {
    let typescript = *CASES.iter().find(|case| case.name == "typescript").unwrap();
    for case in [
        typescript,
        LanguageCase {
            path: "src/callback-type-owner.tsx",
            frontend: "tree-sitter-typescript-tsx-0.23.2",
            ..typescript
        },
    ] {
        let original = r#"// Callback types own their written binders separately from runtime formals.
// The runtime arrow remains on the existing named-function ownership path.
function visit(root: number, onItem: (node: number, parent: number) => void, onDone: (node: number) => void) {
  onDone(root);
  consume((value: number) => value);
}
"#;
        let fixture = Fixture::new(case, original.as_bytes());
        let mut expected_ids = None;
        for prefix in ["", "// λ😀 unrelated offset\n"] {
            let text = format!("{prefix}{original}");
            let rewritten = fixture.rewrite(text.as_bytes());
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, case);
            let budget = limits();
            let output = analyze(
                &analyzer,
                &request(&rewritten.snapshot, &rewritten.source, case, &budget),
                &ExtensionSupport::default(),
            );
            let document = output.document();
            let range = |source: &SourceRef| source.span().start_byte()..source.span().end_byte();
            let at = |marker: &str, name: &str| {
                let start = text.find(marker).unwrap() + marker.find(name).unwrap();
                u64::try_from(start).unwrap()..u64::try_from(start + name.len()).unwrap()
            };
            let definition_at = |marker: &str, name: &str, kind| {
                let span = at(marker, name);
                let definitions = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && range(&site.source) == span
                    })
                    .collect::<Vec<_>>();
                let [definition] = definitions.as_slice() else {
                    panic!(
                        "{}: exactly one Definition {marker}/{name}: {definitions:?}",
                        case.path
                    )
                };
                let OccurrenceTarget::Resolved { symbol } = definition.target else {
                    panic!("a written Definition targets its own entity")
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
                assert_eq!(
                    definition.source.generation(),
                    rewritten.source.generation()
                );
                (entity, *definition)
            };
            let (outer, _) = definition_at("function visit", "visit", EntityKind::Function);
            let mut identities = vec![outer.id];
            let mut callback_ids = BTreeSet::new();
            for (written, names) in [
                (
                    "(node: number, parent: number) => void",
                    &["node", "parent"][..],
                ),
                ("(node: number) => void", &["node"][..]),
            ] {
                let start = u64::try_from(text.find(written).unwrap()).unwrap();
                let full = start..start + u64::try_from(written.len()).unwrap();
                let scopes = document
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
                let [scope] = scopes.as_slice() else {
                    panic!(
                        "{}: one exact function-type source scope {written}",
                        case.path
                    )
                };
                assert!(scope.flags.contains(&EntityFlag::Synthetic));
                identities.push(scope.id);
                for name in names {
                    let (parameter, definition) =
                        definition_at(written, name, EntityKind::Parameter);
                    assert!(callback_ids.insert(parameter.id));
                    assert_eq!(parameter.evidence.source.as_ref(), Some(&definition.source));
                    assert_eq!(
                        parameter.container,
                        Some(rootlight_ir::ContainerRef::Entity(scope.id)),
                        "{}: {written}/{name} belongs to this function type, not the outer runtime Function",
                        case.path
                    );
                    assert_eq!(definition.enclosing, Some(scope.id));
                    assert_eq!(
                        document
                            .relations
                            .iter()
                            .filter(|edge| edge.predicate == RelationPredicate::Contains
                                && edge.subject == RelationEndpoint::Entity(scope.id)
                                && edge.object == RelationEndpoint::Entity(parameter.id)
                                && edge.evidence.source.as_ref() == Some(&definition.source))
                            .count(),
                        1,
                        "one own source-backed callback containment edge"
                    );
                    assert!(
                        !document.relations.iter().any(|edge| matches!(
                            edge.predicate,
                            RelationPredicate::Contains | RelationPredicate::Declares
                        ) && edge.subject
                            == RelationEndpoint::Entity(outer.id)
                            && edge.object == RelationEndpoint::Entity(parameter.id)),
                        "callback-type binders must not become direct outer Function members"
                    );
                    identities.push(parameter.id);
                }
            }
            assert_eq!(callback_ids.len(), 3);
            let mut existing_ids = BTreeSet::new();
            // Runtime anonymous callbacks retain the named-function owner used by the existing contracts.
            for (marker, name) in [
                ("visit(root:", "root"),
                ("onItem:", "onItem"),
                ("onDone:", "onDone"),
                ("(value: number)", "value"),
            ] {
                let (parameter, definition) = definition_at(marker, name, EntityKind::Parameter);
                assert!(existing_ids.insert(parameter.id));
                assert_eq!(
                    parameter.container,
                    Some(rootlight_ir::ContainerRef::Entity(outer.id))
                );
                assert_eq!(definition.enclosing, Some(outer.id));
                assert_eq!(
                    document
                        .relations
                        .iter()
                        .filter(|edge| edge.predicate == RelationPredicate::Contains
                            && edge.subject == RelationEndpoint::Entity(outer.id)
                            && edge.object == RelationEndpoint::Entity(parameter.id)
                            && edge.evidence.source.as_ref() == Some(&definition.source))
                        .count(),
                    1
                );
                identities.push(parameter.id);
            }
            assert_eq!(
                document
                    .entities
                    .iter()
                    .filter(|entity| entity.kind == EntityKind::Parameter
                        && entity.container == Some(rootlight_ir::ContainerRef::Entity(outer.id)))
                    .map(|entity| entity.id)
                    .collect::<BTreeSet<_>>(),
                existing_ids
            );
            for (marker, name) in [
                ("onDone(root)", "onDone"),
                ("onDone(root)", "root"),
                ("=> value", "value"),
            ] {
                let span = at(marker, name);
                let references = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Reference && range(&site.source) == span
                    })
                    .collect::<Vec<_>>();
                let [reference] = references.as_slice() else {
                    panic!("retained runtime Reference {marker}/{name}")
                };
                assert_eq!(reference.syntactic_text_hash, content_hash(name.as_bytes()));
                assert_eq!(
                    reference.source.content_hash(),
                    content_hash(text.as_bytes())
                );
            }
            assert!(
                document
                    .diagnostics
                    .iter()
                    .all(|diagnostic| diagnostic.code != "syntax-error-recovery")
            );
            validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
            if let Some(expected) = &expected_ids {
                assert_eq!(
                    &identities, expected,
                    "source-scope and Parameter IDs survive unrelated physical offsets"
                );
            } else {
                expected_ids = Some(identities);
            }
        }
    }
}

// Index-signature parameters have their own written scope, separate from mapped binders.
// This fragment belongs in analyzer_e2e/ecmascript_native.rs and uses its existing fixture seam.

#[test]
fn typescript_index_signature_parameters_keep_exact_distinct_owners() {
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
    let typescript = *CASES.iter().find(|case| case.name == "typescript").unwrap();
    for case in [
        typescript,
        LanguageCase {
            path: "src/index-parameter-owners.tsx",
            frontend: "tree-sitter-typescript-tsx-0.23.2",
            ..typescript
        },
    ] {
        let mut original_ids = None;
        for prefix in ["", "// λ😀 unrelated geometry shift\n"] {
            let text = format!("{prefix}{source}");
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, case);
            let fixture = Fixture::new(case, text.as_bytes());
            let budget = limits();
            let output = analyze(
                &analyzer,
                &request(&fixture.snapshot, &fixture.source, case, &budget),
                &ExtensionSupport::default(),
            );
            let document = output.document();
            let range = |source: &SourceRef| source.span().start_byte()..source.span().end_byte();
            let at = |context: &str, written: &str| {
                let start = text.find(context).unwrap() + context.find(written).unwrap();
                u64::try_from(start).unwrap()..u64::try_from(start + written.len()).unwrap()
            };
            let definition_at = |selected: std::ops::Range<u64>, kind: EntityKind, name: &str| {
                let definitions = document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Definition && range(&site.source) == selected
                    })
                    .collect::<Vec<_>>();
                let [definition] = definitions.as_slice() else {
                    panic!(
                        "{}: one exact Definition {name}: {definitions:?}",
                        case.path
                    );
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
                assert_eq!(evidence.span().file(), definition.source.span().file());
                let extent = range(evidence);
                assert!(extent.start <= selected.start && extent.end >= selected.end);
                assert_eq!(
                    definition.source.content_hash(),
                    content_hash(text.as_bytes())
                );
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(name.as_bytes())
                );
                (entity, *definition)
            };
            let mut ids = Vec::new();
            let mut owners = std::collections::BTreeSet::new();
            let mut binders = std::collections::BTreeSet::new();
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
                assert_eq!(parameter.evidence.source.as_ref(), Some(&definition.source));
                assert!(binders.insert(parameter.id));
                let Some(rootlight_ir::ContainerRef::Entity(owner_id)) = parameter.container else {
                    panic!(
                        "{}: the index parameter needs its own written owner",
                        case.path
                    );
                };
                let owner = document
                    .entities
                    .iter()
                    .find(|row| row.id == owner_id)
                    .unwrap();
                assert_eq!(owner.kind, EntityKind::Namespace);
                assert!(owner.flags.contains(&EntityFlag::Synthetic));
                assert_eq!(
                    range(owner.evidence.source.as_ref().unwrap()),
                    at(context, signature)
                );
                assert_eq!(
                    owner.evidence.source.as_ref().unwrap().content_hash(),
                    content_hash(text.as_bytes())
                );
                assert_eq!(definition.enclosing, Some(owner_id));
                assert!(
                    owners.insert(owner_id),
                    "same-named signatures keep different scopes"
                );
                assert_eq!(
                    document
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == RelationPredicate::Contains
                                && edge.subject == rootlight_ir::RelationEndpoint::Entity(owner_id)
                                && edge.object
                                    == rootlight_ir::RelationEndpoint::Entity(parameter.id)
                                && edge.evidence.source.as_ref() == Some(&definition.source)
                        })
                        .count(),
                    1
                );
                assert!(!document.relations.iter().any(|edge| {
                    matches!(
                        edge.predicate,
                        RelationPredicate::Contains | RelationPredicate::Declares
                    ) && edge.object == rootlight_ir::RelationEndpoint::Entity(parameter.id)
                        && edge.subject != rootlight_ir::RelationEndpoint::Entity(owner_id)
                }));
                assert!(!document.occurrences.iter().any(|site| {
                    site.role == OccurrenceRole::Reference
                        && range(&site.source) == at(context, "slot")
                }));
                for token in ["Index", "Value"] {
                    assert_eq!(
                        document
                            .occurrences
                            .iter()
                            .filter(|site| {
                                site.role == OccurrenceRole::TypeUse
                                    && range(&site.source) == at(context, token)
                            })
                            .count(),
                        1
                    );
                }
                ids.extend([owner_id, parameter.id]);
            }
            assert_eq!(owners.len(), 3);
            assert_eq!(binders.len(), 3);
            let (outer, _) =
                definition_at(at("const slot =", "slot"), EntityKind::Variable, "slot");
            assert!(!binders.contains(&outer.id));
            assert_eq!(
                range(outer.evidence.source.as_ref().unwrap()),
                at("const slot = 'outside'", "slot = 'outside'")
            );
            let (mapped, _) = definition_at(
                at("Key in keyof T", "Key"),
                EntityKind::TypeParameter,
                "Key",
            );
            assert!(!binders.contains(&mapped.id));
            assert!(!document.entities.iter().any(|entity| {
                entity.kind == EntityKind::Parameter
                    && entity
                        .evidence
                        .source
                        .as_ref()
                        .is_some_and(|source| range(source) == at("Key in keyof T", "Key"))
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
                            site.role == OccurrenceRole::Reference
                                && range(&site.source) == selected
                        })
                        .count(),
                    1
                );
                assert!(!document.occurrences.iter().any(|site| {
                    site.role == OccurrenceRole::Definition && range(&site.source) == selected
                }));
                let (ordinary, _) =
                    definition_at(at(context, "ordinary"), EntityKind::Field, "ordinary");
                ids.push(ordinary.id);
            }
            assert_eq!(
                document
                    .occurrences
                    .iter()
                    .filter(|site| {
                        site.role == OccurrenceRole::Reference
                            && range(&site.source) == at("const outside = slot", "slot")
                    })
                    .count(),
                1
            );
            ids.extend([outer.id, mapped.id]);
            if let Some(original) = &original_ids {
                assert_eq!(
                    &ids, original,
                    "unrelated UTF-8 prefix cannot shift index binder identities"
                );
            } else {
                original_ids = Some(ids);
            }
            validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
        }
    }
}

// Exact unnamed call/construct signatures own only their direct written parameters.
// Named methods nested in formal types must keep their existing ownership.

#[test]
fn typescript_call_and_construct_parameters_keep_their_exact_signature_scopes() {
    let typescript = *CASES.iter().find(|case| case.name == "typescript").unwrap();
    for case in [
        typescript,
        LanguageCase {
            path: "src/unnamed-signatures.tsx",
            frontend: "tree-sitter-typescript-tsx-0.23.2",
            ..typescript
        },
    ] {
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
        let fixture = Fixture::new(case, source.as_bytes());
        let mut original_ids = None;
        for prefix in ["", "// λ😀 unrelated geometry shift\n"] {
            let text = format!("{prefix}{source}");
            let rewritten = fixture.rewrite(text.as_bytes());
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, case);
            let budget = limits();
            let output = analyze(
                &analyzer,
                &request(&rewritten.snapshot, &rewritten.source, case, &budget),
                &ExtensionSupport::default(),
            );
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
                assert_eq!(owner.tier, rootlight_ir::AnalysisTier::TierD);
                assert_eq!(
                    owner.evidence.source.as_ref().unwrap().content_hash(),
                    content_hash(text.as_bytes())
                );
                assert!(owners.insert(owner.id));
                ids.push(owner.id);
                for name in names {
                    let (parameter, definition) =
                        definition_at(signature, name, EntityKind::Parameter);
                    assert_eq!(parameter.tier, rootlight_ir::AnalysisTier::TierD);
                    assert_eq!(parameter.evidence.source.as_ref(), Some(&definition.source));
                    assert_eq!(
                        parameter.container,
                        Some(rootlight_ir::ContainerRef::Entity(owner.id))
                    );
                    assert_eq!(definition.enclosing, Some(owner.id));
                    assert!(parameters.insert(parameter.id));
                    let edges = document
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == RelationPredicate::Contains
                                && edge.object
                                    == rootlight_ir::RelationEndpoint::Entity(parameter.id)
                        })
                        .collect::<Vec<_>>();
                    let [edge] = edges.as_slice() else {
                        panic!("one owning Contains edge for {signature}/{name}: {edges:?}");
                    };
                    assert_eq!(
                        edge.subject,
                        rootlight_ir::RelationEndpoint::Entity(owner.id)
                    );
                    assert_eq!(edge.evidence.source.as_ref(), Some(&definition.source));
                    ids.push(parameter.id);
                }
            }
            assert_eq!(owners.len(), 6);
            assert_eq!(parameters.len(), 9);
            // Named methods nested inside formal types are ownership boundaries.
            for (context, method_name, parameter_name) in [
                ("nested(inner: number): void", "nested", "inner"),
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
                assert_eq!(definition.enclosing, Some(method.id));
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
                assert_eq!(definition.enclosing, Some(runtime.id));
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
            validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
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

// A parameter property declares two bindings at one written name.
// Only the explicit assignment below supplies a source-written effect.

#[test]
fn typescript_constructor_parameter_properties_keep_both_native_declarations() {
    let typescript = *CASES.iter().find(|case| case.name == "typescript").unwrap();
    for case in [
        typescript,
        LanguageCase {
            path: "src/parameter-properties.tsx",
            frontend: "tree-sitter-typescript-tsx-0.23.2",
            ..typescript
        },
    ] {
        let source = "class Packet {\n  explicit: number;\n  constructor(public badge: number, ordinary: number, protected readonly depth: string = 'depth', private token = 1, readonly stamp = false) { consume(ordinary) }\n  inspect(plain: number) { return plain }\n}\nlet independent = 0; independent = 1;\n";
        let fixture = Fixture::new(case, source.as_bytes());
        let mut original_ids = None;
        for prefix in ["", "// λ😀 geometry shift\n"] {
            let text = format!("{prefix}{source}");
            let rewritten = fixture.rewrite(text.as_bytes());
            let provider = Arc::new(provider());
            let analyzer = analyzer(&provider, case);
            let budget = limits();
            let output = analyze(
                &analyzer,
                &request(&rewritten.snapshot, &rewritten.source, case, &budget),
                &ExtensionSupport::default(),
            );
            let document = output.document();
            let range = |source: &SourceRef| source.span().start_byte()..source.span().end_byte();
            let at = |context: &str, name: &str| {
                let start = text.find(context).unwrap() + context.find(name).unwrap();
                u64::try_from(start).unwrap()..u64::try_from(start + name.len()).unwrap()
            };
            let definition_at = |context: &str, name: &str, kind| {
                let selected = at(context, name);
                let matches = document
                    .occurrences
                    .iter()
                    .filter_map(|site| {
                        if site.role != OccurrenceRole::Definition
                            || range(&site.source) != selected
                        {
                            return None;
                        }
                        let OccurrenceTarget::Resolved { symbol } = site.target else {
                            panic!("the written Definition must target its own entity");
                        };
                        let entity = document
                            .entities
                            .iter()
                            .find(|entity| entity.id == symbol)
                            .unwrap();
                        (entity.kind == kind).then_some((entity, site))
                    })
                    .collect::<Vec<_>>();
                let [(entity, definition)] = matches.as_slice() else {
                    panic!(
                        "{}: one {kind:?} facet for {context}/{name}: {matches:?}",
                        case.path
                    );
                };
                assert_eq!(entity.canonical_name, name);
                assert_eq!(entity.tier, rootlight_ir::AnalysisTier::TierD);
                assert_eq!(
                    definition.syntactic_text_hash,
                    content_hash(name.as_bytes())
                );
                assert_eq!(
                    definition.source.span().file(),
                    rewritten.source.span().file()
                );
                assert_eq!(
                    definition.source.repository(),
                    rewritten.source.repository()
                );
                assert_eq!(
                    definition.source.generation(),
                    rewritten.source.generation()
                );
                assert_eq!(
                    definition.source.content_hash(),
                    content_hash(text.as_bytes())
                );
                assert_eq!(definition.evidence.source, entity.evidence.source);
                assert_eq!(entity.provenance, definition.provenance);
                let producer = document
                    .provenance
                    .iter()
                    .find(|producer| producer.id == entity.provenance)
                    .unwrap();
                assert_eq!(producer.producer_kind, rootlight_ir::ProducerKind::Parser);
                assert!(producer.rule.is_none());
                (*entity, *definition)
            };
            let (class, _) = definition_at("class Packet", "Packet", EntityKind::Class);
            let (constructor, _) =
                definition_at("constructor(public", "constructor", EntityKind::Method);
            assert_eq!(
                constructor.container,
                Some(rootlight_ir::ContainerRef::Entity(class.id))
            );
            let mut ids = vec![class.id, constructor.id];
            for (written, name) in [
                ("public badge: number", "badge"),
                ("protected readonly depth: string = 'depth'", "depth"),
                ("private token = 1", "token"),
                ("readonly stamp = false", "stamp"),
            ] {
                let (parameter, parameter_definition) =
                    definition_at(written, name, EntityKind::Parameter);
                let (field, field_definition) = definition_at(written, name, EntityKind::Field);
                assert_ne!(parameter.id, field.id);
                assert_ne!(parameter_definition.id, field_definition.id);
                assert_eq!(parameter_definition.source, field_definition.source);
                assert_eq!(
                    parameter.evidence.source.as_ref(),
                    Some(&parameter_definition.source)
                );
                assert_eq!(
                    range(field.evidence.source.as_ref().unwrap()),
                    at(written, written)
                );
                assert_eq!(
                    field.evidence.source.as_ref().unwrap().content_hash(),
                    rewritten.source.content_hash()
                );
                for (entity, definition, owner) in [
                    (parameter, parameter_definition, constructor),
                    (field, field_definition, class),
                ] {
                    assert_eq!(
                        entity.container,
                        Some(rootlight_ir::ContainerRef::Entity(owner.id))
                    );
                    assert_eq!(definition.enclosing, Some(owner.id));
                    let edges = document
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == RelationPredicate::Contains
                                && edge.object == rootlight_ir::RelationEndpoint::Entity(entity.id)
                        })
                        .collect::<Vec<_>>();
                    let [edge] = edges.as_slice() else {
                        panic!("one native owning edge for {name}/{:?}", entity.kind);
                    };
                    assert_eq!(
                        edge.subject,
                        rootlight_ir::RelationEndpoint::Entity(owner.id)
                    );
                    assert_eq!(edge.evidence.source, entity.evidence.source);
                    assert_eq!(edge.provenance, entity.provenance);
                    ids.push(entity.id);
                }
                let selected = at(written, name);
                assert_eq!(
                    document
                        .occurrences
                        .iter()
                        .filter(|site| range(&site.source) == selected)
                        .count(),
                    2
                );
            }
            let (ordinary, ordinary_definition) =
                definition_at("ordinary: number", "ordinary", EntityKind::Parameter);
            assert_eq!(
                ordinary.container,
                Some(rootlight_ir::ContainerRef::Entity(constructor.id))
            );
            assert_eq!(ordinary_definition.enclosing, Some(constructor.id));
            let (method, _) = definition_at("inspect(plain", "inspect", EntityKind::Method);
            let (plain, plain_definition) =
                definition_at("plain: number", "plain", EntityKind::Parameter);
            assert_eq!(
                plain.container,
                Some(rootlight_ir::ContainerRef::Entity(method.id))
            );
            assert_eq!(plain_definition.enclosing, Some(method.id));
            let (explicit, explicit_definition) =
                definition_at("explicit: number", "explicit", EntityKind::Field);
            assert_eq!(
                explicit.container,
                Some(rootlight_ir::ContainerRef::Entity(class.id))
            );
            assert_eq!(explicit_definition.enclosing, Some(class.id));
            let fields = document
                .entities
                .iter()
                .filter(|entity| {
                    entity.kind == EntityKind::Field
                        && entity.container == Some(rootlight_ir::ContainerRef::Entity(class.id))
                })
                .map(|entity| entity.canonical_name.as_str())
                .collect::<BTreeSet<_>>();
            assert_eq!(
                fields,
                BTreeSet::from(["badge", "depth", "token", "stamp", "explicit"])
            );
            for (context, name) in [("consume(ordinary)", "ordinary"), ("return plain", "plain")] {
                let selected = at(context, name);
                assert_eq!(
                    document
                        .occurrences
                        .iter()
                        .filter(|site| site.role == OccurrenceRole::Reference
                            && range(&site.source) == selected)
                        .count(),
                    1
                );
            }
            let writes = document
                .occurrences
                .iter()
                .filter(|site| site.role == OccurrenceRole::Write)
                .collect::<Vec<_>>();
            let [write] = writes.as_slice() else {
                panic!("only the explicitly written assignment is a Write: {writes:?}");
            };
            assert_eq!(range(&write.source), at("independent = 1", "independent"));
            assert_eq!(
                range(write.evidence.source.as_ref().unwrap()),
                at("independent = 1", "independent = 1")
            );
            ids.extend([ordinary.id, plain.id, explicit.id]);
            validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
            if let Some(previous) = &original_ids {
                assert_eq!(
                    &ids, previous,
                    "a comment prefix must preserve both declaration identities"
                );
            } else {
                original_ids = Some(ids);
            }
        }
    }
}

#[test]
fn typescript_parameter_property_field_identity_preserves_same_named_static_field() {
    let typescript = *CASES.iter().find(|case| case.name == "typescript").unwrap();
    for case in [
        typescript,
        LanguageCase {
            path: "src/static-parameter-property.tsx",
            frontend: "tree-sitter-typescript-tsx-0.23.2",
            ..typescript
        },
    ] {
        let source = "class Holder {\n  static /* role */ shared: number;\n  static: number;\n  constructor(public shared: number) {}\n}\n";
        let fixture = Fixture::new(case, source.as_bytes());
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let budget = limits();
        let mut ordinary_ids = None;
        let mut parameter_property_id = None;
        for prefix in ["", "// λ😀 geometry shift\n"] {
            for is_property in [false, true] {
                let text = format!("{prefix}{source}");
                let text = if is_property {
                    text
                } else {
                    text.replace("public shared", "       shared")
                };
                let fixture = fixture.rewrite(text.as_bytes());
                let request = request(&fixture.snapshot, &fixture.source, case, &budget);
                let parsed = rootlight_adapter_sdk::execute_parse(
                    provider.as_ref(),
                    &request.to_parse_request(),
                    MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                    &deadline(),
                )
                .unwrap();
                let range =
                    |source: &SourceRef| source.span().start_byte()..source.span().end_byte();
                let at = |context: &str, name: &str| {
                    let start = text.find(context).unwrap() + context.find(name).unwrap();
                    u64::try_from(start).unwrap()..u64::try_from(start + name.len()).unwrap()
                };
                let markers = parsed
                    .facts()
                    .iter()
                    .filter(|fact| {
                        fact.syntax_kind().as_str() == "typescript.static_class_field.signature"
                    })
                    .collect::<Vec<_>>();
                let [marker] = markers.as_slice() else {
                    panic!("one exact static modifier, not the field named static: {markers:?}");
                };
                assert_eq!(
                    marker.kind(),
                    rootlight_adapter_sdk::SyntaxFactKind::Signature
                );
                assert_eq!(
                    marker.span().start_byte()..marker.span().end_byte(),
                    at("static /* role */ shared", "static")
                );
                let declaration = parsed
                    .facts()
                    .iter()
                    .find(|fact| Some(fact.local_id()) == marker.parent())
                    .unwrap();
                assert_eq!(
                    declaration.syntax_kind().as_str(),
                    "typescript.field.declaration"
                );
                assert_eq!(
                    declaration.span().start_byte()..declaration.span().end_byte(),
                    at(
                        "static /* role */ shared: number",
                        "static /* role */ shared: number"
                    )
                );
                let output = analyze(&analyzer, &request, &ExtensionSupport::default());
                let document = output.document();
                let definition_at = |context: &str, name: &str, kind| {
                    let selected = at(context, name);
                    let found = document
                        .occurrences
                        .iter()
                        .filter_map(|site| {
                            if site.role != OccurrenceRole::Definition
                                || range(&site.source) != selected
                            {
                                return None;
                            }
                            let OccurrenceTarget::Resolved { symbol } = site.target else {
                                panic!("own Definition must be resolved");
                            };
                            let entity = document
                                .entities
                                .iter()
                                .find(|entity| entity.id == symbol)
                                .unwrap();
                            (entity.kind == kind).then_some((entity, site))
                        })
                        .collect::<Vec<_>>();
                    let [(entity, definition)] = found.as_slice() else {
                        panic!("one {kind:?} Definition at {context}/{name}: {found:?}");
                    };
                    (*entity, *definition)
                };
                let (class, _) = definition_at("class Holder", "Holder", EntityKind::Class);
                let (static_field, static_definition) =
                    definition_at("static /* role */ shared", "shared", EntityKind::Field);
                let (named_static, _) =
                    definition_at("static: number", "static", EntityKind::Field);
                let ids = [static_field.id, named_static.id];
                if let Some(previous) = ordinary_ids {
                    assert_eq!(
                        ids, previous,
                        "ordinary Field identities must stay unchanged"
                    );
                } else {
                    ordinary_ids = Some(ids);
                }
                assert_eq!(
                    static_definition.syntax_kind,
                    "typescript.property_identifier.definition"
                );
                assert_eq!(
                    range(static_field.evidence.source.as_ref().unwrap()),
                    at(
                        "static /* role */ shared: number",
                        "static /* role */ shared: number"
                    )
                );
                let (constructor, _) =
                    definition_at("constructor(", "constructor", EntityKind::Method);
                let formal = if is_property {
                    "public shared: number"
                } else {
                    "       shared: number"
                };
                let (parameter, _) = definition_at(formal, "shared", EntityKind::Parameter);
                assert_eq!(
                    parameter.container,
                    Some(rootlight_ir::ContainerRef::Entity(constructor.id))
                );
                let fields = document
                    .entities
                    .iter()
                    .filter(|entity| {
                        entity.kind == EntityKind::Field && entity.canonical_name == "shared"
                    })
                    .collect::<Vec<_>>();
                assert_eq!(fields.len(), if is_property { 2 } else { 1 });
                if is_property {
                    let (field, definition) = definition_at(formal, "shared", EntityKind::Field);
                    assert_ne!(field.id, static_field.id);
                    assert_ne!(field.id, parameter.id);
                    assert_eq!(
                        definition.syntax_kind,
                        "typescript.parameter_property_field.definition"
                    );
                    assert_eq!(definition.syntactic_text_hash, content_hash(b"shared"));
                    assert_eq!(definition.enclosing, Some(class.id));
                    assert_eq!(
                        range(field.evidence.source.as_ref().unwrap()),
                        at(formal, formal)
                    );
                    assert_eq!(
                        field.container,
                        Some(rootlight_ir::ContainerRef::Entity(class.id))
                    );
                    if let Some(previous) = parameter_property_id {
                        assert_eq!(field.id, previous);
                    } else {
                        parameter_property_id = Some(field.id);
                    }
                }
                for field in fields {
                    assert_eq!(
                        field.container,
                        Some(rootlight_ir::ContainerRef::Entity(class.id))
                    );
                    let edges = document
                        .relations
                        .iter()
                        .filter(|edge| {
                            edge.predicate == RelationPredicate::Contains
                                && edge.object == rootlight_ir::RelationEndpoint::Entity(field.id)
                        })
                        .collect::<Vec<_>>();
                    let [edge] = edges.as_slice() else {
                        panic!("one owning edge: {edges:?}")
                    };
                    assert_eq!(
                        edge.subject,
                        rootlight_ir::RelationEndpoint::Entity(class.id)
                    );
                }
                assert!(
                    !document.occurrences.iter().any(|site| matches!(
                        site.role,
                        OccurrenceRole::Read | OccurrenceRole::Write
                    ))
                );
                validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
            }
        }
    }
}

#[test]
fn typescript_plain_static_and_instance_fields_keep_distinct_stable_identities() {
    const STATIC: &str = "public static /* modifier */ shared: number = 1";
    const INSTANCE: &str = "public shared: number = 1";
    const NAMED_STATIC: &str = "static: number = 2";

    let typescript = *CASES.iter().find(|case| case.name == "typescript").unwrap();
    for case in [
        typescript,
        LanguageCase {
            path: "src/plain-class-fields.tsx",
            frontend: "tree-sitter-typescript-tsx-0.23.2",
            ..typescript
        },
    ] {
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, b"class Holder {}");
        let budget = limits();
        let mut identities = BTreeMap::new();
        for members in [
            [STATIC].as_slice(),
            [INSTANCE].as_slice(),
            [STATIC, INSTANCE].as_slice(),
            [INSTANCE, STATIC].as_slice(),
        ] {
            let text = format!(
                "// λ😀\nclass Holder {{\n  {};\n  {NAMED_STATIC};\n}}\n",
                members.join(";\n  ")
            );
            let rewritten = fixture.rewrite(text.as_bytes());
            let output = analyze(
                &analyzer,
                &request(&rewritten.snapshot, &rewritten.source, case, &budget),
                &ExtensionSupport::default(),
            );
            let document = output.document();
            let class = document
                .entities
                .iter()
                .find(|entity| {
                    entity.kind == EntityKind::Class && entity.canonical_name == "Holder"
                })
                .unwrap();
            let fields = document
                .entities
                .iter()
                .filter(|entity| entity.kind == EntityKind::Field)
                .collect::<Vec<_>>();
            assert_eq!(
                fields.len(),
                members.len() + 1,
                "{}: every written Field needs its own entity in {text}",
                case.path
            );
            let span = |start, end| {
                SourceSpan::new(
                    rewritten.source.span().file(),
                    u64::try_from(start).unwrap(),
                    u64::try_from(end).unwrap(),
                )
                .unwrap()
            };
            for &written in members.iter().chain(&[NAMED_STATIC]) {
                let name = if written == NAMED_STATIC {
                    "static"
                } else {
                    "shared"
                };
                let start = text.find(written).unwrap();
                let extent = span(start, start + written.len());
                let name_start = start + written.find(name).unwrap();
                let name_span = span(name_start, name_start + name.len());
                let field = fields
                    .iter()
                    .find(|field| field.evidence.source.as_ref().unwrap().span() == extent)
                    .unwrap();
                assert_eq!(field.canonical_name, name);
                assert_eq!(
                    field.container,
                    Some(rootlight_ir::ContainerRef::Entity(class.id))
                );
                let mut definitions = document.occurrences.iter().filter(|site| {
                    site.role == OccurrenceRole::Definition && site.source.span() == name_span
                });
                let definition = definitions.next().unwrap();
                assert!(definitions.next().is_none());
                assert_eq!(
                    definition.syntax_kind,
                    "typescript.property_identifier.definition"
                );
                assert_eq!(
                    definition.target,
                    OccurrenceTarget::Resolved { symbol: field.id }
                );
                assert_eq!(definition.enclosing, Some(class.id));
                assert_eq!(definition.evidence.source, field.evidence.source);
                if let Some(previous) = identities.insert(written, field.id) {
                    assert_eq!(field.id, previous, "{written} keeps its role across edits");
                }
            }
            validate_ir_document(document, budget.ir(), &ExtensionSupport::default()).unwrap();
        }
        assert_ne!(identities[STATIC], identities[INSTANCE]);
    }
}

#[test]
fn optional_export_and_markdown_method_witnesses_preserve_required_preflight() {
    for (name, path, frontend, source, optional_label) in [
        (
            "typescript",
            "src/example.d.ts",
            "tree-sitter-typescript-0.23.2",
            "export type Public = number; type Implicit = number;",
            "typescript.export_implicit_type_alias.signature",
        ),
        (
            "markdown",
            "docs/example.md",
            "tree-sitter-md-0.5.3",
            "~~~js\ncompiler.compile({ directives: { test(node) { return 0 } } });\n~~~\n",
            "javascript.markdown_object_method_owner.signature",
        ),
    ] {
        let case = LanguageCase {
            name,
            path,
            frontend,
            ..CASES[0]
        };
        let provider = Arc::new(provider());
        let analyzer = analyzer(&provider, case);
        let fixture = Fixture::new(case, source.as_bytes());
        let full = limits();
        let initial = request(&fixture.snapshot, &fixture.source, case, &full);
        let required = provider
            .required_syntax_fact_count(&initial.to_parse_request(), &deadline())
            .unwrap();
        let complete = analyzer.prepare_artifact(&initial, &deadline()).unwrap();
        assert_eq!(
            complete.required_syntax_fact_count(&deadline()).unwrap(),
            required,
            "{path}"
        );
        assert!(complete.syntax_partition_complete());
        for (maximum, expected_witness) in [
            (full.syntax_stream().max_records(), true),
            (required, false),
        ] {
            let bounded = limits_with_syntax_records(maximum);
            let replay = request(&fixture.snapshot, &fixture.source, case, &bounded);
            let raw = rootlight_adapter_sdk::execute_parse(
                provider.as_ref(),
                &replay.to_parse_request(),
                MemoryAdmissionPolicy::AllowUnavailableEnforcementFallback,
                &deadline(),
            )
            .unwrap();
            assert_eq!(
                raw.facts()
                    .iter()
                    .any(|fact| fact.syntax_kind().as_str() == optional_label),
                expected_witness,
                "optional witness retention must match the selected budget"
            );
            let retained = analyzer.prepare_artifact(&replay, &deadline()).unwrap();
            assert_eq!(
                retained.required_syntax_fact_count(&deadline()).unwrap(),
                required,
                "{path}"
            );
        }
    }
}
