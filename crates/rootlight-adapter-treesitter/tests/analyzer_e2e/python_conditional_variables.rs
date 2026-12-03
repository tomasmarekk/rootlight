//! Check conditional module identity independently of execution and use binding.
//! All witnesses retain physical source coordinates and the lexical module owner.

use super::*;

const ORIGINAL: &[u8] = include_bytes!(
    "../../../rootlight-service/tests/fixtures/python-source-routing/fuzzy_operations.py.DISABLED.txt"
);
const CONDITIONAL_GAP: &str =
    "python-conditional-module-values-execution-definite-assignment-and-use-binding-unavailable";

fn output(bytes: &[u8]) -> AnalysisOutput {
    let provider = Arc::new(provider());
    let case = LanguageCase {
        name: "python",
        path: "written.py",
        frontend: "written-source-regression",
        source: "",
        generated: false,
        body_before: "",
        body_after: "",
    };
    let fixture = Fixture::new(case, bytes);
    let budget = limits();
    let output = analyze(
        &analyzer(&provider, case),
        &request(&fixture.snapshot, &fixture.source, case, &budget),
        &ExtensionSupport::default(),
    );
    validate_ir_document(output.document(), budget.ir(), &ExtensionSupport::default()).unwrap();
    assert_eq!(output.document().files[0].content_hash, content_hash(bytes));
    assert_eq!(
        output.document().files[0].byte_length,
        u64::try_from(bytes.len()).unwrap()
    );
    output
}

#[test]
fn python_type_parameter_uses_respect_annotation_and_body_ownership() {
    let lf = r#"class Item: pass

class Bundle[Item]:
    stored: list[Item]
    def pick(self, item: Item) -> Item:
        copied: list[Item]
        boxed = list[Item]()
        return item
    def shadow(self, item: Item):
        Item = str
        unrelated: Item
        return item
    def decorate(self):
        def wrapper(value: Item) -> Item:
            return value
        setattr(wrapper, "audit", True)
        return wrapper
    def unknown_attribute(self, receiver, field):
        def unknown(value: Item):
            return value
        setattr(receiver, field, True)
        return unknown
"#;
    for source in [lf.to_owned(), lf.replace('\n', "\r\n")] {
        let analyzed = output(source.as_bytes());
        let document = analyzed.document();
        let at = |marker: &str, prefix: &str, name: &str, role| {
            let start = (source.find(marker).unwrap() + prefix.len()) as u64;
            let end = start + name.len() as u64;
            document.occurrences.iter().filter(move |fact| {
                fact.role == role
                    && fact.source.span().start_byte() == start
                    && fact.source.span().end_byte() == end
            })
        };
        let definition = at("Bundle[Item", "Bundle[", "Item", OccurrenceRole::Definition)
            .next()
            .expect("written type parameter");
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("type parameter declaration is unresolved")
        };
        for prefix in [
            "stored: list[",
            "item: ",
            " -> ",
            "copied: list[",
            "shadow(self, item: ",
            "wrapper(value: ",
        ] {
            let mut rows = at(prefix, prefix, "Item", OccurrenceRole::TypeUse);
            let site = rows.next().expect("written type use");
            assert!(rows.next().is_none());
            assert_eq!(site.target, definition.target, "{prefix}");
            assert!(document.relations.iter().any(|edge| {
                edge.predicate == RelationPredicate::UsesType
                    && edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.object == RelationEndpoint::Entity(symbol)
            }));
        }
        let mut runtime = at(
            "boxed = list[",
            "boxed = list[",
            "Item",
            OccurrenceRole::Read,
        );
        let read = runtime.next().expect("written runtime read");
        assert!(runtime.next().is_none());
        assert_eq!(read.target, definition.target);
        let pick = at("def pick(", "def ", "pick", OccurrenceRole::Definition)
            .next()
            .unwrap();
        let OccurrenceTarget::Resolved { symbol: owner } = pick.target else {
            panic!("expected written runtime owner")
        };
        assert_eq!(read.enclosing, Some(owner));
        assert!(document.relations.iter().any(|edge| {
            edge.predicate == RelationPredicate::Reads
                && edge.subject == RelationEndpoint::Entity(owner)
                && edge.object == RelationEndpoint::Entity(symbol)
                && edge.evidence.source.as_ref() == Some(&read.source)
        }));
        assert!(
            at(
                "unrelated: ",
                "unrelated: ",
                "Item",
                OccurrenceRole::TypeUse
            )
            .all(|site| site.target != definition.target)
        );
        assert!(
            at(
                "unknown(value: ",
                "unknown(value: ",
                "Item",
                OccurrenceRole::TypeUse
            )
            .all(|site| site.target != definition.target)
        );
    }
}

#[test]
fn python_directive_effects_keep_the_written_target_and_body_owner() {
    let global = "score = 1
def adjust():
    global score
    score += 2
";
    let nonlocal = "def factory():
    tally = 0
    def update():
        nonlocal tally
        tally = 3
        return tally
";
    for (source, name, binder, owner, sites) in [
        (
            global,
            "score",
            "score = 1",
            "adjust",
            [
                ("score +=", OccurrenceRole::Read),
                ("score +=", OccurrenceRole::Write),
            ],
        ),
        (
            nonlocal,
            "tally",
            "tally = 0",
            "update",
            [
                ("tally = 3", OccurrenceRole::Write),
                ("tally\n", OccurrenceRole::Read),
            ],
        ),
    ] {
        let result = output(source.as_bytes());
        let document = result.document();
        let at = |start: usize, role| {
            document
                .occurrences
                .iter()
                .filter(move |site| {
                    site.role == role
                        && site.source.span().start_byte() == start as u64
                        && site.source.span().end_byte() == (start + name.len()) as u64
                })
                .collect::<Vec<_>>()
        };
        let binder = at(source.find(binder).unwrap(), OccurrenceRole::Definition);
        let [binding] = binder.as_slice() else {
            panic!("missing written binder {name}")
        };
        let OccurrenceTarget::Resolved { symbol } = binding.target else {
            panic!("written variable {name} has no symbol");
        };
        let body = document
            .entities
            .iter()
            .find(|entity| entity.canonical_name == owner)
            .unwrap()
            .id;
        for (written, role) in sites {
            let effects = at(source.rfind(written).unwrap(), role);
            let [effect] = effects.as_slice() else {
                panic!("expected exactly one {role:?} of {written}");
            };
            assert_eq!(effect.enclosing, Some(body));
            assert_eq!(effect.target, binding.target, "{role:?} {written}");
            let (subject, predicate) = if role == OccurrenceRole::Read {
                (RelationEndpoint::Entity(body), RelationPredicate::Reads)
            } else {
                (
                    RelationEndpoint::Occurrence(effect.id),
                    RelationPredicate::Writes,
                )
            };
            assert_eq!(
                document
                    .relations
                    .iter()
                    .filter(|edge| {
                        edge.subject == subject
                            && edge.predicate == predicate
                            && edge.object == RelationEndpoint::Entity(symbol)
                            && edge.evidence.source.as_ref() == Some(&effect.source)
                    })
                    .count(),
                1
            );
        }
    }
}

#[test]
fn python_written_directives_resolve_inside_their_lexical_namespace() {
    let source = b"volume = 1
def adjust():
    global volume
    volume += 2

def producer():
    def relay():
        nonlocal capacity
        return capacity
    capacity = 6
    return relay
";
    let parsed = output(source);
    let document = parsed.document();
    for (prefix, name, binder, owner, destination) in [
        ("global ", "volume", "volume = ", "adjust", None),
        (
            "nonlocal ",
            "capacity",
            "capacity = ",
            "relay",
            Some("producer"),
        ),
    ] {
        let text = std::str::from_utf8(source).unwrap();
        let start = text.find(prefix).unwrap() + prefix.len();
        let anchor = text.find(binder).unwrap();
        let sites = |start: usize, role| {
            document
                .occurrences
                .iter()
                .filter(move |site| {
                    site.role == role
                        && site.source.span().start_byte() == start as u64
                        && site.source.span().end_byte() == (start + name.len()) as u64
                })
                .collect::<Vec<_>>()
        };
        let definitions = sites(anchor, OccurrenceRole::Definition);
        let references = sites(start, OccurrenceRole::Reference);
        let [definition] = definitions.as_slice() else {
            panic!("missing definition of {name}")
        };
        let [reference] = references.as_slice() else {
            panic!("missing directive reference to {name}")
        };
        let OccurrenceTarget::Resolved { symbol } = definition.target else {
            panic!("expected written variable {name}");
        };
        assert_eq!(reference.target, definition.target);
        assert!(document.entities.iter().any(|entity| {
            Some(entity.id) == reference.enclosing && entity.canonical_name == owner
        }));
        let variable = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        let destination = document
            .entities
            .iter()
            .find(|entity| {
                destination.map_or(entity.kind == EntityKind::Module, |name| {
                    entity.canonical_name == name
                })
            })
            .unwrap();
        assert_eq!(
            variable.container,
            Some(rootlight_ir::ContainerRef::Entity(destination.id))
        );
        assert!(document.relations.iter().any(|relation| {
            relation.predicate == RelationPredicate::RefersTo
                && relation.subject == RelationEndpoint::Occurrence(reference.id)
                && relation.object == RelationEndpoint::Entity(symbol)
        }));
        let marker_start = start.min(anchor) as u64;
        let marker_end = (start.max(anchor) + name.len()) as u64;
        assert!(!document.skipped_regions.iter().any(|gap| {
            gap.source.span().start_byte() == marker_start
                && gap.source.span().end_byte() == marker_end
        }));
    }
}

fn definition(
    document: &rootlight_ir::NormalizedIrDocument,
    source: &[u8],
    name: &str,
    start: usize,
) -> SymbolId {
    let start = u64::try_from(start).unwrap();
    let end = start + u64::try_from(name.len()).unwrap();
    let sites: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.syntax_kind == "python.conditional_module_variable_name.definition"
                && site.source.span().start_byte() == start
                && site.source.span().end_byte() == end
        })
        .collect();
    assert_eq!(sites.len(), 1, "{name} has one written definition");
    let site = sites[0];
    let OccurrenceTarget::Resolved { symbol } = site.target else {
        panic!("a written definition identifies its variable")
    };
    let variable = document
        .entities
        .iter()
        .find(|entity| entity.id == symbol)
        .unwrap();
    assert_eq!(variable.kind, EntityKind::Variable);
    assert_eq!(variable.canonical_name, name);
    let module = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Module && Some(entity.id) == site.enclosing)
        .expect("conditional statements retain their module lexical owner");
    assert_eq!(
        variable.container,
        Some(rootlight_ir::ContainerRef::Entity(module.id))
    );
    assert_eq!(site.source.content_hash(), content_hash(source));
    assert_eq!(site.source.repository(), variable.repository);
    assert_eq!(site.source.generation(), variable.generation);
    assert_eq!(site.provenance, variable.provenance);
    assert!(document.relations.iter().any(|edge| {
        edge.predicate == RelationPredicate::Contains
            && edge.subject == RelationEndpoint::Entity(module.id)
            && edge.object == RelationEndpoint::Entity(symbol)
    }));
    symbol
}

#[test]
fn original_fuzzy_conditional_assignment_has_exact_module_definition() {
    assert_eq!(ORIGINAL.len(), 2933);
    assert_eq!(&ORIGINAL[484..488], b"abc1");
    let output = output(ORIGINAL);
    let document = output.document();
    definition(document, ORIGINAL, "abc1", 484);
    assert!(document.skipped_regions.iter().any(|gap| {
        gap.detail == CONDITIONAL_GAP
            && gap.domain == FactDomain::Relations
            && gap.source.span().start_byte() == 484
            && gap.source.span().end_byte() == 502
    }));
    assert!(!document.skipped_regions.iter().any(|gap| {
        gap.domain == FactDomain::Entities
            && gap.source.span().start_byte() == 484
            && gap.source.span().end_byte() == 502
            && gap.detail.contains("identity-unavailable")
    }));
}

#[test]
fn conditional_family_keeps_module_ownership_without_requiring_a_runtime_guard() {
    let source = b"if ready:\n    first = 1\n    if nested:\n        inner = 2\nelif alternate:\n    second = 3\nelse:\n    final = 4\n";
    let output = output(source);
    for name in ["first", "inner", "second", "final"] {
        let start = source
            .windows(name.len())
            .position(|part| part == name.as_bytes())
            .unwrap();
        definition(output.document(), source, name, start);
    }
    assert_eq!(
        output
            .document()
            .entities
            .iter()
            .filter(|entity| entity.kind == EntityKind::Variable)
            .count(),
        4
    );
    for domain in [FactDomain::Occurrences, FactDomain::Relations] {
        assert!(
            output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.domain == domain && gap.detail == CONDITIONAL_GAP)
        );
    }
    assert!(
        !output
            .document()
            .skipped_regions
            .iter()
            .any(|gap| gap.domain == FactDomain::Entities && gap.detail == CONDITIONAL_GAP)
    );
}

#[test]
fn conditional_uses_stay_unresolved_while_unrelated_direct_reads_remain_certified() {
    let source = b"if ready:\n    guarded = 1\nfirst = 2\nsecond = first + 3\nresult = guarded + 4\nguarded()\ncallback = lambda guarded: guarded\nitems = [guarded for guarded in []]\n";
    let output = output(source);
    let document = output.document();
    let guarded = definition(document, source, "guarded", 14);
    let read_start = u64::try_from(
        source
            .windows(9)
            .position(|part| part == b"first + 3")
            .unwrap(),
    )
    .unwrap();
    assert!(document.occurrences.iter().any(|site| {
        site.role == OccurrenceRole::Reference
            && site.syntax_kind == "python.module_read.reference"
            && site.source.span().start_byte() == read_start
            && matches!(site.target, OccurrenceTarget::Resolved { .. })
    }));
    let uses: Vec<_> = document
        .occurrences
        .iter()
        .filter(|site| {
            matches!(
                site.role,
                OccurrenceRole::Reference | OccurrenceRole::Read | OccurrenceRole::CallSite
            ) && site.syntactic_text_hash == content_hash(b"guarded")
        })
        .collect();
    assert!(uses.len() >= 5);
    let text = std::str::from_utf8(source).unwrap();
    let lambda_formal = text.find("lambda guarded").unwrap() + "lambda ".len();
    let lambda_read = text.find(": guarded\nitems").unwrap() + ": ".len();
    let iteration = text.find("for guarded").unwrap() + "for ".len();
    let iteration_read = text.find("[guarded").unwrap() + 1;
    let binder = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span().start_byte() == iteration as u64
                && site.source.span().end_byte() == (iteration + "guarded".len()) as u64
        })
        .unwrap();
    let OccurrenceTarget::Resolved {
        symbol: iteration_symbol,
    } = binder.target
    else {
        panic!("written comprehension variable has an exact definition");
    };
    assert_ne!(iteration_symbol, guarded);
    let formal = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span().start_byte() == lambda_formal as u64
                && site.source.span().end_byte() == (lambda_formal + "guarded".len()) as u64
        })
        .unwrap();
    let OccurrenceTarget::Resolved { symbol } = formal.target else {
        panic!("written lambda parameter has an exact definition");
    };
    assert!(
        document
            .entities
            .iter()
            .any(|entity| { entity.id == symbol && entity.kind == EntityKind::Parameter })
    );
    let (mut lambda_roles, mut iteration_roles) = (Vec::new(), Vec::new());
    for site in uses {
        if site.source.span().start_byte() == lambda_read as u64 {
            assert_eq!(site.target, formal.target);
            lambda_roles.push(site.role);
        } else if site.source.span().start_byte() == iteration_read as u64 {
            assert_eq!(site.target, binder.target);
            iteration_roles.push(site.role);
        } else {
            assert!(
                matches!(site.target, OccurrenceTarget::Unresolved { .. }),
                "{site:?}"
            );
            assert!(!document.relations.iter().any(|edge| {
                matches!(
                    edge.predicate,
                    RelationPredicate::RefersTo | RelationPredicate::Calls
                ) && edge.subject == RelationEndpoint::Occurrence(site.id)
            }));
        }
    }
    assert_eq!(lambda_roles.len(), 2);
    assert!(lambda_roles.contains(&OccurrenceRole::Reference));
    assert!(lambda_roles.contains(&OccurrenceRole::Read));
    assert_eq!(iteration_roles.len(), 2);
    assert!(iteration_roles.contains(&OccurrenceRole::Reference));
    assert!(iteration_roles.contains(&OccurrenceRole::Read));
    assert!(!document.relations.iter().any(|edge| {
        matches!(
            edge.predicate,
            RelationPredicate::RefersTo | RelationPredicate::Calls
        ) && edge.object == RelationEndpoint::Entity(guarded)
    }));
}

#[test]
fn competing_writes_and_other_scope_or_control_families_remain_explicit() {
    for source in [
        "if ready:\n    value = 1\nelse:\n    value = 2\n",
        "value = 0\nif ready:\n    value = 1\n",
        "if ready:\n    value = 1\nvalue += 2\n",
        "class Owner:\n    if ready:\n        value = 1\n",
        "def owner():\n    if ready:\n        value = 1\n",
        "while ready:\n    if nested:\n        value = 1\n",
        "try:\n    if ready:\n        value = 1\nfinally:\n    pass\n",
        "if ready:\n    left, right = pair\n",
        "if ready:\n    value: int = 1\n",
        "if ready:\n    value = other = 1\n",
        "if ready:\n    value = 1\nif broken\n    pass\n",
    ] {
        let output = output(source.as_bytes());
        assert!(
            !output.document().occurrences.iter().any(
                |site| site.syntax_kind == "python.conditional_module_variable_name.definition"
            ),
            "{source}"
        );
        assert!(
            output
                .document()
                .skipped_regions
                .iter()
                .any(|gap| gap.detail.contains("binding")
                    || gap.reason == SkippedRegionReason::ParseError),
            "{source}"
        );
    }
}

#[test]
fn comments_strings_lambda_and_comprehension_binders_do_not_add_module_definitions() {
    let source = b"# if ready: fake = 1\ntext = 'if ready: fake = 2'\nif ready:\n    value = 1\n    callback = lambda formal: formal\n    items = [element for element in []]\n";
    let output = output(source);
    let document = output.document();
    for name in ["value", "callback", "items"] {
        let start = source
            .windows(name.len())
            .position(|part| part == name.as_bytes())
            .unwrap();
        definition(document, source, name, start);
    }
    for name in ["fake", "formal"] {
        assert!(
            !document
                .entities
                .iter()
                .any(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == name)
        );
    }
    let element = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Variable && entity.canonical_name == "element")
        .expect("one written iteration variable");
    let Some(rootlight_ir::ContainerRef::Entity(owner)) = element.container else {
        panic!("the iteration variable has an expression owner");
    };
    assert!(
        document
            .entities
            .iter()
            .any(|entity| entity.id == owner && entity.kind == EntityKind::Closure)
    );
}

#[test]
fn original_homonym_and_nested_or_module_barrier_sources_keep_exact_definitions() {
    for (source, witnesses) in [
        (
            include_bytes!("../fixtures/python_module_scope/conways_game_of_life.py.bin")
                .as_slice(),
            &[("images", 3149)][..],
        ),
        (
            include_bytes!("../fixtures/python_module_scope/burrows_wheeler.py.bin").as_slice(),
            &[
                ("entry_msg", 6626),
                ("s", 6703),
                ("result", 6737),
                ("original_string", 6891),
            ][..],
        ),
        (
            include_bytes!("../fixtures/python_module_scope/all_combinations.py.bin").as_slice(),
            &[("tests", 3219)][..],
        ),
    ] {
        let result = output(source);
        for &(name, start) in witnesses {
            assert_eq!(source.get(start..start + name.len()), Some(name.as_bytes()));
            definition(result.document(), source, name, start);
        }
    }
}

#[test]
fn scoped_conditional_identity_preserves_independent_formal_and_local_reads() {
    let source = "if ready:\n    value = 1\ndef opaque():\n    try:\n        pass\n    except ValueError:\n        pass\ndef formal(value):\n    return value\ndef local(seed):\n    value = seed + 1\n    return value\ncopy = value + 2\nvalue()\n";
    let result = output(source.as_bytes());
    let document = result.document();
    let conditional = definition(
        document,
        source.as_bytes(),
        "value",
        source.find("value = 1").unwrap(),
    );
    let formal_read = source.find("return value").unwrap() + 7;
    let local_read = source.rfind("return value").unwrap() + 7;
    for (start, kind) in [
        (formal_read, EntityKind::Parameter),
        (local_read, EntityKind::Variable),
    ] {
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                site.role == OccurrenceRole::Reference
                    && site.source.span().start_byte() == u64::try_from(start).unwrap()
                    && site.source.span().end_byte() == u64::try_from(start + 5).unwrap()
            })
            .collect();
        assert_eq!(sites.len(), 1);
        let site = sites[0];
        let OccurrenceTarget::Resolved { symbol } = site.target else {
            panic!("the independent function-owned read retains its proof")
        };
        assert_ne!(symbol, conditional);
        let target = document
            .entities
            .iter()
            .find(|entity| entity.id == symbol)
            .unwrap();
        assert_eq!(target.kind, kind);
        assert_eq!(
            target.container,
            site.enclosing.map(rootlight_ir::ContainerRef::Entity)
        );
        assert!(
            document
                .relations
                .iter()
                .any(|edge| edge.predicate == RelationPredicate::RefersTo
                    && edge.subject == RelationEndpoint::Occurrence(site.id)
                    && edge.object == RelationEndpoint::Entity(symbol))
        );
    }
    for start in [
        source.find("copy = value").unwrap() + 7,
        source.find("value()").unwrap(),
    ] {
        let sites: Vec<_> = document
            .occurrences
            .iter()
            .filter(|site| {
                matches!(
                    site.role,
                    OccurrenceRole::Reference | OccurrenceRole::Read | OccurrenceRole::CallSite
                ) && site.source.span().start_byte() == u64::try_from(start).unwrap()
                    && site.source.span().end_byte() == u64::try_from(start + 5).unwrap()
            })
            .collect();
        assert!(!sites.is_empty());
        assert!(
            sites
                .iter()
                .all(|site| matches!(site.target, OccurrenceTarget::Unresolved { .. }))
        );
    }
    assert!(!document.relations.iter().any(|edge| matches!(
        edge.predicate,
        RelationPredicate::RefersTo | RelationPredicate::Calls
    ) && edge.object
        == RelationEndpoint::Entity(conditional)));
}

#[test]
fn new_scope_identity_does_not_replace_the_existing_direct_module_read_certificate() {
    let source = "if ready:\n    value = 1\ndef local():\n    if other:\n        value = 2\nfirst = 2\nsecond = first + 3\n";
    let result = output(source.as_bytes());
    let document = result.document();
    definition(
        document,
        source.as_bytes(),
        "value",
        source.find("value = 1").unwrap(),
    );
    let read_start = u64::try_from(source.rfind("first").unwrap()).unwrap();
    let read = document
        .occurrences
        .iter()
        .find(|site| {
            site.role == OccurrenceRole::Reference
                && site.source.span().start_byte() == read_start
                && site.syntax_kind == "python.module_read.reference"
        })
        .unwrap();
    let OccurrenceTarget::Resolved { symbol } = read.target else {
        panic!("the original flat direct-module read stays resolved")
    };
    assert!(document.entities.iter().any(|entity| entity.id == symbol
        && entity.kind == EntityKind::Variable
        && entity.canonical_name == "first"));
}

#[test]
fn globals_dictionary_reads_allow_written_identity_without_reference_or_call_authority() {
    let source = "if ready:\n    value = 1\nbenchmark('pass', globals=globals())\ncopy = globals()['value']\nvalue()\n";
    let result = output(source.as_bytes());
    let document = result.document();
    let target = definition(
        document,
        source.as_bytes(),
        "value",
        source.find("value = 1").unwrap(),
    );
    assert!(!document.relations.iter().any(|edge| matches!(
        edge.predicate,
        RelationPredicate::RefersTo | RelationPredicate::Calls
    ) && edge.object
        == RelationEndpoint::Entity(target)));
    assert!(
        document
            .skipped_regions
            .iter()
            .any(|gap| gap.domain == FactDomain::Relations && gap.detail == CONDITIONAL_GAP)
    );
}

#[test]
fn module_directed_and_implicit_scope_writes_still_withhold_conditional_identity() {
    for suffix in [
        "def owned():\n    global value\n    value = 2\n",
        "def owned():\n    global value\n    import package as value\n",
        "def owned():\n    global value\n    items = [(value := item) for item in []]\n",
        "class Owner:\n    global value\n    value = 2\n",
        "with opened() as value:\n    pass\n",
        "try:\n    pass\nexcept ValueError as value:\n    pass\n",
        "match subject:\n    case Point(field=value):\n        pass\n",
        "del value\n",
        "def owned(arg=(value := 2)):\n    pass\n",
        "class Owner((value := Base)):\n    pass\n",
        "globals()['value'] = 2\n",
        "namespace = globals()\nnamespace['value'] = 2\n",
        "def owned(namespace=globals()):\n    namespace['value'] = 2\n",
        "import sys\ndef owned():\n    namespace = vars(sys.modules[__name__])\n    namespace['value'] = 2\n",
        "exec('value = 2')\n",
        "def owned[T]():\n    pass\n",
    ] {
        let source = format!("if ready:\n    value = 1\n{suffix}");
        let result = output(source.as_bytes());
        assert!(
            !result.document().occurrences.iter().any(
                |site| site.syntax_kind == "python.conditional_module_variable_name.definition"
            ),
            "{source}"
        );
        assert!(result.document().skipped_regions.iter().any(|gap| gap.domain == FactDomain::Entities && gap.detail.contains("unavailable")), "{source}");
    }
}
